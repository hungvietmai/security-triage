import { unzipSync } from "fflate";
import { describe, expect, it, vi } from "vitest";
import { DEFAULT_EXCLUSIONS } from "@/features/scans/types";
import {
  folderEntries,
  isExcluded,
  isPrecompressed,
  limitProblems,
  PackError,
  packFolder,
  segmentCounts,
  summarizeFolder,
} from "@/features/scans/utils/pack-folder";

const EXCLUDED = new Set<string>(DEFAULT_EXCLUSIONS);

function file(path: string, content: string | Uint8Array = "x") {
  const f = new File([content as BlobPart], path.split("/").at(-1)!);
  Object.defineProperty(f, "webkitRelativePath", { value: path });
  return f;
}

function sized(path: string, size: number) {
  const f = file(path);
  Object.defineProperty(f, "size", { value: size });
  return f;
}

describe("exclusion matching", () => {
  it("matches whole directory segments, not substrings", () => {
    expect(isExcluded("app/build/out.js", EXCLUDED)).toBe(true);
    expect(isExcluded("app/src/node_modules/x/y.js", EXCLUDED)).toBe(true);
    expect(isExcluded("app/my-build/out.js", EXCLUDED)).toBe(false);
    expect(isExcluded("app/rebuild/out.js", EXCLUDED)).toBe(false);
    expect(isExcluded("app/src/distance.js", EXCLUDED)).toBe(false);
  });

  it("does not treat the picked folder or a file name as an excluded directory", () => {
    // A project that is itself called "dist" (or a file called "build") still uploads.
    expect(isExcluded("dist/src/a.js", EXCLUDED)).toBe(false);
    expect(isExcluded("app/src/build", EXCLUDED)).toBe(false);
  });

  it("counts files under each name whether or not it is excluded", () => {
    const entries = folderEntries([
      file("app/a.js"),
      file("app/build/b.js"),
      file("app/build/node_modules/c.js"),
    ]);
    expect(segmentCounts(entries, DEFAULT_EXCLUSIONS)).toEqual({
      build: 2,
      node_modules: 1,
    });
  });
});

describe("limits", () => {
  it("reports an empty selection, too many files and too many bytes", () => {
    const none = summarizeFolder(
      folderEntries([file("app/node_modules/a.js")]),
      EXCLUDED,
    );
    expect(limitProblems(none)).toEqual(["Không còn tệp nào để tải lên."]);

    const many = summarizeFolder(
      folderEntries(Array.from({ length: 20_001 }, (_, i) => file(`a/${i}`))),
      EXCLUDED,
    );
    expect(limitProblems(many)).toHaveLength(1);
    expect(limitProblems(many)[0]).toMatch(/20\.000/);

    const big = summarizeFolder(
      folderEntries([sized("a/x.bin", 201 * 1024 * 1024)]),
      EXCLUDED,
    );
    expect(limitProblems(big)[0]).toMatch(/200 MB/);
  });

  it("counts a limit after exclusions, so excluding node_modules can bring a folder under it", () => {
    const entries = folderEntries([
      sized("a/src/x.js", 1),
      sized("a/node_modules/huge.bin", 300 * 1024 * 1024),
    ]);
    expect(limitProblems(summarizeFolder(entries, EXCLUDED))).toEqual([]);
    expect(limitProblems(summarizeFolder(entries, new Set()))).toHaveLength(1);
  });

  it("refuses to pack a folder over a limit, before reading any file", async () => {
    // Over the unpacked limit once node_modules is kept: nothing may be read.
    const small = file("a/src/x.js");
    const huge = sized("a/node_modules/huge.bin", 300 * 1024 * 1024);
    const reads = [
      vi.spyOn(small, "arrayBuffer"),
      vi.spyOn(huge, "arrayBuffer"),
    ];
    await expect(
      packFolder(folderEntries([small, huge]), new Set()),
    ).rejects.toThrow(/200 MB/);
    for (const read of reads) expect(read).not.toHaveBeenCalled();

    // An empty selection is refused the same way.
    const excluded = file("a/node_modules/x.js");
    const read = vi.spyOn(excluded, "arrayBuffer");
    await expect(
      packFolder(folderEntries([excluded]), EXCLUDED),
    ).rejects.toBeInstanceOf(PackError);
    expect(read).not.toHaveBeenCalled();
  });
});

describe("packing", () => {
  it("round-trips the kept files with their relative paths and drops the excluded ones", async () => {
    const entries = folderEntries([
      file("app/src/index.js", "console.log(1)"),
      file("app/src/util/helper.js", "export {}"),
      file("app/node_modules/dep/index.js", "never uploaded"),
      file("app/my-build/keep.txt", "kept"),
    ]);
    const { archive, folderName, fileCount } = await packFolder(
      entries,
      EXCLUDED,
    );
    expect(folderName).toBe("app");
    expect(fileCount).toBe(3);
    const unpacked = unzipSync(new Uint8Array(await archive.arrayBuffer()));
    expect(Object.keys(unpacked).sort()).toEqual([
      "app/my-build/keep.txt",
      "app/src/index.js",
      "app/src/util/helper.js",
    ]);
    expect(new TextDecoder().decode(unpacked["app/src/index.js"])).toBe(
      "console.log(1)",
    );
  });

  it("deflates source files and stores already-compressed ones as they are", async () => {
    const text = "const a = 1;\n".repeat(500);
    const image = new Uint8Array(4096).map((_, i) => (i * 7919) % 256);
    const entries = folderEntries([
      file("app/src/a.js", text),
      file("app/assets/logo.PNG", image),
      file("app/vendor/lib.tar.gz", "not really gzip"),
      file("app/.gitignore", "dist\n"),
    ]);
    const { archive } = await packFolder(entries, EXCLUDED);
    const bytes = new Uint8Array(await archive.arrayBuffer());

    const methods: Record<string, number> = {};
    const unpacked = unzipSync(bytes, {
      filter: (info) => {
        methods[info.name] = info.compression;
        return true;
      },
    });
    expect(methods).toEqual({
      "app/src/a.js": 8,
      "app/assets/logo.PNG": 0,
      "app/vendor/lib.tar.gz": 0,
      "app/.gitignore": 8,
    });
    expect(new TextDecoder().decode(unpacked["app/src/a.js"])).toBe(text);
    expect(unpacked["app/assets/logo.PNG"]).toEqual(image);
    // Deflated: the repetitive source is far smaller than its 6.5 kB.
    expect(bytes.byteLength).toBeLessThan(text.length);
  });

  it("packs one file at a time and keeps an empty file", async () => {
    const entries = folderEntries([
      file("app/a.txt", "a"),
      file("app/empty.txt", ""),
      file("app/b.txt", "b"),
    ]);
    let reading = 0;
    let overlapped = false;
    for (const { file: picked } of entries) {
      const read = picked.arrayBuffer.bind(picked);
      vi.spyOn(picked, "arrayBuffer").mockImplementation(async () => {
        reading += 1;
        if (reading > 1) overlapped = true;
        const buffer = await read();
        reading -= 1;
        return buffer;
      });
    }
    const progress: [number, number][] = [];
    const { archive } = await packFolder(entries, EXCLUDED, {
      onProgress: (packed, total) => progress.push([packed, total]),
    });
    expect(overlapped).toBe(false);
    expect(progress).toEqual([
      [1, 3],
      [2, 3],
      [3, 3],
    ]);
    const unpacked = unzipSync(new Uint8Array(await archive.arrayBuffer()));
    expect(unpacked["app/empty.txt"]).toEqual(new Uint8Array());
  });

  it("stops as soon as the archive passes the limit, without reading the remaining files", async () => {
    // Stored files of zeros: the archive grows by each file's full size.
    const mb = 1024 * 1024;
    const files = [
      sized("app/a.png", 30 * mb),
      sized("app/b.png", 30 * mb),
      sized("app/c.png", 30 * mb),
    ];
    const reads = files.map((picked) =>
      vi
        .spyOn(picked, "arrayBuffer")
        .mockImplementation(() => Promise.resolve(new ArrayBuffer(30 * mb))),
    );
    await expect(packFolder(folderEntries(files), EXCLUDED)).rejects.toThrow(
      "Tệp ZIP sau khi nén vượt giới hạn 50 MB; hãy bỏ bớt thư mục lớn.",
    );
    expect(reads[0]).toHaveBeenCalledOnce();
    expect(reads[1]).toHaveBeenCalledOnce();
    expect(reads[2]).not.toHaveBeenCalled();
  });

  it("names a file that can no longer be read", async () => {
    const gone = file("app/src/gone.js");
    vi.spyOn(gone, "arrayBuffer").mockRejectedValue(
      new DOMException("The file could not be read", "NotReadableError"),
    );
    await expect(
      packFolder(folderEntries([file("app/a.js"), gone]), EXCLUDED),
    ).rejects.toThrow(
      new PackError(
        "Không đọc được tệp app/src/gone.js: The file could not be read",
      ),
    );
  });

  it("stops between files when the signal is aborted", async () => {
    const controller = new AbortController();
    const first = file("app/a.js");
    const second = file("app/b.js");
    vi.spyOn(first, "arrayBuffer").mockImplementation(async () => {
      controller.abort();
      return new ArrayBuffer(1);
    });
    const read = vi.spyOn(second, "arrayBuffer");
    await expect(
      packFolder(folderEntries([first, second]), EXCLUDED, {
        signal: controller.signal,
      }),
    ).rejects.toMatchObject({ name: "AbortError" });
    expect(read).not.toHaveBeenCalled();
  });
});

describe("compressed formats", () => {
  it("are recognised by extension, case-insensitively, and only on the file name", () => {
    expect(isPrecompressed("app/img/a.JPG")).toBe(true);
    expect(isPrecompressed("app/fonts/x.woff2")).toBe(true);
    expect(isPrecompressed("app/lib.tgz")).toBe(true);
    expect(isPrecompressed("app/src/a.js")).toBe(false);
    expect(isPrecompressed("app/png/readme")).toBe(false);
    // A hidden file named like an extension has none.
    expect(isPrecompressed("app/.zip")).toBe(false);
  });
});

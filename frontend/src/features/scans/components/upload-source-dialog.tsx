import { UploadIcon } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { CopyButton } from "@/components/common/copy-button";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Field, FieldDescription, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useUploadSnapshot } from "@/features/scans/api/upload-snapshot";
import {
  DEFAULT_EXCLUSIONS,
  shortHash,
  snapshotName,
  UPLOAD_LIMITS,
  type Snapshot,
  type SnapshotUploaded,
} from "@/features/scans/types";
import { formatBytes } from "@/features/scans/utils/format-bytes";
import {
  folderEntries,
  limitProblems,
  PackError,
  packFolder,
  segmentCounts,
  summarizeFolder,
  type FolderEntry,
} from "@/features/scans/utils/pack-folder";
import { isApiError } from "@/lib/api-client";
import { cn } from "@/lib/utils";

const LISTED_PATHS = 200;
type Mode = "zip" | "folder";
type Phase = "idle" | "packing" | "sending";

/** The server's reason is shown verbatim; only the lead-in is ours. */
function uploadErrorMessage(error: Error): string {
  if (isApiError(error, 422)) return `Tệp bị từ chối: ${error.message}`;
  if (isApiError(error, 413))
    return `Tệp quá lớn (giới hạn ${formatBytes(UPLOAD_LIMITS.archiveBytes)}): ${error.message}`;
  if (isApiError(error, 503))
    return `Kho lưu trữ chưa sẵn sàng, chưa lưu được tệp: ${error.message}`;
  return error.message;
}

function FolderPicker({
  entries,
  exclusions,
  onPick,
  onToggle,
  disabled,
}: {
  entries: FolderEntry[];
  exclusions: ReadonlySet<string>;
  onPick: (files: File[]) => void;
  onToggle: (name: string) => void;
  disabled: boolean;
}) {
  const [filter, setFilter] = useState("");
  const summary = useMemo(
    () => summarizeFolder(entries, exclusions),
    [entries, exclusions],
  );
  const counts = useMemo(
    () => segmentCounts(entries, DEFAULT_EXCLUSIONS),
    [entries],
  );
  const problems = limitProblems(summary);
  const matching = useMemo(() => {
    const needle = filter.trim().toLowerCase();
    return summary.kept.filter(
      (entry) => !needle || entry.path.toLowerCase().includes(needle),
    );
  }, [summary.kept, filter]);
  const present = DEFAULT_EXCLUSIONS.filter((name) => counts[name]);

  return (
    <div className="space-y-4">
      <Field>
        <FieldLabel htmlFor="upload-folder">Chọn thư mục</FieldLabel>
        <Input
          id="upload-folder"
          type="file"
          multiple
          disabled={disabled}
          ref={(node) => node?.setAttribute("webkitdirectory", "")}
          onChange={(event) => onPick(Array.from(event.target.files ?? []))}
        />
        <FieldDescription>
          Trình duyệt tự đóng gói thư mục thành ZIP trước khi gửi.
        </FieldDescription>
      </Field>
      {entries.length > 0 && (
        <>
          <p className="text-sm" data-testid="folder-summary">
            <span className="font-medium">{summary.folderName}</span>:{" "}
            {summary.kept.length.toLocaleString("vi-VN")} tệp,{" "}
            {formatBytes(summary.keptBytes)} sẽ được tải lên (đã chọn{" "}
            {summary.totalFiles.toLocaleString("vi-VN")} tệp,{" "}
            {formatBytes(summary.totalBytes)}).
          </p>
          {present.length > 0 && (
            <div className="space-y-2">
              <p className="text-sm text-muted-foreground">
                Thư mục bị bỏ qua (bấm để bật hoặc tắt):
              </p>
              <div className="flex flex-wrap gap-2">
                {present.map((name) => {
                  const excluded = exclusions.has(name);
                  return (
                    <Button
                      key={name}
                      type="button"
                      size="xs"
                      variant={excluded ? "secondary" : "outline"}
                      aria-pressed={excluded}
                      disabled={disabled}
                      onClick={() => onToggle(name)}
                    >
                      {name}/ · {counts[name]?.toLocaleString("vi-VN")} tệp
                    </Button>
                  );
                })}
              </div>
            </div>
          )}
          {problems.map((problem) => (
            <Alert key={problem} variant="destructive">
              <AlertDescription>{problem}</AlertDescription>
            </Alert>
          ))}
          <Field>
            <FieldLabel htmlFor="upload-filter">Lọc đường dẫn</FieldLabel>
            <Input
              id="upload-filter"
              value={filter}
              placeholder="Ví dụ: src/"
              autoComplete="off"
              onChange={(event) => setFilter(event.target.value)}
            />
          </Field>
          <ul
            className="max-h-48 overflow-y-auto rounded-md border p-2 font-mono text-xs"
            aria-label="Tệp sẽ được tải lên"
          >
            {matching.slice(0, LISTED_PATHS).map((entry) => (
              <li key={entry.path} className="break-all">
                {entry.path}
              </li>
            ))}
          </ul>
          <p className="text-xs text-muted-foreground">
            Hiển thị {Math.min(matching.length, LISTED_PATHS)} /{" "}
            {matching.length.toLocaleString("vi-VN")} đường dẫn.
          </p>
        </>
      )}
    </div>
  );
}

function UploadResult({
  result,
  onScan,
}: {
  result: SnapshotUploaded;
  onScan: (snapshot: Snapshot) => void;
}) {
  const { snapshot } = result;
  return (
    <Alert data-testid="upload-result">
      <AlertTitle>
        {result.created
          ? "Đã tải lên bản mã nguồn mới"
          : "Bản mã nguồn này đã có trong dự án"}
      </AlertTitle>
      <AlertDescription className="space-y-1">
        <p className="font-medium break-all">{snapshotName(snapshot)}</p>
        {!result.created && (
          <p>
            Các byte giống hệt một bản đã tải lên trước đó, nên không tạo bản
            mới; đây là bản đã có.
          </p>
        )}
        <p>
          {snapshot.file_count ?? "—"} tệp · {formatBytes(snapshot.size_bytes)}
        </p>
        {result.skipped_symlinks > 0 && (
          <p>
            Bỏ qua {result.skipped_symlinks} liên kết tượng trưng (symlink):
            không giải nén và không đi theo.
          </p>
        )}
        {result.skipped_metadata > 0 && (
          <p>
            Bỏ qua {result.skipped_metadata} mục siêu dữ liệu của macOS
            (__MACOSX/, ._*, .DS_Store).
          </p>
        )}
        {snapshot.sha256 && (
          <p className="flex items-center gap-1">
            SHA-256{" "}
            <code title={snapshot.sha256}>{shortHash(snapshot.sha256)}</code>
            <CopyButton value={snapshot.sha256} label="Sao chép SHA-256" />
          </p>
        )}
        <div className="pt-2">
          <Button
            size="sm"
            disabled={snapshot.status !== "ready"}
            onClick={() => onScan(snapshot)}
          >
            Quét bản này
          </Button>
        </div>
      </AlertDescription>
    </Alert>
  );
}

export function UploadSourceDialog({
  projectId,
  onScan,
}: {
  projectId: string;
  /**
   * Open the scan dialog for the uploaded snapshot; `opener` is this dialog's trigger, which stays on
   * the page (the result's own button closes with this dialog).
   */
  onScan: (snapshot: Snapshot, opener: HTMLElement | null) => void;
}) {
  const [open, setOpen] = useState(false);
  const trigger = useRef<HTMLButtonElement>(null);
  const [mode, setMode] = useState<Mode>("zip");
  const [zip, setZip] = useState<File | null>(null);
  const [entries, setEntries] = useState<FolderEntry[]>([]);
  const [exclusions, setExclusions] = useState<Set<string>>(
    () => new Set(DEFAULT_EXCLUSIONS),
  );
  const [phase, setPhase] = useState<Phase>("idle");
  const [packed, setPacked] = useState<{ done: number; total: number }>();
  const [progress, setProgress] = useState(0);
  const [packError, setPackError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const zipInput = useRef<HTMLInputElement>(null);
  // The packing and upload in flight; aborting it stops both.
  const run = useRef<AbortController | null>(null);
  const mutation = useUploadSnapshot({
    mutationConfig: { meta: { handlesError: true } },
  });
  const busy = phase !== "idle";
  const result = mutation.data;

  // Leaving the page stops the work: nothing would show its result.
  useEffect(() => () => run.current?.abort(), []);

  /** Stop the packing or upload in flight; its late results are ignored (they check the signal). */
  function stop() {
    run.current?.abort();
    run.current = null;
    setPhase("idle");
    setPacked(undefined);
    setProgress(0);
    // Detaches the aborted request, so its rejection is never shown as an error.
    mutation.reset();
  }

  function reset() {
    stop();
    setMode("zip");
    setZip(null);
    setEntries([]);
    setExclusions(new Set(DEFAULT_EXCLUSIONS));
    setPackError(null);
    setNotice(null);
  }

  function cancelInPlace() {
    // Once every byte is sent the server may finish and store the snapshot anyway.
    setNotice(
      phase === "sending" && progress >= 1
        ? "Đã hủy chờ máy chủ. Tệp đã gửi xong nên máy chủ vẫn có thể lưu bản mã nguồn này; xem lại danh sách bản mã nguồn."
        : "Đã hủy tải lên.",
    );
    stop();
  }

  function send(
    archive: Blob,
    filename: string,
    signal: AbortSignal,
    name?: string,
  ) {
    setPhase("sending");
    setProgress(0);
    mutation.mutate(
      {
        projectId,
        archive,
        filename,
        name,
        signal,
        onProgress: (fraction) => {
          if (!signal.aborted) setProgress(fraction);
        },
      },
      { onSettled: () => setPhase("idle") },
    );
  }

  async function submit() {
    setPackError(null);
    setNotice(null);
    mutation.reset();
    const controller = new AbortController();
    run.current = controller;
    const { signal } = controller;
    if (mode === "zip") {
      if (zip) send(zip, zip.name, signal);
      return;
    }
    setPhase("packing");
    try {
      const folder = await packFolder(entries, exclusions, {
        signal,
        onProgress: (done, total) => {
          if (!signal.aborted) setPacked({ done, total });
        },
      });
      // Cancelled while the last file was being packed: send nothing.
      if (signal.aborted) return;
      setPacked(undefined);
      send(
        folder.archive,
        `${folder.folderName}.zip`,
        signal,
        folder.folderName,
      );
    } catch (error) {
      if (signal.aborted) return;
      setPhase("idle");
      setPacked(undefined);
      setPackError(
        error instanceof PackError
          ? error.message
          : `Không đóng gói được thư mục: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }

  const status =
    phase === "packing"
      ? `Đang đóng gói thư mục thành ZIP…${packed ? ` ${packed.done.toLocaleString("vi-VN")}/${packed.total.toLocaleString("vi-VN")} tệp` : ""}`
      : phase === "sending"
        ? progress >= 1
          ? "Máy chủ đang kiểm tra và chuyển đổi tệp…"
          : `Đang tải lên… ${Math.round(progress * 100)}%`
        : (notice ?? "");

  const zipTooLarge = zip !== null && zip.size > UPLOAD_LIMITS.archiveBytes;
  const folderBlocked =
    limitProblems(summarizeFolder(entries, exclusions)).length > 0;
  const canSubmit =
    mode === "zip" ? zip !== null && !zipTooLarge : !folderBlocked;

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        setOpen(next);
        // Escape or the close button: any packing or upload in flight is cancelled.
        if (!next) reset();
      }}
    >
      <DialogTrigger asChild>
        <Button variant="outline" ref={trigger}>
          <UploadIcon data-icon="inline-start" />
          Tải mã nguồn lên
        </Button>
      </DialogTrigger>
      <DialogContent
        className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-2xl"
        // A stray click beside the dialog must not cancel a long upload; Escape and "Hủy" do.
        onInteractOutside={(event) => {
          if (busy) event.preventDefault();
        }}
      >
        <DialogHeader>
          <DialogTitle>Tải mã nguồn lên</DialogTitle>
          <DialogDescription>
            Mã chỉ được phân tích, không bao giờ được chạy hay cài đặt. Giới
            hạn: ZIP tối đa {formatBytes(UPLOAD_LIMITS.archiveBytes)},{" "}
            {UPLOAD_LIMITS.files.toLocaleString("vi-VN")} tệp,{" "}
            {formatBytes(UPLOAD_LIMITS.unpackedBytes)} sau khi giải nén; đường
            dẫn tuyệt đối hoặc chứa .. bị từ chối, symlink bị bỏ qua.
          </DialogDescription>
        </DialogHeader>
        {result ? (
          <UploadResult
            result={result}
            onScan={(snapshot) => {
              setOpen(false);
              reset();
              onScan(snapshot, trigger.current);
            }}
          />
        ) : (
          <div className="space-y-4">
            <Tabs
              value={mode}
              onValueChange={(value) => {
                if (!busy) setMode(value as Mode);
              }}
            >
              <TabsList>
                <TabsTrigger value="zip">Tệp ZIP</TabsTrigger>
                <TabsTrigger value="folder">Thư mục</TabsTrigger>
              </TabsList>
              <TabsContent value="zip" className="pt-4">
                <Field>
                  <FieldLabel htmlFor="upload-zip">Chọn tệp ZIP</FieldLabel>
                  <Input
                    id="upload-zip"
                    ref={zipInput}
                    type="file"
                    accept=".zip,application/zip"
                    disabled={busy}
                    onChange={(event) =>
                      setZip(event.target.files?.[0] ?? null)
                    }
                  />
                  {zip && (
                    <FieldDescription>
                      {zip.name} · {formatBytes(zip.size)}
                    </FieldDescription>
                  )}
                </Field>
                {zipTooLarge && (
                  <Alert variant="destructive" className="mt-3">
                    <AlertDescription>
                      Tệp lớn hơn giới hạn{" "}
                      {formatBytes(UPLOAD_LIMITS.archiveBytes)}.
                    </AlertDescription>
                  </Alert>
                )}
              </TabsContent>
              <TabsContent value="folder" className="pt-4">
                <FolderPicker
                  entries={entries}
                  exclusions={exclusions}
                  disabled={busy}
                  onPick={(files) => {
                    setEntries(folderEntries(files));
                    setPackError(null);
                  }}
                  onToggle={(name) =>
                    setExclusions((current) => {
                      const next = new Set(current);
                      if (!next.delete(name)) next.add(name);
                      return next;
                    })
                  }
                />
              </TabsContent>
            </Tabs>
            {phase === "packing" && packed && (
              <progress
                className="h-2 w-full"
                aria-label="Tiến độ đóng gói"
                value={packed.done}
                max={packed.total}
              />
            )}
            {phase === "sending" && (
              <progress
                className="h-2 w-full"
                aria-label="Tiến độ tải lên"
                value={Math.round(progress * 100)}
                max={100}
              />
            )}
            {/* Always mounted, so screen readers announce each change of the text. */}
            <p
              role="status"
              className={cn(
                "text-sm text-muted-foreground",
                !status && "sr-only",
              )}
            >
              {status}
            </p>
            {(packError || mutation.error) && (
              <Alert variant="destructive">
                <AlertDescription>
                  {packError ??
                    (mutation.error && uploadErrorMessage(mutation.error))}
                </AlertDescription>
              </Alert>
            )}
          </div>
        )}
        <DialogFooter>
          {result ? (
            <Button
              variant="outline"
              onClick={() => {
                setOpen(false);
                reset();
              }}
            >
              Đóng
            </Button>
          ) : (
            <>
              {/* While busy it stops the work and keeps the selection; otherwise it closes. */}
              <Button
                variant="outline"
                onClick={() => {
                  if (busy) return cancelInPlace();
                  setOpen(false);
                  reset();
                }}
              >
                Hủy
              </Button>
              <Button
                disabled={busy || !canSubmit}
                onClick={() => void submit()}
              >
                {busy ? "Đang xử lý…" : "Tải lên"}
              </Button>
            </>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

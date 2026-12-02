import { describe, expect, it } from "vitest";
import { db, makeScan, makeUnit } from "@/testing/mocks/db";
import {
  mainContent as main,
  renderApp,
  screen,
  within,
} from "@test/support/test-utils";

const TASK_RUNNER =
  "Lệnh hằng chuyển quyền chạy cho một tác vụ, script hay hook mà cấu hình dự án định nghĩa.";
const SEARCH_PATH = "Chương trình được tìm qua PATH; PATH được tin.";

function seed() {
  const scan = makeScan({
    unit_counts: { P1: 0, P2: 0, U: 0, P3: 3, P4: 0 },
    disposition_counts: { review: 1, filtered: 2 },
  });
  const decision = {
    status: "filtered",
    rule: "G8_CONSTANT_ARGV",
    rules: ["G8_CONSTANT_ARGV"],
    reason: "Đã gạn khỏi danh sách rà chính: danh sách đối số là hằng.",
    kept_because: [],
    evidence: [],
  };
  const unit = (path: string, filtered: boolean) =>
    makeUnit({
      path,
      priority: "P3",
      tools: ["bandit"],
      disposition: filtered ? "filtered" : "review",
      filter_rule: filtered ? "G8_CONSTANT_ARGV" : null,
      evidence_state: filtered ? "refuted" : "insufficient",
      adjudication: filtered ? decision : null,
    });
  const runner = unit("build.py", true);
  const plain = unit("info.py", true);
  const kept = unit("kept.py", false);
  const base = {
    disposition: "filtered" as const,
    version: "filter-assumptions-v1",
    forms_version: "exec-forms-v1",
    reading: "posix" as const,
    applies: true,
    modelled: true,
    rules: ["G8_CONSTANT_ARGV"],
    family: "command-injection",
    weakness_scope: [],
    validity_scope: {
      extent: "call",
      run: "this_run",
      partial_run: false,
      unanalysed_files: [],
      not_recorded: ["cwd", "stdin", "input"],
    },
    evidence: [],
    checked: [],
    forms: [],
    recorded_marker: ["A1"],
    kept_because: [],
  };
  const item = (id: string, statement: string, applies_to: string) => ({
    id,
    category: "runtime",
    statement,
    rule: "G8_CONSTANT_ARGV",
    applies_to,
    derived_from: "evidence[0].elements",
  });
  db.scans = [scan];
  db.units[scan.id] = [runner, plain, kept];
  db.assumptions[runner.id] = {
    ...base,
    unit_id: runner.id,
    state: "not_enough_evidence",
    assumptions: [item("program_search_path", SEARCH_PATH, "npm")],
    gaps: [item("indirect_configured_task", TASK_RUNNER, "npm run")],
  };
  db.assumptions[plain.id] = {
    ...base,
    unit_id: plain.id,
    state: "conditional",
    assumptions: [item("program_search_path", SEARCH_PATH, "git")],
    gaps: [],
  };
  return { scan };
}

async function openSheet(scanId: string, path: string) {
  const { user } = await renderApp(`/scans/${scanId}`);
  const table = within(await main().findByRole("table", { name: "Đơn vị" }));
  await user.click(
    await table.findByRole("button", { name: `Xem đơn vị ${path}:12` }),
  );
  return within(await screen.findByRole("dialog"));
}

describe("What a filtered unit's decision rests on", () => {
  it("shows the gap of a task runner apart from the filter decision", async () => {
    const { scan } = seed();
    const sheet = await openSheet(scan.id, "build.py");
    const section = within(
      await sheet.findByRole("region", {
        name: "Điều kiện của quyết định lọc",
      }),
    );
    expect(
      await section.findByText(
        "Không đủ bằng chứng để kết luận (không có nghĩa là không an toàn)",
      ),
    ).toBeInTheDocument();
    expect(section.getByText(TASK_RUNNER)).toBeInTheDocument();
    expect(section.getByText("(npm run)")).toBeInTheDocument();
    expect(section.getByText("cwd, stdin, input")).toBeInTheDocument();
    // The filter decision and the evidence state stay as stored, shown apart.
    expect(
      sheet.getByText(
        "Đã lọc khỏi danh sách rà chính. Cảnh báo gốc vẫn được giữ ở bên dưới.",
      ),
    ).toBeInTheDocument();
    expect(sheet.getByText("Bằng chứng bác bỏ cảnh báo")).toBeInTheDocument();
  });

  it("states the assumption of a conditional filter", async () => {
    const { scan } = seed();
    const sheet = await openSheet(scan.id, "info.py");
    expect(
      await sheet.findByText(
        "An toàn có điều kiện: chỉ đúng dưới các giả định nêu dưới đây",
      ),
    ).toBeInTheDocument();
    expect(sheet.getByText("(git)")).toBeInTheDocument();
  });

  it("shows nothing of the kind for a unit that is not filtered", async () => {
    const { scan } = seed();
    const sheet = await openSheet(scan.id, "kept.py");
    expect(
      await sheet.findByText("Nằm trong danh sách rà chính."),
    ).toBeInTheDocument();
    expect(
      sheet.queryByRole("region", { name: "Điều kiện của quyết định lọc" }),
    ).not.toBeInTheDocument();
  });
});

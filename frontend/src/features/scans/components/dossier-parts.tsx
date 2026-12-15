import { ChevronRightIcon } from "lucide-react";
import type { ReactNode } from "react";
import { TableFrame } from "@/components/common/table-frame";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  CONDITION_KINDS,
  COVERAGE_STATES,
  DISPOSITIONS,
  DOSSIER_IDENTITY_KEYS,
  DOSSIER_PART_LABELS,
  DOSSIER_PARTS,
  EVIDENCE_ITEM_KINDS,
  FILTER_RULES,
  KEPT_REASONS,
  POLICY_DECISIONS,
  PROPOSAL_DECISIONS,
  REVIEW_LISTS,
  SOURCE_KINDS,
  SOURCE_ORIGINS,
  STEP_STATUSES,
  type DossierPart,
} from "@/features/scans/types";
import {
  asRecord,
  asRecords,
  asString,
  asStrings,
  declaredLabel,
  extraEntries,
  placeOf,
  showValue,
  type Rec,
} from "@/features/scans/utils/dossier";

const CELL = "whitespace-normal wrap-anywhere align-top";

function Extras({ record, known }: { record: Rec; known: readonly string[] }) {
  const rest = extraEntries(record, known);
  if (rest.length === 0) return null;
  return (
    <span className="block text-xs text-muted-foreground">
      {rest.map(([key, value]) => `${key}: ${showValue(value)}`).join(" · ")}
    </span>
  );
}

function Pairs({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="grid gap-x-4 gap-y-2.5 text-sm sm:grid-cols-2">
      {rows.map(([label, value]) => (
        <div key={label} className="min-w-0 space-y-0.5">
          <dt className="text-xs font-medium text-muted-foreground">{label}</dt>
          <dd className="wrap-anywhere">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

function Empty({ children }: { children: string }) {
  return <p className="text-sm text-muted-foreground">{children}</p>;
}

function Part({
  part,
  count,
  open = false,
  children,
}: {
  part: DossierPart;
  count?: number;
  open?: boolean;
  children: ReactNode;
}) {
  return (
    <details
      open={open}
      className="group/part rounded-lg bg-card ring-1 ring-border open:shadow-xs"
    >
      <summary className="flex cursor-pointer list-none items-center gap-2 rounded-lg px-3 py-2.5 text-sm font-medium select-none hover:bg-muted/50 [&::-webkit-details-marker]:hidden">
        <ChevronRightIcon
          aria-hidden
          className="size-4 shrink-0 text-muted-foreground transition-transform group-open/part:rotate-90"
        />
        {DOSSIER_PART_LABELS[part]}
        {count !== undefined && ` (${count})`}
      </summary>
      <div className="space-y-2.5 border-t px-3 py-3">{children}</div>
    </details>
  );
}

function Sources({ value }: { value: unknown }) {
  const rows = asRecords(value);
  if (rows.length === 0) return <Empty>Không có nguồn nào được ghi.</Empty>;
  const known = [
    "raw_id",
    "tool",
    "rule_id",
    "origin",
    "kind",
    "query",
    "audit_oriented",
  ];
  return (
    <TableFrame className="text-xs shadow-none">
      <Table aria-label="Nguồn báo">
        <TableHeader>
          <TableRow>
            <TableHead>Công cụ</TableHead>
            <TableHead>Luật hoặc truy vấn</TableHead>
            <TableHead>Loại khẳng định</TableHead>
            <TableHead>Mã cảnh báo gốc</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map((row, index) => {
            const origin = asString(row.origin);
            const kind = asString(row.kind);
            return (
              <TableRow key={`${asString(row.raw_id)}:${index}`}>
                <TableCell className={CELL}>{showValue(row.tool)}</TableCell>
                <TableCell className={CELL}>
                  {showValue(row.rule_id)}
                  <span className="block text-xs text-muted-foreground">
                    {origin ? (SOURCE_ORIGINS[origin] ?? origin) : "—"}
                    {asString(row.query)
                      ? ` · truy vấn ${row.query as string}`
                      : ""}
                  </span>
                </TableCell>
                <TableCell className={CELL}>
                  {kind ? (SOURCE_KINDS[kind] ?? kind) : "—"}
                  <Extras record={row} known={known} />
                </TableCell>
                <TableCell className={`${CELL} font-mono text-xs`}>
                  {showValue(row.raw_id)}
                </TableCell>
              </TableRow>
            );
          })}
        </TableBody>
      </Table>
    </TableFrame>
  );
}

function Location({ value }: { value: Rec }) {
  const known = [
    "path",
    "start_line",
    "end_line",
    "basis",
    "sink_kind",
    "callee",
  ];
  return (
    <>
      <Pairs
        rows={[
          [
            "Vị trí",
            <span key="p" className="font-mono text-xs">
              {placeOf(value.path, value.start_line, value.end_line) ??
                "Không rõ vị trí"}
            </span>,
          ],
          ["Căn cứ vị trí", showValue(value.basis)],
          ["Loại điểm đích (sink)", showValue(value.sink_kind)],
          ["Hàm được gọi", showValue(value.callee)],
        ]}
      />
      <Extras record={value} known={known} />
    </>
  );
}

function CodeEvidence({ value }: { value: unknown }) {
  const rows = asRecords(value);
  if (rows.length === 0)
    return <Empty>Không có bằng chứng nào gắn với tệp và dòng.</Empty>;
  const known = ["kind", "path", "line", "from"];
  return (
    <TableFrame className="text-xs shadow-none">
      <Table aria-label="Bằng chứng trong mã">
        <TableHeader>
          <TableRow>
            <TableHead>Loại</TableHead>
            <TableHead>Tệp:dòng</TableHead>
            <TableHead>Từ</TableHead>
            <TableHead>Chi tiết</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map((row, index) => {
            const kind = asString(row.kind);
            return (
              <TableRow key={index}>
                <TableCell className={CELL}>
                  {kind ? (EVIDENCE_ITEM_KINDS[kind] ?? kind) : "—"}
                </TableCell>
                <TableCell className={`${CELL} font-mono text-xs`}>
                  {placeOf(row.path, row.line) ?? "—"}
                </TableCell>
                <TableCell className={`${CELL} font-mono text-xs`}>
                  {showValue(row.from)}
                </TableCell>
                <TableCell className={CELL}>
                  <Extras record={row} known={known} />
                </TableCell>
              </TableRow>
            );
          })}
        </TableBody>
      </Table>
    </TableFrame>
  );
}

function Conditions({ value }: { value: unknown }) {
  const rows = asRecords(value);
  if (rows.length === 0)
    return <Empty>Không có điều kiện nào được ghi cho mục này.</Empty>;
  return (
    <ul className="space-y-2 text-sm">
      {rows.map((row, index) => {
        const kind = asString(row.kind);
        return (
          <li key={index} className="wrap-anywhere">
            <span className="font-medium">
              {kind ? (CONDITION_KINDS[kind] ?? kind) : "Điều kiện"}
            </span>
            <Extras record={row} known={["kind"]} />
          </li>
        );
      })}
    </ul>
  );
}

function Assumptions({ value }: { value: unknown }) {
  const rows = asRecords(value);
  if (rows.length === 0) return <Empty>Hồ sơ không ghi giả định nào.</Empty>;
  const known = ["id", "applies_to", "declared", "condition_met", "basis"];
  return (
    <TableFrame className="text-xs shadow-none">
      <Table aria-label="Giả định của hồ sơ">
        <TableHeader>
          <TableRow>
            <TableHead>Giả định</TableHead>
            <TableHead>Áp dụng cho</TableHead>
            <TableHead>Đã khai báo</TableHead>
            <TableHead>Điều kiện đã thỏa</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map((row, index) => (
            <TableRow key={`${asString(row.id)}:${index}`}>
              <TableCell className={CELL}>
                {showValue(row.id)}
                <Extras record={row} known={known} />
              </TableCell>
              <TableCell className={CELL}>
                {showValue(row.applies_to)}
              </TableCell>
              <TableCell className={CELL}>
                {declaredLabel(row.declared)}
              </TableCell>
              <TableCell className={CELL}>
                {row.condition_met === true
                  ? "có"
                  : row.condition_met === false
                    ? "không"
                    : "chưa xác định"}
                {asString(row.basis) ? ` · ${row.basis as string}` : ""}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </TableFrame>
  );
}

function Coverage({ value }: { value: Rec }) {
  const state = asString(value.state);
  const steps = Object.entries(asRecord(value.steps) ?? {});
  const files = Object.entries(asRecord(value.files) ?? {});
  return (
    <>
      <Pairs
        rows={[
          [
            "Trạng thái phân tích",
            state ? (COVERAGE_STATES[state] ?? state) : "—",
          ],
          [
            "Tệp của mục được phân tích đầy đủ",
            value.file_complete === true
              ? "có"
              : value.file_complete === false
                ? "không"
                : "chưa xác định",
          ],
        ]}
      />
      {steps.length === 0 ? (
        <Empty>Hồ sơ không ghi bước phân tích nào.</Empty>
      ) : (
        <TableFrame className="text-xs shadow-none">
          <Table aria-label="Các bước phân tích">
            <TableHeader>
              <TableRow>
                <TableHead>Bước</TableHead>
                <TableHead>Trạng thái</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {steps.map(([step, status]) => (
                <TableRow key={step}>
                  <TableCell className={CELL}>{step}</TableCell>
                  <TableCell className={CELL}>
                    {typeof status === "string"
                      ? (STEP_STATUSES[status] ?? status)
                      : showValue(status)}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableFrame>
      )}
      {files.length > 0 && (
        <p className="text-sm text-muted-foreground">
          Tệp trong bước dở:{" "}
          {files
            .map(([step, status]) => `${step}: ${showValue(status)}`)
            .join("; ")}
        </p>
      )}
      <Extras
        record={value}
        known={["state", "steps", "files", "file_complete"]}
      />
    </>
  );
}

function Priority({ value }: { value: Rec }) {
  const list = asString(value.list);
  return (
    <>
      <Pairs
        rows={[
          [
            "Danh sách",
            list
              ? ((REVIEW_LISTS as Record<string, string>)[list] ?? list)
              : "Không nằm trong danh sách rà",
          ],
          ["Quy tắc xếp danh sách", showValue(value.list_rule)],
          ["Bậc ưu tiên", showValue(value.tier)],
          ["Thứ hạng", showValue(value.rank)],
        ]}
      />
      {asString(value.list_reason) && (
        <p className="text-sm wrap-anywhere">
          Lý do xếp danh sách: {value.list_reason as string}
        </p>
      )}
      {asString(value.tier_reason) && (
        <p className="text-sm wrap-anywhere">
          Lý do xếp bậc: {value.tier_reason as string}
        </p>
      )}
      <Extras
        record={value}
        known={[
          "list",
          "list_rule",
          "list_reason",
          "tier",
          "tier_reason",
          "rank",
        ]}
      />
    </>
  );
}

function Decision({ value }: { value: Rec }) {
  const final = asString(value.final);
  const proposal = asRecord(value.rule_proposal);
  const policy = asRecord(value.policy);
  const proposed = proposal ? asString(proposal.decision) : null;
  const decided = policy ? asString(policy.decision) : null;
  const rules = proposal ? asStrings(proposal.rules) : [];
  const kept = proposal ? asStrings(proposal.kept_because) : [];
  return (
    <>
      <Pairs
        rows={[
          [
            "Quyết định cuối",
            final
              ? ((DISPOSITIONS as Record<string, string>)[final] ?? final)
              : "—",
          ],
          [
            "Đề xuất của quy tắc",
            proposed ? (PROPOSAL_DECISIONS[proposed] ?? proposed) : "—",
          ],
          [
            "Quy tắc đề xuất",
            rules.length > 0
              ? rules.map((rule) => FILTER_RULES[rule] ?? rule).join("; ")
              : "—",
          ],
          [
            "Quy tắc giữ vì",
            kept.length > 0
              ? kept.map((code) => KEPT_REASONS[code] ?? code).join("; ")
              : "—",
          ],
          [
            "Quyết định của chính sách",
            decided ? (POLICY_DECISIONS[decided] ?? decided) : "—",
          ],
          ["Mã của chính sách", showValue(policy?.code)],
          [
            "Chính sách và chế độ",
            `${showValue(policy?.version)} · ${showValue(policy?.mode)}`,
          ],
        ]}
      />
      {value.differs_from_rule_proposal === true && (
        <p className="text-sm">
          Chính sách quyết định khác với đề xuất của quy tắc: mục vẫn ở lại để
          rà.
        </p>
      )}
      <Extras
        record={value}
        known={[
          "final",
          "rule_proposal",
          "policy",
          "differs_from_rule_proposal",
        ]}
      />
    </>
  );
}

function Missing() {
  return <Empty>Hồ sơ không có phần này.</Empty>;
}

function recordOf(value: unknown) {
  return asRecord(value);
}

/** The eight parts of an evidence dossier, each readable and collapsed unless it is short. */
export function DossierParts({ dossier }: { dossier: Rec }) {
  const location = recordOf(dossier.location);
  const coverage = recordOf(dossier.coverage);
  const priority = recordOf(dossier.priority);
  const decision = recordOf(dossier.decision);
  const known: readonly string[] = [...DOSSIER_PARTS, ...DOSSIER_IDENTITY_KEYS];
  const extra = extraEntries(dossier, known);
  return (
    <div className="space-y-2">
      <Part part="sources" count={asRecords(dossier.sources).length}>
        <Sources value={dossier.sources} />
      </Part>
      <Part part="location" open>
        {location ? <Location value={location} /> : <Missing />}
      </Part>
      <Part
        part="code_evidence"
        count={asRecords(dossier.code_evidence).length}
      >
        <CodeEvidence value={dossier.code_evidence} />
      </Part>
      <Part part="conditions" count={asRecords(dossier.conditions).length}>
        <Conditions value={dossier.conditions} />
      </Part>
      <Part part="assumptions" count={asRecords(dossier.assumptions).length}>
        <Assumptions value={dossier.assumptions} />
      </Part>
      <Part part="coverage">
        {coverage ? <Coverage value={coverage} /> : <Missing />}
      </Part>
      <Part part="priority">
        {priority ? <Priority value={priority} /> : <Missing />}
      </Part>
      <Part part="decision" open>
        {decision ? <Decision value={decision} /> : <Missing />}
      </Part>
      {extra.length > 0 && (
        <details className="group/part rounded-lg bg-card ring-1 ring-border">
          <summary className="flex cursor-pointer list-none items-center gap-2 rounded-lg px-3 py-2.5 text-sm font-medium select-none hover:bg-muted/50 [&::-webkit-details-marker]:hidden">
            <ChevronRightIcon
              aria-hidden
              className="size-4 shrink-0 text-muted-foreground transition-transform group-open/part:rotate-90"
            />
            Trường khác của hồ sơ ({extra.length})
          </summary>
          <dl className="space-y-1.5 border-t px-3 py-3 text-xs">
            {extra.map(([key, value]) => (
              <div key={key}>
                <dt className="font-mono">{key}</dt>
                <dd className="wrap-anywhere text-muted-foreground">
                  {showValue(value)}
                </dd>
              </div>
            ))}
          </dl>
        </details>
      )}
    </div>
  );
}

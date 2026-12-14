import { type ReactNode, useState } from "react";
import { QueryError } from "@/components/common/query-error";
import { Button } from "@/components/ui/button";
import {
  Sheet,
  SheetClose,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { Skeleton } from "@/components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { useUnit } from "@/features/scans/api/get-unit";
import { FilterAssumptions } from "@/features/scans/components/filter-assumptions";
import { PolicyDossier } from "@/features/scans/components/policy-dossier";
import { SarifResultSheet } from "@/features/scans/components/sarif-result-sheet";
import { UnitReview } from "@/features/scans/components/unit-review";
import {
  ASSUMPTION_STATUSES,
  CLAIM_FAMILIES,
  EVIDENCE_STATES,
  FAMILIES,
  FILTER_RULES,
  G6_CONDITIONS,
  KEPT_REASONS,
  REVIEW_LIST_REASONS,
  REVIEW_LISTS,
  REASON_STATUSES,
  type Finding,
  type SarifPosition,
  type UnitDetail,
} from "@/features/scans/types";
import { getDataFlows } from "@/features/scans/utils/data-flows";
import { isApiError } from "@/lib/api-client";

function Detail({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="space-y-1">
      <dt className="font-medium">{label}</dt>
      <dd className="break-words text-muted-foreground">{children}</dd>
    </div>
  );
}

function FindingEvidence({
  finding,
  onTrace,
}: {
  finding: Finding;
  onTrace: (position: Omit<SarifPosition, "scanId">) => void;
}) {
  const flows = getDataFlows(finding.raw_result);
  const run = finding.sarif_run_index ?? null;
  const result = finding.sarif_result_index ?? null;
  return (
    <article className="space-y-3 rounded-md border p-3">
      <h4 className="font-medium">
        {finding.tool} · {finding.raw_rule_id ?? finding.rule_id}
      </h4>
      <p className="break-words">{finding.message}</p>
      <p className="font-mono text-xs break-all">
        {finding.file_path ?? "Không rõ file"}:{finding.start_line ?? "—"}
      </p>
      <dl className="grid gap-2 text-xs sm:grid-cols-2">
        <Detail label="CWE do công cụ báo">
          {finding.cwe_ids.join(", ") || "Công cụ không gắn CWE"}
        </Detail>
        <Detail label="CWE theo rule đã ghim">
          {finding.mapped_cwes === null
            ? "Lượt quét này không phân loại"
            : finding.mapped_cwes.join(", ") || "Không có ánh xạ đã kiểm"}
        </Detail>
        {finding.family_status !== null && (
          <Detail label="Nhóm của cảnh báo">
            {finding.family_status === "resolved"
              ? `${finding.analysis_family} (${finding.family_basis})`
              : `Chưa xác định: ${KEPT_REASONS[finding.unresolved_reason ?? ""] ?? finding.unresolved_reason}`}
          </Detail>
        )}
        {finding.tool_pass !== null && finding.tool_pass !== finding.tool && (
          <Detail label="Lượt chạy">{finding.tool_pass}</Detail>
        )}
        {/* One pass name can run in both languages (CWE-22 under multi-cwe-v0.8): the language
            names the tool run, and with it the raw SARIF, that the alert came from. */}
        <Detail label="Ngôn ngữ">{finding.language}</Detail>
        <Detail label="Mã trong SARIF của công cụ (raw_id)">
          <span className="font-mono break-all">{finding.raw_id ?? "—"}</span>
        </Detail>
      </dl>
      {/* The same alert in the scan's /report.sarif, with its securityTriage reason. */}
      {run !== null && result !== null && (
        <Button
          variant="outline"
          size="sm"
          aria-label={`Mở kết quả SARIF của ${finding.raw_id ?? finding.id}`}
          onClick={() => onTrace({ run, result, rawId: finding.raw_id })}
        >
          Mở kết quả trong report.sarif
        </Button>
      )}
      <h5 className="font-medium">Vết dữ liệu</h5>
      {flows.length === 0 ? (
        <p className="text-muted-foreground">công cụ không cung cấp vết</p>
      ) : (
        flows.map((steps, index) => (
          <div key={index}>
            <p className="text-xs text-muted-foreground">Vết {index + 1}</p>
            <ol className="list-decimal space-y-2 pl-5">
              {steps.map((step, stepIndex) => (
                <li key={stepIndex} className="break-words">
                  {step}
                </li>
              ))}
            </ol>
          </div>
        ))
      )}
    </article>
  );
}

type ReasonFlow = {
  source: { path: string; startLine: number; startColumn?: number };
  status: string;
};

type Reason = {
  raw_id: string;
  tool: string;
  rule_id: string;
  claim_family: string | null;
  status: string;
  refuted_by: string | null;
  kept_because: string | null;
  // CWE-22 ledger (path-traversal-v0.4): the flows of one alert, one per source.
  flows?: ReasonFlow[];
  // G6 ledger (path-traversal-js-v0.4): what the evidence verified about this alert.
  g6?: G6Record;
};

type G6Record = {
  conditions: Record<string, boolean | null>;
  scope: {
    call: { path: string; startLine: number } | null;
    others_in_call: { startLine?: number; refuted: boolean }[];
  };
  control_raw_id: string | null;
  evidence_raw_id: string | null;
  assumptions: { id: string; status: string }[];
};

function mark(value: boolean | null) {
  return value === true ? "✓" : value === false ? "✗" : "—";
}

// G6's evidence for one alert: each condition with its outcome, the call it covers, the
// compared results in the evidence pass's SARIF and the assumptions the proof rests on.
function G6Evidence({ record }: { record: G6Record }) {
  const others = record.scope.others_in_call;
  return (
    <div className="space-y-1">
      <ul className="space-y-1" aria-label="Điều kiện G6">
        {/* In the order G6 checks them; a condition this version does not know comes last. */}
        {[
          ...Object.keys(G6_CONDITIONS).filter(
            (name) => name in record.conditions,
          ),
          ...Object.keys(record.conditions).filter(
            (name) => !(name in G6_CONDITIONS),
          ),
        ]
          .map((name) => [name, record.conditions[name] ?? null] as const)
          .map(([name, value]) => (
            <li key={name}>
              {mark(value)} {G6_CONDITIONS[name] ?? name}
            </li>
          ))}
      </ul>
      {record.scope.call && (
        <p className="wrap-anywhere">
          Lời gọi: {record.scope.call.path}:{record.scope.call.startLine}
          {others.length > 0 &&
            ` · ${others.filter((o) => !o.refuted).length}/${others.length} cảnh báo khác chưa bị bác bỏ`}
        </p>
      )}
      {(record.control_raw_id || record.evidence_raw_id) && (
        <p className="font-mono text-xs wrap-anywhere">
          {record.control_raw_id ?? "—"} →{" "}
          {record.evidence_raw_id ?? "không có kết quả bằng chứng"}
        </p>
      )}
      {record.assumptions.length > 0 && (
        <p className="text-muted-foreground">
          Giả định:{" "}
          {record.assumptions
            .map(
              (a) => `${a.id} (${ASSUMPTION_STATUSES[a.status] ?? a.status})`,
            )
            .join("; ")}
        </p>
      )}
    </div>
  );
}

// The per-reason ledger (command-injection-v0.7, path-traversal-v0.4): one row per alert of the
// candidate, so a reviewer sees which reason is refuted, by which rule, and which one keeps the
// item. A CWE-22 alert also lists its flows, one per source, each with its own status.
function ReasonLedger({ reasons }: { reasons: Reason[] }) {
  const withFlows = reasons.some((reason) => (reason.flows ?? []).length > 0);
  const withG6 = reasons.some((reason) => reason.g6 !== undefined);
  return (
    <div>
      <h4 className="font-medium">Lý do báo và trạng thái</h4>
      <Table aria-label="Lý do báo và trạng thái">
        <TableHeader>
          <TableRow>
            <TableHead className="whitespace-normal">
              Công cụ · luật, mã cảnh báo gốc
            </TableHead>
            <TableHead className="whitespace-normal">Khẳng định</TableHead>
            <TableHead className="whitespace-normal">Trạng thái</TableHead>
            <TableHead className="whitespace-normal">
              Bác bỏ bởi / vì sao còn giữ
            </TableHead>
            {withFlows && (
              <TableHead className="whitespace-normal">Luồng (nguồn)</TableHead>
            )}
            {withG6 && (
              <TableHead className="whitespace-normal">Bằng chứng G6</TableHead>
            )}
          </TableRow>
        </TableHeader>
        <TableBody>
          {reasons.map((reason) => (
            <TableRow key={reason.raw_id}>
              {/* raw_id names the alert in the SARIF the tool wrote; the sheet's raw alerts open
                  it in /report.sarif. Cells wrap so the row fits the sheet without scrolling. */}
              <TableCell className="wrap-anywhere whitespace-normal">
                {reason.tool} · {reason.rule_id}
                <span className="block font-mono text-xs text-muted-foreground">
                  {reason.raw_id}
                </span>
              </TableCell>
              <TableCell className="whitespace-normal">
                {CLAIM_FAMILIES[reason.claim_family ?? ""] ??
                  reason.claim_family ??
                  "—"}
              </TableCell>
              <TableCell className="whitespace-normal">
                {REASON_STATUSES[reason.status] ?? reason.status}
              </TableCell>
              <TableCell className="whitespace-normal">
                {reason.refuted_by
                  ? (FILTER_RULES[reason.refuted_by] ?? reason.refuted_by)
                  : (KEPT_REASONS[reason.kept_because ?? ""] ??
                    reason.kept_because ??
                    "—")}
              </TableCell>
              {withFlows && (
                <TableCell className="whitespace-normal">
                  {(reason.flows ?? []).length === 0 ? (
                    "—"
                  ) : (
                    <ul className="space-y-1">
                      {(reason.flows ?? []).map((flow) => (
                        // Two sources may share a line; the column keeps the keys apart.
                        <li
                          key={`${flow.source.path}:${flow.source.startLine}:${flow.source.startColumn ?? ""}`}
                          className="wrap-anywhere"
                        >
                          {flow.source.path}:{flow.source.startLine} ·{" "}
                          {REASON_STATUSES[flow.status] ?? flow.status}
                        </li>
                      ))}
                    </ul>
                  )}
                </TableCell>
              )}
              {withG6 && (
                <TableCell className="whitespace-normal">
                  {reason.g6 ? <G6Evidence record={reason.g6} /> : "—"}
                </TableCell>
              )}
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}

function Adjudication({ unit }: { unit: UnitDetail }) {
  const record = unit.adjudication;
  const candidate = unit.candidate;
  const filtered = unit.disposition === "filtered";
  const outside = unit.disposition === "out_of_scope";
  const evidence = Array.isArray(record?.evidence) ? record.evidence : [];
  const reasons = Array.isArray(record?.reasons)
    ? (record.reasons as Reason[])
    : [];
  // Rule G7 records what it compared on every unit, kept or filtered.
  const examined = record?.examined as { crosscheck?: unknown } | undefined;
  const crosscheck =
    !filtered && examined && typeof examined.crosscheck === "object"
      ? examined.crosscheck
      : null;
  const members = Array.isArray(candidate?.unit_ids)
    ? candidate.unit_ids.length
    : 1;
  return (
    <section className="space-y-3">
      <h3 className="font-semibold">Thẩm định</h3>
      <dl className="space-y-3">
        <Detail label="Nhóm phân tích">
          {unit.analysis_family
            ? FAMILIES[unit.analysis_family]
            : "Chưa ghi nhận nhóm"}
        </Detail>
        <Detail label="Kết quả">
          {filtered
            ? "Đã lọc khỏi danh sách rà chính. Cảnh báo gốc vẫn được giữ ở bên dưới."
            : outside
              ? "Ngoài phạm vi rà của nhóm (mã kiểm thử): không vào danh sách rà chính, và không phải là đã lọc theo bằng chứng. Cảnh báo gốc vẫn được giữ ở bên dưới và trong SARIF."
              : unit.review_list?.list === "reference"
                ? "Nằm trong danh sách tham khảo."
                : "Nằm trong danh sách rà chính."}
        </Detail>
        {unit.review_list && (
          <Detail label="Danh sách">
            {REVIEW_LISTS[unit.review_list.list]}
            {unit.review_list.reason
              ? `: ${REVIEW_LIST_REASONS[unit.review_list.reason] ?? unit.review_list.reason}`
              : ""}
          </Detail>
        )}
        <Detail label="Trạng thái bằng chứng">
          {EVIDENCE_STATES[unit.evidence_state]}
        </Detail>
        {unit.kept_because.length > 0 && (
          <Detail label="Vì sao được giữ">
            {unit.kept_because
              .map((code) => KEPT_REASONS[code] ?? code)
              .join("; ")}
          </Detail>
        )}
        {filtered && (
          <Detail label="Quy tắc lọc">
            {FILTER_RULES[unit.filter_rule ?? ""] ?? unit.filter_rule}
          </Detail>
        )}
        <Detail label="Lý do">
          {typeof record?.reason === "string"
            ? record.reason
            : "Lượt quét này chưa có bước thẩm định."}
        </Detail>
        <Detail label="Ứng viên">
          {members > 1
            ? `Cùng một lời gọi với ${members - 1} đơn vị khác; `
            : "Một đơn vị; "}
          công cụ đã báo:{" "}
          {Array.isArray(candidate?.tools)
            ? candidate.tools.join(", ")
            : unit.tools.join(", ")}
        </Detail>
      </dl>
      {reasons.length > 0 && <ReasonLedger reasons={reasons} />}
      {crosscheck !== null && (
        <div>
          <h4 className="font-medium">Bằng chứng đối chiếu</h4>
          <pre className="mt-2 overflow-x-auto rounded-md bg-muted p-3 text-xs whitespace-pre-wrap">
            {JSON.stringify(crosscheck, null, 2)}
          </pre>
        </div>
      )}
      {evidence.length > 0 && (
        <div>
          <h4 className="font-medium">Bằng chứng lọc</h4>
          <pre className="mt-2 overflow-x-auto rounded-md bg-muted p-3 text-xs whitespace-pre-wrap">
            {JSON.stringify(evidence, null, 2)}
          </pre>
        </div>
      )}
    </section>
  );
}

function UnitEvidence({ scanId, unit }: { scanId: string; unit: UnitDetail }) {
  const [position, setPosition] = useState<SarifPosition | null>(null);
  return (
    <div className="space-y-6 p-4 pt-0">
      <Adjudication unit={unit} />
      <UnitReview scanId={scanId} unitId={unit.id} />
      {unit.disposition === "filtered" && (
        <FilterAssumptions scanId={scanId} unitId={unit.id} />
      )}
      <PolicyDossier scanId={scanId} unitId={unit.id} />
      <section className="space-y-3">
        <h3 className="font-semibold">Quyết định</h3>
        <dl className="space-y-3">
          <Detail label="decision_id">{unit.decision_id}</Detail>
          <Detail label="reason">{unit.reason}</Detail>
          <Detail label="matched_conditions">
            {unit.matched_conditions.join(", ") || "Không có điều kiện khớp"}
          </Detail>
          <Detail label="unknown_fields">
            {unit.unknown_fields.join(", ") ||
              "Không ghi nhận trường chưa biết"}
          </Detail>
        </dl>
        <Table aria-label="predicate_values">
          <TableHeader>
            <TableRow>
              <TableHead>Điều kiện</TableHead>
              <TableHead>Giá trị</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {Object.entries(unit.predicate_values).map(([predicate, value]) => (
              <TableRow key={predicate}>
                <TableCell className="whitespace-normal">{predicate}</TableCell>
                <TableCell>{value ? "Đúng" : "Sai"}</TableCell>
              </TableRow>
            ))}
            {Object.keys(unit.predicate_values).length === 0 && (
              <TableRow>
                <TableCell colSpan={2}>Không có giá trị điều kiện</TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
        {unit.blocker_proof && (
          <div>
            <h4 className="font-medium">blocker_proof</h4>
            <pre className="mt-2 overflow-x-auto rounded-md bg-muted p-3 text-xs whitespace-pre-wrap">
              {JSON.stringify(unit.blocker_proof, null, 2)}
            </pre>
          </div>
        )}
      </section>
      <section className="space-y-3">
        <h3 className="font-semibold">Bằng chứng</h3>
        <dl className="space-y-3">
          <Detail label="source_types">
            {unit.source_types.join(", ") || "Chưa xác định"}
          </Detail>
          {/* Argument role and shell state describe a command call only. */}
          {unit.analysis_family === "command-injection" && (
            <>
              <Detail label="Vai trò đối số">
                {unit.argument_role ?? "Chưa xác định"}
              </Detail>
              <Detail label="Trạng thái shell">
                {unit.shell_state ?? "Chưa xác định"}
              </Detail>
            </>
          )}
          <Detail label="Mapping">{unit.mapping_status}</Detail>
        </dl>
        {unit.finding_evidence.length > 0 && (
          <div>
            <h4 className="font-medium">Bằng chứng từng cảnh báo</h4>
            <pre className="mt-2 overflow-x-auto rounded-md bg-muted p-3 text-xs whitespace-pre-wrap">
              {JSON.stringify(unit.finding_evidence, null, 2)}
            </pre>
          </div>
        )}
      </section>
      <section className="space-y-3">
        <h3 className="font-semibold">Cảnh báo thô</h3>
        <p className="text-muted-foreground">
          Thiếu vết không có nghĩa là an toàn.
        </p>
        {unit.findings.map((finding) => (
          <FindingEvidence
            key={finding.id}
            finding={finding}
            onTrace={(at) => setPosition({ ...at, scanId })}
          />
        ))}
        {unit.findings.length === 0 && (
          <p>Không có cảnh báo thô. công cụ không cung cấp vết</p>
        )}
      </section>
      <dl className="space-y-3 border-t pt-4 font-mono text-xs">
        <Detail label="policy_sha256">{unit.policy_sha256}</Detail>
        <Detail label="spec_sha256">{unit.spec_sha256}</Detail>
      </dl>
      <SarifResultSheet position={position} onClose={() => setPosition(null)} />
    </div>
  );
}

function UnitContent({ scanId, unitId }: { scanId: string; unitId: string }) {
  const unit = useUnit({ scanId, unitId });
  if (unit.isPending)
    return (
      <div className="p-4">
        <Skeleton className="h-48 w-full" />
        <p role="status">Đang tải bằng chứng…</p>
      </div>
    );
  if (unit.isError)
    return (
      <div className="p-4">
        {isApiError(unit.error, 404) ? (
          <p>Không tìm thấy đơn vị trong scan này.</p>
        ) : (
          <QueryError
            error={unit.error}
            onRetry={() => void unit.refetch()}
            retrying={unit.isFetching}
          />
        )}
      </div>
    );
  return <UnitEvidence scanId={scanId} unit={unit.data} />;
}

export function UnitDetailSheet({
  scanId,
  unitId,
  onClose,
}: {
  scanId: string;
  unitId: string | null;
  onClose: () => void;
}) {
  return (
    <Sheet
      open={unitId !== null}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
    >
      <SheetContent
        showCloseButton={false}
        // The sheet's own data-[side=right]:sm:max-w-sm outranks a plain sm:max-w-2xl, which left
        // the sheet 384 px wide and the ledger table scrolling sideways; match its variant.
        className="w-full overflow-y-auto data-[side=right]:sm:max-w-2xl"
      >
        <SheetHeader>
          <SheetTitle>Chi tiết đơn vị</SheetTitle>
          <SheetDescription>
            Quyết định, bằng chứng và vết dữ liệu của cảnh báo.
          </SheetDescription>
          <SheetClose asChild>
            <Button variant="outline" className="mt-2 self-end">
              Đóng chi tiết
            </Button>
          </SheetClose>
        </SheetHeader>
        {unitId && <UnitContent key={unitId} scanId={scanId} unitId={unitId} />}
      </SheetContent>
    </Sheet>
  );
}

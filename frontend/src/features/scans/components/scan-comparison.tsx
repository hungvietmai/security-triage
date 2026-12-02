import { QueryError } from "@/components/common/query-error";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { useComparison } from "@/features/scans/api/get-comparison";
import {
  COMPARISON_GROUPS,
  FAMILIES,
  type ComparedAlert,
  type ComparedUnit,
  type ComparisonFamily,
  type SarifPosition,
} from "@/features/scans/types";
import { isApiError } from "@/lib/api-client";

type Group = keyof typeof COMPARISON_GROUPS;

function familyLabel(family: string) {
  return FAMILIES[family as keyof typeof FAMILIES] ?? family;
}

function place(path: string | null, line: number | null) {
  return `${path ?? "Không rõ tệp"}:${line ?? "—"}`;
}

function AlertRow({
  alert,
  scanId,
  onTrace,
}: {
  alert: ComparedAlert;
  scanId: string;
  onTrace: (position: SarifPosition) => void;
}) {
  const run = alert.sarif_run_index;
  const result = alert.sarif_result_index;
  return (
    <TableRow>
      <TableCell>{alert.tool_pass}</TableCell>
      {/* Table cells do not wrap by default: without whitespace-normal a long rule ID ran over
          the next column (audit E, D12). */}
      <TableCell className="max-w-64 break-all whitespace-normal">
        {alert.rule_id}
      </TableCell>
      <TableCell>{place(alert.path, alert.start_line)}</TableCell>
      <TableCell>
        {alert.in_baseline === false ? (
          <Badge>Mới</Badge>
        ) : (
          <Badge variant="outline">Đã có ở lượt mốc</Badge>
        )}
      </TableCell>
      <TableCell>
        {run !== null && result !== null ? (
          <Button
            variant="link"
            className="h-auto p-0"
            aria-label={`Xem kết quả SARIF gốc của ${alert.rule_id} tại ${place(alert.path, alert.start_line)}`}
            onClick={() =>
              onTrace({ scanId, run, result, rawId: alert.raw_id })
            }
          >
            run {run}, result {result}
          </Button>
        ) : (
          "—"
        )}
      </TableCell>
    </TableRow>
  );
}

function UnitCard({
  unit,
  scanId,
  onTrace,
}: {
  unit: ComparedUnit;
  scanId: string;
  onTrace: (position: SarifPosition) => void;
}) {
  return (
    <article
      className="space-y-2 rounded-md border p-3"
      aria-label={`Mục ${place(unit.path, unit.start_line)}`}
    >
      <h5 className="font-medium break-all">
        {place(unit.path, unit.start_line)}
      </h5>
      <p className="font-mono text-xs break-all text-muted-foreground">
        unit_key {unit.unit_key}
        {unit.baseline_unit_key
          ? ` · mục cũ ${unit.baseline_unit_key}`
          : ""} · {unit.tools.join(", ")}
        {unit.disposition === "out_of_scope" ? " · ngoài phạm vi rà" : ""}
      </p>
      <Table aria-label={`Cảnh báo của ${place(unit.path, unit.start_line)}`}>
        <TableHeader>
          <TableRow>
            {["Lượt", "Luật", "Vị trí", "So với lượt mốc", "Trong SARIF"].map(
              (heading) => (
                <TableHead key={heading}>{heading}</TableHead>
              ),
            )}
          </TableRow>
        </TableHeader>
        <TableBody>
          {unit.alerts.map((alert, index) => (
            <AlertRow
              key={`${alert.raw_id ?? index}`}
              alert={alert}
              scanId={scanId}
              onTrace={onTrace}
            />
          ))}
        </TableBody>
      </Table>
    </article>
  );
}

function FamilyChanges({
  row,
  scanId,
  baselineId,
  onTrace,
}: {
  row: ComparisonFamily;
  scanId: string;
  baselineId: string;
  onTrace: (position: SarifPosition) => void;
}) {
  const groups = (Object.keys(COMPARISON_GROUPS) as Group[]).filter(
    (group) => row[group].length > 0,
  );
  if (groups.length === 0 && row.missing.length === 0) return null;
  return (
    <section
      className="space-y-4"
      aria-label={`Thay đổi: ${familyLabel(row.family)} · ${row.language}`}
    >
      <h3 className="text-lg font-semibold">
        {familyLabel(row.family)} · {row.language}
      </h3>
      {row.missing.length > 0 && (
        <div className="space-y-1 rounded-md border border-dashed p-3 text-sm">
          <p className="font-medium">
            Thiếu dữ liệu: số đếm chỉ là những gì đã lưu.
          </p>
          <ul className="list-disc pl-5">
            {row.missing.map((step) => (
              <li key={`${step.scan}-${step.step}`}>
                {step.scan === "scan" ? "Lượt này" : "Lượt mốc"}, bước{" "}
                {step.step}: {step.status ?? "không rõ"}
                {step.unanalysed_files?.length
                  ? ` (${step.unanalysed_files.length} tệp không phân tích được)`
                  : ""}
              </li>
            ))}
          </ul>
        </div>
      )}
      {groups.map((group) => (
        <div key={group} className="space-y-2">
          <h4 className="font-medium">
            {COMPARISON_GROUPS[group]} ({row[group].length})
          </h4>
          {row[group].map((unit) => (
            <UnitCard
              key={unit.unit_key}
              unit={unit}
              scanId={group === "removed" ? baselineId : scanId}
              onTrace={onTrace}
            />
          ))}
        </div>
      ))}
    </section>
  );
}

/** What the scan reports beyond a baseline scan of the same snapshot, per family and language. */
export function ScanComparison({
  scanId,
  baselineId,
  onTrace,
}: {
  scanId: string;
  baselineId: string;
  onTrace: (position: SarifPosition) => void;
}) {
  const query = useComparison({ scanId, baselineId });
  if (query.isPending) return <p role="status">Đang so sánh hai lượt quét…</p>;
  if (query.isError)
    return isApiError(query.error, 409) ? (
      <p role="alert">Không so sánh được: {query.error.message}</p>
    ) : (
      <QueryError
        error={query.error}
        onRetry={() => void query.refetch()}
        retrying={query.isFetching}
      />
    );
  const data = query.data;
  return (
    <div className="space-y-6">
      <dl className="grid gap-2 text-sm sm:grid-cols-3">
        <div>
          <dt className="font-medium">Lượt này</dt>
          <dd className="text-muted-foreground">{data.scan_profile ?? "—"}</dd>
        </div>
        <div>
          <dt className="font-medium">Lượt mốc</dt>
          <dd className="text-muted-foreground">
            {data.baseline_profile ?? "—"}
          </dd>
        </div>
        <div>
          <dt className="font-medium">Snapshot SHA-256</dt>
          <dd className="font-mono text-xs break-all text-muted-foreground">
            {data.snapshot_sha256}
          </dd>
        </div>
      </dl>
      <Table aria-label="So sánh theo nhóm">
        <TableHeader>
          <TableRow>
            {[
              "Nhóm",
              "Ngôn ngữ",
              "Mục lượt mốc",
              "Mục lượt này",
              "Không đổi",
              "Đã gộp",
              "Mới",
              "Chia lại",
              "Bị bỏ",
              "Cảnh báo mới",
              "Dữ liệu",
            ].map((heading) => (
              <TableHead key={heading}>{heading}</TableHead>
            ))}
          </TableRow>
        </TableHeader>
        <TableBody>
          {data.families.map((row) => (
            <TableRow key={`${row.family}-${row.language}`}>
              <TableCell>{familyLabel(row.family)}</TableCell>
              <TableCell>{row.language}</TableCell>
              <TableCell>{row.baseline_units}</TableCell>
              <TableCell>{row.scan_units}</TableCell>
              <TableCell>{row.unchanged}</TableCell>
              <TableCell>{row.merged.length}</TableCell>
              <TableCell>
                {row.new.length}
                {row.new_out_of_scope
                  ? ` (${row.new_out_of_scope} ngoài phạm vi rà)`
                  : ""}
                {row.new_reference ? ` (${row.new_reference} tham khảo)` : ""}
              </TableCell>
              <TableCell>{row.regrouped.length}</TableCell>
              <TableCell>{row.removed.length}</TableCell>
              <TableCell>{row.new_alerts}</TableCell>
              <TableCell>
                {row.complete ? "Đủ" : `Thiếu ở ${row.missing.length} bước`}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
      {data.families.map((row) => (
        <FamilyChanges
          key={`${row.family}-${row.language}`}
          row={row}
          scanId={scanId}
          baselineId={baselineId}
          onTrace={onTrace}
        />
      ))}
    </div>
  );
}

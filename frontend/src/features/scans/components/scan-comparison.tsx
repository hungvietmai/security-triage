import { FileSearchIcon, TriangleAlertIcon } from "lucide-react";
import { DescriptionList } from "@/components/common/description-list";
import { QueryError } from "@/components/common/query-error";
import { SectionCard } from "@/components/common/section-card";
import { TableFrame } from "@/components/common/table-frame";
import { StatusDot, ToneBadge } from "@/components/common/tone-badge";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { useComparison } from "@/features/scans/api/get-comparison";
import { BreakableText } from "@/features/scans/components/breakable-text";
import { StatusPanel } from "@/features/scans/components/status-panel";
import {
  COMPARISON_GROUPS,
  FAMILIES,
  type ComparedAlert,
  type ComparedUnit,
  type ComparisonFamily,
  type SarifPosition,
} from "@/features/scans/types";
import { isApiError } from "@/lib/api-client";
import { cn } from "@/lib/utils";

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
      <TableCell className="pl-3 font-mono text-xs">
        {alert.tool_pass}
      </TableCell>
      {/* Table cells do not wrap by default: without whitespace-normal a long rule ID ran over
          the next column (audit E, D12). */}
      <TableCell className="max-w-64 font-mono text-xs break-all whitespace-normal">
        {alert.rule_id}
      </TableCell>
      <TableCell className="max-w-64 font-mono text-xs break-all whitespace-normal">
        {place(alert.path, alert.start_line)}
      </TableCell>
      <TableCell>
        {alert.in_baseline === false ? (
          <ToneBadge tone="brand">Mới</ToneBadge>
        ) : (
          <ToneBadge tone="neutral" dot={false}>
            Đã có ở lượt mốc
          </ToneBadge>
        )}
      </TableCell>
      <TableCell className="pr-3">
        {run !== null && result !== null ? (
          <Button
            variant="link"
            className="h-auto p-0 font-mono text-xs"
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
      className="space-y-2.5 rounded-lg bg-card p-3.5 ring-1 ring-border"
      aria-label={`Mục ${place(unit.path, unit.start_line)}`}
    >
      <h5 className="font-mono text-[13px] font-medium break-words">
        <BreakableText text={place(unit.path, unit.start_line)} />
      </h5>
      <p className="font-mono text-xs break-all text-muted-foreground">
        unit_key {unit.unit_key}
        {unit.baseline_unit_key
          ? ` · mục cũ ${unit.baseline_unit_key}`
          : ""} · {unit.tools.join(", ")}
        {unit.disposition === "out_of_scope" ? " · ngoài phạm vi rà" : ""}
      </p>
      <TableFrame className="shadow-none">
        <Table aria-label={`Cảnh báo của ${place(unit.path, unit.start_line)}`}>
          <TableHeader>
            <TableRow className="hover:bg-transparent">
              {["Lượt", "Luật", "Vị trí", "So với lượt mốc", "Trong SARIF"].map(
                (heading, index) => (
                  <TableHead
                    key={heading}
                    className={cn(index === 0 && "pl-3", index === 4 && "pr-3")}
                  >
                    {heading}
                  </TableHead>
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
      </TableFrame>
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
    <SectionCard
      aria-label={`Thay đổi: ${familyLabel(row.family)} · ${row.language}`}
      title={`${familyLabel(row.family)} · ${row.language}`}
      bodyClassName="space-y-5"
    >
      {row.missing.length > 0 && (
        <div className="space-y-1.5 rounded-lg bg-warning/10 p-3 text-sm ring-1 ring-warning/40">
          <p className="flex items-center gap-2 font-medium">
            <TriangleAlertIcon aria-hidden className="size-4 shrink-0" />
            Thiếu dữ liệu: số đếm chỉ là những gì đã lưu.
          </p>
          <ul className="list-disc pl-11 marker:text-muted-foreground">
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
        <div key={group} className="space-y-2.5">
          <h4 className="text-sm font-semibold">
            {COMPARISON_GROUPS[group]} ({row[group].length})
          </h4>
          <div className="space-y-2.5">
            {row[group].map((unit) => (
              <UnitCard
                key={unit.unit_key}
                unit={unit}
                scanId={group === "removed" ? baselineId : scanId}
                onTrace={onTrace}
              />
            ))}
          </div>
        </div>
      ))}
    </SectionCard>
  );
}

const NUM = "text-right tabular-nums";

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
  if (query.isPending)
    return (
      <div className="space-y-4">
        <p role="status" className="text-sm text-muted-foreground">
          Đang so sánh hai lượt quét…
        </p>
        <Skeleton className="h-20 w-full rounded-xl" />
        <Skeleton className="h-56 w-full rounded-xl" />
      </div>
    );
  if (query.isError)
    return isApiError(query.error, 409) ? (
      <StatusPanel
        tone="warning"
        icon={FileSearchIcon}
        title="Hai lượt quét này không so sánh được"
      >
        <p role="alert">Không so sánh được: {query.error.message}</p>
      </StatusPanel>
    ) : (
      <QueryError
        error={query.error}
        onRetry={() => void query.refetch()}
        retrying={query.isFetching}
      />
    );
  const data = query.data;
  const counts = [
    "Mục lượt mốc",
    "Mục lượt này",
    "Không đổi",
    "Đã gộp",
    "Mới",
    "Chia lại",
    "Bị bỏ",
    "Cảnh báo mới",
  ];
  return (
    <div className="space-y-6">
      <div className="rounded-xl bg-card p-4 shadow-xs ring-1 ring-border sm:p-5">
        <DescriptionList
          columns={3}
          items={[
            { label: "Lượt này", value: data.scan_profile ?? "—", mono: true },
            {
              label: "Lượt mốc",
              value: data.baseline_profile ?? "—",
              mono: true,
            },
            {
              label: "Snapshot SHA-256",
              value: data.snapshot_sha256,
              mono: true,
            },
          ]}
        />
      </div>
      <SectionCard
        title="Theo nhóm và ngôn ngữ"
        description="Số mục của mỗi lượt và các thay đổi; “Dữ liệu” cho biết hai lượt có đủ mọi bước để so sánh hay không."
        flush
      >
        <TableFrame className="rounded-none shadow-none ring-0">
          <Table aria-label="So sánh theo nhóm">
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                <TableHead className="pl-4 sm:pl-5">Nhóm</TableHead>
                <TableHead>Ngôn ngữ</TableHead>
                {counts.map((heading) => (
                  <TableHead
                    key={heading}
                    className="text-right whitespace-normal"
                  >
                    {heading}
                  </TableHead>
                ))}
                <TableHead className="pr-4 sm:pr-5">Dữ liệu</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {data.families.map((row) => (
                <TableRow key={`${row.family}-${row.language}`}>
                  <TableCell className="min-w-40 pl-4 font-medium whitespace-normal sm:pl-5">
                    {familyLabel(row.family)}
                  </TableCell>
                  <TableCell>{row.language}</TableCell>
                  <TableCell className={NUM}>{row.baseline_units}</TableCell>
                  <TableCell className={NUM}>{row.scan_units}</TableCell>
                  <TableCell className={NUM}>{row.unchanged}</TableCell>
                  <TableCell className={NUM}>{row.merged.length}</TableCell>
                  <TableCell className={cn(NUM, "font-semibold")}>
                    {row.new.length}
                    {row.new_out_of_scope
                      ? ` (${row.new_out_of_scope} ngoài phạm vi rà)`
                      : ""}
                    {row.new_reference
                      ? ` (${row.new_reference} tham khảo)`
                      : ""}
                  </TableCell>
                  <TableCell className={NUM}>{row.regrouped.length}</TableCell>
                  <TableCell className={NUM}>{row.removed.length}</TableCell>
                  <TableCell className={NUM}>{row.new_alerts}</TableCell>
                  <TableCell className="pr-4 sm:pr-5">
                    <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
                      <StatusDot tone={row.complete ? "success" : "warning"} />
                      {row.complete
                        ? "Đủ"
                        : `Thiếu ở ${row.missing.length} bước`}
                    </span>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableFrame>
      </SectionCard>
      {data.families.every(
        (row) =>
          row.missing.length === 0 &&
          (Object.keys(COMPARISON_GROUPS) as Group[]).every(
            (group) => row[group].length === 0,
          ),
      ) && (
        <p className="rounded-xl border border-dashed p-6 text-center text-sm text-muted-foreground">
          Không có mục nào thay đổi giữa hai lượt quét: không mục mới, đã gộp,
          chia lại hay bị bỏ.
        </p>
      )}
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

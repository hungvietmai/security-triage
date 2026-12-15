import { useUnitAssumptions } from "@/features/scans/api/get-unit-assumptions";
import { SheetBlock } from "@/features/scans/components/sheet-parts";
import {
  FILTER_STATES,
  type AssumptionItem,
  type UnitAssumptions,
} from "@/features/scans/types";

function Items({ label, items }: { label: string; items: AssumptionItem[] }) {
  if (items.length === 0) return null;
  return (
    <div className="space-y-1">
      <dt className="text-xs font-medium text-muted-foreground">{label}</dt>
      <dd>
        <ul className="list-disc space-y-1 pl-5 marker:text-muted-foreground">
          {items.map((item) => (
            <li key={`${item.id}:${item.rule}:${item.applies_to}`}>
              {item.statement}{" "}
              <code className="text-xs">({item.applies_to})</code>
            </li>
          ))}
        </ul>
      </dd>
    </div>
  );
}

function View({ view }: { view: UnitAssumptions }) {
  if (!view.modelled || view.state === null)
    return (
      <p className="text-muted-foreground">
        Phiên bản suy ra này chưa mô hình hóa quy tắc của quyết định.
      </p>
    );
  const scope = view.validity_scope;
  return (
    <dl className="space-y-3">
      <div className="space-y-1">
        <dt className="text-xs font-medium text-muted-foreground">
          Trạng thái theo bằng chứng đã lưu
        </dt>
        <dd className="font-medium">{FILTER_STATES[view.state]}</dd>
      </div>
      <Items label="Thiếu trong bằng chứng" items={view.gaps} />
      <Items label="Giả định" items={view.assumptions} />
      {scope && scope.not_recorded.length > 0 && (
        <div className="space-y-1">
          <dt className="text-xs font-medium text-muted-foreground">
            Chứng minh không ghi
          </dt>
          <dd className="text-sm">{scope.not_recorded.join(", ")}</dd>
        </div>
      )}
      {scope && scope.partial_run && (
        <div className="space-y-1">
          <dt className="text-xs font-medium text-muted-foreground">
            Lượt chạy dở
          </dt>
          <dd className="text-sm">
            {scope.unanalysed_files.length > 0
              ? `Tệp chưa được phân tích: ${scope.unanalysed_files.join(", ")}`
              : "Bản ghi không nêu tệp nào chưa được phân tích; không tệp nào được coi là đã phân tích."}
          </dd>
        </div>
      )}
    </dl>
  );
}

/** A third fact beside the disposition and the evidence state: what the filter rests on. */
export function FilterAssumptions({
  scanId,
  unitId,
}: {
  scanId: string;
  unitId: string;
}) {
  const query = useUnitAssumptions({ scanId, unitId });
  return (
    <SheetBlock
      title="Điều kiện của quyết định lọc"
      aria-label="Điều kiện của quyết định lọc"
    >
      {query.isPending ? (
        <p role="status">Đang đọc điều kiện của quyết định lọc…</p>
      ) : query.isError ? (
        <p className="text-muted-foreground">
          Không đọc được điều kiện của quyết định lọc.
        </p>
      ) : (
        <View view={query.data} />
      )}
    </SheetBlock>
  );
}

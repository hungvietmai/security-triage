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
import { getSarifUrl } from "@/features/scans/api/get-report";
import { useSarif } from "@/features/scans/api/get-sarif";
import type { SarifPosition } from "@/features/scans/types";

type SarifResult = {
  ruleId?: string;
  locations?: {
    physicalLocation?: {
      artifactLocation?: { uri?: string };
      region?: { startLine?: number };
    };
  }[];
  properties?: { securityTriage?: { unitKey?: string | null } };
};
type SarifRun = {
  tool?: { driver?: { name?: string } };
  results?: SarifResult[];
};

function Body({ position }: { position: SarifPosition }) {
  const query = useSarif({ scanId: position.scanId });
  if (query.isPending) return <p role="status">Đang tải SARIF…</p>;
  if (query.isError)
    return (
      <QueryError
        error={query.error}
        onRetry={() => void query.refetch()}
        retrying={query.isFetching}
      />
    );
  const run = query.data.runs[position.run] as SarifRun | undefined;
  const result = run?.results?.[position.result];
  if (!run || !result)
    return (
      <p role="alert">
        SARIF của lượt quét không có kết quả ở run {position.run}, result{" "}
        {position.result}.
      </p>
    );
  const physical = result.locations?.[0]?.physicalLocation;
  return (
    <div className="space-y-4">
      <dl className="grid gap-2 text-sm sm:grid-cols-2">
        <div>
          <dt className="font-medium">Lượt công cụ</dt>
          <dd>{run.tool?.driver?.name ?? "—"}</dd>
        </div>
        <div>
          <dt className="font-medium">Luật</dt>
          <dd className="break-all">{result.ruleId ?? "—"}</dd>
        </div>
        <div>
          <dt className="font-medium">Vị trí</dt>
          <dd className="break-all">
            {physical?.artifactLocation?.uri ?? "—"}:
            {physical?.region?.startLine ?? "—"}
          </dd>
        </div>
        <div>
          <dt className="font-medium">Mã trong SARIF của công cụ (raw_id)</dt>
          <dd className="font-mono text-xs break-all">
            {position.rawId ?? "—"}
          </dd>
        </div>
        <div>
          <dt className="font-medium">unit_key</dt>
          <dd className="font-mono text-xs break-all">
            {result.properties?.securityTriage?.unitKey ?? "—"}
          </dd>
        </div>
      </dl>
      <pre
        aria-label="Kết quả SARIF"
        className="max-h-96 overflow-auto rounded-md bg-muted p-3 text-xs"
      >
        {JSON.stringify(result, null, 2)}
      </pre>
      <Button asChild variant="outline">
        <a href={getSarifUrl(position.scanId)} download>
          Tải report.sarif của lượt quét
        </a>
      </Button>
    </div>
  );
}

/** One result of a scan's SARIF export, at the run and index the comparison named. */
export function SarifResultSheet({
  position,
  onClose,
}: {
  position: SarifPosition | null;
  onClose: () => void;
}) {
  return (
    <Sheet
      open={position !== null}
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
          <SheetTitle>Kết quả SARIF gốc</SheetTitle>
          <SheetDescription>
            {position
              ? `run ${position.run}, result ${position.result} trong /scans/${position.scanId}/report.sarif. Kết quả ở đó giữ nguyên kết quả công cụ ghi ra, thêm thuộc tính securityTriage; raw_id chỉ tới chính nó trong SARIF của công cụ.`
              : ""}
          </SheetDescription>
          <SheetClose asChild>
            <Button variant="outline" className="mt-2 self-end">
              Đóng
            </Button>
          </SheetClose>
        </SheetHeader>
        <div className="px-4 pb-4">
          {position && <Body position={position} />}
        </div>
      </SheetContent>
    </Sheet>
  );
}

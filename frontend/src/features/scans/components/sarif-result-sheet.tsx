import { BracesIcon, DownloadIcon, XIcon } from "lucide-react";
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
import { getSarifUrl } from "@/features/scans/api/get-report";
import { useSarif } from "@/features/scans/api/get-sarif";
import {
  CodeFrame,
  Detail,
  SheetBlock,
} from "@/features/scans/components/sheet-parts";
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
  if (query.isPending)
    return (
      <div className="space-y-3">
        <p role="status" className="text-sm text-muted-foreground">
          Đang tải SARIF…
        </p>
        <Skeleton className="h-32 w-full rounded-xl" />
      </div>
    );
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
      <p
        role="alert"
        className="rounded-xl bg-card p-4 text-sm ring-1 ring-border"
      >
        SARIF của lượt quét không có kết quả ở run {position.run}, result{" "}
        {position.result}.
      </p>
    );
  const physical = result.locations?.[0]?.physicalLocation;
  return (
    <div className="space-y-4">
      <SheetBlock title="Kết quả trong report.sarif">
        <dl className="grid gap-x-4 gap-y-3 sm:grid-cols-2">
          <Detail label="Lượt công cụ" mono>
            {run.tool?.driver?.name ?? "—"}
          </Detail>
          <Detail label="Luật" mono>
            {result.ruleId ?? "—"}
          </Detail>
          <Detail label="Vị trí" mono wide>
            {physical?.artifactLocation?.uri ?? "—"}:
            {physical?.region?.startLine ?? "—"}
          </Detail>
          <Detail label="Mã trong SARIF của công cụ (raw_id)" mono>
            {position.rawId ?? "—"}
          </Detail>
          <Detail label="unit_key" mono>
            {result.properties?.securityTriage?.unitKey ?? "—"}
          </Detail>
        </dl>
      </SheetBlock>
      <SheetBlock
        title="JSON của kết quả"
        aside={
          <Button asChild variant="outline" size="sm">
            <a href={getSarifUrl(position.scanId)} download>
              <DownloadIcon data-icon="inline-start" />
              Tải report.sarif của lượt quét
            </a>
          </Button>
        }
      >
        <CodeFrame aria-label="Kết quả SARIF" className="max-h-[32rem]">
          {JSON.stringify(result, null, 2)}
        </CodeFrame>
      </SheetBlock>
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
        className="w-full gap-4 overflow-y-auto bg-background data-[side=right]:w-full data-[side=right]:sm:max-w-2xl"
      >
        <SheetHeader className="sticky top-0 z-10 flex-row items-start justify-between gap-3 border-b bg-popover/95 px-4 py-3.5 backdrop-blur supports-[backdrop-filter]:bg-popover/80 sm:px-5">
          <div className="flex min-w-0 items-start gap-3">
            <span
              aria-hidden
              className="mt-0.5 hidden size-8 shrink-0 items-center justify-center rounded-lg bg-muted text-muted-foreground sm:flex"
            >
              <BracesIcon className="size-4" />
            </span>
            <div className="min-w-0 space-y-0.5">
              <SheetTitle className="text-base">Kết quả SARIF gốc</SheetTitle>
              <SheetDescription className="break-words">
                {position
                  ? `run ${position.run}, result ${position.result} trong /scans/${position.scanId}/report.sarif. Kết quả ở đó giữ nguyên kết quả công cụ ghi ra, thêm thuộc tính securityTriage; raw_id chỉ tới chính nó trong SARIF của công cụ.`
                  : ""}
              </SheetDescription>
            </div>
          </div>
          <SheetClose asChild>
            <Button variant="outline" size="sm" className="shrink-0">
              <XIcon data-icon="inline-start" />
              Đóng
            </Button>
          </SheetClose>
        </SheetHeader>
        <div className="px-4 pb-6 sm:px-5">
          {position && <Body position={position} />}
        </div>
      </SheetContent>
    </Sheet>
  );
}

import { getRouteApi, Link } from "@tanstack/react-router";
import { ArrowLeftIcon } from "lucide-react";
import { useState } from "react";
import { PageHeader } from "@/components/common/page-header";
import { Button } from "@/components/ui/button";
import { paths } from "@/config/paths";
import { SarifResultSheet } from "@/features/scans/components/sarif-result-sheet";
import { ScanComparison } from "@/features/scans/components/scan-comparison";
import type { SarifPosition } from "@/features/scans/types";

const route = getRouteApi("/scans/$scanId/compare/$baselineId");

export function ScanCompareRoute() {
  const { scanId, baselineId } = route.useParams();
  const [position, setPosition] = useState<SarifPosition | null>(null);
  return (
    // Inline-size containment keeps the wide tables from widening the page (see the scan page).
    <div className="flex flex-col gap-6 [contain:inline-size]">
      <PageHeader
        eyebrow="Lượt quét"
        title="So sánh hai lượt quét"
        description={
          <span className="break-all">
            <span className="font-mono text-[13px] text-foreground">
              {scanId}
            </span>{" "}
            so với lượt mốc{" "}
            <span className="font-mono text-[13px] text-foreground">
              {baselineId}
            </span>
          </span>
        }
        actions={
          <>
            <Button asChild variant="outline">
              <Link to={paths.scan.path} params={{ scanId }}>
                <ArrowLeftIcon data-icon="inline-start" />
                Về lượt quét này
              </Link>
            </Button>
            <Button asChild variant="outline">
              <Link to={paths.scan.path} params={{ scanId: baselineId }}>
                Về lượt mốc
              </Link>
            </Button>
          </>
        }
      />
      <p className="-mt-2 max-w-4xl text-sm leading-relaxed text-muted-foreground">
        Cảnh báo được khớp giữa hai lượt theo công cụ, luật, tệp và vùng báo.
        Mỗi cảnh báo của một mục thay đổi chỉ tới đúng kết quả của nó trong
        report.sarif; mở để xem kết quả gốc.
      </p>
      <ScanComparison
        scanId={scanId}
        baselineId={baselineId}
        onTrace={setPosition}
      />
      <SarifResultSheet position={position} onClose={() => setPosition(null)} />
    </div>
  );
}

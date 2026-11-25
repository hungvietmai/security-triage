import { getRouteApi, Link } from "@tanstack/react-router";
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
    <div className="space-y-6">
      <PageHeader
        title="So sánh hai lượt quét"
        description={`${scanId} so với lượt mốc ${baselineId}`}
      />
      <div className="flex flex-wrap gap-2">
        <Button asChild variant="outline">
          <Link to={paths.scan.path} params={{ scanId }}>
            Về lượt quét này
          </Link>
        </Button>
        <Button asChild variant="outline">
          <Link to={paths.scan.path} params={{ scanId: baselineId }}>
            Về lượt mốc
          </Link>
        </Button>
      </div>
      <p className="text-sm text-muted-foreground">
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

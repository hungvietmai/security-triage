import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { useScanPolicy } from "@/features/scans/api/get-scan-policy";
import { QueryError } from "@/components/common/query-error";
import {
  POLICY_FILTERED_COUNTS,
  POLICY_STATE_DISCLAIMER,
  POLICY_STATES,
  type Scan,
} from "@/features/scans/types";
import { isApiError } from "@/lib/api-client";

function Count({ label, value }: { label: string; value: number }) {
  return (
    <div className="min-w-0">
      <dt className="text-sm text-muted-foreground">{label}</dt>
      <dd className="text-sm font-medium">{value}</dd>
    </div>
  );
}

/**
 * What the safety policy did in a scan. Asked only for a scan that holds a result (completed or
 * partial); a 404 means the profile names no policy and nothing is rendered.
 */
export function ScanPolicyCard({
  scanId,
  status,
}: {
  scanId: string;
  status: Scan["status"];
}) {
  const query = useScanPolicy({
    scanId,
    queryConfig: { enabled: status === "completed" || status === "partial" },
  });
  if (!query.isError && !query.isSuccess) return null;
  if (query.isError) {
    // A scan without a policy looks exactly as it did before this card existed.
    if (isApiError(query.error, 404)) return null;
    return (
      <QueryError
        error={query.error}
        title="Không tải được tóm tắt chính sách"
        onRetry={() => void query.refetch()}
        retrying={query.isFetching}
      />
    );
  }
  const policy = query.data;
  const states = Object.entries(policy.states);
  const conditional = Object.entries(policy.filtered_counts).filter(
    ([name]) => name !== "on_evidence",
  );
  return (
    <Card role="region" aria-label="Chính sách lọc theo bằng chứng">
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2">
          Chính sách lọc theo bằng chứng
          <Badge variant="outline">
            Đầy đủ: {policy.complete ? "có" : "không"}
          </Badge>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <p className="text-sm text-muted-foreground">
          {policy.policy} · chế độ {policy.mode}
        </p>
        {!policy.complete && (
          <p className="text-sm">
            Lượt quét chưa đầy đủ ({policy.scan_status}): các số đếm chỉ từ các
            bước đã hoàn tất.
          </p>
        )}
        <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <Count
            label="Quy tắc đề xuất lọc (chính sách đã xem xét)"
            value={policy.rule_proposals}
          />
          <Count
            label="Chính sách giữ lại để rà"
            value={policy.kept_by_policy}
          />
        </dl>
        <div className="space-y-2">
          <h3 className="text-sm font-medium">
            Các đề xuất theo trạng thái bằng chứng
          </h3>
          <dl className="grid gap-3 sm:grid-cols-3">
            {states.map(([state, count]) => (
              <Count
                key={state}
                label={POLICY_STATES[state] ?? state}
                value={count}
              />
            ))}
          </dl>
          <p className="text-sm text-muted-foreground">
            {POLICY_STATE_DISCLAIMER}
          </p>
        </div>
        <div className="space-y-2 border-t pt-4">
          <h3 className="text-sm font-medium">
            Số mục đã lọc, tách theo căn cứ
          </h3>
          <dl className="grid gap-3 sm:grid-cols-2">
            <Count
              label="Lọc theo bằng chứng (không cần giả định)"
              value={policy.filtered_counts.on_evidence ?? 0}
            />
          </dl>
          {conditional.length > 0 && (
            <dl className="grid gap-3 sm:grid-cols-3">
              {conditional.map(([name, count]) => (
                <Count
                  key={name}
                  label={POLICY_FILTERED_COUNTS[name] ?? name}
                  value={count}
                />
              ))}
            </dl>
          )}
          <p className="text-sm text-muted-foreground">
            Các số đếm có điều kiện không được cộng vào số lọc theo bằng chứng.
          </p>
        </div>
      </CardContent>
    </Card>
  );
}

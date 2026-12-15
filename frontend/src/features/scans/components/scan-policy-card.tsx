import { ShieldCheckIcon } from "lucide-react";
import type { ReactNode } from "react";
import { QueryError } from "@/components/common/query-error";
import { SectionCard } from "@/components/common/section-card";
import { ToneBadge } from "@/components/common/tone-badge";
import { useScanPolicy } from "@/features/scans/api/get-scan-policy";
import {
  POLICY_FILTERED_COUNTS,
  POLICY_STATE_DISCLAIMER,
  POLICY_STATES,
  type Scan,
} from "@/features/scans/types";
import { isApiError } from "@/lib/api-client";
import { cn } from "@/lib/utils";

function Count({
  label,
  value,
  emphasis = false,
}: {
  label: string;
  value: number;
  emphasis?: boolean;
}) {
  return (
    <div
      className={cn(
        "flex min-w-0 flex-col justify-between gap-1.5 rounded-lg bg-muted/50 px-3 py-2.5 ring-1 ring-border/60",
        emphasis && "bg-card ring-2 ring-primary/30",
      )}
    >
      <dt className="text-xs leading-snug text-muted-foreground">{label}</dt>
      <dd className="text-xl leading-none font-semibold tabular-nums">
        {value}
      </dd>
    </div>
  );
}

function Block({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="space-y-3">
      <h3 className="text-sm font-semibold">{title}</h3>
      {children}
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
  id,
}: {
  scanId: string;
  status: Scan["status"];
  id?: string;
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
      <div id={id} className="scroll-mt-28">
        <QueryError
          error={query.error}
          title="Không tải được tóm tắt chính sách"
          onRetry={() => void query.refetch()}
          retrying={query.isFetching}
        />
      </div>
    );
  }
  const policy = query.data;
  const states = Object.entries(policy.states);
  const conditional = Object.entries(policy.filtered_counts).filter(
    ([name]) => name !== "on_evidence",
  );
  return (
    <SectionCard
      id={id}
      className="scroll-mt-28"
      role="region"
      aria-label="Chính sách lọc theo bằng chứng"
      title={
        <span className="flex items-center gap-2">
          <span
            aria-hidden
            className="flex size-6 items-center justify-center rounded-md bg-muted text-muted-foreground"
          >
            <ShieldCheckIcon className="size-3.5" />
          </span>
          Chính sách lọc theo bằng chứng
        </span>
      }
      description={
        <span className="font-mono text-xs">
          {policy.policy} · chế độ {policy.mode}
        </span>
      }
      action={
        <ToneBadge tone="neutral">
          Đầy đủ: {policy.complete ? "có" : "không"}
        </ToneBadge>
      }
    >
      <div className="space-y-5">
        {!policy.complete && (
          <p className="rounded-lg bg-warning/10 px-3 py-2 text-sm ring-1 ring-warning/40">
            Lượt quét chưa đầy đủ ({policy.scan_status}): các số đếm chỉ từ các
            bước đã hoàn tất.
          </p>
        )}
        <div className="grid gap-6 xl:grid-cols-2">
          <Block title="Các đề xuất theo trạng thái bằng chứng">
            <dl className="grid gap-2 sm:grid-cols-2">
              <Count
                label="Quy tắc đề xuất lọc (chính sách đã xem xét)"
                value={policy.rule_proposals}
              />
              <Count
                label="Chính sách giữ lại để rà"
                value={policy.kept_by_policy}
              />
            </dl>
            <dl className="grid gap-2 sm:grid-cols-3">
              {states.map(([state, count]) => (
                <Count
                  key={state}
                  label={POLICY_STATES[state] ?? state}
                  value={count}
                />
              ))}
            </dl>
            <p className="text-xs leading-relaxed text-muted-foreground">
              {POLICY_STATE_DISCLAIMER}
            </p>
          </Block>
          <Block title="Số mục đã lọc, tách theo căn cứ">
            <dl className="grid gap-2">
              <Count
                label="Lọc theo bằng chứng (không cần giả định)"
                value={policy.filtered_counts.on_evidence ?? 0}
                emphasis
              />
            </dl>
            {conditional.length > 0 && (
              <dl className="grid gap-2 sm:grid-cols-3">
                {conditional.map(([name, count]) => (
                  <Count
                    key={name}
                    label={POLICY_FILTERED_COUNTS[name] ?? name}
                    value={count}
                  />
                ))}
              </dl>
            )}
            <p className="text-xs leading-relaxed text-muted-foreground">
              Các số đếm có điều kiện không được cộng vào số lọc theo bằng
              chứng.
            </p>
          </Block>
        </div>
      </div>
    </SectionCard>
  );
}

import { QueryError } from "@/components/common/query-error";
import { ToneBadge } from "@/components/common/tone-badge";
import { DownloadIcon } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { env } from "@/config/env";
import {
  unitDossierPath,
  useUnitDossier,
} from "@/features/scans/api/get-unit-dossier";
import { useScanPolicy } from "@/features/scans/api/get-scan-policy";
import { DossierParts } from "@/features/scans/components/dossier-parts";
import { SheetBlock } from "@/features/scans/components/sheet-parts";
import {
  NO_ASSUMPTIONS_NOTE,
  NO_DOSSIER_NOTE,
  POLICY_STATE_DISCLAIMER,
  POLICY_STATE_NONE,
  POLICY_STATES,
  type UnitDossier,
} from "@/features/scans/types";
import {
  asRecord,
  asRecords,
  asString,
  asStrings,
  declaredLabel,
  showValue,
} from "@/features/scans/utils/dossier";
import { isApiError } from "@/lib/api-client";

// Gaps of a unit's decision: what the policy's record lists as missing, and the conditions of
// the dossier that say evidence is missing; each named once.
function gapsOf(view: UnitDossier) {
  const ids = new Set(asStrings(view.policy_decision?.gaps));
  for (const condition of asRecords(view.dossier.conditions)) {
    const id = asString(condition.id);
    if (condition.kind === "evidence_missing" && id) ids.add(id);
  }
  return [...ids];
}

function PolicyState({ view }: { view: UnitDossier }) {
  const policy = asRecord(asRecord(view.dossier.decision)?.policy);
  // The final policy state lives in the dossier; the policy's own record repeats it.
  const state =
    asString(policy?.state) ?? asString(view.policy_decision?.state);
  const assumptions = asRecords(view.dossier.assumptions);
  const gaps = gapsOf(view);
  return (
    <div className="space-y-4">
      <div className="space-y-2 rounded-lg bg-muted/50 p-3">
        <p className="text-xs font-medium text-muted-foreground">
          Trạng thái theo bằng chứng của chính sách
        </p>
        {/* Neutral on purpose: a state describes the rule's evidence, not the code. */}
        <ToneBadge
          tone="neutral"
          className="h-auto min-h-6 py-0.5 whitespace-normal [&>span:last-child]:whitespace-normal"
        >
          {state ? (POLICY_STATES[state] ?? state) : POLICY_STATE_NONE}
        </ToneBadge>
        <p className="text-xs leading-relaxed text-muted-foreground">
          {POLICY_STATE_DISCLAIMER}
        </p>
      </div>
      <div className="space-y-1.5">
        <h4 className="text-[13px] font-semibold">Giả định được nêu</h4>
        {assumptions.length === 0 ? (
          <p className="text-sm text-muted-foreground">{NO_ASSUMPTIONS_NOTE}</p>
        ) : (
          <ul className="list-disc space-y-1 pl-5 text-sm marker:text-muted-foreground">
            {assumptions.map((item, index) => (
              <li key={`${asString(item.id)}:${index}`}>
                <code className="text-xs">{showValue(item.id)}</code> ·{" "}
                {declaredLabel(item.declared)}
                {asString(item.applies_to) &&
                  ` · áp dụng cho ${item.applies_to as string}`}
              </li>
            ))}
          </ul>
        )}
      </div>
      {gaps.length > 0 && (
        <div className="space-y-1.5">
          <h4 className="text-[13px] font-semibold">Bằng chứng còn thiếu</h4>
          <ul className="list-disc space-y-1 pl-5 text-sm marker:text-muted-foreground">
            {gaps.map((gap) => (
              <li key={gap}>
                <code className="text-xs">{gap}</code>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

function DossierView({ scanId, unitId }: { scanId: string; unitId: string }) {
  const dossier = useUnitDossier({ scanId, unitId });
  if (dossier.isPending)
    return (
      <div>
        <Skeleton className="h-16 w-full" />
        <p role="status">Đang đọc hồ sơ bằng chứng…</p>
      </div>
    );
  if (dossier.isError)
    return isApiError(dossier.error, 404) ? (
      <p className="text-sm text-muted-foreground">{NO_DOSSIER_NOTE}</p>
    ) : (
      <QueryError
        error={dossier.error}
        title="Không tải được hồ sơ bằng chứng"
        onRetry={() => void dossier.refetch()}
        retrying={dossier.isFetching}
      />
    );
  return (
    <div className="space-y-4">
      <PolicyState view={dossier.data} />
      <DossierParts dossier={dossier.data.dossier} />
      <Button asChild variant="outline" size="sm">
        <a
          href={`${env.API_URL}${unitDossierPath(scanId, unitId)}`}
          target="_blank"
          rel="noreferrer"
        >
          <DownloadIcon data-icon="inline-start" />
          Tải hồ sơ (JSON)
        </a>
      </Button>
    </div>
  );
}

/**
 * The unit's policy state and evidence dossier. Only a scan whose profile names a safety policy
 * answers `/policy`; for any other scan (404) nothing is rendered and the dossier is not asked.
 * Any other failure is not "no policy": it is shown with its cause, as the scan's policy card does.
 */
export function PolicyDossier({
  scanId,
  unitId,
}: {
  scanId: string;
  unitId: string;
}) {
  const policy = useScanPolicy({ scanId });
  if (policy.isError && !isApiError(policy.error, 404))
    return (
      <QueryError
        error={policy.error}
        title="Không tải được chính sách lọc của lượt quét"
        onRetry={() => void policy.refetch()}
        retrying={policy.isFetching}
      />
    );
  if (!policy.isSuccess) return null;
  return (
    <SheetBlock
      title="Hồ sơ bằng chứng và trạng thái chính sách"
      aria-label="Hồ sơ bằng chứng và trạng thái chính sách"
    >
      <DossierView scanId={scanId} unitId={unitId} />
    </SheetBlock>
  );
}

import { ToneBadge } from "@/components/common/tone-badge";
import type { Tier } from "@/features/scans/types";
import { TIER_TONES } from "@/features/scans/utils/tier-tones";

export function TierBadge({
  tier,
  className,
}: {
  tier: Tier;
  className?: string;
}) {
  return (
    <ToneBadge
      tone={TIER_TONES[tier]}
      dashed={tier === "U"}
      className={className}
    >
      {tier}
    </ToneBadge>
  );
}

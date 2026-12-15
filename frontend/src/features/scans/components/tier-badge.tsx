import { ToneBadge, type Tone } from "@/components/common/tone-badge";
import type { Tier } from "@/features/scans/types";

// Review priority as a status tone: P1 critical to P4 neutral. U (no tier decided) has a dashed
// outline, so it never reads as a judgement. The tier is always written out.
const TONES: Record<Tier, Tone> = {
  P1: "critical",
  P2: "serious",
  P3: "warning",
  P4: "neutral",
  U: "neutral",
};

export function TierBadge({
  tier,
  className,
}: {
  tier: Tier;
  className?: string;
}) {
  return (
    <ToneBadge tone={TONES[tier]} dashed={tier === "U"} className={className}>
      {tier}
    </ToneBadge>
  );
}

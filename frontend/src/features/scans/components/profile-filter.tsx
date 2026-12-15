import { useId, type ReactNode } from "react";
import { cn } from "@/lib/utils";
import { Field, FieldDescription, FieldLabel } from "@/components/ui/field";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { DEFAULT_PROFILE } from "@/features/scans/api/create-scan";
import { useScanProfiles } from "@/features/scans/api/get-scan-profiles";
import {
  ALL_PROFILES,
  allProfilesLabel,
  isStandardProfile,
  profileName,
  RESEARCH_PROFILES_LABEL,
  STANDARD_PROFILES,
} from "@/features/scans/utils/profiles";

/** A checkbox that reveals the research, experimental, obsolete and intermediate profiles. */
export function ResearchProfilesToggle({
  checked,
  onChange,
  disabled = false,
}: {
  checked: boolean;
  onChange: (checked: boolean) => void;
  disabled?: boolean;
}) {
  const id = useId();
  return (
    <div className="flex items-center gap-2 text-sm">
      <input
        id={id}
        type="checkbox"
        className="size-4 accent-primary"
        checked={checked}
        disabled={disabled}
        onChange={(event) => onChange(event.target.checked)}
      />
      <label htmlFor={id}>{RESEARCH_PROFILES_LABEL}</label>
    </div>
  );
}

/**
 * The analysis configuration that statistics are limited to. Normal use offers the standard
 * configurations and "all standard configurations"; with `showResearch`, "every configuration"
 * and the profiles stored scans used beyond the standard ones. A value outside the offered ones
 * (a shared link) stays selectable.
 */
export function ProfileFilter({
  value,
  onChange,
  showResearch,
  projectId,
  label = "Cấu hình phân tích",
  allLabel,
  fallback = DEFAULT_PROFILE,
  description,
  unknown = false,
  className,
}: {
  /** A profile, or ALL_PROFILES. */
  value: string;
  /** One call per user action, so a caller writing the URL never loses half of it. */
  onChange: (next: { profile?: string; research?: boolean }) => void;
  showResearch: boolean;
  /** Research profiles are those of this project's scans. */
  projectId?: string;
  label?: string;
  /** The name of ALL_PROFILES; by default what statistics count for it in this view. */
  allLabel?: string;
  /** What hiding the research profiles selects in place of a research profile. */
  fallback?: string;
  description?: ReactNode;
  /** The API does not know `value` (404): named as such, not as a research configuration. */
  unknown?: boolean;
  className?: string;
}) {
  const id = useId();
  const profiles = useScanProfiles({
    projectId,
    queryConfig: { enabled: showResearch },
  });
  const standard = Object.keys(STANDARD_PROFILES);
  const research = showResearch
    ? (profiles.data ?? []).filter((profile) => !isStandardProfile(profile))
    : [];
  const others = [
    ...research,
    ...(value !== ALL_PROFILES &&
    !isStandardProfile(value) &&
    !research.includes(value)
      ? [value]
      : []),
  ];
  return (
    <div
      className={cn(
        "flex flex-wrap items-start gap-x-6 gap-y-3 rounded-xl bg-card p-4 shadow-xs ring-1 ring-border",
        className,
      )}
      role="group"
      aria-label="Bộ lọc cấu hình phân tích"
    >
      <Field className="w-96 max-w-full">
        <FieldLabel htmlFor={id}>{label}</FieldLabel>
        <Select
          value={value}
          onValueChange={(profile) => onChange({ profile })}
        >
          <SelectTrigger id={id}>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {standard.map((profile) => (
              <SelectItem key={profile} value={profile}>
                {profileName(profile)}
              </SelectItem>
            ))}
            <SelectItem value={ALL_PROFILES}>
              {allLabel ?? allProfilesLabel(showResearch)}
            </SelectItem>
            {others.map((profile) => (
              <SelectItem key={profile} value={profile}>
                {profileName(profile)}{" "}
                {unknown && profile === value
                  ? "(không có cấu hình này)"
                  : "(nghiên cứu, thử nghiệm)"}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        {description && <FieldDescription>{description}</FieldDescription>}
      </Field>
      <div className="space-y-1 sm:pt-7">
        <ResearchProfilesToggle
          checked={showResearch}
          onChange={(checked) =>
            onChange({
              research: checked,
              // Hiding the research profiles leaves a hidden one selected no longer.
              ...(!checked &&
              value !== ALL_PROFILES &&
              !isStandardProfile(value)
                ? { profile: fallback }
                : {}),
            })
          }
        />
        {showResearch && profiles.isError && (
          <p className="text-xs text-destructive">
            Không tải được danh sách cấu hình: {profiles.error.message}
          </p>
        )}
      </div>
    </div>
  );
}

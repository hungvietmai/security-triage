import {
  DEFAULT_PROFILE,
  SCAN_PROFILES,
  type FormProfile,
} from "@/features/scans/api/create-scan";

/**
 * The configurations (scan profiles) of normal use: the ONLY list of what the scan form and the
 * statistics filters show until the user asks for research profiles. minimal-v0.3 is the improved
 * configuration in use (the form's default); minimal-v0.2 is the configuration the thesis's
 * experiments ran on, kept to reproduce them. Every other profile (multi-cwe-*, command-injection-*,
 * path-traversal-*, minimal-v0.1, …) stays registered, accepted by the API and named wherever a scan
 * of it is shown; it is only left out of the choices until RESEARCH_PROFILES_LABEL is ticked.
 */
export const STANDARD_PROFILES = {
  "minimal-v0.3": "Cấu hình cải tiến đang dùng (mặc định)",
  "minimal-v0.2": "Cấu hình thực nghiệm đề án",
} as const satisfies Partial<Record<FormProfile, string>>;
export type StandardProfile = keyof typeof STANDARD_PROFILES;
export const THESIS_PROFILE: StandardProfile = "minimal-v0.2";

export const RESEARCH_PROFILES_LABEL = "Hiện cấu hình nghiên cứu và thử nghiệm";
export const RESEARCH_PROFILES_NOTE =
  "Các cấu hình nghiên cứu, thử nghiệm, lỗi thời hoặc trung gian vẫn được giữ để tái lập nghiên cứu, nhưng không dùng trong sử dụng thông thường.";

/** The statistics filter's value for "every configuration" (each still counted on its own). */
export const ALL_PROFILES = "all";
export const ALL_PROFILES_LABEL = "Tất cả cấu hình";

export function isStandardProfile(profile: string): profile is StandardProfile {
  return Object.hasOwn(STANDARD_PROFILES, profile);
}

/** The profiles the form offers: the standard ones, or every form profile when asked. */
export function formProfiles(showResearch: boolean): FormProfile[] {
  const standard = Object.keys(STANDARD_PROFILES) as StandardProfile[];
  if (!showResearch) return standard;
  return [
    ...standard,
    ...(Object.keys(SCAN_PROFILES) as FormProfile[]).filter(
      (profile) => !isStandardProfile(profile),
    ),
  ];
}

/** The statistics filter's choice from the URL: absent means the form's default configuration. */
export function profileChoice(profile: string | undefined): string {
  return profile ?? DEFAULT_PROFILE;
}

/** The `/scans` list's `profile` parameter for a filter choice: none for every configuration. */
export function profileParam(choice: string): string | undefined {
  return choice === ALL_PROFILES ? undefined : choice;
}

/**
 * The configurations statistics (`/overview`, `/units`) count for a filter choice: the chosen
 * one, or none (every configuration) for ALL_PROFILES.
 */
export function profilesParam(choice: string): string[] | undefined {
  return choice === ALL_PROFILES ? undefined : [choice];
}

/**
 * The entries normal use shows: the standard configurations, or every one with `research`. The
 * others are only counted (`hidden`), so a page can say they exist without listing them.
 */
export function visibleProfiles<T extends { profile: string | null }>(
  entries: T[],
  research: boolean,
): { shown: T[]; hidden: number } {
  const shown = research
    ? entries
    : entries.filter(
        ({ profile }) => profile !== null && isStandardProfile(profile),
      );
  return { shown, hidden: entries.length - shown.length };
}

export function hiddenProfilesNote(hidden: number) {
  return `${hidden} cấu hình nghiên cứu, thử nghiệm khác (đang ẩn); đánh dấu “${RESEARCH_PROFILES_LABEL}” để xem từng cấu hình.`;
}

/** A configuration's name for a filter or a table: what it is, then its id. */
export function profileName(profile: string | null): string {
  if (profile === null) return "Không rõ cấu hình";
  if (isStandardProfile(profile))
    return `${STANDARD_PROFILES[profile]} · ${profile}`;
  if (Object.hasOwn(SCAN_PROFILES, profile)) {
    const label = SCAN_PROFILES[profile as FormProfile].label;
    return `${label.split(" · ")[0] ?? label} · ${profile}`;
  }
  return profile;
}

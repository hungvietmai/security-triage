import {
  DEFAULT_PROFILE,
  SCAN_PROFILES,
  type FormProfile,
} from "@/features/scans/api/create-scan";
import {
  UNKNOWN_PROFILE_DETAIL,
  type OverviewScope,
} from "@/features/scans/types";
import { isApiError } from "@/lib/api-client";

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

/**
 * The statistics filter's value for "all configurations", each still counted on its own: in normal
 * use the standard configurations only, in the research view every configuration (research ones and
 * scans that recorded none included). The URL keeps "all"; `research` says which of the two it is.
 */
export const ALL_PROFILES = "all";
export const ALL_STANDARD_PROFILES_LABEL = "Tất cả cấu hình chuẩn";
export const EVERY_PROFILE_LABEL =
  "Mọi cấu hình (kể cả nghiên cứu, thử nghiệm)";
/** The name of the `by_profile` entry of scans whose configuration was never recorded (`null`). */
export const UNRECORDED_PROFILE_LABEL = "Lượt quét không ghi cấu hình";

/** What "all configurations" counts in this view. */
export function allProfilesLabel(research: boolean) {
  return research ? EVERY_PROFILE_LABEL : ALL_STANDARD_PROFILES_LABEL;
}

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
 * What a statistics page (`/overview`, `/units`) counts for the filter in its URL; the ONE place
 * that reads the choice, the research view and the scope, so the totals, the list and every link of
 * a page agree:
 * - `profiles`: the chosen configuration; for ALL_PROFILES the standard configurations in normal use
 *   and none (= every configuration) in the research view. Hidden configurations never leak into a
 *   normal-use total.
 * - `scope`: `all` (cumulative over repeated scans, not statistics) exists only in the research
 *   view; normal use always counts the newest result of each snapshot.
 */
export function statisticsFilter({
  profile,
  research,
  scope = "latest",
}: {
  /** A profile, or ALL_PROFILES. */
  profile: string;
  research: boolean;
  scope?: OverviewScope;
}): { profiles: string[] | undefined; scope: OverviewScope } {
  return {
    profiles:
      profile !== ALL_PROFILES
        ? [profile]
        : research
          ? undefined
          : (Object.keys(STANDARD_PROFILES) as StandardProfile[]),
    scope: research ? scope : "latest",
  };
}

/**
 * Whether a statistics request failed because it named a configuration the API does not know.
 * Told apart by the detail, not the status: an unknown project is a 404 as well.
 */
export function isUnknownProfileError(error: unknown): boolean {
  return isApiError(error, 404) && error.message === UNKNOWN_PROFILE_DETAIL;
}

/** The description of a unit list's configuration filter: what the choice lists. */
export function profileFilterNote(choice: string, research: boolean) {
  if (choice !== ALL_PROFILES)
    return "Chỉ đơn vị cảnh báo của các lượt quét theo cấu hình này.";
  return `${research ? "Mọi cấu hình, kể cả cấu hình nghiên cứu, thử nghiệm" : `Các cấu hình chuẩn (${Object.keys(STANDARD_PROFILES).join(", ")})`}, mỗi cấu hình được tính riêng; một vị trí có thể xuất hiện một lần cho mỗi cấu hình.`;
}

export interface HiddenProfiles {
  /** Research and experimental configurations left out (named, not standard). */
  hidden: number;
  /** Whether scans that recorded no configuration were left out; never counted as research. */
  unrecorded: boolean;
}

/**
 * The entries normal use shows: the standard configurations, or every one with `research`. The
 * others are only counted, so a page can say they exist without listing them: research
 * configurations in `hidden`, scans without a configuration apart in `unrecorded`.
 */
export function visibleProfiles<T extends { profile: string | null }>(
  entries: T[],
  research: boolean,
): { shown: T[] } & HiddenProfiles {
  if (research) return { shown: entries, hidden: 0, unrecorded: false };
  return {
    shown: entries.filter(
      ({ profile }) => profile !== null && isStandardProfile(profile),
    ),
    hidden: entries.filter(
      ({ profile }) => profile !== null && !isStandardProfile(profile),
    ).length,
    unrecorded: entries.some(({ profile }) => profile === null),
  };
}

/** What normal use leaves out, in one sentence fragment; empty when nothing is hidden. */
export function hiddenProfilesNote({ hidden, unrecorded }: HiddenProfiles) {
  const parts = [
    ...(hidden > 0 ? [`${hidden} cấu hình nghiên cứu, thử nghiệm khác`] : []),
    ...(unrecorded ? [UNRECORDED_PROFILE_LABEL.toLowerCase()] : []),
  ];
  if (parts.length === 0) return "";
  return `${parts.join(" và ")} (đang ẩn); đánh dấu “${RESEARCH_PROFILES_LABEL}” để xem từng cấu hình.`;
}

/** The name of one `by_profile` entry: a configuration, or the scans that recorded none. */
export function profileGroupName(profile: string | null): string {
  return profile === null ? UNRECORDED_PROFILE_LABEL : profileName(profile);
}

/** A configuration's name for a filter, a table or one scan: what it is, then its id. */
export function profileName(profile: string | null): string {
  if (profile === null) return "Không ghi cấu hình";
  if (isStandardProfile(profile))
    return `${STANDARD_PROFILES[profile]} · ${profile}`;
  if (Object.hasOwn(SCAN_PROFILES, profile)) {
    const label = SCAN_PROFILES[profile as FormProfile].label;
    return `${label.split(" · ")[0] ?? label} · ${profile}`;
  }
  return profile;
}

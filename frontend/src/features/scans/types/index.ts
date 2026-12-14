import type { operations } from "@/types/api-schema";
import type { Schemas } from "@/types/api";

export type Scan = Schemas["ScanRead"];
export type ScanCreate = Schemas["ScanCreate"];
export type ScanAccepted = Schemas["ScanAccepted"];
export type Unit = Schemas["UnitListItem"];
export type UnitDetail = Schemas["UnitDetail"];
export type UnitPage = Schemas["UnitPage"];
export type Finding = Schemas["FindingRead"];
export type ScanReport = Schemas["ScanReport"];
export type ScanComparison = Schemas["ScanComparison"];
export type ComparisonFamily = Schemas["ComparisonFamily"];
export type ComparedUnit = Schemas["ComparedUnit"];
export type ComparedAlert = Schemas["ComparedAlert"];
export type SarifLog = Schemas["SarifLog"];
export type UnitAssumptions = Schemas["UnitAssumptions"];
export type AssumptionItem = Schemas["AssumptionItem"];
export type FilterState = NonNullable<UnitAssumptions["state"]>;
/** A result of a scan's /report.sarif; a removed unit's alerts sit in the baseline scan's export.
 * `rawId` names the same alert in the SARIF the tool wrote: pass, run index and result index. */
export type SarifPosition = {
  scanId: string;
  run: number;
  result: number;
  rawId: string | null;
};
export type Disposition = Unit["disposition"];
export type Tier = Unit["priority"];
export type Family = NonNullable<Unit["analysis_family"]>;
export type EvidenceState = Unit["evidence_state"];
export type ScanFamily = Scan["families"][number];
export type UnitsQuery = NonNullable<
  operations["list_units_api_v1_scans__scan_id__units_get"]["parameters"]["query"]
>;
export type Tool = NonNullable<UnitsQuery["tool"]>;
export const TIERS = [
  "P1",
  "P2",
  "U",
  "P3",
  "P4",
] as const satisfies readonly Tier[];
// Tools of the screening step, with their display names; CodeQL is the adjudication step.
export const SCREENING_TOOLS = {
  semgrep: "Semgrep",
  bandit: "Bandit",
  eslint: "ESLint",
} as const satisfies Partial<Record<Tool, string>>;
export const TOOLS = [
  "semgrep",
  "bandit",
  "eslint",
  "codeql",
] as const satisfies readonly Tool[];
// The main review list, and candidates a tool proved false (kept, shown separately).
// Orders a user can choose; the API also has "placement", which only the default table requests.
export type UnitsOrder = NonNullable<UnitsQuery["order"]>;
export type ReviewOrder = Exclude<UnitsOrder, "placement">;
// The evidence order is experimental (multi-cwe-v0.14); the queue order is the tier, then the unit key.
export const REVIEW_ORDERS = {
  evidence: "Theo bằng chứng (thử nghiệm)",
  queue: "Theo mức ưu tiên (hàng đợi)",
} as const satisfies Record<ReviewOrder, string>;
// A unit outside its family's declared review scope (CWE-89 test code under multi-cwe-v0.15/v0.16) is
// stored and traceable, but neither in the review list nor filtered on evidence.
export const DISPOSITIONS = {
  review: "Danh sách rà chính",
  filtered: "Đã lọc",
  out_of_scope: "Ngoài phạm vi rà",
} as const satisfies Record<Disposition, string>;
// A review unit sits on the review list or the reference list (bandit-base-list-v1, multi-cwe-v0.31).
// Nothing on the reference list is filtered: it is kept, with the reason it is not read first.
export type ReviewList = NonNullable<UnitsQuery["review_list"]>;
export const REVIEW_LISTS = {
  review: "Danh sách rà",
  reference: "Tham khảo",
} as const satisfies Record<ReviewList, string>;
export const REVIEW_LIST_REASONS: Record<string, string> = {
  semgrep_only: "Chỉ Semgrep báo",
  values_not_data_proven:
    "Mọi giá trị ghép vào câu SQL đã được chứng minh không phải dữ liệu (quy tắc D)",
};
export const FILTER_RULES: Record<string, string> = {
  G3_SEMGREP_DEAD_BRANCH:
    "Semgrep chứng minh luồng chỉ đi qua nhánh không bao giờ chạy",
  G1_CODEQL_SAFETY_EVIDENCE: "Bằng chứng an toàn của CodeQL loại hết luồng",
  G2_LITERAL_COMMAND: "Lệnh là hằng (hệ thống và Bandit cùng xác nhận)",
  G4_JS_CONSTANT_COMMAND:
    "Semgrep chứng minh chuỗi lệnh của lời gọi JavaScript là hằng",
  G5_JS_CONSTANT_OR_NUMERIC_COMMAND:
    "CodeQL chứng minh chuỗi lệnh JavaScript chỉ gồm hằng và giá trị số",
  G6_JS_SERVER_CHOSEN_PATH:
    "CodeQL chứng minh đường dẫn CWE-22 do máy chủ chọn (thư mục cố định, vị trí multer đặt cho tệp tải lên)",
  G7_JS_CONTENT_TYPE_AGREEMENT:
    "Bước kiểm tra và mọi bộ đọc body diễn giải Content-Type như nhau trên mọi giá trị thử",
  G8_CONSTANT_ARGV:
    "Danh sách đối số của lời gọi Python là hằng (hệ thống và Semgrep cùng xác nhận từng phần tử)",
  G9_CONSTANT_ORIGIN:
    "Lệnh của lời gọi Python chỉ gồm hằng (hệ thống chứng minh, Joern xác nhận)",
  G10_SQL_TEXT_NOT_DATA:
    "Văn bản SQL chỉ nhận hằng, số và placeholder (hệ thống chứng minh, CodeQL xác nhận)",
};
// Status of one reason (one alert) in a per-reason ledger (command-injection-v0.7).
export const REASON_STATUSES: Record<string, string> = {
  refuted: "Đã bác bỏ",
  refuted_under_assumption:
    "Đã bác bỏ, theo giả định A1 (môi trường chạy tin cậy)",
  open: "Còn mở",
  contradicted: "Mâu thuẫn với bằng chứng khác",
  not_checked: "Chưa kiểm được (thiếu dữ liệu)",
};
// Claim family of a reason: what the rule asserts.
export const CLAIM_FAMILIES: Record<string, string> = {
  flow: "Luồng dữ liệu",
  audit: "Bắt mẫu",
};
// Analysis families of a scan: one CWE each, or findings whose family could not be named.
export const FAMILIES = {
  "command-injection": "CWE-78 · Command injection",
  "path-traversal": "CWE-22 · Path traversal",
  "sql-injection": "CWE-89 · SQL injection",
  "cross-site-scripting": "CWE-79 · Cross-site scripting (XSS)",
  ssrf: "CWE-918 · Server-side request forgery (SSRF)",
  "path-traversal-js": "CWE-22 · Path traversal (JavaScript/TypeScript)",
  "parser-differential": "CWE-1471 · Parser differential",
  unassigned: "Chưa xác định nhóm",
} as const satisfies Record<Family, string>;
// What the evidence says about a unit. Separate from the scan's status and from the filter
// decision: only "refuted" ever moves a unit to the filtered list.
export const EVIDENCE_STATES = {
  refuted: "Bằng chứng bác bỏ cảnh báo",
  not_refuted: "Đã đối chiếu, bằng chứng không bác bỏ",
  insufficient: "Chưa đủ bằng chứng",
  unavailable: "Không lấy được bằng chứng",
  not_applicable: "Không áp dụng (chưa xác định nhóm)",
  not_assessed: "Lượt quét chưa có bước thẩm định",
} as const satisfies Record<EvidenceState, string>;
// What a filtered unit's decision rests on (filter-assumptions-v1), apart from the disposition
// and the evidence state.
export const FILTER_STATES = {
  safe_on_evidence: "An toàn có bằng chứng: không cần giả định nào",
  conditional: "An toàn có điều kiện: chỉ đúng dưới các giả định nêu dưới đây",
  not_enough_evidence:
    "Không đủ bằng chứng để kết luận (không có nghĩa là không an toàn)",
} as const satisfies Record<FilterState, string>;
// Why a unit stays in the review list, by the code the backend records.
export const KEPT_REASONS: Record<string, string> = {
  run_incomplete: "Lượt quét chưa hoàn tất nên không lọc gì",
  no_refuting_evidence: "Không có bằng chứng cụ thể cho thấy cảnh báo sai",
  evidence_step_failed: "Bước chạy bằng chứng không hoàn tất",
  evidence_query_still_reports_flow: "Truy vấn bằng chứng vẫn báo luồng này",
  flow_rule_without_evidence_query:
    "Luồng do truy vấn chưa có truy vấn bằng chứng báo",
  evidence_baseline_does_not_report_this_alert:
    "Truy vấn đối chứng không báo cảnh báo này nên không đối chiếu được",
  independent_flow_claim: "Một công cụ khác vẫn khẳng định luồng dữ liệu",
  literal_proof_without_second_source:
    "Lệnh là hằng nhưng chưa có nguồn thứ hai xác nhận",
  reported_flow_avoids_the_dead_branch:
    "Có đường đi không qua nhánh không bao giờ chạy",
  flow_claim_without_a_trace_to_check:
    "Công cụ khác báo luồng nhưng không kèm đường đi để đối chiếu",
  family_not_ranked: "Nhóm phân tích chưa xếp hạng được cảnh báo này",
  no_filter_condition_for_family:
    "Nhóm này chỉ phát hiện và giữ: chưa có điều kiện lọc nào được đo",
  rule_not_claimed: "Không thành viên nào của lượt quét khai rule này",
  definition_unverified: "Không xác định được một định nghĩa rule đã ghim",
  ambiguous_family: "Nhiều hơn một nhóm phân tích khai rule này",
  interpreters_disagree:
    "Bước kiểm tra bỏ qua một giá trị Content-Type mà bộ đọc body vẫn nhận",
  crosscheck_undetermined:
    "Không đối chiếu được hai bước (phép toán hoặc biểu thức chính quy chưa mô hình hóa)",
  not_an_interpretation_pair:
    "Cảnh báo không mang mô tả của một cặp bước để đối chiếu",
  candidate_file_not_analysed_by_every_tool:
    "Lượt chạy dở và một công cụ không phân tích được chính tệp này",
  constant_proof_contradicted_by_flow_claim:
    "Lệnh được chứng minh là hằng, nhưng một luồng dữ liệu tới đó chưa bị bác bỏ",
  argv_proof_not_confirmed_by_semgrep:
    "Danh sách đối số được chứng minh là hằng, nhưng Semgrep không xác nhận đủ từng phần tử",
  constant_origin_not_confirmed_by_second_source:
    "Lệnh được chứng minh chỉ gồm hằng, nhưng Joern không xác nhận lời gọi này",
  wildcard_reason_not_refuted_by_a_constant_command:
    "Lý do là ký tự đại diện trong lệnh shell; lệnh hằng không trả lời lý do này",
  reason_of_unknown_claim: "Chưa xác định được luật của cảnh báo khẳng định gì",
  rule_without_path_evidence:
    "Gói bằng chứng không xét luật này (chỉ js/path-injection được xét)",
  evidence_query_did_not_examine_this_path:
    "Truy vấn đối chứng không báo đúng vị trí này nên không đối chiếu được",
  path_not_proven_server_chosen:
    "Không chứng minh được toàn bộ đường dẫn do máy chủ chọn",
  another_path_in_the_call_not_proven:
    "Một đường dẫn khác trong cùng lời gọi chưa được chứng minh",
  another_alert_in_the_call_not_refuted:
    "Lời gọi còn cảnh báo khác chưa bị bác bỏ: bằng chứng chỉ bao phủ một phần",
  baseline_alert_names_no_source:
    "Cảnh báo gốc không nêu nguồn nên không đối chiếu được từng luồng",
  evidence_result_names_no_source:
    "Kết quả bằng chứng không nêu nguồn nên không biết luồng nào còn được báo",
  // Rule G10 (sql-injection-v0.9, CWE-89 Python).
  rule_without_sql_text_evidence:
    "Quy tắc G10 chỉ xét mục chỉ có cảnh báo Bandit B608; mục này có cảnh báo khác",
  sql_text_not_proven:
    "Không chứng minh được rằng mọi giá trị đưa vào văn bản SQL không phải dữ liệu",
  sql_text_proven_for_a_reason_that_does_not_filter:
    "Văn bản SQL được chứng minh theo lý do chưa được phép lọc (chỉ gồm hằng, hoặc không thực thi)",
  sql_text_query_did_not_examine_this_text:
    "Truy vấn đối chứng không báo đúng biểu thức này nên không đối chiếu được",
  sql_text_not_confirmed_by_second_source:
    "Văn bản SQL được chứng minh không chứa dữ liệu, nhưng CodeQL không xác nhận biểu thức này",
  // constant-scope-v1 (command-injection-py-v0.4, experimental).
  constant_command_target_not_in_evidence:
    "Lệnh là hằng, nhưng chuyển quyền chạy cho một đích mà bằng chứng không chứa (trình chạy tác vụ, script tương đối, đọc stdin)",
};
// Conditions rule G6 checks for one alert (path-traversal-js-v0.4 ledger).
export const G6_CONDITIONS: Record<string, string> = {
  detection_complete: "Lượt phát hiện hoàn tất",
  evidence_step_complete: "Lượt bằng chứng hoàn tất",
  rule_covered_by_evidence: "Luật được gói bằng chứng xét",
  control_examined_exact_region: "Truy vấn đối chứng báo đúng vùng",
  call_named: "Biết lời gọi chứa đường dẫn",
  whole_value_server_chosen:
    "Toàn bộ đường dẫn do máy chủ chọn (nguồn là tệp tải lên, cấu hình multer đã chứng minh)",
  every_other_path_in_call_proven:
    "Mọi đường dẫn khác trong lời gọi được chứng minh",
  every_alert_in_call_refuted: "Mọi cảnh báo trong lời gọi đã bị bác bỏ",
};
export const ASSUMPTION_STATUSES: Record<string, string> = {
  checked_by_query: "truy vấn tự kiểm",
  declared: "giả định của quy tắc, không kiểm được từ mã",
};
export const UNITS_PAGE_SIZE = 20;
export const SCAN_POLL_INTERVAL = 3_000;

export function isScanActive(status: Scan["status"]) {
  return status === "queued" || status === "running";
}
export type ScanStatus = Scan["status"];
// A scan's state. The five terminal states are never merged: partial keeps the results of the
// steps that completed; failed, interrupted and cancelled store no result at all.
export const SCAN_STATUSES = {
  queued: "Đang chờ",
  running: "Đang quét",
  completed: "Hoàn tất",
  partial: "Hoàn tất một phần",
  failed: "Thất bại",
  interrupted: "Bị gián đoạn",
  cancelled: "Đã hủy",
} as const satisfies Record<ScanStatus, string>;
// Terminal states without any stored result: the scan page says why, never shows an empty list.
export const NO_RESULT_STATUSES = {
  failed: {
    title: "Lượt quét thất bại: không có kết quả",
    hint: "Lượt quét kết thúc vì lỗi hoặc chưa từng được chạy. Không có cảnh báo nào được lưu; đây không phải là “không có lỗi”.",
  },
  interrupted: {
    title: "Lượt quét bị gián đoạn: phân tích chưa hoàn tất",
    hint: "Worker dừng, khởi động lại, mất liên lạc hoặc lượt quét chạm giới hạn thời gian trước khi xong. Không có kết quả nào được lưu; đây không phải là “không có lỗi”.",
  },
  cancelled: {
    title: "Lượt quét đã bị hủy",
    hint: "Người dùng đã hủy lượt quét trước khi xong. Không có kết quả nào được lưu.",
  },
} as const satisfies Partial<
  Record<ScanStatus, { title: string; hint: string }>
>;
export function hasNoResult(
  status: ScanStatus,
): status is keyof typeof NO_RESULT_STATUSES {
  return status in NO_RESULT_STATUSES;
}
// Evidence steps of a family run that did not complete, although the run itself may have: the
// filter rules that read such a step decided nothing (audit E, D21). Read from the scan's own
// step records, never from the mode's description.
export function incompleteEvidenceSteps(scan: Scan) {
  const steps: {
    family: string;
    language: string;
    step: string;
    state: string;
  }[] = [];
  for (const family of scan.families) {
    for (const run of family.runs) {
      for (const [step, state] of Object.entries(run.evidence_steps)) {
        if (!state.startsWith("completed"))
          steps.push({
            family: family.label,
            language: run.language,
            step,
            state,
          });
      }
    }
  }
  return steps;
}
// What a unit of the scan is against the baseline scan of the same snapshot (GET /scans/{id}/compare/{baseline}).
export const COMPARISON_GROUPS = {
  new: "Mới: chỉ lượt này có, phải rà thêm",
  merged: "Đã gộp: mục cũ có thêm cảnh báo",
  regrouped: "Chia lại: cảnh báo của nhiều mục cũ, hoặc một phần",
  removed: "Bị bỏ: mục của lượt mốc không còn cảnh báo nào",
} as const satisfies Record<"new" | "merged" | "regrouped" | "removed", string>;

export * from "@/features/scans/types/policy";
export * from "@/features/scans/types/lists";
export * from "@/features/scans/types/sources";
export * from "@/features/scans/types/reviews";

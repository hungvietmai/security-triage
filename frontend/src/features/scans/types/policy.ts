import type { Schemas } from "@/types/api";

export type ScanPolicy = Schemas["ScanPolicy"];
export type UnitDossier = Schemas["UnitDossier"];

// A state of the policy describes what the rule's evidence establishes, never the code itself.
export const POLICY_STATES: Record<string, string> = {
  safe_on_evidence:
    "Quy tắc đề xuất lọc; bằng chứng được nêu không cần giả định nào",
  conditional: "Có điều kiện: cần các giả định dưới đây",
  not_enough_evidence: "Chưa đủ bằng chứng",
};
export const POLICY_STATE_NONE = "Không quy tắc nào đề xuất lọc mục này";
export const POLICY_STATE_DISCLAIMER =
  "Trạng thái này mô tả bằng chứng của quy tắc, không phải kết luận rằng mã an toàn.";
export const NO_DOSSIER_NOTE = "Không có hồ sơ bằng chứng cho mục này";
export const NO_ASSUMPTIONS_NOTE = "Không có giả định nào được nêu";

// The counts of a scan's policy summary, in the order the API names them. `on_evidence` is
// shown apart from the others and is never added to them.
export const POLICY_FILTERED_COUNTS: Record<string, string> = {
  under_declared_assumptions: "Lọc theo giả định đã khai báo",
  under_recorded_rule_conditions: "Lọc theo điều kiện của quy tắc đã ghi",
  state_not_derived: "Lọc mà thành viên không suy ra trạng thái",
};

export const DOSSIER_PARTS = [
  "sources",
  "location",
  "code_evidence",
  "conditions",
  "assumptions",
  "coverage",
  "priority",
  "decision",
] as const;
export type DossierPart = (typeof DOSSIER_PARTS)[number];
export const DOSSIER_PART_LABELS: Record<DossierPart, string> = {
  sources: "Nguồn báo",
  location: "Vị trí",
  code_evidence: "Bằng chứng trong mã",
  conditions: "Điều kiện",
  assumptions: "Giả định",
  coverage: "Phạm vi phân tích",
  priority: "Ưu tiên",
  decision: "Quyết định",
};
// Keys of a dossier that are not one of its eight parts and are shown as identity.
export const DOSSIER_IDENTITY_KEYS = [
  "schema",
  "unit_id",
  "family",
  "language",
  "member",
] as const;

export const SOURCE_KINDS: Record<string, string> = {
  flow: "luồng dữ liệu",
  pattern: "mẫu mã",
  audit: "rà soát",
};
export const SOURCE_ORIGINS: Record<string, string> = {
  project: "luật do dự án viết",
  upstream: "luật của công cụ",
};
export const EVIDENCE_ITEM_KINDS: Record<string, string> = {
  alert_region: "vùng cảnh báo",
  flow_source: "nguồn của luồng",
  flow_endpoint: "điểm cuối của luồng",
  constant: "hằng",
  channel_value: "giá trị của kênh",
  channel_not_determined: "kênh chưa xác định",
  normalisation: "chuẩn hóa",
  root_binding: "gắn gốc",
  destination: "đích",
  value_origin: "nguồn gốc giá trị",
};
export const CONDITION_KINDS: Record<string, string> = {
  rule_condition: "Điều kiện của quy tắc",
  assumption_must_hold: "Giả định phải đúng",
  evidence_missing: "Thiếu bằng chứng",
  file_analysed_in_partial_steps: "Tệp chỉ được phân tích trong bước dở",
};
export const COVERAGE_STATES: Record<string, string> = {
  complete: "Đầy đủ",
  partial: "Một phần",
  failed: "Có bước thất bại",
  unknown: "Chưa biết",
};
export const STEP_STATUSES: Record<string, string> = {
  completed: "hoàn tất",
  partial: "dở dang",
  failed: "thất bại",
};
export const PROPOSAL_DECISIONS: Record<string, string> = {
  filter: "đề xuất lọc",
  keep: "đề xuất giữ",
};
export const POLICY_DECISIONS: Record<string, string> = {
  filtered: "lọc",
  kept: "giữ lại để rà",
};

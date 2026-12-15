import { useMutation, useQueryClient } from "@tanstack/react-query";
import { z } from "zod";
import type { ScanAccepted, ScanCreate } from "@/features/scans/types";
import { api } from "@/lib/api-client";
import type { MutationConfig } from "@/lib/react-query";

// Keep these expressions aligned with app/scanners/sources.py (full matches).
const npmName = /^(?:@[a-z0-9~-][a-z0-9._~-]*\/)?[a-z0-9~-][a-z0-9._~-]*$/;
const semver =
  /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*)?(?:\+[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*)?$/;

// multi-cwe-v0.31 (the CWE-89 review/reference list) and multi-cwe-v0.32 (the CWE-78
// JavaScript/TypeScript review list that needs a second tool) are registered in the API only:
// they are experimental, so the form neither lists them nor builds a request for them.
// minimal-v0.1 (the minimal candidate configuration with the safety policy and the evidence
// dossier) is API-only for the same reason.
export type FormProfile = Exclude<
  ScanCreate["profile"],
  "multi-cwe-v0.31" | "multi-cwe-v0.32" | "minimal-v0.1"
>;
export type FormScanCreate = Omit<ScanCreate, "profile"> & {
  profile: FormProfile;
};

export const createScanInputSchema = z.object({
  source: z.discriminatedUnion("kind", [
    z.object({
      kind: z.literal("npm"),
      package: z
        .string()
        .trim()
        .max(214)
        .regex(npmName, "Tên npm không hợp lệ (có thể dùng @scope/package)."),
      version: z
        .string()
        .trim()
        .max(256)
        .regex(semver, "Nhập phiên bản SemVer chính xác, ví dụ 1.2.3."),
    }),
    z.object({
      kind: z.literal("github"),
      owner: z
        .string()
        .trim()
        .regex(/^[A-Za-z0-9][A-Za-z0-9-]{0,38}$/, "Owner GitHub không hợp lệ."),
      repo: z
        .string()
        .trim()
        .regex(/^[A-Za-z0-9._-]{1,100}$/, "Tên repo GitHub không hợp lệ.")
        .refine(
          (value) => value !== "." && value !== "..",
          "Tên repo GitHub không hợp lệ.",
        ),
      commit: z
        .string()
        .trim()
        .regex(
          /^[0-9a-f]{40}$/,
          "Commit phải có đúng 40 ký tự hex viết thường.",
        ),
    }),
    z.object({
      kind: z.literal("snapshot"),
      snapshot_id: z.string().uuid("Chọn một bản mã nguồn."),
    }),
  ]),
  profile: z.enum([
    "command-injection-v0.1",
    "command-injection-v0.2",
    "command-injection-v0.3",
    "command-injection-v0.4",
    "command-injection-v0.5",
    "command-injection-v0.6",
    "command-injection-v0.7",
    "command-injection-v0.8",
    "command-injection-v0.9",
    "command-injection-v0.10",
    "command-injection-v0.11",
    "command-injection-v0.12",
    "path-traversal-v0.2",
    "path-traversal-v0.4",
    "path-traversal-v0.5",
    "multi-cwe-v0.1",
    "multi-cwe-v0.2",
    "multi-cwe-v0.3",
    "multi-cwe-v0.4",
    "multi-cwe-v0.5",
    "multi-cwe-v0.6",
    "multi-cwe-v0.7",
    "multi-cwe-v0.8",
    "multi-cwe-v0.9",
    "multi-cwe-v0.10",
    "multi-cwe-v0.11",
    "multi-cwe-v0.12",
    "multi-cwe-v0.13",
    "multi-cwe-v0.14",
    "multi-cwe-v0.15",
    "multi-cwe-v0.16",
    "multi-cwe-v0.17",
    "multi-cwe-v0.18",
    "multi-cwe-v0.19",
    "multi-cwe-v0.20",
    "multi-cwe-v0.21",
    "multi-cwe-v0.22",
    "multi-cwe-v0.23",
    "multi-cwe-v0.24",
    "multi-cwe-v0.25",
    "multi-cwe-v0.26",
    "multi-cwe-v0.27",
    "minimal-v0.2",
    "minimal-v0.3",
  ]),
}) satisfies z.ZodType<FormScanCreate>;

// The form lists profiles in this order. The two scan modes come first (since 2026-11-26,
// docs/plans/pipeline-v2.md §22.7 and §22.8): multi-cwe-v0.26, the standard mode and the form's default
// from 2026-11-26 to 2026-12-02
// (multi-cwe-v0.21 whose CWE-78 member is command-injection-v0.11: project Semgrep rules, sink locator v2 and
// a review scope for JavaScript/TypeScript), then multi-cwe-v0.27, the deep-review mode (multi-cwe-v0.22 whose
// CWE-78 member is command-injection-v0.12). The modes they replace, multi-cwe-v0.21 and multi-cwe-v0.22, are
// listed with the previous modes, newest first. What follows describes those two as they were introduced
// (2026-11-25, §14 and §15): multi-cwe-v0.21, then the standard mode and the form's default
// (multi-cwe-v0.19 whose CWE-78 member is command-injection-v0.9: reason ledger, rule G8, and a review
// scope for Python, so a unit of test code still under review leaves the review list), then
// multi-cwe-v0.22, the deep-review mode (multi-cwe-v0.20 whose CWE-78 member is command-injection-v0.10:
// v0.9 plus rule G9, confirmed by Joern; a worker built without Joern filters nothing by G9).
// multi-cwe-v0.9, the measured deep-review profile, follows them. All keep G6 (docs/plans/multi-cwe.md §29).
// multi-cwe-v0.14 (§36) follows multi-cwe-v0.9: the deep-review profile whose review list is in evidence
// order by default; measured once, not integrated (it beat only the hash order of the current list).
// multi-cwe-v0.15 and multi-cwe-v0.16 (§38, experimental) follow it: the two modes with the CWE-89 member's
// declared file scope (its Semgrep pass reads what the first member selects; test code is out of scope).
// multi-cwe-v0.17 (§38, experimental) follows: v0.16 plus the same-point merge of a B608 alert (sql-call-site-v3).
// multi-cwe-v0.23 and multi-cwe-v0.24 (experimental, artifacts/multi-family) follow: the two modes whose CWE-89
// member also has the review scope, so both pattern-tool families leave Python test code out of the review list.
// multi-cwe-v0.25 (experimental, docs/plans/pipeline-v2.md §19) follows: v0.24 whose CWE-89 member filters by
// rule G10 (a Bandit-only unit whose SQL text the system proves holds no data, confirmed by a CodeQL query).
// multi-cwe-v0.26 (experimental, docs/plans/pipeline-v2.md §22) follows: v0.21 whose CWE-78 member is
// command-injection-v0.11 (JavaScript/TypeScript: four project Semgrep rules, sink locator v2, review scope).
// The previous modes follow, newest first: multi-cwe-v0.19 and multi-cwe-v0.20 (2026-11-24 to 2026-11-25,
// the same members without the review scope), multi-cwe-v0.18 (standard, 2026-11-23 to 2026-11-24) and
// multi-cwe-v0.13 (deep review until 2026-11-24), both with command-injection-v0.3, then multi-cwe-v0.12,
// the standard mode until 2026-11-22 (CWE-22 without a reason ledger). multi-cwe-v0.8, the scan without G6,
// follows, then multi-cwe-v0.10, the CWE-1471 pilot (§30), and multi-cwe-v0.11, the measured MCP SSRF
// experiment, not integrated (§31).
// The form's default since 2026-12-15: minimal-v0.3, the configuration without a rule that may remove
// an alert on evidence and with the JavaScript sink reader v2 (CF-10, docs/plans/app-completion-v03.md).
// minimal-v0.2 (the default from 2026-12-02 to 2026-12-15) follows it, kept to reproduce the thesis's
// experiments. The other profiles stay selectable and the form says they have known limitations; no
// profile is claimed to be safe.
export const DEFAULT_PROFILE: FormProfile = "minimal-v0.3";
export const KNOWN_LIMITATIONS_NOTE =
  "Đây không phải chế độ mặc định. Chế độ này có giới hạn đã biết: có những lời gọi mà một quy tắc lọc của nó có thể lọc bỏ nhầm một cảnh báo thật (ví dụ luồng dữ liệu vào lời gọi lồng trong tham số, hoặc tham số stdin/input do mã quyết định). Không chế độ nào được khẳng định là an toàn; cấu hình mặc định không có quy tắc lọc theo bằng chứng.";

// A non-default profile shows KNOWN_LIMITATIONS_NOTE (filter rules with known bypasses), except
// the profiles below, whose limitation is a different one.
export const PROFILE_NOTES: Partial<Record<FormProfile, string>> = {
  "minimal-v0.2":
    "Đây không phải chế độ mặc định. Cấu hình này giữ lại để tái lập thực nghiệm của đề án. Nó không có quy tắc lọc theo bằng chứng, nhưng còn lỗi định vị CF-10 đã biết: lời gọi JavaScript/TypeScript có dấu ngoặc trong chú thích, chuỗi hay biểu thức chính quy của đối số có thể bị bỏ sót, khi đó lượt chạy thành dở và cảnh báo xuống danh sách tham khảo. Bộ đọc cũ còn có thể tách sai lời gọi có chú thích kiểu HTML (<!--) hay template lồng nhau, và khi đó coi nhầm một lệnh là hằng. Cấu hình mặc định (minimal-v0.3) giữ những lời gọi này và để đối số là chưa biết khi không chắc cách đọc.",
};

export const SCAN_PROFILES: Record<
  FormProfile,
  { label: string; description: string }
> = {
  "minimal-v0.3": {
    label:
      "Cấu hình tối giản (mặc định) · CWE-78 + CWE-22 + CWE-89 + CWE-79 + CWE-918 · không quy tắc nào lọc cảnh báo theo bằng chứng; mỗi mục có hồ sơ bằng chứng",
    description:
      "Cấu hình mặc định từ 15/12/2026 (minimal-v0.3). Phát hiện và gộp cảnh báo như các chế độ khác; thành viên CWE-78 Python không có bằng chứng đối số của Semgrep nên quy tắc G8 không lọc được gì, thành viên JavaScript/TypeScript không có quy tắc lọc nào, và chính sách an toàn ở chế độ thận trọng xem xét mọi đề xuất lọc của các quy tắc còn lại và giữ lại những đề xuất chưa đủ bằng chứng. Khác minimal-v0.2 ở một điểm: thành viên CWE-78 JavaScript/TypeScript đọc kết quả bộ định vị lời gọi bằng bộ đọc v2, nên lời gọi có chú thích, chuỗi, biểu thức chính quy hay template chứa dấu ngoặc (ví dụ cp.exec(req.query.cmd /* ) */, done)) vẫn được định vị thay vì làm lượt chạy dở (lỗi CF-10). Kết quả là danh sách rà và danh sách tham chiếu, mỗi mục kèm hồ sơ bằng chứng tám phần. Phát lại trên dữ liệu đã lưu của gate-v2, H7 và H5-JS (15/12/2026): mọi số của bộ đánh giá 0.9.4 giống minimal-v0.2; chỉ 2 trong 65 snapshot H5-JS khác (ở node-wifi, 4 mục tham khảo gộp thành 1 mục rà), không mục nào bị lọc. Đây là mô tả cấu hình, không phải bằng chứng rằng mọi cảnh báo trong danh sách là thật hay rằng danh sách đầy đủ.",
  },
  "minimal-v0.2": {
    label:
      "Cấu hình tối giản v0.2 · bản tái lập thực nghiệm của đề án · như mặc định nhưng dùng bộ đọc lời gọi JavaScript cũ (lỗi CF-10 đã biết)",
    description:
      "Cấu hình mặc định từ 02/12/2026 đến 15/12/2026 (minimal-v0.2), giữ lại để tái lập thực nghiệm của đề án: mọi số liệu của đề án đo trên cấu hình này. Phát hiện và gộp cảnh báo như các chế độ khác, nhưng thành viên CWE-78 Python không có bằng chứng đối số của Semgrep nên quy tắc G8 không lọc được gì, thành viên JavaScript/TypeScript không có quy tắc G4, và chính sách an toàn ở chế độ thận trọng xem xét mọi đề xuất lọc của các quy tắc còn lại và giữ lại những đề xuất chưa đủ bằng chứng. Không mục nào bị lọc theo bằng chứng trên các tập đã đối chiếu (vật mẫu, gate-v2, H7, H5-JS); kết quả là danh sách rà và danh sách tham chiếu, mỗi mục kèm hồ sơ bằng chứng tám phần. Đây là mô tả cấu hình, không phải bằng chứng rằng mọi cảnh báo trong danh sách là thật hay rằng danh sách đầy đủ.",
  },
  "multi-cwe-v0.26": {
    label:
      "Quét thường · CWE-78 + CWE-22 + CWE-89 + CWE-79 + CWE-918 · CWE-78 JS/TS: thêm luật của dự án, thư mục kiểm thử ngoài phạm vi rà; CWE-78 Python: sổ lý do, quy tắc G8, mã kiểm thử ngoài phạm vi rà; CWE-89 Python: CodeQL + Semgrep; CWE-22 có sổ lý do",
    description:
      "Chế độ quét thường, mặc định của biểu mẫu từ 26/11 đến 02/12. Như multi-cwe-v0.21 (bản trước 26/11), với thành viên CWE-78 command-injection-v0.11. Khác bản trước ở nhóm CWE-78 của JavaScript/TypeScript: thêm bốn luật Semgrep của dự án cho lệnh shell ghép từ phần không phải hằng (promisify(exec), shell qua biến tùy chọn, cmd /c, execFile gọi một shell) và bộ định vị lời gọi v2; mục nằm trong thư mục test/, tests/, testing/ ra khỏi danh sách rà (vẫn được lưu, đếm riêng). Phần này thêm mục rà chứ không bớt cảnh báo sai; mục chỉ có cảnh báo của luật dự án xếp bậc P3, hoặc bậc U khi cảnh báo không nằm trong lời gọi nào được định vị. Đo một lần trên tập kiểm mới (26/11, 21 ca, nhãn do trợ lý AI gán): tìm 18 ca so với 13 của bản trước, không mất ca nào, 5 ca chỉ có nhờ luật promisify(exec); danh sách rà dài hơn khoảng 40 % và có nhiều mục sai hơn từng công cụ chạy riêng. Python và các nhóm khác không đổi: Như multi-cwe-v0.19 (bản trước 25/11), cùng mục, cùng cảnh báo, cùng quyết định lọc: nhóm CWE-78 của Python (command-injection-v0.9) đọc Bandit từ báo cáo JSON, ghi mỗi cảnh báo một dòng trong sổ lý do, và quy tắc G8 lọc lời gọi subprocess có danh sách đối số được chứng minh là hằng và được Semgrep xác nhận từng phần tử. Khác ở một điểm: sau thẩm định, mục CWE-78 Python còn ở danh sách rà mà nằm ở mã kiểm thử (tests/, test/, testing/, test_*.py, *_test.py, conftest.py) ra khỏi danh sách rà. Mục đó vẫn được lưu, giữ sổ lý do, có trong SARIF và được đếm riêng là ngoài phạm vi rà, không tính là đã lọc. Mục đã bị lọc theo bằng chứng giữ nguyên. Đây là quyết định về phạm vi, không phải bằng chứng rằng cảnh báo sai. Đo một lần trên tập kiểm thứ ba (7 kho, 1 ca): danh sách rà của nhóm CWE-78 từ 147 còn 66 mục; trong 81 mục ra khỏi danh sách rà, 14 mục có nhãn: 13 sai, 1 chưa xác định, 0 đúng; ca duy nhất không công cụ hay hồ sơ nào tìm được, nên về phát hiện thì chưa đủ dữ liệu. JavaScript/TypeScript và mọi nhóm khác giống hệt multi-cwe-v0.19.",
  },
  "multi-cwe-v0.27": {
    label:
      "Rà sâu · CWE-78 + CWE-22 + CWE-89 + CWE-79 + CWE-918 · CWE-78 JS/TS: thêm luật của dự án, thư mục kiểm thử ngoài phạm vi rà; CWE-78 Python thêm quy tắc G9 (Joern xác nhận), mã kiểm thử ngoài phạm vi rà; CWE-89 Python thêm Bandit và bước gộp",
    description:
      "Chế độ rà sâu từ 26/11. Như multi-cwe-v0.22 (bản trước 26/11), với thành viên CWE-78 command-injection-v0.12 (Python của v0.10, JavaScript/TypeScript của v0.11). Khác bản trước ở nhóm CWE-78 của JavaScript/TypeScript: thêm bốn luật Semgrep của dự án cho lệnh shell ghép từ phần không phải hằng (promisify(exec), shell qua biến tùy chọn, cmd /c, execFile gọi một shell) và bộ định vị lời gọi v2; mục nằm trong thư mục test/, tests/, testing/ ra khỏi danh sách rà (vẫn được lưu, đếm riêng). Phần này thêm mục rà chứ không bớt cảnh báo sai; mục chỉ có cảnh báo của luật dự án xếp bậc P3, hoặc bậc U khi cảnh báo không nằm trong lời gọi nào được định vị. Đo một lần trên tập kiểm mới (26/11, 21 ca, nhãn do trợ lý AI gán): tìm 18 ca so với 13 của bản trước, không mất ca nào, 5 ca chỉ có nhờ luật promisify(exec); danh sách rà dài hơn khoảng 40 % và có nhiều mục sai hơn từng công cụ chạy riêng. Python và các nhóm khác không đổi: Như multi-cwe-v0.20 (bản trước 25/11), cùng mục, cùng cảnh báo, cùng quyết định lọc: Bandit của nhóm CWE-89 Python xuất báo cáo JSON rồi được chuyển sang SARIF, có bước gộp B608; nhóm CWE-78 của Python (command-injection-v0.10) dùng sổ lý do và quy tắc G8 của quét thường, thêm quy tắc G9: lệnh mà hệ thống chứng minh chỉ dựng từ hằng, và Joern xác nhận trên cùng lời gọi, rời danh sách rà. Cần worker dựng kèm Joern (JOERN_IMAGE); worker không có Joern vẫn quét xong, G9 không lọc mục nào và các mục đó ghi “Bước chạy bằng chứng không hoàn tất”. Khác ở một điểm: mục CWE-78 Python còn ở danh sách rà mà nằm ở mã kiểm thử ra khỏi danh sách rà, như chế độ quét thường; mục đó được đếm riêng là ngoài phạm vi rà, không tính là đã lọc, và mục đã bị lọc theo bằng chứng, kể cả bởi G9, giữ nguyên. Đo một lần trên tập kiểm thứ ba (7 kho, 1 ca): danh sách rà của nhóm CWE-78 từ 121 còn 64 mục, chỉ ít hơn chế độ quét thường 2 mục vì 24 trong 26 mục G9 lọc nằm ở mã kiểm thử; về phát hiện thì chưa đủ dữ liệu. Nhóm CWE-22 vẫn là của multi-cwe-v0.13, chưa có sổ lý do.",
  },
  "multi-cwe-v0.9": {
    label:
      "Rà sâu, bản đã đo · CWE-78 + CWE-22 + CWE-89 + CWE-79 + CWE-918 · Bandit tự viết SARIF; lọc CWE-22 JavaScript/TypeScript theo bằng chứng (G6)",
    description:
      "Bản rà sâu đã dùng trong các đợt đo (mục 32 và đợt hai chế độ). Nhóm CWE-89 của Python chạy thêm Bandit (B608, B610, B611), rồi gộp: cảnh báo trong cùng lời gọi SQL thành một mục, và cảnh báo B608 ở câu dựng chuỗi SQL được nối vào mục của lời gọi chạy chuỗi đó. Phần Bandit thêm có thể xem bằng cách so với một lượt quét thường của cùng commit. Như multi-cwe-v0.8, thêm quy tắc lọc G6 cho CWE-22 của JavaScript/TypeScript: một gói truy vấn CodeQL chạy trên cùng database chứng minh toàn bộ đường dẫn chỉ gồm hằng, thư mục do máy chủ chọn và vị trí mà cấu hình multer đã được chứng minh đặt cho tệp tải lên. Chỉ cảnh báo js/path-injection có bằng chứng đúng vị trí, khi mọi cảnh báo trong cùng lời gọi đều được chứng minh, mới rời danh sách rà chính; cảnh báo gốc vẫn được giữ.",
  },
  "multi-cwe-v0.14": {
    label:
      "Rà sâu, thử nghiệm: xếp danh sách rà theo bằng chứng · CWE-78 + CWE-22 + CWE-89 + CWE-79 + CWE-918",
    description:
      "Như bản rà sâu multi-cwe-v0.13, cùng mục, cùng mức ưu tiên, cùng quyết định lọc. Chỉ khác thứ tự mặc định của danh sách: mục có đường dữ liệu do công cụ báo lên trước, rồi mục có cảnh báo nằm trên lời gọi thực thi đã định vị, rồi mục nhiều công cụ cùng báo; cùng mức thì giữ thứ tự hàng đợi. Mỗi mục ghi lý do ưu tiên; có thể chuyển về thứ tự theo mức ưu tiên. Đã đo một lần: với CWE-89 không hơn xếp theo mức nghiêm trọng, và đẩy xuống các ca chỉ Bandit thấy.",
  },
  "multi-cwe-v0.15": {
    label:
      "Quét thường, thử nghiệm: phạm vi tệp CWE-89 khai báo · CWE-78 + CWE-22 + CWE-89 + CWE-79 + CWE-918",
    description:
      "Như bản quét thường multi-cwe-v0.12, cùng mục, cùng cảnh báo. Khác ở phạm vi tệp của nhóm CWE-89 Python: lượt Semgrep của nhóm tự áp đúng phạm vi tệp của lượt quét (cả cây trừ node_modules), nên chạy riêng hay trong hồ sơ ghép đều đọc cùng tệp; mục nằm trong mã kiểm thử (tests/, test_*.py, *_test.py, conftest.py) ra khỏi danh sách rà, vẫn được lưu, truy được về SARIF và liệt kê theo tệp trong báo cáo.",
  },
  "multi-cwe-v0.16": {
    label:
      "Rà sâu, thử nghiệm: phạm vi tệp CWE-89 khai báo · CWE-78 + CWE-22 + CWE-89 + CWE-79 + CWE-918",
    description:
      "Như bản rà sâu multi-cwe-v0.13 (Bandit qua JSON và bước gộp), cùng mục, cùng cảnh báo. Khác ở phạm vi tệp của nhóm CWE-89 Python, như multi-cwe-v0.15: Semgrep của nhóm đọc cùng tệp khi chạy riêng hay trong hồ sơ ghép; mục trong mã kiểm thử ra khỏi danh sách rà, vẫn được lưu và truy được về SARIF. Phần rà sâu thêm được đo trên cùng phạm vi tệp với multi-cwe-v0.15.",
  },
  "multi-cwe-v0.17": {
    label:
      "Rà sâu, thử nghiệm: phạm vi tệp CWE-89 và gộp cùng điểm · CWE-78 + CWE-22 + CWE-89 + CWE-79 + CWE-918",
    description:
      "Như multi-cwe-v0.16 (rà sâu, phạm vi tệp CWE-89 khai báo), thêm một bước gộp cho CWE-89 Python: cảnh báo Bandit B608 nằm ở cùng biểu thức với cảnh báo CodeQL hay Semgrep, hay câu SQL của nó chỉ đi vào đúng lời gọi mà CodeQL hay Semgrep báo, được nối vào mục đó thay vì thành một mục riêng. Không mục nào bị bỏ khỏi danh sách rà; mọi cảnh báo vẫn truy được về SARIF gốc.",
  },
  "multi-cwe-v0.23": {
    label:
      "Quét thường, thử nghiệm: phạm vi rà CWE-78 và CWE-89 · CWE-78 + CWE-22 + CWE-89 + CWE-79 + CWE-918",
    description:
      "Như chế độ quét thường multi-cwe-v0.21, cùng mục, cùng cảnh báo, cùng quyết định lọc. Khác ở nhóm CWE-89 của Python (sql-injection-v0.6): mục nằm ở mã kiểm thử (tests/, test_*.py, *_test.py, conftest.py) ra khỏi danh sách rà, như nhóm CWE-78 đã có; mục đó vẫn được lưu, có trong SARIF, liệt kê theo tệp trong báo cáo và đếm riêng là ngoài phạm vi rà, không tính là đã lọc. Lượt Semgrep của nhóm tự áp phạm vi tệp của lượt quét. Phạm vi rà chỉ áp ở hai nhóm có công cụ bắt mẫu: tính lại trên dữ liệu đã lưu của năm nhóm cho thấy các nhóm chỉ chạy CodeQL (CWE-22, CWE-79, CWE-918) gần như không có mục nào ở mã kiểm thử. Chưa đo trên tập kiểm độc lập.",
  },
  "multi-cwe-v0.24": {
    label:
      "Rà sâu, thử nghiệm: phạm vi rà CWE-78 và CWE-89 · CWE-78 + CWE-22 + CWE-89 + CWE-79 + CWE-918",
    description:
      "Như chế độ rà sâu multi-cwe-v0.22 (quy tắc G9 do Joern xác nhận; Bandit và bước gộp cho CWE-89 Python), cùng mục, cùng cảnh báo, cùng quyết định lọc. Khác ở nhóm CWE-89 của Python (sql-injection-v0.7): mục nằm ở mã kiểm thử ra khỏi danh sách rà, cho cảnh báo của cả CodeQL, Semgrep và Bandit, như multi-cwe-v0.23; mục đó được đếm riêng là ngoài phạm vi rà, không tính là đã lọc. Chưa đo trên tập kiểm độc lập.",
  },
  "multi-cwe-v0.25": {
    label:
      "Rà sâu, thử nghiệm: lọc CWE-89 theo bằng chứng (G10) · CWE-78 + CWE-22 + CWE-89 + CWE-79 + CWE-918",
    description:
      "Như multi-cwe-v0.24 (rà sâu, phạm vi rà ở CWE-78 và CWE-89), cùng mục và cùng cảnh báo. Khác ở nhóm CWE-89 của Python (sql-injection-v0.9): quy tắc G10 lọc một mục chỉ có cảnh báo Bandit B608 khi hệ thống chứng minh mọi giá trị đưa vào văn bản SQL được báo là hằng, số hoặc placeholder và văn bản chỉ đi tới lời gọi, đồng thời truy vấn bằng chứng của CodeQL xác nhận đúng biểu thức đó. Mục có cảnh báo CodeQL hay Semgrep không bao giờ bị G10 lọc; mục bị lọc vẫn được lưu kèm cảnh báo gốc. Đã qua cổng trên dữ liệu phát triển; phần lọc được nhỏ (5,3 % danh sách rà sâu CWE-89 ở khối phát triển, tối đa 2,4 % ở khối 7 kho đã lưu). Chưa đo trên dữ liệu mới.",
  },
  "multi-cwe-v0.21": {
    label:
      "Quét thường, bản trước 26/11: CWE-78 JS/TS chưa có luật của dự án · CWE-78 + CWE-22 + CWE-89 + CWE-79 + CWE-918 · CWE-78 Python: sổ lý do, quy tắc G8, mã kiểm thử ngoài phạm vi rà; CWE-89 Python: CodeQL + Semgrep; CWE-22 có sổ lý do",
    description:
      "Chế độ quét thường từ 25/11 tới 26/11; từ 26/11 là multi-cwe-v0.26, thêm luật của dự án và phạm vi rà cho CWE-78 JavaScript/TypeScript. Như multi-cwe-v0.19 (bản trước 25/11), cùng mục, cùng cảnh báo, cùng quyết định lọc: nhóm CWE-78 của Python (command-injection-v0.9) đọc Bandit từ báo cáo JSON, ghi mỗi cảnh báo một dòng trong sổ lý do, và quy tắc G8 lọc lời gọi subprocess có danh sách đối số được chứng minh là hằng và được Semgrep xác nhận từng phần tử. Khác ở một điểm: sau thẩm định, mục CWE-78 Python còn ở danh sách rà mà nằm ở mã kiểm thử (tests/, test/, testing/, test_*.py, *_test.py, conftest.py) ra khỏi danh sách rà. Mục đó vẫn được lưu, giữ sổ lý do, có trong SARIF và được đếm riêng là ngoài phạm vi rà, không tính là đã lọc. Mục đã bị lọc theo bằng chứng giữ nguyên. Đây là quyết định về phạm vi, không phải bằng chứng rằng cảnh báo sai. Đo một lần trên tập kiểm thứ ba (7 kho, 1 ca): danh sách rà của nhóm CWE-78 từ 147 còn 66 mục; trong 81 mục ra khỏi danh sách rà, 14 mục có nhãn: 13 sai, 1 chưa xác định, 0 đúng; ca duy nhất không công cụ hay hồ sơ nào tìm được, nên về phát hiện thì chưa đủ dữ liệu. JavaScript/TypeScript và mọi nhóm khác giống hệt multi-cwe-v0.19.",
  },
  "multi-cwe-v0.22": {
    label:
      "Rà sâu, bản trước 26/11: CWE-78 JS/TS chưa có luật của dự án · CWE-78 + CWE-22 + CWE-89 + CWE-79 + CWE-918 · CWE-78 Python thêm quy tắc G9 (Joern xác nhận), mã kiểm thử ngoài phạm vi rà; CWE-89 Python thêm Bandit và bước gộp",
    description:
      "Chế độ rà sâu từ 25/11 tới 26/11; từ 26/11 là multi-cwe-v0.27, thêm luật của dự án và phạm vi rà cho CWE-78 JavaScript/TypeScript. Như multi-cwe-v0.20 (bản trước 25/11), cùng mục, cùng cảnh báo, cùng quyết định lọc: Bandit của nhóm CWE-89 Python xuất báo cáo JSON rồi được chuyển sang SARIF, có bước gộp B608; nhóm CWE-78 của Python (command-injection-v0.10) dùng sổ lý do và quy tắc G8 của quét thường, thêm quy tắc G9: lệnh mà hệ thống chứng minh chỉ dựng từ hằng, và Joern xác nhận trên cùng lời gọi, rời danh sách rà. Cần worker dựng kèm Joern (JOERN_IMAGE); worker không có Joern vẫn quét xong, G9 không lọc mục nào và các mục đó ghi “Bước chạy bằng chứng không hoàn tất”. Khác ở một điểm: mục CWE-78 Python còn ở danh sách rà mà nằm ở mã kiểm thử ra khỏi danh sách rà, như chế độ quét thường; mục đó được đếm riêng là ngoài phạm vi rà, không tính là đã lọc, và mục đã bị lọc theo bằng chứng, kể cả bởi G9, giữ nguyên. Đo một lần trên tập kiểm thứ ba (7 kho, 1 ca): danh sách rà của nhóm CWE-78 từ 121 còn 64 mục, chỉ ít hơn chế độ quét thường 2 mục vì 24 trong 26 mục G9 lọc nằm ở mã kiểm thử; về phát hiện thì chưa đủ dữ liệu. Nhóm CWE-22 vẫn là của multi-cwe-v0.13, chưa có sổ lý do.",
  },
  "multi-cwe-v0.19": {
    label:
      "Quét thường, bản trước 25/11: CWE-78 chưa có phạm vi rà · CWE-78 + CWE-22 + CWE-89 + CWE-79 + CWE-918 · CWE-78 Python: sổ lý do và quy tắc G8; CWE-89 Python: CodeQL + Semgrep; CWE-22 có sổ lý do",
    description:
      "Chế độ quét thường từ 24/11 tới 25/11; từ 25/11 là multi-cwe-v0.21, thêm phạm vi rà cho mã kiểm thử của CWE-78 Python. Như multi-cwe-v0.18, khác ở nhóm CWE-78 của Python: dùng command-injection-v0.7. Bandit được đọc từ báo cáo JSON; lượt chạy dở được xét theo từng mục; mỗi cảnh báo có một dòng trong sổ lý do; quy tắc G8 lọc lời gọi subprocess có danh sách đối số được chứng minh là hằng và được Semgrep xác nhận từng phần tử. Thành viên này đã được đo một lần trên 11 ca độc lập: lọc 33 trong 235 mục, không mục nào bị lọc là lỗi đã biết, không ca nào mất. JavaScript/TypeScript và mọi nhóm khác giống hệt multi-cwe-v0.18.",
  },
  "multi-cwe-v0.20": {
    label:
      "Rà sâu, bản trước 25/11: CWE-78 chưa có phạm vi rà · CWE-78 + CWE-22 + CWE-89 + CWE-79 + CWE-918 · CWE-78 Python thêm quy tắc G9 (Joern xác nhận); CWE-89 Python thêm Bandit và bước gộp",
    description:
      "Chế độ rà sâu từ 24/11 tới 25/11; từ 25/11 là multi-cwe-v0.22, thêm phạm vi rà cho mã kiểm thử của CWE-78 Python. Như multi-cwe-v0.13 (Bandit của nhóm CWE-89 Python xuất báo cáo JSON rồi được chuyển sang SARIF, có bước gộp B608), khác ở nhóm CWE-78 của Python: dùng command-injection-v0.8, tức sổ lý do và quy tắc G8 của quét thường, thêm quy tắc G9: lệnh mà hệ thống chứng minh chỉ dựng từ hằng, và Joern xác nhận trên cùng lời gọi, rời danh sách rà. Cần worker dựng kèm Joern (JOERN_IMAGE); worker không có Joern vẫn quét xong, G9 không lọc mục nào và các mục đó ghi “Bước chạy bằng chứng không hoàn tất”. Đo một lần trên 11 ca độc lập: G9 lọc thêm 5 mục ngoài 33 mục của quét thường, không mục nào là lỗi đã biết. Nhóm CWE-22 vẫn là của multi-cwe-v0.13, chưa có sổ lý do.",
  },
  "multi-cwe-v0.18": {
    label:
      "Quét thường, bản trước 24/11: CWE-78 chưa có sổ lý do · CWE-78 + CWE-22 + CWE-89 + CWE-79 + CWE-918 · CWE-89 Python: CodeQL + Semgrep; CWE-22 có sổ lý do; lọc CWE-22 JavaScript/TypeScript theo bằng chứng (G6)",
    description:
      "Chế độ quét thường từ 23/11 tới 24/11, nhóm CWE-78 dùng command-injection-v0.3. Như multi-cwe-v0.12, khác ở nhóm CWE-22: Python dùng path-traversal-v0.5 (sổ lý do theo luồng, giữ vị trí có luồng không gọi tên được), JavaScript/TypeScript dùng path-traversal-js-v0.4 (quy tắc G6 có sổ lý do cho từng cảnh báo, giữ lời gọi còn cảnh báo chưa bị bác bỏ).",
  },
  "multi-cwe-v0.13": {
    label:
      "Rà sâu, bản trước 24/11: CWE-78 chưa có G8 và G9 · CWE-78 + CWE-22 + CWE-89 + CWE-79 + CWE-918 · CWE-89 Python thêm Bandit và bước gộp; lọc CWE-22 JavaScript/TypeScript theo bằng chứng (G6)",
    description:
      "Chế độ rà sâu tới 24/11, nhóm CWE-78 dùng command-injection-v0.3. Như multi-cwe-v0.9 (bản rà sâu đã đo), nhưng Bandit của nhóm CWE-89 Python xuất báo cáo JSON rồi được chuyển sang SARIF, vì bộ định dạng SARIF của Bandit 1.9.4 có thể lỗi trên chuỗi SQL nhiều dòng và làm mất mọi cảnh báo của lượt. Báo cáo JSON gốc được lưu cùng lượt quét. Với cùng commit mà Bandit viết được SARIF, mọi mục giống hệt multi-cwe-v0.9. Tệp Bandit không đọc được làm lượt Bandit hiện là chạy dở, kèm tên tệp.",
  },
  "multi-cwe-v0.12": {
    label:
      "Quét thường, bản trước 23/11: CWE-22 không có sổ lý do · CWE-78 + CWE-22 + CWE-89 + CWE-79 + CWE-918 · CWE-89 Python: CodeQL + Semgrep",
    description:
      "Chế độ quét thường tới 22/11. Như multi-cwe-v0.9, nhưng nhóm SQL injection (CWE-89) của Python chỉ chạy CodeQL và Semgrep trên cùng một phạm vi tệp, gộp các cảnh báo nằm trong cùng một lời gọi thực thi SQL; không chạy Bandit. Ít mục phải rà hơn; dùng chế độ rà sâu khi cần tìm cả câu SQL đi qua hàm bọc hay lời gọi thư viện khác tên execute. Mọi nhóm khác giống hệt multi-cwe-v0.9.",
  },
  "multi-cwe-v0.8": {
    label:
      "CWE-78 + CWE-22 + CWE-89 + CWE-79 + CWE-918 · Thử nghiệm: CWE-22 một nhóm cho Python và JavaScript/TypeScript",
    description:
      "Năm nhóm của multi-cwe-v0.6, với CWE-22 là một nhóm có một thành viên cho mỗi ngôn ngữ: Python dùng bằng chứng an toàn của path-traversal-v0.2 như trước; JavaScript/TypeScript dùng hai truy vấn chuẩn của CodeQL (js/path-injection, js/zipslip) như multi-cwe-v0.7, mọi cảnh báo ở danh sách rà chính. Kết quả CWE-22 hiện theo từng ngôn ngữ.",
  },
  "multi-cwe-v0.10": {
    label:
      "CWE-78 + CWE-22 + CWE-89 + CWE-79 + CWE-918 + CWE-1471 · Thí điểm: đối chiếu hai bước đọc cùng Content-Type (G7)",
    description:
      "Như multi-cwe-v0.9, thêm nhóm CWE-1471 cho JavaScript/TypeScript: một truy vấn CodeQL của dự án tìm bước kiểm tra quyết định trên giá trị Content-Type của request cùng các bộ đọc body của cùng gói; quy tắc G7 đánh giá hai bước trên các giá trị thử theo ngữ pháp media-type. Bước nào bỏ qua kiểm tra một giá trị mà bộ đọc vẫn nhận được giữ để rà, kèm giá trị đó; cặp nhất quán trên mọi giá trị thử rời danh sách rà chính, cảnh báo gốc vẫn được giữ.",
  },
  "multi-cwe-v0.11": {
    label:
      "CWE-78 + CWE-22 + CWE-89 + CWE-79 + CWE-918 · Thử nghiệm đã đo: SSRF từ đầu vào công cụ MCP (không tích hợp)",
    description:
      "Như multi-cwe-v0.9, nhưng nhóm CWE-918 chạy thêm một truy vấn CodeQL của dự án lấy đầu vào lời gọi công cụ MCP (FastMCP, Server.call_tool, setRequestHandler(CallToolRequestSchema), McpServer.tool/registerTool) làm nguồn, cạnh các truy vấn SSRF chuẩn. Mọi cảnh báo được giữ để rà. Trên 8 kho MCP giữ lại: phát hiện 2/8, cả hai Semgrep chạy riêng cũng thấy; không tích hợp vào hồ sơ chính.",
  },
  "command-injection-v0.1": {
    label: "CWE-78 · Command injection",
    description:
      "Semgrep và CodeQL cho JavaScript và Python; xếp hàng đợi theo chính sách ưu tiên v0.1.",
  },
  "command-injection-v0.2": {
    label: "CWE-78 · Command injection (thêm Bandit, ESLint)",
    description:
      "Sàng lọc bằng Semgrep cùng Bandit (Python) hoặc eslint-plugin-security (JavaScript/TypeScript), thẩm định bằng CodeQL; xếp hàng đợi theo chính sách ưu tiên v0.2.",
  },
  "command-injection-v0.3": {
    label: "CWE-78 · Command injection (v0.3: đối sánh JavaScript tốt hơn)",
    description:
      "Như v0.2, thêm bộ định vị lời gọi JavaScript v1, phạm vi tệp của Semgrep do worker quyết định, và quy tắc lọc lệnh hằng cho JavaScript/TypeScript.",
  },
  "command-injection-v0.4": {
    label:
      "CWE-78 · Command injection (v0.4, thử nghiệm: bằng chứng CodeQL cho JavaScript)",
    description:
      "Như v0.3, thêm gói bằng chứng CodeQL cho JavaScript/TypeScript: lời gọi exec hoặc execSync có chuỗi lệnh được chứng minh chỉ gồm hằng và giá trị số được lọc (quy tắc G5), nếu không công cụ nào khẳng định luồng dữ liệu tới đó.",
  },
  "command-injection-v0.5": {
    label:
      "CWE-78 · Command injection (v0.5: như v0.3, Bandit đọc từ báo cáo JSON)",
    description:
      "Như v0.3: cùng luật Semgrep, truy vấn CodeQL, luật Bandit, bộ định vị và quy tắc lọc. Bandit xuất báo cáo JSON (lưu cùng lượt quét) rồi được chuyển sang SARIF, vì bộ định dạng SARIF của Bandit 1.9.4 có thể lỗi và làm mất mọi cảnh báo của lượt. Tệp Bandit không đọc được làm lượt Bandit hiện là chạy dở, kèm tên tệp.",
  },
  "command-injection-v0.6": {
    label:
      "CWE-78 · Command injection (v0.6, thử nghiệm: lọc theo từng mục khi lượt Python chạy dở)",
    description:
      "Như v0.5. Khi lượt Python chạy dở vì công cụ bỏ qua một số tệp, quy tắc G2 (toàn bộ lệnh là chuỗi hằng) vẫn được xét cho mục nằm ở tệp mà mọi công cụ đã phân tích, nếu mỗi bước chạy dở ghi rõ tệp nó bỏ qua. Mục ở tệp bị bỏ qua, hoặc khi không biết tệp nào bị bỏ qua, được giữ như v0.5.",
  },
  "command-injection-v0.7": {
    label:
      "CWE-78 · Command injection (v0.7, thử nghiệm: thẩm định theo từng lý do báo)",
    description:
      "Như v0.6. Với Python, mỗi cảnh báo của một mục là một lý do báo và có trạng thái riêng; mục chỉ rời danh sách rà khi mọi lý do đã bị bác bỏ bằng bằng chứng. Quy tắc G8 bác bỏ lý do bắt mẫu ở lời gọi subprocess có danh sách đối số toàn hằng, theo bộ phân tích của hệ thống và luật bằng chứng của Semgrep.",
  },
  "command-injection-v0.8": {
    label:
      "CWE-78 · Command injection (v0.8, thử nghiệm: chứng minh lệnh hằng, Joern kiểm lại)",
    description:
      "Như v0.7. Với Python, quy tắc G9 bác bỏ lý do bắt mẫu khi hệ thống chứng minh lệnh chỉ gồm hằng (chuỗi viết sẵn, phép định dạng trên hằng, tên gán đúng một lần cho hằng) và Joern, trên đồ thị mã của riêng nó, xác nhận cùng lời gọi. Thiếu một trong hai nguồn thì mục được giữ. Worker phải được dựng kèm Joern; nếu không, bước Joern lỗi và G9 không lọc gì.",
  },
  "command-injection-v0.9": {
    label:
      "CWE-78 · Command injection (v0.9, thử nghiệm: v0.7 thêm phạm vi rà cho mã kiểm thử)",
    description:
      "Như v0.7 (sổ lý do, quy tắc G8). Với Python, sau thẩm định, mục còn ở danh sách rà mà nằm ở mã kiểm thử (tests/, test_*.py, *_test.py, conftest.py) ra khỏi danh sách rà: vẫn được lưu, giữ sổ lý do, có trong SARIF, đếm riêng là ngoài phạm vi rà. Mục đã bị lọc theo bằng chứng giữ nguyên. Đo một lần trên tập kiểm thứ ba, trong hồ sơ ghép multi-cwe-v0.21.",
  },
  "command-injection-v0.10": {
    label:
      "CWE-78 · Command injection (v0.10, thử nghiệm: v0.8 thêm phạm vi rà cho mã kiểm thử)",
    description:
      "Như v0.8 (sổ lý do, G8, G9 do Joern xác nhận). Với Python, mục còn ở danh sách rà mà nằm ở mã kiểm thử ra khỏi danh sách rà, như v0.9; mục đã bị lọc theo bằng chứng giữ nguyên. Đo một lần trên tập kiểm thứ ba, trong hồ sơ ghép multi-cwe-v0.22.",
  },
  "command-injection-v0.11": {
    label:
      "CWE-78 · Command injection (v0.11, thử nghiệm: JS/TS thêm bốn luật, bộ định vị v2 và phạm vi rà)",
    description:
      "Python như v0.9. Với JavaScript/TypeScript: cấu hình của v0.3 thêm bốn luật Semgrep của dự án cho lệnh shell ghép từ phần không phải hằng, bộ định vị lời gọi v2 (nhận promisify của exec lấy bằng destructuring hay import) và phạm vi rà cho thư mục kiểm thử. Không thêm quy tắc lọc nào. Đã đo một lần trên tập kiểm mới (26/11, 21 ca, nhãn do trợ lý AI gán): tìm 18 ca so với 13 của v0.9, không mất ca nào; danh sách rà dài hơn và có nhiều mục sai hơn từng công cụ chạy riêng.",
  },
  "command-injection-v0.12": {
    label:
      "CWE-78 · Command injection (v0.12: Python của v0.10, JS/TS của v0.11; thành viên của chế độ rà sâu)",
    description:
      "Python như v0.10 (sổ lý do, G8, G9 do Joern xác nhận, phạm vi rà cho mã kiểm thử). JavaScript/TypeScript như v0.11 (bốn luật Semgrep của dự án, bộ định vị lời gọi v2, phạm vi rà cho thư mục kiểm thử). Chỉ ghép hai cấu hình đã có; thành viên CWE-78 của chế độ rà sâu multi-cwe-v0.27.",
  },
  "path-traversal-v0.2": {
    label: "CWE-22 · Path traversal (bằng chứng an toàn)",
    description:
      "CodeQL cho Python. Cảnh báo có bằng chứng an toàn được xếp cuối hàng đợi, không bị xóa.",
  },
  "path-traversal-v0.4": {
    label: "CWE-22 · Path traversal (v0.4, thử nghiệm: sổ lý do báo)",
    description:
      "Như v0.2, cùng truy vấn và cùng quyết định. Thêm sổ lý do: mỗi cảnh báo gốc và mỗi luồng (nguồn) tới vị trí ghi rõ truy vấn có bằng chứng còn báo hay đã bác bỏ. Lượt chạy dở hoặc vị trí không đối chiếu được thì giữ, kèm lý do.",
  },
  "path-traversal-v0.5": {
    label:
      "CWE-22 · Path traversal (v0.5, thử nghiệm: sổ lý do, giữ luồng không gọi tên được)",
    description:
      "Như v0.4. Một vị trí có cảnh báo hoặc kết quả bằng chứng không nêu nguồn thì được giữ, kể cả khi truy vấn bằng chứng không báo gì ở đó; sổ lý do ghi bên nào thiếu nguồn.",
  },
  "multi-cwe-v0.1": {
    label: "CWE-78 + CWE-22 · Đa CWE trong một lượt quét",
    description:
      "Quét command-injection-v0.3 và path-traversal-v0.2 trong cùng một lượt, dùng chung một database CodeQL. Mỗi cảnh báo thuộc đúng một nhóm CWE và được thẩm định bằng profile của nhóm đó; CWE-22 chỉ có trên Python.",
  },
  "multi-cwe-v0.2": {
    label:
      "CWE-78 + CWE-22 + CWE-89 · Đa CWE, SQL injection chỉ phát hiện và giữ",
    description:
      "Như multi-cwe-v0.1, thêm nhóm SQL injection (CWE-89) cho Python và JavaScript/TypeScript bằng CodeQL trên cùng database. Cảnh báo CWE-89 chưa được xếp hạng hay lọc: tất cả ở danh sách rà chính.",
  },
  "multi-cwe-v0.3": {
    label:
      "CWE-78 + CWE-22 + CWE-89 · SQL injection bằng Semgrep, Bandit và CodeQL",
    description:
      "Như multi-cwe-v0.2, nhóm SQL injection (CWE-89) chạy thêm Semgrep (luật thượng nguồn nguyên văn) và Bandit (Python). Cảnh báo của các công cụ chỉ được gộp khi cùng nằm trong một lời gọi thực thi truy vấn; mọi mục vẫn ở danh sách rà chính, không bị lọc.",
  },
  "multi-cwe-v0.4": {
    label:
      "CWE-78 + CWE-22 + CWE-89 · Thử nghiệm: nối cảnh báo Bandit với lời gọi SQL",
    description:
      "Như multi-cwe-v0.3, thêm một bước gộp cho Python: cảnh báo Bandit ở câu gán dựng chuỗi SQL được nối với cảnh báo CodeQL hoặc Semgrep tại lời gọi thực thi chuỗi đó, khi biến chỉ được gán một lần và chỉ được dùng ở đúng lời gọi ấy. Các trường hợp khác giữ mục riêng; mọi mục vẫn ở danh sách rà chính.",
  },
  "multi-cwe-v0.5": {
    label:
      "CWE-78 + CWE-22 + CWE-89 + CWE-79 · Thử nghiệm: thêm XSS cho JavaScript/TypeScript",
    description:
      "Như multi-cwe-v0.4, thêm nhóm cross-site scripting (CWE-79) cho JavaScript/TypeScript: bảy truy vấn XSS chuẩn của CodeQL chạy trên cùng database. Cảnh báo CWE-79 chưa được xếp hạng hay lọc: tất cả ở danh sách rà chính.",
  },
  "multi-cwe-v0.6": {
    label:
      "CWE-78 + CWE-22 + CWE-89 + CWE-79 + CWE-918 · Thử nghiệm: thêm SSRF cho Python và JavaScript/TypeScript",
    description:
      "Như multi-cwe-v0.5, thêm nhóm server-side request forgery (CWE-918) cho Python và JavaScript/TypeScript: ba truy vấn SSRF phía máy chủ của CodeQL (py/full-ssrf, py/partial-ssrf, js/request-forgery) chạy trên cùng database. Cảnh báo CWE-918 chưa được xếp hạng hay lọc: tất cả ở danh sách rà chính.",
  },
  "multi-cwe-v0.7": {
    label:
      "CWE-78 + CWE-22 + CWE-89 + CWE-79 + CWE-918 · Thực nghiệm đã khóa: CWE-22 của JavaScript/TypeScript là nhóm riêng",
    description:
      "Phiên bản đã đo trên tập giữ lại, giữ để tra cứu và tái lập phép đo. Như multi-cwe-v0.6, thêm nhóm path traversal (CWE-22) riêng cho JavaScript/TypeScript: hai truy vấn chuẩn của CodeQL (js/path-injection, js/zipslip) chạy trên cùng database. Cảnh báo CWE-22 của JavaScript/TypeScript chưa được xếp hạng hay lọc: tất cả ở danh sách rà chính. Vì vậy CWE-22 hiện thành hai nhóm; multi-cwe-v0.8 gộp lại thành một.",
  },
};

export function createScan({
  projectId,
  data,
}: {
  projectId: string;
  data: ScanCreate;
}): Promise<ScanAccepted> {
  return api.post<ScanAccepted>(
    `/projects/${encodeURIComponent(projectId)}/scans`,
    data,
  );
}

export function useCreateScan({
  mutationConfig,
}: { mutationConfig?: MutationConfig<typeof createScan> } = {}) {
  const queryClient = useQueryClient();
  const { onSuccess, ...restConfig } = mutationConfig ?? {};
  return useMutation({
    ...restConfig,
    mutationFn: createScan,
    onSuccess: async (scan, ...args) => {
      // A new scan changes the lists, the totals and (for a new source) the snapshots and modes.
      await Promise.all(
        [
          ["scans", "list"],
          ["overview"],
          ["snapshots", "list"],
          ["scans", "profiles"],
          ["units", "list"],
        ].map((queryKey) => queryClient.invalidateQueries({ queryKey })),
      );
      await onSuccess?.(scan, ...args);
    },
  });
}

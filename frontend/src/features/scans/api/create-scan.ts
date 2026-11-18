import { useMutation, useQueryClient } from "@tanstack/react-query";
import { z } from "zod";
import type { ScanAccepted, ScanCreate } from "@/features/scans/types";
import { api } from "@/lib/api-client";
import type { MutationConfig } from "@/lib/react-query";

// Keep these expressions aligned with app/scanners/sources.py (full matches).
const npmName = /^(?:@[a-z0-9~-][a-z0-9._~-]*\/)?[a-z0-9~-][a-z0-9._~-]*$/;
const semver =
  /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*)?(?:\+[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*)?$/;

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
  ]),
  profile: z.enum([
    "command-injection-v0.1",
    "command-injection-v0.2",
    "command-injection-v0.3",
    "command-injection-v0.4",
    "path-traversal-v0.2",
    "multi-cwe-v0.1",
    "multi-cwe-v0.2",
    "multi-cwe-v0.3",
    "multi-cwe-v0.4",
    "multi-cwe-v0.5",
    "multi-cwe-v0.6",
    "multi-cwe-v0.7",
    "multi-cwe-v0.8",
    "multi-cwe-v0.9",
  ]),
}) satisfies z.ZodType<ScanCreate>;

// The form lists profiles in this order; multi-cwe-v0.9 comes first and is its default (its filter rule
// G6 passed the locked measurement, docs/plans/multi-cwe.md §29). multi-cwe-v0.8, the same scan without
// G6, follows it.
export const SCAN_PROFILES: Record<
  ScanCreate["profile"],
  { label: string; description: string }
> = {
  "multi-cwe-v0.9": {
    label:
      "CWE-78 + CWE-22 + CWE-89 + CWE-79 + CWE-918 · Thử nghiệm: gạn CWE-22 JavaScript/TypeScript theo bằng chứng (G6)",
    description:
      "Như multi-cwe-v0.8, thêm quy tắc gạn G6 cho CWE-22 của JavaScript/TypeScript: một gói truy vấn CodeQL chạy trên cùng database chứng minh toàn bộ đường dẫn chỉ gồm hằng, thư mục do máy chủ chọn và vị trí mà cấu hình multer đã được chứng minh đặt cho tệp tải lên. Chỉ cảnh báo js/path-injection có bằng chứng đúng vị trí, khi mọi cảnh báo trong cùng lời gọi đều được chứng minh, mới rời danh sách rà chính; cảnh báo gốc vẫn được giữ.",
  },
  "multi-cwe-v0.8": {
    label:
      "CWE-78 + CWE-22 + CWE-89 + CWE-79 + CWE-918 · Thử nghiệm: CWE-22 một nhóm cho Python và JavaScript/TypeScript",
    description:
      "Năm nhóm của multi-cwe-v0.6, với CWE-22 là một nhóm có một thành viên cho mỗi ngôn ngữ: Python dùng bằng chứng an toàn của path-traversal-v0.2 như trước; JavaScript/TypeScript dùng hai truy vấn chuẩn của CodeQL (js/path-injection, js/zipslip) như multi-cwe-v0.7, mọi cảnh báo ở danh sách rà chính. Kết quả CWE-22 hiện theo từng ngôn ngữ.",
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
      "Như v0.2, thêm bộ định vị lời gọi JavaScript v1, phạm vi tệp của Semgrep do worker quyết định, và quy tắc gạn lệnh hằng cho JavaScript/TypeScript.",
  },
  "command-injection-v0.4": {
    label:
      "CWE-78 · Command injection (v0.4, thử nghiệm: bằng chứng CodeQL cho JavaScript)",
    description:
      "Như v0.3, thêm gói bằng chứng CodeQL cho JavaScript/TypeScript: lời gọi exec hoặc execSync có chuỗi lệnh được chứng minh chỉ gồm hằng và giá trị số được gạn (quy tắc G5), nếu không công cụ nào khẳng định luồng dữ liệu tới đó.",
  },
  "path-traversal-v0.2": {
    label: "CWE-22 · Path traversal (bằng chứng an toàn)",
    description:
      "CodeQL cho Python. Cảnh báo có bằng chứng an toàn được xếp cuối hàng đợi, không bị xóa.",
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
      "Như multi-cwe-v0.1, thêm nhóm SQL injection (CWE-89) cho Python và JavaScript/TypeScript bằng CodeQL trên cùng database. Cảnh báo CWE-89 chưa được xếp hạng hay gạn: tất cả ở danh sách rà chính.",
  },
  "multi-cwe-v0.3": {
    label:
      "CWE-78 + CWE-22 + CWE-89 · SQL injection bằng Semgrep, Bandit và CodeQL",
    description:
      "Như multi-cwe-v0.2, nhóm SQL injection (CWE-89) chạy thêm Semgrep (luật thượng nguồn nguyên văn) và Bandit (Python). Cảnh báo của các công cụ chỉ được gộp khi cùng nằm trong một lời gọi thực thi truy vấn; mọi mục vẫn ở danh sách rà chính, không bị gạn.",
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
      "Như multi-cwe-v0.4, thêm nhóm cross-site scripting (CWE-79) cho JavaScript/TypeScript: bảy truy vấn XSS chuẩn của CodeQL chạy trên cùng database. Cảnh báo CWE-79 chưa được xếp hạng hay gạn: tất cả ở danh sách rà chính.",
  },
  "multi-cwe-v0.6": {
    label:
      "CWE-78 + CWE-22 + CWE-89 + CWE-79 + CWE-918 · Thử nghiệm: thêm SSRF cho Python và JavaScript/TypeScript",
    description:
      "Như multi-cwe-v0.5, thêm nhóm server-side request forgery (CWE-918) cho Python và JavaScript/TypeScript: ba truy vấn SSRF phía máy chủ của CodeQL (py/full-ssrf, py/partial-ssrf, js/request-forgery) chạy trên cùng database. Cảnh báo CWE-918 chưa được xếp hạng hay gạn: tất cả ở danh sách rà chính.",
  },
  "multi-cwe-v0.7": {
    label:
      "CWE-78 + CWE-22 + CWE-89 + CWE-79 + CWE-918 · Thực nghiệm đã khóa: CWE-22 của JavaScript/TypeScript là nhóm riêng",
    description:
      "Phiên bản đã đo trên tập giữ lại, giữ để tra cứu và tái lập phép đo. Như multi-cwe-v0.6, thêm nhóm path traversal (CWE-22) riêng cho JavaScript/TypeScript: hai truy vấn chuẩn của CodeQL (js/path-injection, js/zipslip) chạy trên cùng database. Cảnh báo CWE-22 của JavaScript/TypeScript chưa được xếp hạng hay gạn: tất cả ở danh sách rà chính. Vì vậy CWE-22 hiện thành hai nhóm; multi-cwe-v0.8 gộp lại thành một.",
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
      await queryClient.invalidateQueries({ queryKey: ["scans", "list"] });
      await onSuccess?.(scan, ...args);
    },
  });
}

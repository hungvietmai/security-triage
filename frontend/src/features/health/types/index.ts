import type { Schemas } from "@/types/api";

export type Readiness = Schemas["Readiness"];
export type Liveness = Schemas["Liveness"];
export type WorkerStatus = Schemas["WorkerRead"];
export type ServiceKey = keyof Readiness["checks"];
export type ServiceState = Readiness["checks"][ServiceKey];

/** What the UI shows: the API's answer, or why there is none yet. */
export type DisplayState = ServiceState | "checking" | "unknown";

export const SERVICES: { key: ServiceKey; label: string; role: string }[] = [
  {
    key: "postgres",
    label: "PostgreSQL",
    role: "Metadata, cảnh báo, trạng thái",
  },
  { key: "redis", label: "Redis", role: "Hàng đợi tác vụ Celery" },
  { key: "storage", label: "SeaweedFS S3", role: "Mã nguồn, SARIF, log" },
  {
    key: "worker",
    label: "Worker quét",
    role: "Chạy công cụ phân tích; báo sống mỗi 10 giây",
  },
];

// Analysis tools a worker reports, and what each one means for the scan modes. A tool the worker
// reports as missing is shown as missing; Joern is optional (deep mode, rule G9 only).
export const ANALYSIS_TOOLS: {
  key: string;
  label: string;
  neededBy: string;
}[] = [
  { key: "semgrep", label: "Semgrep", neededBy: "mọi chế độ quét" },
  { key: "codeql", label: "CodeQL", neededBy: "mọi chế độ quét" },
  { key: "bandit", label: "Bandit", neededBy: "mọi chế độ quét (Python)" },
  {
    key: "eslint",
    label: "ESLint",
    neededBy: "mọi chế độ quét (JavaScript/TypeScript)",
  },
  {
    key: "pyright",
    label: "Pyright",
    neededBy: "hồ sơ thử nghiệm multi-cwe-v0.31 (chỉ qua API)",
  },
  {
    key: "joern",
    label: "Joern",
    neededBy:
      "chế độ Rà sâu, bước joern-confirm (quy tắc G9); không có Joern thì bước này thất bại và G9 không lọc gì",
  },
];

export const HEALTH_REFRESH_MS = 15_000;

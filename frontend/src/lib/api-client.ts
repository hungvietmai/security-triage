import { env } from "@/config/env";
import type { Schemas } from "@/types/api";

const TIMEOUT_MS = 15_000;

/** Error raised for any failed API call; `status` is 0 when the request never reached the API. */
export class ApiError extends Error {
  readonly status: number;
  readonly validationIssues: Partial<Schemas["ValidationError"]>[];

  constructor(
    message: string,
    status: number,
    validationIssues: Partial<Schemas["ValidationError"]>[] = [],
  ) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.validationIssues = validationIssues;
  }
}

export function isApiError(error: unknown, status?: number): error is ApiError {
  return (
    error instanceof ApiError &&
    (status === undefined || error.status === status)
  );
}

type ValidationIssue = Partial<Schemas["ValidationError"]>;

/** Turn a FastAPI error body ({detail: string | ValidationIssue[]}) into a readable message. */
async function responseError(response: Response): Promise<ApiError> {
  const fallback =
    response.status >= 500
      ? `Máy chủ lỗi (${response.status}). Kiểm tra API và các dịch vụ phụ thuộc.`
      : `Yêu cầu thất bại (${response.status}).`;
  try {
    const { detail } = (await response.json()) as {
      detail?: string | ValidationIssue[];
    };
    if (typeof detail === "string")
      return new ApiError(detail, response.status);
    if (Array.isArray(detail) && detail.length) {
      const message = detail
        .map(({ loc, msg }) => {
          const field = loc?.filter((part) => part !== "body").join(".");
          return field ? `${field}: ${msg ?? ""}` : (msg ?? "");
        })
        .join("; ");
      return new ApiError(message, response.status, detail);
    }
  } catch {
    // Non-JSON body, e.g. an Nginx 502 page.
  }
  return new ApiError(fallback, response.status);
}

// A list is sent as the parameter repeated (`profile=a&profile=b`), as FastAPI reads list queries.
type QueryParams = Record<
  string,
  string | number | boolean | readonly string[] | undefined
>;

export interface RequestOptions extends Omit<RequestInit, "body"> {
  params?: QueryParams;
  json?: unknown;
  /** Status codes whose JSON body is returned instead of raising, e.g. 503 from readiness. */
  acceptStatus?: number[];
  /** How long to wait for the answer; 15 s unless a call needs longer (data management). */
  timeoutMs?: number;
}

function buildUrl(path: string, params?: QueryParams): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params ?? {})) {
    if (Array.isArray(value))
      for (const item of value) search.append(key, item);
    else if (value !== undefined) search.set(key, String(value));
  }
  const query = search.toString();
  return `${env.API_URL}${path}${query ? `?${query}` : ""}`;
}

/** Single entry point for API calls: timeout, JSON handling and error normalization. */
export async function apiRequest<T>(
  path: string,
  {
    params,
    json,
    acceptStatus = [],
    headers,
    signal,
    timeoutMs = TIMEOUT_MS,
    ...init
  }: RequestOptions = {},
): Promise<T> {
  const timeout = AbortSignal.timeout(timeoutMs);
  let response: Response;
  try {
    response = await fetch(buildUrl(path, params), {
      ...init,
      headers:
        json === undefined
          ? headers
          : { "Content-Type": "application/json", ...headers },
      body: json === undefined ? undefined : JSON.stringify(json),
      signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
    });
  } catch (cause) {
    // Let TanStack Query see its own cancellations unchanged.
    if (signal?.aborted) throw cause;
    throw new ApiError("Không kết nối được API.", 0);
  }
  if (!response.ok && !acceptStatus.includes(response.status)) {
    throw await responseError(response);
  }
  return response.json() as Promise<T>;
}

type MethodOptions = Omit<RequestOptions, "method" | "json">;

export const api = {
  get: <T>(path: string, options?: MethodOptions) =>
    apiRequest<T>(path, { ...options, method: "GET" }),
  post: <T>(path: string, body?: unknown, options?: MethodOptions) =>
    apiRequest<T>(path, { ...options, method: "POST", json: body }),
  put: <T>(path: string, body?: unknown, options?: MethodOptions) =>
    apiRequest<T>(path, { ...options, method: "PUT", json: body }),
};

const UPLOAD_TIMEOUT_MS = 180_000;

export interface UploadOptions {
  /** Called with the share of the request body sent so far, 0 to 1. */
  onProgress?: (fraction: number) => void;
  signal?: AbortSignal;
  timeoutMs?: number;
}

/**
 * POST multipart form data. fetch cannot report upload progress, so this uses XMLHttpRequest;
 * the browser sets the multipart boundary, so no Content-Type is given. Failures become the same
 * `ApiError` as `apiRequest` (status 0 = the request never got an answer).
 */
export function apiUpload<T>(
  path: string,
  body: FormData,
  { onProgress, signal, timeoutMs = UPLOAD_TIMEOUT_MS }: UploadOptions = {},
): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason ?? new DOMException("Aborted", "AbortError"));
      return;
    }
    const request = new XMLHttpRequest();
    // Reject before `abort()`, which fires `onabort` synchronously: the caller sees its own reason.
    const abort = () => {
      reject(signal?.reason ?? new DOMException("Aborted", "AbortError"));
      request.abort();
    };
    // Every way the request ends drops the listener, so a long-lived signal does not keep it.
    const settle = () => signal?.removeEventListener("abort", abort);
    request.open("POST", buildUrl(path));
    request.timeout = timeoutMs;
    request.responseType = "text";
    request.upload.onprogress = (event) => {
      if (event.lengthComputable && event.total > 0)
        onProgress?.(event.loaded / event.total);
    };
    request.onload = () => {
      settle();
      if (request.status >= 200 && request.status < 300) {
        try {
          resolve(JSON.parse(request.responseText) as T);
        } catch {
          reject(new ApiError("API trả về dữ liệu không đọc được.", 0));
        }
        return;
      }
      void responseError(
        new Response(request.responseText, { status: request.status }),
      ).then(reject);
    };
    request.onerror = () => {
      settle();
      reject(new ApiError("Không kết nối được API.", 0));
    };
    request.ontimeout = () => {
      settle();
      reject(new ApiError("Tải lên quá thời gian chờ.", 0));
    };
    // An abort that did not come from `signal` (the browser stopping the request) must still end
    // the promise; after `abort` above the promise is already settled and this changes nothing.
    request.onabort = () => {
      settle();
      reject(new ApiError("Tải lên đã bị hủy.", 0));
    };
    signal?.addEventListener("abort", abort, { once: true });
    request.send(body);
  });
}

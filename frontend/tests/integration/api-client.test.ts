import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";
import { server } from "@test/support/server";
import { api, ApiError, apiRequest, apiUpload } from "@/lib/api-client";

function respondWith(response: () => Response) {
  server.use(http.all("/api/v1/probe", response));
}

async function captureError(promise: Promise<unknown>): Promise<ApiError> {
  const error = await promise.then(
    () => null,
    (cause: unknown) => cause,
  );
  expect(error).toBeInstanceOf(ApiError);
  return error as ApiError;
}

describe("apiRequest", () => {
  it("sends JSON bodies and returns the parsed response", async () => {
    let received: unknown;
    server.use(
      http.post("/api/v1/probe", async ({ request }) => {
        received = {
          type: request.headers.get("content-type"),
          body: await request.json(),
        };
        return HttpResponse.json({ ok: true });
      }),
    );
    await expect(
      apiRequest("/probe", { method: "POST", json: { name: "x" } }),
    ).resolves.toEqual({ ok: true });
    expect(received).toEqual({
      type: "application/json",
      body: { name: "x" },
    });
  });

  it("encodes query params and skips undefined values", async () => {
    let search = "";
    server.use(
      http.get("/api/v1/probe", ({ request }) => {
        search = new URL(request.url).search;
        return HttpResponse.json({});
      }),
    );
    await api.get("/probe", {
      params: { limit: 12, offset: 0, q: "a b", skip: undefined },
    });
    expect(search).toBe("?limit=12&offset=0&q=a+b");
  });

  it("repeats a list parameter once per value, as FastAPI reads list queries", async () => {
    let search = "";
    server.use(
      http.get("/api/v1/probe", ({ request }) => {
        search = new URL(request.url).search;
        return HttpResponse.json({});
      }),
    );
    await api.get("/probe", {
      params: { profile: ["minimal-v0.3", "minimal-v0.2"], scope: "latest" },
    });
    expect(search).toBe(
      "?profile=minimal-v0.3&profile=minimal-v0.2&scope=latest",
    );
    // An empty list sends nothing, like an absent value.
    await api.get("/probe", { params: { profile: [], limit: 1 } });
    expect(search).toBe("?limit=1");
  });

  it("uses a string FastAPI detail as the message", async () => {
    respondWith(() =>
      HttpResponse.json({ detail: "Project not found" }, { status: 404 }),
    );
    const error = await captureError(apiRequest("/probe"));
    expect(error.status).toBe(404);
    expect(error.message).toBe("Project not found");
  });

  it("joins validation issues with their field names", async () => {
    respondWith(() =>
      HttpResponse.json(
        {
          detail: [
            { loc: ["body", "name"], msg: "String too short", type: "x" },
            { loc: ["query", "limit"], msg: "Too large", type: "y" },
          ],
        },
        { status: 422 },
      ),
    );
    const error = await captureError(apiRequest("/probe"));
    expect(error.message).toBe(
      "name: String too short; query.limit: Too large",
    );
    expect(error.validationIssues).toEqual([
      { loc: ["body", "name"], msg: "String too short", type: "x" },
      { loc: ["query", "limit"], msg: "Too large", type: "y" },
    ]);
  });

  it("falls back to a generic message for non-JSON server errors", async () => {
    respondWith(
      () => new HttpResponse("<html>Bad Gateway</html>", { status: 502 }),
    );
    const error = await captureError(apiRequest("/probe"));
    expect(error.status).toBe(502);
    expect(error.message).toMatch(/Máy chủ lỗi \(502\)/);
  });

  it("reports network failures with status 0", async () => {
    respondWith(() => HttpResponse.error());
    const error = await captureError(apiRequest("/probe"));
    expect(error.status).toBe(0);
    expect(error.message).toBe("Không kết nối được API.");
  });

  it("returns the body for explicitly accepted error statuses", async () => {
    respondWith(() =>
      HttpResponse.json({ status: "degraded" }, { status: 503 }),
    );
    await expect(
      apiRequest("/probe", { acceptStatus: [503] }),
    ).resolves.toEqual({ status: "degraded" });
  });
});

describe("apiUpload", () => {
  const form = () => {
    const body = new FormData();
    body.append("file", new Blob(["PK"]), "a.zip");
    return body;
  };

  it("posts the form, reports progress and returns the parsed answer", async () => {
    respondWith(() => HttpResponse.json({ ok: true }, { status: 201 }));
    const progress: number[] = [];
    await expect(
      apiUpload("/probe", form(), {
        onProgress: (fraction) => progress.push(fraction),
      }),
    ).resolves.toEqual({ ok: true });
    expect(progress.at(-1)).toBe(1);
  });

  it("rejects with the signal's reason when the upload is cancelled, without waiting for the server", async () => {
    let received!: () => void;
    const started = new Promise<void>((resolve) => (received = resolve));
    server.use(
      http.all("/api/v1/probe", () => {
        received();
        // Never answers: only the cancellation can end the request.
        return new Promise<Response>(() => {});
      }),
    );
    const controller = new AbortController();
    const upload = apiUpload("/probe", form(), { signal: controller.signal });
    await started;
    controller.abort();
    await expect(upload).rejects.toMatchObject({ name: "AbortError" });
  });

  it("sends nothing for a signal that is already aborted", async () => {
    let requests = 0;
    respondWith(() => {
      requests += 1;
      return HttpResponse.json({});
    });
    const controller = new AbortController();
    controller.abort();
    await expect(
      apiUpload("/probe", form(), { signal: controller.signal }),
    ).rejects.toMatchObject({ name: "AbortError" });
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(requests).toBe(0);
  });

  it("turns an error answer into the same ApiError as apiRequest", async () => {
    respondWith(() =>
      HttpResponse.json({ detail: "Archive too big" }, { status: 413 }),
    );
    const error = await captureError(apiUpload("/probe", form()));
    expect(error.status).toBe(413);
    expect(error.message).toBe("Archive too big");
  });
});

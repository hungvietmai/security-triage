import { http, HttpResponse } from "msw";
import { env } from "@/config/env";
import type { Schemas } from "@/types/api";

export const readyResponse: Schemas["Readiness"] = {
  status: "ok",
  checks: { postgres: "ok", redis: "ok", storage: "ok", worker: "ok" },
  workers: [
    {
      hostname: "celery@worker-1",
      started_at: "2026-12-01T08:00:00Z",
      seen_at: "2026-12-01T08:00:20Z",
      tools: {
        semgrep: "1.150.0",
        codeql: "2.23.3",
        bandit: "1.9.4",
        eslint: "9.39.1",
        joern: null,
      },
    },
  ],
};

export const healthHandlers = [
  http.get(`${env.API_URL}/health/ready`, () =>
    HttpResponse.json(readyResponse),
  ),
  http.get(`${env.API_URL}/health/live`, () =>
    HttpResponse.json({ status: "ok" } satisfies Schemas["Liveness"]),
  ),
];

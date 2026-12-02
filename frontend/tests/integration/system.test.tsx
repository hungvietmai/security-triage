import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";
import type { Schemas } from "@/types/api";
import {
  mainContent as main,
  renderApp,
  screen,
  server,
  waitFor,
  within,
} from "@test/support/test-utils";

const degraded: Schemas["Readiness"] = {
  status: "degraded",
  checks: {
    postgres: "ok",
    redis: "unavailable",
    storage: "ok",
    worker: "unavailable",
  },
  workers: [],
};

describe("System page", () => {
  it("reports every service as ready", async () => {
    await renderApp("/system");
    // API (liveness) plus the four readiness checks, the scan worker included.
    await waitFor(() =>
      expect(main().getAllByText("Sẵn sàng")).toHaveLength(5),
    );
    expect(
      main().queryByText("Một số dịch vụ không khả dụng"),
    ).not.toBeInTheDocument();
    expect(screen.getByText("Tất cả dịch vụ sẵn sàng")).toBeInTheDocument();
  });

  it("flags the failing service when readiness is degraded (503)", async () => {
    server.use(
      http.get("/api/v1/health/ready", () =>
        HttpResponse.json(degraded, { status: 503 }),
      ),
    );
    await renderApp("/system");

    expect(
      await main().findByText("Một số dịch vụ không khả dụng"),
    ).toBeInTheDocument();
    const redisCard = main().getByText("Redis").closest("[data-slot=card]");
    expect(
      within(redisCard as HTMLElement).getByText("Không khả dụng"),
    ).toBeInTheDocument();
    expect(screen.getByText("Dịch vụ gặp sự cố")).toBeInTheDocument();
  });

  it("is not all green when only the scan worker is down (audit E, D7)", async () => {
    server.use(
      http.get("/api/v1/health/ready", () =>
        HttpResponse.json({
          status: "degraded",
          checks: {
            postgres: "ok",
            redis: "ok",
            storage: "ok",
            worker: "unavailable",
          },
          workers: [],
        } satisfies Schemas["Readiness"]),
      ),
    );
    await renderApp("/system");
    const workerCard = (await main().findByText("Worker quét")).closest(
      "[data-slot=card]",
    );
    expect(
      within(workerCard as HTMLElement).getByText("Không khả dụng"),
    ).toBeInTheDocument();
    expect(screen.getByText("Dịch vụ gặp sự cố")).toBeInTheDocument();
    expect(screen.queryByText("Tất cả dịch vụ sẵn sàng")).toBeNull();
  });
});

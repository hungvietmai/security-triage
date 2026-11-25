import { describe, expect, it } from "vitest";
import { db, makeScan, makeUnit } from "@/testing/mocks/db";
import {
  mainContent as main,
  renderApp,
  within,
} from "@test/support/test-utils";

function ranked(
  path: string,
  position: number,
  queuePosition: number,
  reason: string,
): ReturnType<typeof makeUnit> {
  return makeUnit({
    path,
    priority: "U",
    analysis_family: "sql-injection",
    cwe: "CWE-89",
    review_order: {
      version: "evidence-order-v1",
      position,
      queue_position: queuePosition,
      data_flow: position === 1,
      data_flow_tools: position === 1 ? ["codeql"] : [],
      call_site: position === 1,
      tools: 1,
      reason,
    },
  });
}

function seed(order: "evidence" | "queue") {
  const scan = makeScan({ profile: "multi-cwe-v0.14", review_order: order });
  db.scans = [scan];
  // Stored in evidence order; the second unit comes first in the queue order.
  db.units[scan.id] = [
    ranked(
      "flow.py",
      1,
      2,
      "có đường dữ liệu từ nguồn tới vị trí này (CodeQL)",
    ),
    ranked(
      "bandit.py",
      2,
      1,
      "không công cụ nào báo đường dữ liệu tới vị trí này",
    ),
  ];
  return scan;
}

function paths(table: ReturnType<typeof within>) {
  return table
    .getAllByRole("button", { name: /^Xem đơn vị/ })
    .map((button: HTMLElement) => button.textContent);
}

describe("Review order", () => {
  it("lists an evidence-ordered scan with each unit's reason and can switch back to the tiers", async () => {
    const scan = seed("evidence");
    const { user, router } = await renderApp(`/scans/${scan.id}`);
    const table = within(await main().findByRole("table", { name: "Đơn vị" }));
    expect(
      table.getByRole("columnheader", { name: "Lý do ưu tiên" }),
    ).toBeInTheDocument();
    expect(paths(table)).toEqual(["flow.py:12", "bandit.py:12"]);
    expect(
      table.getByText("có đường dữ liệu từ nguồn tới vị trí này (CodeQL)"),
    ).toBeInTheDocument();
    const orders = within(main().getByLabelText("Thứ tự danh sách"));
    expect(
      orders.getByRole("button", { name: "Theo bằng chứng (thử nghiệm)" }),
    ).toHaveAttribute("aria-pressed", "true");

    await user.click(
      orders.getByRole("button", { name: "Theo mức ưu tiên (hàng đợi)" }),
    );
    expect(router.state.location.search).toMatchObject({ order: "queue" });
    const queue = within(await main().findByRole("table", { name: "Đơn vị" }));
    await expect
      .poll(() => paths(queue))
      .toEqual(["bandit.py:12", "flow.py:12"]);
    expect(
      queue.queryByRole("columnheader", { name: "Lý do ưu tiên" }),
    ).not.toBeInTheDocument();
  });

  it("shows neither the switch nor the reasons for a scan in queue order", async () => {
    const scan = seed("queue");
    await renderApp(`/scans/${scan.id}`);
    const table = within(await main().findByRole("table", { name: "Đơn vị" }));
    expect(paths(table)).toEqual(["bandit.py:12", "flow.py:12"]);
    expect(main().queryByLabelText("Thứ tự danh sách")).not.toBeInTheDocument();
    expect(
      table.queryByRole("columnheader", { name: "Lý do ưu tiên" }),
    ).not.toBeInTheDocument();
  });
});

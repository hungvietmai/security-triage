import { describe, expect, it } from "vitest";
import {
  db,
  mainContent as main,
  makeProject,
  renderApp,
} from "@test/support/test-utils";

describe("Dashboard", () => {
  it("shows the project count and the five most recent projects", async () => {
    db.projects = Array.from({ length: 7 }, () => makeProject());
    await renderApp("/");

    expect(await main().findByText("Dự án 1")).toBeInTheDocument();
    expect(main().getByText("Dự án 5")).toBeInTheDocument();
    expect(main().queryByText("Dự án 6")).not.toBeInTheDocument();
    expect(main().getByText("7")).toBeInTheDocument();
  });

  it("marks no pipeline step as missing", async () => {
    await renderApp("/");
    await main().findByText("Chưa có dự án");
    expect(
      main().queryByText("Chưa có", { exact: true }),
    ).not.toBeInTheDocument();
    // Audit E, D9: CWE-22 evidence runs in both scan modes; it is not "not integrated".
    expect(main().queryByText(/chưa tích hợp/)).not.toBeInTheDocument();
    expect(
      main().getByText("Năm nhóm CWE trong một lượt quét"),
    ).toBeInTheDocument();
  });
});

import { describe, expect, it } from "vitest";
import {
  DEFAULT_PROFILE,
  SCAN_PROFILES,
} from "@/features/scans/api/create-scan";
import {
  formProfiles,
  RESEARCH_PROFILES_LABEL,
  STANDARD_PROFILES,
  THESIS_PROFILE,
} from "@/features/scans/utils/profiles";
import { db, makeProject, makeScan } from "@/testing/mocks/db";
import {
  mainContent as main,
  renderApp,
  screen,
  within,
} from "@test/support/test-utils";

/**
 * Normal use offers two configurations: minimal-v0.3 (the improved one in use, the default) and
 * minimal-v0.2 (the thesis's experiments). `STANDARD_PROFILES` is the one list the scan form and
 * the statistics filters read; every other profile stays registered and selectable after an
 * explicit tick, and a scan of it is still named.
 */
describe("The configurations of normal use", () => {
  it("are the default and the thesis's configuration, both offered by the form", () => {
    expect(Object.keys(STANDARD_PROFILES)).toEqual([
      "minimal-v0.3",
      "minimal-v0.2",
    ]);
    expect(Object.keys(STANDARD_PROFILES)[0]).toBe(DEFAULT_PROFILE);
    expect(THESIS_PROFILE).toBe("minimal-v0.2");
    expect(formProfiles(false)).toEqual(Object.keys(STANDARD_PROFILES));
    // Nothing is removed: with the tick the form offers every profile it offered before.
    expect([...formProfiles(true)].sort()).toEqual(
      Object.keys(SCAN_PROFILES).sort(),
    );
  });

  it("are the only choices of the form and of the overview filter until research is asked for", async () => {
    const project = makeProject();
    db.projects = [project];
    db.scans = [
      makeScan({ project_id: project.id, profile: "multi-cwe-v0.26" }),
    ];
    const { user, router } = await renderApp(`/projects/${project.id}`);
    await user.click(await main().findByRole("button", { name: "Tạo scan" }));
    const dialog = within(screen.getByRole("dialog", { name: "Tạo scan mới" }));
    await user.click(dialog.getByRole("combobox", { name: "Profile" }));
    const formOptions = screen
      .getAllByRole("option")
      .map((option) => option.textContent);
    expect(formOptions).toHaveLength(2);
    expect(formOptions.map((text) => text?.split(" · ")[0])).toEqual([
      "Cấu hình tối giản (mặc định)",
      "Cấu hình tối giản v0.2",
    ]);
    await user.keyboard("{Escape}");
    await user.click(
      dialog.getByRole("checkbox", { name: RESEARCH_PROFILES_LABEL }),
    );
    await user.click(dialog.getByRole("combobox", { name: "Profile" }));
    expect(screen.getAllByRole("option")).toHaveLength(
      Object.keys(SCAN_PROFILES).length,
    );
    await user.click(screen.getByRole("option", { name: /^Quét thường · / }));
    // Hiding them again leaves no hidden profile selected.
    await user.click(
      dialog.getByRole("checkbox", { name: RESEARCH_PROFILES_LABEL }),
    );
    expect(dialog.getByRole("combobox", { name: "Profile" })).toHaveTextContent(
      /^Cấu hình tối giản \(mặc định\)/,
    );
    await user.click(dialog.getByRole("button", { name: "Hủy" }));

    await router.navigate({ to: "/" });
    await user.click(
      await main().findByRole("combobox", { name: "Cấu hình phân tích" }),
    );
    expect(
      screen.getAllByRole("option").map((option) => option.textContent),
    ).toEqual([
      ...Object.keys(STANDARD_PROFILES).map(
        (profile) =>
          `${STANDARD_PROFILES[profile as keyof typeof STANDARD_PROFILES]} · ${profile}`,
      ),
      "Tất cả cấu hình chuẩn",
    ]);
  });

  it("still names a scan of a hidden configuration in the lists", async () => {
    const project = makeProject({ name: "Cũ" });
    db.projects = [project];
    db.scans = [
      makeScan({ project_id: project.id, profile: "multi-cwe-v0.26" }),
      makeScan({ project_id: project.id, profile: "minimal-v0.1" }),
    ];
    await renderApp("/scans");
    expect(await main().findByText("Quét thường")).toBeInTheDocument();
    expect(main().getByText("minimal-v0.1")).toBeInTheDocument();
  });
});

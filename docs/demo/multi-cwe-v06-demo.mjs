// Real-stack demo and check of a five-family scan (profile multi-cwe-v0.6) on the synthetic demo
// input docs/demo/five-families. Waits for the scan seeded by seed_local_scan.py, then checks
// in the API and in a real browser what the defence needs to show: the five analysis families and
// their member profiles, every language run completed, the CWE-918 family kept for review, the one
// filtered CWE-78 candidate, and the merged SARIF export. The expected values belong to that input
// (SHA-256 below) on worker image 272b8a94; the script fails if anything else shows.
import { readFileSync, writeFileSync } from "node:fs";
import { chromium } from "playwright";

const base = process.env.BASE ?? "http://localhost:5173";
const out = process.env.OUT ?? "../artifacts/demo-v06";
const scanId = process.env.SCAN_V06;
if (!scanId) throw new Error("Set SCAN_V06 to the scan ID printed by seed_local_scan.py");
const api = `${base}/api/v1`;
const SNAPSHOT = "60b11e05f9c65c0dc5d018f090d305f3681ac92fbc788ea6105bfcddbfeece85";
const FAMILIES = [
  // family, label, member profile, languages, units, filtered, SARIF results
  ["command-injection", "CWE-78 · Command injection", "command-injection-v0.3", ["javascript", "python"], 9, 1, 25],
  ["path-traversal", "CWE-22 · Path traversal", "path-traversal-v0.2", ["python"], 3, 0, 6],
  ["sql-injection", "CWE-89 · SQL injection", "sql-injection-v0.3", ["javascript", "python"], 16, 0, 34],
  ["cross-site-scripting", "CWE-79 · Cross-site scripting (XSS)", "cross-site-scripting-v0.1", ["javascript"], 7, 0, 7],
  ["ssrf", "CWE-918 · Server-side request forgery (SSRF)", "ssrf-v0.1", ["javascript", "python"], 11, 0, 11],
];

const log = (message) => console.log(`[${new Date().toISOString()}] ${message}`);
let step = "start";
const at = (name) => {
  step = name;
  log(`step: ${name}`);
};
const expect = (condition, message) => {
  if (!condition) throw new Error(`Expectation failed: ${message}`);
};
const getJson = async (path) => {
  const response = await fetch(`${api}${path}`);
  if (!response.ok) throw new Error(`${path}: HTTP ${response.status}`);
  return response.json();
};

const browser = await chromium.launch();
const context = await browser.newContext({ viewport: { width: 1440, height: 1000 }, acceptDownloads: true });
const page = await context.newPage();
page.setDefaultTimeout(30_000);
const main = page.getByRole("main");
const units = main.getByRole("table", { name: "Đơn vị", exact: true });
const sheet = page.getByRole("dialog", { name: "Chi tiết đơn vị" });
const summary = { scanId };

try {
  at("wait for the scan the worker runs (up to 20 minutes)");
  let scan;
  for (let i = 0; i < 240; i += 1) {
    scan = await getJson(`/scans/${scanId}`);
    if (!["queued", "running"].includes(scan.status)) break;
    await new Promise((resolve) => setTimeout(resolve, 5000));
  }
  expect(scan.status === "completed", `scan completed, saw ${scan.status}`);
  expect(scan.profile === "multi-cwe-v0.6", `profile multi-cwe-v0.6, saw ${scan.profile}`);
  expect(scan.snapshot.sha256 === SNAPSHOT, "the demo input's snapshot");
  summary.status = scan.status;

  at("five families, their member profiles and every language run completed (API)");
  expect(
    JSON.stringify(scan.families.map((f) => f.family)) === JSON.stringify(FAMILIES.map((f) => f[0])),
    "families in order",
  );
  for (const [family, , profile, languages, count, filtered] of FAMILIES) {
    const row = scan.families.find((f) => f.family === family);
    const runs = row.runs.map((r) => `${r.language}:${r.status}`).sort();
    expect(row.profile_id === profile, `${family} member ${profile}`);
    expect(JSON.stringify(runs) === JSON.stringify(languages.map((l) => `${l}:completed`)), `${family} runs ${runs}`);
    expect(row.units === count && row.filtered === filtered, `${family}: ${row.units} units, ${row.filtered} filtered`);
  }
  summary.families = scan.families.map((f) => ({ family: f.family, profile: f.profile_id, units: f.units, filtered: f.filtered }));

  at("the scan page shows the five families with their runs (UI)");
  await page.goto(`${base}/scans/${scanId}`);
  const familyTable = main.getByRole("table", { name: "Nhóm phân tích của lượt quét" });
  await familyTable.waitFor();
  for (const [, label, profile, languages] of FAMILIES) {
    const row = familyTable.getByRole("row", { name: new RegExp(label.replace(/[()]/g, "\\$&")) });
    await row.waitFor();
    const text = await row.innerText();
    expect(text.includes(profile), `${label} row names ${profile}`);
    for (const language of languages) expect(text.includes(`${language}: completed`), `${label} ${language} completed`);
  }
  await main.getByRole("button", { name: "Danh sách rà chính: 45" }).waitFor();
  await main.getByRole("button", { name: "Đã gạn: 1" }).waitFor();
  await page.screenshot({ path: `${out}/v06-scan-overview.png`, fullPage: true });

  at("CWE-918: every alert kept for review, with the CodeQL pass that found it (UI)");
  await main.getByRole("button", { name: /^CWE-918 · Server-side request forgery \(SSRF\): 11$/ }).click();
  await page.waitForURL(/family=ssrf/);
  const ssrfRows = units.getByRole("row").filter({ hasText: "CWE-918" });
  await ssrfRows.first().waitFor();
  expect((await ssrfRows.count()) === 11, "eleven CWE-918 units");
  for (const text of await ssrfRows.allInnerTexts()) {
    expect(text.includes("Danh sách rà chính") && text.includes("Chưa đủ bằng chứng"), "CWE-918 unit kept, no evidence");
  }
  await units.getByRole("button", { name: /^Xem đơn vị / }).first().click();
  await sheet.getByText("codeql-ssrf", { exact: true }).first().waitFor();
  await page.waitForTimeout(800);
  await page.screenshot({ path: `${out}/v06-ssrf-unit.png` });
  await sheet.getByRole("button", { name: "Đóng chi tiết" }).click();

  at("CWE-78: the one filtered candidate keeps its rule and original alerts (UI)");
  await page.goto(`${base}/scans/${scanId}?list=filtered`);
  const filtered = units.getByRole("button", { name: /^Xem đơn vị / });
  await filtered.first().waitFor();
  expect((await filtered.count()) === 1, "one filtered unit");
  await filtered.first().click();
  await sheet.getByText("CWE-78 · Command injection").first().waitFor();
  await page.waitForTimeout(800);
  await page.screenshot({ path: `${out}/v06-cwe78-filtered.png` });
  await sheet.getByRole("button", { name: "Đóng chi tiết" }).click();

  at("before/after report by family and the merged SARIF export (UI download)");
  await page.goto(`${base}/scans/${scanId}`);
  const report = main.getByRole("region", { name: "Báo cáo trước–sau" });
  await report.scrollIntoViewIfNeeded();
  const byFamily = report.getByRole("table", { name: "Trước–sau theo nhóm phân tích" });
  for (const [, label] of FAMILIES) await byFamily.getByRole("row", { name: new RegExp(label.replace(/[()]/g, "\\$&")) }).waitFor();
  await report.screenshot({ path: `${out}/v06-report.png` });
  for (const [link, file] of [["Tải báo cáo JSON", "v06-report.json"], ["Tải SARIF hợp nhất", "v06-report.sarif"]]) {
    const [download] = await Promise.all([page.waitForEvent("download"), report.getByRole("link", { name: link }).click()]);
    await download.saveAs(`${out}/${file}`);
  }
  const exported = JSON.parse(readFileSync(`${out}/v06-report.json`, "utf8"));
  expect(exported.stages.units === 46 && exported.stages.main_list === 45 && exported.stages.filtered === 1, "report stages");
  const sarif = JSON.parse(readFileSync(`${out}/v06-report.sarif`, "utf8"));
  const results = sarif.runs.flatMap((run) => run.results);
  expect(sarif.version === "2.1.0" && results.length === exported.stages.raw_alerts, `SARIF keeps all ${exported.stages.raw_alerts} alerts`);
  for (const [family, , , , , filteredCount, count] of FAMILIES) {
    const mine = results.filter((r) => r.properties.securityTriage.analysisFamily === family);
    const suppressed = mine.filter((r) => r.suppressions?.length).length;
    expect(mine.length === count, `${family}: ${mine.length} SARIF results`);
    expect((suppressed > 0) === (filteredCount > 0), `${family}: suppressed only when filtered (${suppressed})`);
  }
  summary.sarif = { results: results.length, suppressed: results.filter((r) => r.suppressions?.length).length };
  log(`exports: ${summary.sarif.results} SARIF results, ${summary.sarif.suppressed} suppressed`);
  writeFileSync(`${out}/v06-summary.json`, JSON.stringify(summary, null, 2));
  log("all checks passed; screenshots written");
} catch (error) {
  console.error(`FAILED at "${step}": ${error}`);
  process.exitCode = 1;
} finally {
  await browser.close();
}

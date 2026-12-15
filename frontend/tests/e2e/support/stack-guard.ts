/**
 * Automated tests write projects, uploads, scans and verdicts. The demo stack
 * (`docker compose` project `security-triage`, http://127.0.0.1:5173 and its API on :8000) holds
 * the thesis's research data and the demonstration: a writing suite must never run there unless
 * the person running it says so with FULL_STACK_ALLOW_DEMO=1.
 */
const LOOPBACK = new Set(["127.0.0.1", "localhost", "[::1]", "::1", "0.0.0.0"]);
const DEMO_PORTS = new Set(["5173", "8000"]);

/** Why `url` must not be written to, or null when a writing suite may run against it. */
export function demoStackRefusal(
  url: string | undefined,
  allow = process.env.FULL_STACK_ALLOW_DEMO === "1",
): string | null {
  if (!url || allow) return null;
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return `FULL_STACK_URL is not a URL: ${url}`;
  }
  const port = parsed.port || (parsed.protocol === "https:" ? "443" : "80");
  if (LOOPBACK.has(parsed.hostname) && DEMO_PORTS.has(port))
    return (
      `${url} is the demo stack (research data). Run writing suites against a test stack, ` +
      "e.g. FULL_STACK_URL=http://127.0.0.1:55173, or set FULL_STACK_ALLOW_DEMO=1 on purpose."
    );
  return null;
}

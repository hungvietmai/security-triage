/**
 * Automated tests write projects, uploads, scans and verdicts. The defence demo (`docker compose`
 * project `st-defence`, http://127.0.0.1:5180 and its API on :8080 since 2026-12-15; before that
 * project `security-triage` on 5173 and 8000) holds the thesis's research data and the
 * demonstration, and so may a copy of it (the rehearsal stack `st-rehearsal`, started from a backup
 * of the demo data). A writing suite runs only where both checks pass:
 *
 * 1. `demoStackRefusal`: the address is not the demo's (a loopback host on port 5180 or 8080, or on the
 *    former demo ports 5173 or 8000, now the compose defaults of a development stack), unless
 *    FULL_STACK_ALLOW_DEMO=1;
 * 2. `refuseResearchData` (before the first test): the API holds no project with the research
 *    protection, active or archived, unless FULL_STACK_ALLOW_RESEARCH_DATA=1. A check that cannot
 *    be made (the API does not answer, or answers an error) refuses too.
 */
const DEMO_PORTS = new Set(["5180", "8080", "5173", "8000"]);
const PAGE = 100;

/**
 * Whether `hostname`, as the URL parser gives it, names this machine: `localhost` and its
 * subdomains (also with a trailing dot), IPv4 127.0.0.0/8 and 0.0.0.0, IPv6 `::1` and `::`, and
 * IPv4-mapped loopback (the parser writes [::ffff:127.0.0.1] as [::ffff:7f00:1]).
 */
export function isLoopback(hostname: string): boolean {
  const host = hostname
    .toLowerCase()
    .replace(/^\[(.*)\]$/, "$1")
    .replace(/\.+$/, "");
  if (host === "localhost" || host.endsWith(".localhost")) return true;
  if (/^127(\.\d{1,3}){3}$/.test(host) || host === "0.0.0.0") return true;
  if (host === "::1" || host === "::" || host === "0:0:0:0:0:0:0:1")
    return true;
  return /^::ffff:(7f[0-9a-f]{2}:[0-9a-f]{1,4}|127(\.\d{1,3}){3})$/.test(host);
}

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
  if (isLoopback(parsed.hostname) && DEMO_PORTS.has(port))
    return (
      `${url} is the demo stack (research data). Run writing suites against a test stack, ` +
      "e.g. FULL_STACK_URL=http://127.0.0.1:35173 (the st-test stack), or set FULL_STACK_ALLOW_DEMO=1 on purpose."
    );
  return null;
}

/** The part of Playwright's APIRequestContext the check uses (a test passes a fake). */
export interface ApiGetter {
  get(
    url: string,
    options: { params: Record<string, string | number> },
  ): Promise<{
    ok(): boolean;
    status(): number;
    json(): Promise<unknown>;
  }>;
}

interface ProjectsPage {
  items: { name: string; protection: string | null }[];
  total: number;
}

/**
 * Why a writing suite must not run against the API at `apiBase` (`…/api/v1`), or null: it holds
 * a project with the research protection, active or archived (a protected project is never in the
 * trash), or it could not be asked. Pages through every project: research data is the oldest.
 */
export async function researchDataRefusal(
  request: ApiGetter,
  apiBase: string,
  allow = process.env.FULL_STACK_ALLOW_RESEARCH_DATA === "1",
): Promise<string | null> {
  if (allow) return null;
  const refuse = (why: string) =>
    `${why} Writing suites run only on a test stack without research data; for a copy of the ` +
    "demo data (e.g. st-app) set FULL_STACK_ALLOW_RESEARCH_DATA=1 on purpose.";
  try {
    for (const state of ["active", "archived"]) {
      for (let offset = 0; ; offset += PAGE) {
        const response = await request.get(`${apiBase}/projects`, {
          params: { state, limit: PAGE, offset },
        });
        if (!response.ok())
          return refuse(
            `Could not check ${apiBase} for research data (GET /projects answered ${response.status()}).`,
          );
        const page = (await response.json()) as ProjectsPage;
        const research = page.items.find(
          (item) => item.protection === "research",
        );
        if (research)
          return refuse(
            `${apiBase} holds research data (project «${research.name}», protection research).`,
          );
        if (page.items.length === 0 || offset + page.items.length >= page.total)
          break;
      }
    }
  } catch (error) {
    return refuse(
      `Could not check ${apiBase} for research data (${String(error)}).`,
    );
  }
  return null;
}

/**
 * For `test.beforeAll` of a writing suite: throws (so no test of the file writes anything) when
 * the stack at `stack` holds research data or cannot be checked.
 */
export async function refuseResearchData(
  playwright: {
    request: {
      newContext(): Promise<ApiGetter & { dispose(): Promise<void> }>;
    };
  },
  stack: string | undefined,
): Promise<void> {
  if (!stack) return;
  const request = await playwright.request.newContext();
  try {
    const refusal = await researchDataRefusal(
      request,
      `${stack.replace(/\/+$/, "")}/api/v1`,
    );
    if (refusal !== null) throw new Error(refusal);
  } finally {
    await request.dispose();
  }
}

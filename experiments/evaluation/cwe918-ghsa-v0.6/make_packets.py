"""Labeling packets for the CWE-918 GHSA cases: advisory text, fix diff, request-like lines. No tool runs.

    python -I artifacts/cwe918-eval/ghsa/make_packets.py [CASE ...]

With case names, writes only those packets.

For each case of cases.json writes packets/<case>.md with: the advisory (summary, description up to
6000 characters, references), the fix and pre-patch commits, the eligible files the fix changes,
the fix diff of those files (8 lines of context), and every line of the pre-patch versions of those
files that looks like an outbound request (REQUEST_LIKE, a broad pattern, only a reading aid). The
labeler reads more of the two commits with read-only git commands (LABELING.md).
"""

import glob
import json
import re
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
REQUEST_LIKE = {
    "python": re.compile(r"requests\.|httpx\.|aiohttp|urlopen|urllib3|http\.client|HTTPS?Connection|"
                         r"\.(get|post|put|patch|delete|head|request|send|stream|fetch|urlopen|open_url)\(|"
                         r"socket\.|create_connection|\bconnect\(|webdriver|\.goto\(|download", re.I),
    "javascript": re.compile(r"\bfetch\(|axios|\bgot\b|\brequest\(|https?\.(get|request)\(|needle|superagent|"
                             r"undici|\.goto\(|WebSocket|net\.connect|createConnection|\.connect\(|"
                             r"\.(get|post|put|patch|delete|head|request)\(|download|proxy", re.I),
}


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), "-c", "core.hooksPath=/dev/null", *args],
                          capture_output=True).stdout.decode("utf-8", errors="replace")


def main(only=()):
    advisories = {a["ghsa_id"]: a for p in glob.glob(str(HERE / "advisories" / "page-*.json"))
                  for a in json.loads(Path(p).read_text(encoding="utf-8"))}
    cases = json.loads((HERE / "cases.json").read_text(encoding="utf-8"))
    out = HERE / "packets"
    out.mkdir(exist_ok=True)
    for case in cases:
        if only and case["case"] not in only:
            continue
        advisory = advisories[case["ghsa_id"]]
        repo = HERE / "repos" / case["repository"].replace("/", "__")
        description = advisory.get("description") or ""
        if len(description) > 6000:
            description = description[:6000] + "\n[... description cut at 6000 characters ...]"
        parts = [
            f"# {case['case']}",
            "",
            f"- GHSA: {case['ghsa_id']} ({advisory.get('html_url')}); CVE: {case.get('cve_id')}",
            f"- Language: {case['language']}; repository: {case['repository']}; packages: {', '.join(case['packages'])}",
            f"- CWEs: {', '.join(case['cwes'])}; published: {case['published_at']}",
            f"- Pre-patch commit (parent): {case['pre_commit']}",
            f"- Fix commit: {case['post_commit']}",
            f"- Local repository (git objects only, no checkout): artifacts/cwe918-eval/ghsa/repos/{repo.name}",
            f"- Eligible files changed by the fix ({case['changed_lines']} lines): {', '.join(case['eligible_files'])}",
            "",
            "## Advisory summary",
            "",
            advisory.get("summary") or "",
            "",
            "## Advisory description",
            "",
            description,
            "",
            "## References",
            "",
            *[f"- {r}" for r in advisory["references"]],
            "",
            "## Fix diff (eligible files, 8 lines of context)",
            "",
            "```diff",
            (HERE / "diffs" / f"{case['case']}.diff").read_bytes().decode("utf-8", errors="replace").rstrip(),
            "```",
            "",
            "## Request-like lines in the pre-patch versions of those files (reading aid only)",
            "",
        ]
        for path in case["eligible_files"]:
            text = git(repo, "show", f"{case['pre_commit']}:{path}")
            if not text:
                parts.append(f"- `{path}`: not in the pre-patch commit (added by the fix)")
                continue
            hits = [f"  - {n}: `{line.strip()[:160]}`" for n, line in enumerate(text.splitlines(), 1)
                    if REQUEST_LIKE[case["language"]].search(line)]
            parts.append(f"- `{path}` ({len(text.splitlines())} lines): {len(hits)} request-like lines")
            parts.extend(hits[:60])
            if len(hits) > 60:
                parts.append(f"  - ... {len(hits) - 60} more")
        (out / f"{case['case']}.md").write_text("\n".join(parts) + "\n", encoding="utf-8")
    print("packets", len(cases))


if __name__ == "__main__":
    import sys
    main(tuple(sys.argv[1:]))

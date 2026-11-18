"""Write one labeling packet per case for the known vulnerable sites, before any scan.

    python -I artifacts/cwe78-js-eval/ghsa/make_site_packets.py

packets/<case>.md holds the advisory (summary, description, references), the two commits and the
fix diff of the eligible files (diffs/<case>.diff). No tool output exists at this point. Labelers
follow LABELING.md, part 1.
"""

import glob
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def advisories():
    found = {}
    for page in sorted(glob.glob(str(HERE / "advisories" / "page-npm-*.json"))):
        for advisory in json.loads(Path(page).read_text(encoding="utf-8")):
            found[advisory["ghsa_id"]] = advisory
    return found


def main():
    listed = advisories()
    folder = HERE / "packets"
    folder.mkdir(exist_ok=True)
    cases = json.loads((HERE / "cases.json").read_bytes())["cases"]
    for case in cases:
        advisory = listed[case["ghsa_id"]]
        diff = (HERE / "diffs" / f"{case['case']}.diff").read_text(encoding="utf-8", errors="replace")
        text = "\n".join([
            f"# {case['case']}",
            "",
            f"- Repository: `{case['repository']}` (local read-only clone: `repos/{case['repository'].replace('/', '__')}`)",
            f"- Pre-patch commit (`pre`): `{case['parent_commit']}`",
            f"- Fix commit (`post`): `{case['fix_commit']}`",
            f"- Advisory: {case['ghsa_id']} ({case.get('cve_id') or 'no CVE'}), CWEs {', '.join(case['cwes'])}",
            f"- Packages: {', '.join(case['packages'])}",
            "",
            "## Advisory summary",
            "",
            advisory.get("summary") or "",
            "",
            "## Advisory description",
            "",
            (advisory.get("description") or "").strip(),
            "",
            "## References",
            "",
            *[f"- {ref}" for ref in advisory.get("references", [])],
            "",
            "## Fix diff (eligible JavaScript/TypeScript files, 8 lines of context)",
            "",
            "```diff",
            diff.rstrip(),
            "```",
            "",
        ])
        (folder / f"{case['case']}.md").write_text(text, encoding="utf-8")
    print(len(cases), "packets")


if __name__ == "__main__":
    main()

"""Run the G7 cross-check of the backend on the interpretation-pair results of a SARIF file.

    PYTHONPATH=backend python -X utf8 artifacts/cwe1471-eval/tools/crosscheck_sarif.py SARIF [OUT_JSON]
"""

import json
import sys
from collections import Counter

from app.triage.parser_differential import crosscheck, parse_pair

PAIR_RULE = "st/cwe-1471-js/interpretation-pair"


def main(path, out=None):
    sarif = json.load(open(path, encoding="utf-8"))
    rows = []
    for result in sarif["runs"][0]["results"]:
        if result["ruleId"] != PAIR_RULE:
            continue
        loc = result["locations"][0]["physicalLocation"]
        at = f"{loc['artifactLocation']['uri']}:{loc['region']['startLine']}"
        checked = crosscheck(parse_pair(result["message"]["text"]))
        rows.append({"gate": at, **checked})
        print(at, checked["outcome"], "classes", checked["classes"], "witnesses", len(checked["witnesses"]),
              "reverse", Counter(r["class"] for r in checked["reverse"]), "undetermined", checked["undetermined"][:2])
    if out:
        json.dump(rows, open(out, "w", encoding="utf-8"), indent=1, ensure_ascii=False)


if __name__ == "__main__":
    main(*sys.argv[1:])

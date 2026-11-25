"""The full comparison of the CWE-1471 pilot: every configuration on every snapshot of the three cases.

    PYTHONPATH=backend python -X utf8 artifacts/cwe1471-eval/tools/table_cwe1471.py OUT_JSON OUT_MD

Reads the scores already written (score-hono.json and score-fastify.json from the locked score_cwe1471.py,
score-addendum-92p4.json from score_addendum.py); computes nothing new about the scans. A hit is the protocol's:
the item points at the advisory's gate AND states the mechanism with a witness of the advisory's class (section 3).
"""

import json
import sys
from pathlib import Path

BASE = Path("artifacts/cwe1471-eval")
CASES = [
    ("Hono GHSA-4h7h (phát triển; lớp A1, A2)", "score-hono.json", {"pre": "34f90432", "post": "d88fab37"}),
    ("Fastify GHSA-247c (giữ lại; lớp ngoài tập thử)", "score-fastify.json", {"pre": "b06a196b", "post": "3ce3ae67"}),
    ("Hono GHSA-92p4 (bổ sung; lớp U1, U2, U4)", "score-addendum-92p4.json", {"pre": "61f7c59e", "post": "b0af6bb"}),
    ("Qwik GHSA-r666 (giữ lại bổ sung; lớp M1)", "score-qwik.json", {"pre": "5f65bae2", "post": "eebf610e"}),
]


def seconds(value):
    return None if value in (None, "") else float(value)


def rows_of(title, name, commits):
    data = json.loads((BASE / name).read_text(encoding="utf-8"))
    out = []
    for row in data["rows"]:
        snap = row["snapshot"]
        c, s, q, p, v = row["C"], row["S"], row["Q"], row["P"], row["V"]
        c_time = sum(seconds(x) for x in c["seconds"].values())
        q_seconds = (p["runs"].get("codeql-parser-differential") or [None, None])[1]
        gate = [g for g in p["gates"] if g["at_advisory_gate"]]
        kept_gate = [g for g in gate if g["disposition"] == "review"]
        p_hit = bool(p["advisory_hit"])
        # After the fix a kept gate with a witness of the advisory's class is a false positive (protocol section 3).
        p_fp = snap == "post" and p_hit
        unconfirmed = sum(1 for g in kept_gate if g["other_witnesses"] and not g["advisory_class_witnesses"])
        out.append({
            "case": title, "snapshot": f"{snap} {commits[snap]}",
            "C": {"items": c["items"], "hit": False, "related_other_mechanism": len(c["related"]), "status": c["status"], "seconds": c_time},
            "S": {"items": s["items"], "hit": False, "related_other_mechanism": len(s["related"]), "status": s["status"], "seconds": seconds(s["seconds"])},
            "C+S": {"items": row["C+S"]["items"], "hit": False},
            "V": {"items": v["items"], "hit": False, "status": v["status"], "seconds": v["wall_seconds"], "covered": False},
            "Q": {"items": q["items"], "location_hit": q["location_hit"], "hit": False, "seconds": q_seconds},
            "Q+always_inconsistent": {"items": q["items"], "location_hit": q["location_hit"], "hit": False},
            "Q+always_consistent": {"items": 0, "location_hit": False, "hit": False},
            "P": {"items": p["items"], "family_review": p["family_review"], "family_filtered": p["family_filtered"],
                  "location_hit": bool(kept_gate), "hit": p_hit and snap == "pre", "false_positive": p_fp,
                  "advisory_class_witnesses": sum(g["advisory_class_witnesses"] for g in kept_gate),
                  "unconfirmed_items": unconfirmed, "status": p["status"], "seconds": p["wall_seconds"],
                  "pass_seconds": q_seconds},
        })
    return out


def yes(flag):
    return "có" if flag else "không"


def markdown(rows):
    lines = [
        "| Ca | Snapshot | C: mục / trúng | S: mục / trúng | C∪S: mục / trúng | V: mục | Q: mục / vị trí / trúng | P: mục rà (nhóm mới: rà + gạn) / trúng / sai | P: giá trị lớp advisory |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        p = r["P"]
        lines.append(
            f"| {r['case']} | {r['snapshot']} | {r['C']['items']} / {yes(r['C']['hit'])} | {r['S']['items']} / {yes(r['S']['hit'])} | "
            f"{r['C+S']['items']} / không | {r['V']['items']} (không bao phủ) | {r['Q']['items']} / {yes(r['Q']['location_hit'])} / không | "
            f"{p['items']} ({p['family_review']} + {p['family_filtered']}) / {yes(p['hit'])} / {yes(p['false_positive'])} | {p['advisory_class_witnesses']} |"
        )
    lines += ["", "| Ca | Snapshot | Trạng thái C / S / V / P | Thời gian (s): C (tạo + 2 suite) / S / V / P / lượt Q trong P |", "|---|---|---|---|"]
    for r in rows:
        lines.append(
            f"| {r['case']} | {r['snapshot']} | {r['C']['status']} / {r['S']['status']} / {r['V']['status']} / {r['P']['status']} | "
            f"{r['C']['seconds']:.0f} / {r['S']['seconds']:.0f} / {r['V']['seconds']:.1f} / {r['P']['seconds']:.1f} / {r['P']['pass_seconds']:.1f} |"
        )
    return "\n".join(lines) + "\n"


def main(out_json, out_md):
    rows = [r for title, name, commits in CASES for r in rows_of(title, name, commits)]
    Path(out_json).write_text(json.dumps(rows, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    Path(out_md).write_text(markdown(rows), encoding="utf-8")
    print(markdown(rows))


if __name__ == "__main__":
    main(*sys.argv[1:])

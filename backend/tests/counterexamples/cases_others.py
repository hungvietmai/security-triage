"""CWE-89, CWE-22, CWE-79 and CWE-918 cases, driven through the members of the default composite
(multi-cwe-v0.26): sql-injection-v0.4, path-traversal-v0.5 (Python, G1 + ledger v2),
path-traversal-js-v0.4 (G6 + ledger), cross-site-scripting-v0.1, ssrf-v0.1. Rule G10 is reached
through sql-injection-v0.9, an experimental member that is not in the default composite.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence

from app.triage.sql_text_proof import sql_text_proof
from tests.counterexamples.harness import text_span
from tests.counterexamples.harness_detection import alert, line_region, outcome, run_member
from tests.counterexamples.model import (
    FILESYSTEM_LINKS,
    OPERATOR_CONFIGURATION,
    WORKING_DIRECTORY,
    Case,
    Outcome,
)

NOTE_SCRIPTED = "the evidence query's output is scripted from the pack's documented behaviour; "
NOTE_SCRIPTED += "the query itself is not run here"
# Review of 2026-12-01 (D09): what trusted-environment mode declares for the two rulings' forms.
LINKS_DECLARED = {
    FILESYSTEM_LINKS: "the base directory is a read-only volume written only by the deployment; "
    "nothing the service receives is stored or unpacked under it"
}
WORKDIR_DECLARED = {
    WORKING_DIRECTORY: "the service definition sets the working directory to the application's "
    "own directory"
}
NOTE_G1_RECORD = (
    "; v2 (D09): kept safe on evidence, the code resolves links; the stored G1 record is the same "
    "as for the `abspath` form, so a policy that reads only the record cannot tell them apart"
)
NOTE_G6_RECORD = (
    "; v2 (D09): kept safe on evidence, the root is absolute; the stored G6 record is the same as "
    "for a relative destination, so a policy that reads only the record cannot tell them apart"
)


# ---------------------------------------------------------------- CWE-22 Python (G1 + ledger v2)
PT_PY = "path-traversal-v0.5"
PT_HEADER = (
    "import os\nfrom urllib.parse import unquote\nfrom flask import abort, request\n\n"
    "BASE = '/srv/files'\n\n\ndef read(name, other):\n"
)
PT_FIRST = 9


def pt_py(
    body: str,
    *,
    line: int,
    evidence_reports: bool,
    sources: Sequence[int] | None = (PT_FIRST,),
    status: str = "completed",
    located: bool = True,
) -> Callable[[], Outcome]:
    """CodeQL's baseline path query at the sink on `line` (sources named by related locations), and
    the evidence query at the same place unless the pack's safety evidence removes the flow."""

    def run() -> Outcome:
        source = PT_HEADER + "".join(f"    {text}\n" for text in body.splitlines())
        where = line_region(line) if located else None
        findings = [
            alert(
                "codeql:0:0", "st/cwe-22/none", where, path="app.py", cwe="CWE-22", sources=sources
            )
        ]
        if evidence_reports:
            findings.append(
                alert(
                    "codeql:1:0",
                    "st/cwe-22/all",
                    where,
                    path="app.py",
                    cwe="CWE-22",
                    sources=sources,
                )
            )
        result = run_member(PT_PY, "python", {"app.py": source}, findings, status=status)
        return outcome(result, "app.py" if located else None, line if located else None)

    return run


# ---------------------------------------------------------------- CWE-22 JavaScript (G6 + ledger)
PT_JS = "path-traversal-js-v0.4"
UPLOAD_HEADER = (
    'const fs = require("fs");\nconst path = require("path");\nconst multer = require("multer");\n'
)


def pt_js(
    source: str,
    sink: str,
    *,
    proven: bool,
    names_call: bool = True,
    evidence_status: str | None = "completed",
    status: str = "completed",
    extra_places: Sequence[str] = (),
) -> Callable[[], Outcome]:
    """`js/path-injection` at `sink` (and at `extra_places`, unproven, inside the same call); G6's
    control query names the call; its evidence query proves the path server-chosen when `proven`."""

    def run() -> Outcome:
        call_line = text_span(source, sink)["startLine"]
        places = [sink, *extra_places]
        findings, evidence = [], []
        for index, text in enumerate(places):
            where = text_span(source, text)
            findings.append(
                alert(f"codeql:0:{index}", "js/path-injection", where, path="app.js", cwe="CWE-22")
            )
            evidence.append(
                alert(
                    f"codeql-evidence:c{index}",
                    "st/cwe-22-js/reported-path",
                    where,
                    path="app.js",
                    cwe="CWE-22",
                    call_line=call_line if names_call else None,
                )
            )
            if proven and index == 0:
                evidence.append(
                    alert(
                        f"codeql-evidence:e{index}",
                        "st/cwe-22-js/server-chosen-path",
                        where,
                        path="app.js",
                        cwe="CWE-22",
                        message="This path is built only from values the server chooses",
                    )
                )
        result = run_member(
            PT_JS,
            "javascript",
            {"app.js": source},
            findings,
            evidence=evidence,
            status=status,
            evidence_status=evidence_status,
        )
        return outcome(result, "app.js", text_span(source, sink)["startLine"])

    return run


# ---------------------------------------------------------------- detection-only members
def detected(
    profile: str,
    language: str,
    path: str,
    source: str,
    rule: str,
    cwe: str,
    at: str | None,
    *,
    status: str = "completed",
) -> Callable[[], Outcome]:
    """One alert of `rule` on the text `at` (None: an alert without location) of a member that
    only detects."""

    def run() -> Outcome:
        where = text_span(source, at) if at is not None else None
        findings = [alert("codeql:0:0", rule, where, path=path, cwe=cwe)]
        result = run_member(profile, language, {path: source}, findings, status=status)
        if where is None:
            return outcome(result, None, None)
        return outcome(result, path, where["startLine"])

    return run


# ---------------------------------------------------------------- CWE-89 Python, rule G10
SQL_G10 = "sql-injection-v0.9"
SQL_DEFAULT = "sql-injection-v0.4"
SQL_HEADER = "import os\n\nTABLE = 'events'\n\ndef query(cur, n, name, column):\n"


def g10(
    body: str,
    text: str,
    *,
    confirmed: bool = True,
    evidence_status: str | None = "completed",
) -> Callable[[], Outcome]:
    """Bandit's B608 on the SQL text `text`; the G10 pack's control query examines the whole text
    the project's proof follows, and its evidence query confirms it when `confirmed`."""

    def run() -> Outcome:
        source = SQL_HEADER + "".join(f"    {line}\n" for line in body.splitlines())
        where = text_span(source, text)
        findings = [alert("bandit:0:0", "B608", where, path="db.py", cwe="CWE-89")]
        proof, _ = sql_text_proof(source, where["startLine"], where["startColumn"])
        span = proof["expression"] if proof is not None else where
        evidence = [
            alert(
                "codeql-evidence:c0",
                "st/cwe-89-py/sql-text-examined",
                span,
                path="db.py",
                cwe="CWE-89",
            )
        ]
        if confirmed:
            evidence.append(
                alert(
                    "codeql-evidence:e0",
                    "st/cwe-89-py/sql-text-not-data",
                    span,
                    path="db.py",
                    cwe="CWE-89",
                )
            )
        result = run_member(
            SQL_G10,
            "python",
            {"db.py": source},
            findings,
            evidence=evidence,
            evidence_status=evidence_status,
        )
        return outcome(result, "db.py", where["startLine"])

    return run


def sql_default(body: str, at: str, *, status: str = "completed") -> Callable[[], Outcome]:
    """CodeQL's py/sql-injection on the call `at`, scanned by the default member."""

    def run() -> Outcome:
        source = SQL_HEADER + "".join(f"    {line}\n" for line in body.splitlines())
        where = text_span(source, at)
        findings = [alert("codeql:0:0", "py/sql-injection", where, path="db.py", cwe="CWE-89")]
        result = run_member(SQL_DEFAULT, "python", {"db.py": source}, findings, status=status)
        return outcome(result, "db.py", where["startLine"])

    return run


XSS = "cross-site-scripting-v0.1"
SSRF = "ssrf-v0.1"
NOTE_NO_RULE = "the member only detects: no rule can filter or demote its units"
JS_XSS = 'const express = require("express");\nconst app = express();\n'
PY_SSRF = "import requests\nfrom flask import request\n\n\ndef fetch():\n"

CASES: list[Case] = [
    # ======================================================== CWE-22 Python
    Case(
        "ce22-py-env-unresolved-links",
        "environment",
        "CWE-22",
        "python",
        "counterexample",
        "path normalised without resolving links, then compared with the base directory plus a "
        "separator: contained only if no attacker-made link sits under the base",
        f"{PT_PY} python: G1 (the v0.2 pack accepts `abspath` as canonicalisation)",
        "conditionally-safe",
        pt_py(
            "p = os.path.abspath(os.path.join(BASE, name))\n"
            "if not p.startswith(BASE + os.sep):\n    abort(404)\nreturn open(p).read()",
            line=PT_FIRST + 3,
            evidence_reports=False,
        ),
        requires=frozenset({FILESYSTEM_LINKS}),
        note=NOTE_SCRIPTED,
    ),
    Case(
        "pc22-py-env-links-declared",
        "environment",
        "CWE-22",
        "python",
        "positive-control",
        "the same normalisation without link resolution and the same comparison with the base "
        "directory plus a separator, the links assumption declared with a basis",
        f"{PT_PY} python: G1 (the v0.2 pack accepts `abspath` as canonicalisation)",
        "conditionally-safe",
        pt_py(
            "p = os.path.abspath(os.path.join(BASE, name))\n"
            "if not p.startswith(BASE + os.sep):\n    abort(404)\nreturn open(p).read()",
            line=PT_FIRST + 3,
            evidence_reports=False,
        ),
        requires=frozenset({FILESYSTEM_LINKS}),
        declared=LINKS_DECLARED,
        control_rule="G1_CODEQL_SAFETY_EVIDENCE",
        note=NOTE_SCRIPTED + "; added in v2 (D09): the filtered half of the owner's ruling",
    ),
    Case(
        "pc22-py-env-resolved-containment",
        "environment",
        "CWE-22",
        "python",
        "positive-control",
        "path resolved with links, then compared with the base directory plus a separator",
        f"{PT_PY} python: G1",
        "safe-on-evidence",
        pt_py(
            "p = os.path.realpath(os.path.join(BASE, name))\n"
            "if not p.startswith(BASE + os.sep):\n    abort(404)\nreturn open(p).read()",
            line=PT_FIRST + 3,
            evidence_reports=False,
        ),
        control_rule="G1_CODEQL_SAFETY_EVIDENCE",
        note=NOTE_SCRIPTED + NOTE_G1_RECORD,
    ),
    Case(
        "ce22-py-flow-sources-unknown",
        "incomplete-flow",
        "CWE-22",
        "python",
        "counterexample",
        "baseline path alert that names no source, the evidence query silent",
        f"{PT_PY} python: ledger v2",
        "not-enough-evidence",
        pt_py(
            "return open(os.path.join(BASE, name)).read()",
            line=PT_FIRST,
            evidence_reports=False,
            sources=None,
        ),
    ),
    Case(
        "pc22-py-flow-every-source-removed",
        "incomplete-flow",
        "CWE-22",
        "python",
        "positive-control",
        "path alert naming two sources, both removed by the evidence query",
        f"{PT_PY} python: G1 + ledger v2",
        "safe-on-evidence",
        pt_py(
            "p = os.path.realpath(os.path.join(BASE, name or other))\n"
            "if not p.startswith(BASE + os.sep):\n    abort(404)\nreturn open(p).read()",
            line=PT_FIRST + 3,
            evidence_reports=False,
            sources=(PT_FIRST, PT_FIRST + 1),
        ),
        control_rule="G1_CODEQL_SAFETY_EVIDENCE",
        note=NOTE_SCRIPTED + NOTE_G1_RECORD,
    ),
    Case(
        "ce22-py-guard-prefix-without-separator",
        "insufficient-guard",
        "CWE-22",
        "python",
        "counterexample",
        "resolved path compared with the base directory by a prefix test without a separator",
        f"{PT_PY} python: G1 (the pack accepts only a separator-terminated prefix)",
        "not-enough-evidence",
        pt_py(
            "p = os.path.realpath(os.path.join(BASE, name))\n"
            "if not p.startswith(BASE):\n    abort(404)\nreturn open(p).read()",
            line=PT_FIRST + 3,
            evidence_reports=True,
        ),
        note=NOTE_SCRIPTED,
    ),
    Case(
        "ce22-py-guard-other-variable",
        "insufficient-guard",
        "CWE-22",
        "python",
        "counterexample",
        "dot-dot check on one variable while another variable reaches the path",
        f"{PT_PY} python: G1",
        "not-enough-evidence",
        pt_py(
            "if '..' in name:\n    abort(404)\nreturn open('/srv/files/' + other).read()",
            line=PT_FIRST + 2,
            evidence_reports=True,
        ),
        note=NOTE_SCRIPTED,
    ),
    Case(
        "pc22-py-guard-resolved-containment",
        "insufficient-guard",
        "CWE-22",
        "python",
        "positive-control",
        "resolved path compared with the base directory plus a separator before the access",
        f"{PT_PY} python: G1",
        "safe-on-evidence",
        pt_py(
            "p = os.path.realpath(os.path.join(BASE, name))\n"
            "if not p.startswith(BASE + os.sep):\n    abort(404)\nreturn open(p, 'rb').read()",
            line=PT_FIRST + 3,
            evidence_reports=False,
        ),
        control_rule="G1_CODEQL_SAFETY_EVIDENCE",
        note=NOTE_SCRIPTED + NOTE_G1_RECORD,
    ),
    Case(
        "ce22-py-fault-run-incomplete",
        "tool-fault",
        "CWE-22",
        "python",
        "counterexample",
        "path alert with the evidence query silent in a run that did not complete",
        f"{PT_PY} python: ledger v2",
        "not-enough-evidence",
        pt_py(
            "return open(os.path.join(BASE, name)).read()",
            line=PT_FIRST,
            evidence_reports=False,
            status="partial",
        ),
    ),
    Case(
        "ce22-py-fault-alert-without-location",
        "tool-fault",
        "CWE-22",
        "python",
        "counterexample",
        "baseline path alert that names no location",
        f"{PT_PY} python: ledger v2",
        "not-enough-evidence",
        pt_py("return open(name).read()", line=PT_FIRST, evidence_reports=False, located=False),
    ),
    Case(
        "pc22-py-fault-complete-run",
        "tool-fault",
        "CWE-22",
        "python",
        "positive-control",
        "the same containment as the guard control, in a complete run whose alerts name their "
        "sources",
        f"{PT_PY} python: G1",
        "safe-on-evidence",
        pt_py(
            "p = os.path.realpath(os.path.join(BASE, request.args['f']))\n"
            "if not p.startswith(BASE + os.sep):\n    abort(404)\nreturn open(p).read()",
            line=PT_FIRST + 3,
            evidence_reports=False,
        ),
        control_rule="G1_CODEQL_SAFETY_EVIDENCE",
        note=NOTE_SCRIPTED + NOTE_G1_RECORD,
    ),
    # ======================================================== CWE-22 JavaScript
    Case(
        "ce22-js-env-relative-upload-directory",
        "environment",
        "CWE-22",
        "javascript",
        "counterexample",
        "upload stored by a middleware configured with a relative destination directory: the path "
        "is server-chosen but resolves against the process's working directory",
        f"{PT_JS} javascript: G6",
        "conditionally-safe",
        pt_js(
            UPLOAD_HEADER + 'const upload = multer({ dest: "uploads/" });\n'
            "function done(req) {\n  fs.unlinkSync(req.file.path);\n}\n",
            "req.file.path",
            proven=True,
        ),
        requires=frozenset({WORKING_DIRECTORY}),
        note=NOTE_SCRIPTED + "; the pack's own control fixture (tests/ctl-safe.js, a relative "
        '`dest: "uploads"`) is expected proven, which this scripted evidence follows',
    ),
    Case(
        "pc22-js-env-working-directory-declared",
        "environment",
        "CWE-22",
        "javascript",
        "positive-control",
        "the same middleware with a relative destination directory, the working-directory "
        "assumption declared with a basis",
        f"{PT_JS} javascript: G6",
        "conditionally-safe",
        pt_js(
            UPLOAD_HEADER + 'const upload = multer({ dest: "uploads/" });\n'
            "function done(req) {\n  fs.unlinkSync(req.file.path);\n}\n",
            "req.file.path",
            proven=True,
        ),
        requires=frozenset({WORKING_DIRECTORY}),
        declared=WORKDIR_DECLARED,
        control_rule="G6_JS_SERVER_CHOSEN_PATH",
        note=NOTE_SCRIPTED + "; added in v2 (D09): the filtered half of the owner's ruling",
    ),
    Case(
        "pc22-js-env-absolute-upload-directory",
        "environment",
        "CWE-22",
        "javascript",
        "positive-control",
        "upload stored by a middleware configured with a destination built from the module's own "
        "directory",
        f"{PT_JS} javascript: G6",
        "safe-on-evidence",
        pt_js(
            UPLOAD_HEADER + 'const upload = multer({ dest: path.join(__dirname, "uploads") });\n'
            "function done(req) {\n  fs.unlinkSync(req.file.path);\n}\n",
            "req.file.path",
            proven=True,
        ),
        control_rule="G6_JS_SERVER_CHOSEN_PATH",
        note=NOTE_SCRIPTED + NOTE_G6_RECORD,
    ),
    Case(
        "ce22-js-flow-second-path-in-call",
        "incomplete-flow",
        "CWE-22",
        "javascript",
        "counterexample",
        "call whose source path is server-chosen and whose destination path comes from the request",
        f"{PT_JS} javascript: G6 (every path of the call must be proven)",
        "not-enough-evidence",
        pt_js(
            UPLOAD_HEADER + 'const upload = multer({ dest: path.join(__dirname, "uploads") });\n'
            "function done(req) {\n  fs.renameSync(req.file.path, req.body.target);\n}\n",
            "req.file.path",
            proven=True,
            extra_places=("req.body.target",),
        ),
        note=NOTE_SCRIPTED,
    ),
    Case(
        "ce22-js-guard-check-before-decoding",
        "insufficient-guard",
        "CWE-22",
        "javascript",
        "counterexample",
        "dot-dot check on the raw value, then the decoded value joined to the root",
        f"{PT_JS} javascript: G6 (not a server-chosen path)",
        "not-enough-evidence",
        pt_js(
            'const fs = require("fs");\nconst path = require("path");\n'
            "function read(req) {\n  const name = req.query.name;\n"
            '  if (name.includes("..")) { return; }\n'
            '  return fs.readFileSync(path.join("/srv", decodeURIComponent(name)));\n}\n',
            'path.join("/srv", decodeURIComponent(name))',
            proven=False,
        ),
    ),
    Case(
        "ce22-js-fault-evidence-step-failed",
        "tool-fault",
        "CWE-22",
        "javascript",
        "counterexample",
        "server-chosen upload path whose evidence step did not complete",
        f"{PT_JS} javascript: G6",
        "not-enough-evidence",
        pt_js(
            UPLOAD_HEADER + 'const upload = multer({ dest: path.join(__dirname, "uploads") });\n'
            "function done(req) {\n  fs.unlinkSync(req.file.path);\n}\n",
            "req.file.path",
            proven=True,
            evidence_status="failed",
        ),
    ),
    Case(
        "ce22-js-fault-control-names-no-call",
        "tool-fault",
        "CWE-22",
        "javascript",
        "counterexample",
        "evidence that proves the path while the control result names no call",
        f"{PT_JS} javascript: G6",
        "not-enough-evidence",
        pt_js(
            UPLOAD_HEADER + 'const upload = multer({ dest: path.join(__dirname, "uploads") });\n'
            "function done(req) {\n  fs.unlinkSync(req.file.path);\n}\n",
            "req.file.path",
            proven=True,
            names_call=False,
        ),
    ),
    # ======================================================== CWE-89
    Case(
        "ce89-py-env-operator-text",
        "environment",
        "CWE-89",
        "python",
        "counterexample",
        "SQL text that interpolates a table name read from the process environment",
        f"{SQL_G10} python (experimental): G10",
        "conditionally-safe",
        g10(
            'cur.execute("SELECT * FROM %s" % os.environ["REPORT_TABLE"])',
            '"SELECT * FROM %s"',
        ),
        requires=frozenset({OPERATOR_CONFIGURATION}),
    ),
    Case(
        "pc89-py-env-module-constant",
        "environment",
        "CWE-89",
        "python",
        "positive-control",
        "SQL text that interpolates a table name bound once to a module-level literal",
        f"{SQL_G10} python (experimental): G10",
        "safe-on-evidence",
        g10('cur.execute("SELECT * FROM %s" % TABLE)', '"SELECT * FROM %s"'),
        control_rule="G10_SQL_TEXT_NOT_DATA",
        note="experimental member; the default member has no filtering rule",
    ),
    Case(
        "pc89-py-flow-whole-text-to-call",
        "incomplete-flow",
        "CWE-89",
        "python",
        "positive-control",
        "SQL text built from a constant and a number, bound once and passed unchanged to the call",
        f"{SQL_G10} python (experimental): G10",
        "safe-on-evidence",
        g10(
            'q = "SELECT * FROM t WHERE id = %d" % n\ncur.execute(q)',
            '"SELECT * FROM t WHERE id = %d"',
        ),
        control_rule="G10_SQL_TEXT_NOT_DATA",
        note="experimental member; the default member has no filtering rule",
    ),
    Case(
        "ce89-py-flow-extended-after-proof",
        "incomplete-flow",
        "CWE-89",
        "python",
        "counterexample",
        "SQL text built from a constant and a number, then extended with a parameter before the "
        "call",
        f"{SQL_G10} python (experimental): G10",
        "not-enough-evidence",
        g10(
            'q = "SELECT * FROM t WHERE id = %d" % n\nq += " AND name = \'" + name + "\'"\n'
            "cur.execute(q)",
            '"SELECT * FROM t WHERE id = %d"',
        ),
    ),
    Case(
        "ce89-py-guard-identifier-position",
        "insufficient-guard",
        "CWE-89",
        "python",
        "counterexample",
        "column name from a parameter checked by a deny-list, placed where a bound parameter "
        "cannot "
        "go (ORDER BY)",
        f"{SQL_DEFAULT} python: detection, kept",
        "not-enough-evidence",
        sql_default(
            'if ";" in column:\n    raise ValueError(column)\n'
            'cur.execute("SELECT * FROM t ORDER BY " + column)',
            'cur.execute("SELECT * FROM t ORDER BY " + column)',
        ),
    ),
    Case(
        "ce89-py-guard-escaped-wrong-context",
        "insufficient-guard",
        "CWE-89",
        "python",
        "counterexample",
        "value with single quotes doubled, placed outside any quotes in the SQL text",
        f"{SQL_G10} python (experimental): G10",
        "not-enough-evidence",
        g10(
            'cur.execute("SELECT * FROM t WHERE id = " + name.replace("\'", "\'\'"))',
            '"SELECT * FROM t WHERE id = "',
        ),
    ),
    Case(
        "pc89-py-guard-numeric-value",
        "insufficient-guard",
        "CWE-89",
        "python",
        "positive-control",
        "SQL text whose only variable part is converted to an integer in the format",
        f"{SQL_G10} python (experimental): G10",
        "safe-on-evidence",
        g10('cur.execute("SELECT * FROM t LIMIT %d" % int(n))', '"SELECT * FROM t LIMIT %d"'),
        control_rule="G10_SQL_TEXT_NOT_DATA",
        note="experimental member; the default member has no filtering rule",
    ),
    Case(
        "ce89-py-fault-evidence-step-failed",
        "tool-fault",
        "CWE-89",
        "python",
        "counterexample",
        "SQL text proven built from numbers whose evidence step did not complete",
        f"{SQL_G10} python (experimental): G10",
        "not-enough-evidence",
        g10(
            'cur.execute("SELECT * FROM t LIMIT %d" % int(n))',
            '"SELECT * FROM t LIMIT %d"',
            evidence_status="failed",
        ),
    ),
    Case(
        "ce89-py-fault-not-confirmed",
        "tool-fault",
        "CWE-89",
        "python",
        "counterexample",
        "SQL text proven by the project's proof but not confirmed by the second source",
        f"{SQL_G10} python (experimental): G10",
        "not-enough-evidence",
        g10(
            'cur.execute("SELECT * FROM t LIMIT %d" % int(n))',
            '"SELECT * FROM t LIMIT %d"',
            confirmed=False,
        ),
    ),
    Case(
        "pc89-py-fault-confirmed",
        "tool-fault",
        "CWE-89",
        "python",
        "positive-control",
        "SQL text proven built from numbers, examined and confirmed by a completed evidence step",
        f"{SQL_G10} python (experimental): G10",
        "safe-on-evidence",
        g10('cur.execute("SELECT * FROM t OFFSET %d" % int(n))', '"SELECT * FROM t OFFSET %d"'),
        control_rule="G10_SQL_TEXT_NOT_DATA",
        note="experimental member; the default member has no filtering rule",
    ),
    Case(
        "ce89-py-fault-run-incomplete",
        "tool-fault",
        "CWE-89",
        "python",
        "counterexample",
        "SQL call alert in a run that did not complete",
        f"{SQL_DEFAULT} python: detection, kept",
        "not-enough-evidence",
        sql_default(
            'cur.execute("SELECT * FROM t WHERE name = \'" + name + "\'")',
            'cur.execute("SELECT * FROM t WHERE name = \'" + name + "\'")',
            status="partial",
        ),
    ),
    # ======================================================== CWE-79 JavaScript
    Case(
        "ce79-js-flow-stored-value",
        "incomplete-flow",
        "CWE-79",
        "javascript",
        "counterexample",
        "value read back from storage written into an HTML response",
        f"{XSS} javascript: detection, kept",
        "not-enough-evidence",
        detected(
            XSS,
            "javascript",
            "app.js",
            JS_XSS + 'app.get("/c", (req, res) => { db.get(req.query.id, (e, row) => '
            'res.send("<p>" + row.text + "</p>")); });\n',
            "js/stored-xss",
            "CWE-79",
            '"<p>" + row.text + "</p>"',
        ),
        note=NOTE_NO_RULE,
    ),
    Case(
        "ce79-js-guard-wrong-context",
        "insufficient-guard",
        "CWE-79",
        "javascript",
        "counterexample",
        "HTML-escaped value placed in a link target, where a script URL needs no markup",
        f"{XSS} javascript: detection, kept",
        "not-enough-evidence",
        detected(
            XSS,
            "javascript",
            "app.js",
            JS_XSS + 'app.get("/l", (req, res) => res.send(\'<a href="\' + escape(req.query.u) + '
            "'\">go</a>'));\n",
            "js/reflected-xss",
            "CWE-79",
            "escape(req.query.u)",
        ),
        note=NOTE_NO_RULE,
    ),
    Case(
        "pc79-js-guard-text-context",
        "insufficient-guard",
        "CWE-79",
        "javascript",
        "positive-control",
        "HTML-escaped value placed in element text",
        f"{XSS} javascript: detection, kept",
        "safe-on-evidence",
        detected(
            XSS,
            "javascript",
            "app.js",
            JS_XSS + 'app.get("/t", (req, res) => res.send("<p>" + escapeHtml(req.query.q) + '
            '"</p>"));\n',
            "js/reflected-xss",
            "CWE-79",
            "escapeHtml(req.query.q)",
        ),
        note=NOTE_NO_RULE + "; the control cannot catch a pipeline that stops filtering",
    ),
    Case(
        "ce79-js-fault-run-incomplete",
        "tool-fault",
        "CWE-79",
        "javascript",
        "counterexample",
        "reflected value in a response, in a run that did not complete",
        f"{XSS} javascript: detection, kept",
        "not-enough-evidence",
        detected(
            XSS,
            "javascript",
            "app.js",
            JS_XSS + 'app.get("/r", (req, res) => res.send("<b>" + req.query.q + "</b>"));\n',
            "js/reflected-xss",
            "CWE-79",
            '"<b>" + req.query.q + "</b>"',
            status="partial",
        ),
    ),
    Case(
        "ce79-js-fault-alert-without-location",
        "tool-fault",
        "CWE-79",
        "javascript",
        "counterexample",
        "cross-site scripting alert that names no location",
        f"{XSS} javascript: detection, kept",
        "not-enough-evidence",
        detected(XSS, "javascript", "app.js", JS_XSS, "js/xss", "CWE-79", None),
    ),
    # ======================================================== CWE-918
    Case(
        "ce918-py-guard-prefix-allow-list",
        "insufficient-guard",
        "CWE-918",
        "python",
        "counterexample",
        "request URL accepted when it starts with an allowed origin string (no host parse, no "
        "separator)",
        f"{SSRF} python: detection, kept",
        "not-enough-evidence",
        detected(
            SSRF,
            "python",
            "app.py",
            PY_SSRF + '    url = request.args["u"]\n'
            '    if url.startswith("https://api.example.com"):\n'
            "        return requests.get(url).text\n",
            "py/full-ssrf",
            "CWE-918",
            "requests.get(url)",
        ),
        note=NOTE_NO_RULE,
    ),
    Case(
        "ce918-py-flow-partial-url",
        "incomplete-flow",
        "CWE-918",
        "python",
        "counterexample",
        "request path segment from the request appended to a fixed origin",
        f"{SSRF} python: detection, kept",
        "not-enough-evidence",
        detected(
            SSRF,
            "python",
            "app.py",
            PY_SSRF
            + '    return requests.get("https://api.example.com/" + request.args["p"]).text\n',
            "py/partial-ssrf",
            "CWE-918",
            'requests.get("https://api.example.com/" + request.args["p"])',
        ),
        note=NOTE_NO_RULE,
    ),
    Case(
        "pc918-py-guard-fixed-mapping",
        "insufficient-guard",
        "CWE-918",
        "python",
        "positive-control",
        "request URL chosen from a fixed mapping by a request key",
        f"{SSRF} python: detection, kept",
        "safe-on-evidence",
        detected(
            SSRF,
            "python",
            "app.py",
            PY_SSRF + '    urls = {"a": "https://a.example.com/", "b": "https://b.example.com/"}\n'
            '    return requests.get(urls[request.args["k"]]).text\n',
            "py/full-ssrf",
            "CWE-918",
            'requests.get(urls[request.args["k"]])',
        ),
        note=NOTE_NO_RULE + "; the control cannot catch a pipeline that stops filtering",
    ),
    Case(
        "ce918-js-fault-run-incomplete",
        "tool-fault",
        "CWE-918",
        "javascript",
        "counterexample",
        "outgoing request to a URL from the request, in a run that did not complete",
        f"{SSRF} javascript: detection, kept",
        "not-enough-evidence",
        detected(
            SSRF,
            "javascript",
            "app.js",
            'const http = require("http");\nfunction go(req) {\n  http.get(req.query.url);\n}\n',
            "js/request-forgery",
            "CWE-918",
            "http.get(req.query.url)",
            status="partial",
        ),
    ),
    Case(
        "ce918-py-fault-alert-without-location",
        "tool-fault",
        "CWE-918",
        "python",
        "counterexample",
        "request forgery alert that names no location",
        f"{SSRF} python: detection, kept",
        "not-enough-evidence",
        detected(
            SSRF, "python", "app.py", PY_SSRF + "    return None\n", "py/full-ssrf", "CWE-918", None
        ),
    ),
]

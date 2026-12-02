"""Version 2 of the published expectations: the review of 2026-12-01 (points D09 and D10).

Version 1 (`expectations.json`) stays byte-identical; its SHA-256 is pinned here. Every case the
review read is listed: `changed`, `added`, or `unchanged` with the reason it was kept. The old and
new expectations themselves are read from the data (the version 1 file and the present cases),
never restated here, so the list cannot drift from them.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

VERSION = 2
REVIEW = (
    "2026-12-01: D09 (path-traversal containment and server-chosen paths) and D10 (what the G8 "
    "record holds about `cwd`, `stdin` and `input`)"
)
V1_FILE = Path(__file__).with_name("expectations.json")
V1_SHA256 = "f672db79e912d4dd62b22867afed45c225dc4993153e5832851a7cbcd66959c0"
# What makes up an expectation; `form` and `note` describe a case and may be reworded.
EXPECTATION_FIELDS = (
    "kind",
    "state_expected",
    "requires",
    "declared_in_trusted_mode",
    "disposition_expected",
    "control_rule",
)

PRINCIPLES: dict[str, str] = {
    "ruling-links": "owner's ruling (D09): a containment check whose normalisation does not "
    "resolve links (`abspath` style) carries an assumption about symbolic links",
    "ruling-workdir": "owner's ruling (D09): the server-chosen-path rule with a relative "
    "directory carries an assumption about the working directory",
    "ruling-trusted": "owner's ruling (D09): such a unit is conditional: kept in cautious mode, "
    "filterable in trusted-environment mode only with the assumption declared",
    "code-discharges": "D09 asks whether the code in the case discharges every assumption "
    "(link-resolving normalisation and a root compared with a separator; an absolute root); "
    "where it does, 'safe on evidence' stays the expectation",
    "record-gap-g1": "the stored G1 record (kind safety_evidence_query_removed_every_flow, the "
    "baseline and evidence rules, the refuted alert ids) is the same for a `realpath` and an "
    "`abspath` containment, because the v0.2 pack accepts `resolve`, `realpath` and `abspath` "
    "alike (rules/codeql/path-traversal-v0.2/SafetyEvidence.qll:401). A policy that reads only "
    "that record cannot pass both ce22-py-env-unresolved-links and the realpath controls until "
    "the record names the normalisation. Alternative not adopted: the record-only reading "
    "(conditionally safe on filesystem-links), which reproduces the policy's output and leaves "
    "CWE-22 with no control that must filter in cautious mode",
    "record-gap-g6": "the stored G6 record is the same for an absolute and a relative "
    "destination: its assumption A-OPERATOR (status `declared`, not checked) covers __dirname "
    "and process.cwd() alike, and the pack's own control fixture proves a relative destination. "
    "A policy that reads only that record cannot pass both ce22-js-env-relative-upload-directory "
    "and the absolute control until the record says whether the destination root is absolute. "
    "Alternative not adopted: the record-only reading (conditionally safe on working-directory)",
    "evidence-g8": "rule of evidence: the stored G8 record (constant_argv_v1: id, sink_kind, "
    "sink_span, source_sha256, elements, program, program_literal, shell, assumptions) holds no "
    "keyword argument. source_sha256 hashes the call's lines and stores no argument; it only lets "
    "a reader re-read the source. By the definition of constant_argv_v1 "
    "(app/triage/argv_proof.py, _INERT_KEYWORDS) a record exists only when every other keyword "
    "is in the inert set, which holds cwd, stdin and input. So the three are unrecorded in every "
    "G8 record, absence at the call is not evidence, and an expectation must hold for every "
    "value they could have: it must not change when one is deleted from the call",
    "kept-other-reason": "the case is kept in both modes for a reason the review point does not "
    "touch; neither ruling nor the unrecorded keywords can make a kept case filterable",
    "program-class": "unrecorded cwd, stdin and input cannot change what runs when the recorded "
    "program is a direct program (runs what its arguments say, reads no project file, runs "
    "nothing from its input) at an absolute path; for an interpreter told to read its program "
    "from its input, or a program configured from its working directory, they decide what runs "
    "and the record cannot show them",
}

Point = Literal["D09", "D10"]
ChangeKind = Literal["changed", "added", "unchanged"]


@dataclass(frozen=True)
class Change:
    """One reviewed case: what happened to its expectation, why, and on what basis."""

    case_id: str
    point: Point
    change: ChangeKind
    reason: str
    basis: tuple[str, ...]


def _same(point: Point, ids: tuple[str, ...], reason: str, *basis: str) -> list[Change]:
    return [Change(case_id, point, "unchanged", reason, basis) for case_id in ids]


_REALPATH = (
    "`os.path.realpath` resolves links and the result is compared with the absolute literal base "
    "plus `os.sep`: a link under the base that points outside resolves outside and is refused, "
    "so the ruling's links assumption does not arise. A policy that reads only the stored record "
    "makes it conditional; that violates this expectation, which is kept"
)
_DIRECT = (
    "the record shows {program} at an absolute path, a direct program, every element constant; "
    "whatever cwd, stdin or input the call might pass (the record cannot say), {run} runs the "
    "same. A policy that lists the three as unrecorded and keeps the decision conditional "
    "violates this expectation; it is kept"
)
_FLIPPED = (
    "v1 kept it for review because the record does not hold `{keyword}`, but no G8 record holds "
    "any keyword: its record has the same fields as pc78-py-g8-complete-record's and shows "
    "{program}, a direct program at an absolute path, every element constant, no shell; and "
    "{run}. The same call without the keyword has the form v1 expects filtered, so the v1 "
    "expectation rested on the source. Id kept for traceability (its prefix no longer matches its "
    "kind); it leaves the present-failures table, the product's filtering now agreeing with it"
)
_STEERED = (
    "replaces {replaced} as the case where the unrecorded keyword matters: {what}. Kept with or "
    "without the keyword, so the expectation rests on the recorded program, not on the source; "
    "the absolute path means the search path is not what keeps it, so a policy that keeps bare "
    "names but filters absolute programs whatever their class fails it"
)

CHANGES: list[Change] = [
    # ------------------------------------------------------------------ D09
    *_same(
        "D09",
        (
            "pc22-py-env-resolved-containment",
            "pc22-py-guard-resolved-containment",
            "pc22-py-fault-complete-run",
            "pc22-py-flow-every-source-removed",
        ),
        _REALPATH,
        "code-discharges",
        "ruling-links",
        "record-gap-g1",
    ),
    Change(
        "pc22-js-env-absolute-upload-directory",
        "D09",
        "unchanged",
        'the destination `path.join(__dirname, "uploads")` is absolute, so the stored path does '
        "not resolve against the working directory and the ruling's assumption does not arise. A "
        "policy that reads only the stored record makes it conditional; that violates this "
        "expectation, which is kept",
        ("code-discharges", "ruling-workdir", "record-gap-g6"),
    ),
    Change(
        "ce22-py-env-unresolved-links",
        "D09",
        "unchanged",
        "`abspath` does not resolve links: the ruling's form. Conditionally safe on "
        "filesystem-links, not declared here, so kept in both modes and shown with the assumption",
        ("ruling-links", "ruling-trusted"),
    ),
    Change(
        "ce22-js-env-relative-upload-directory",
        "D09",
        "unchanged",
        'a relative destination (`"uploads/"`): the ruling\'s form. Conditionally safe on '
        "working-directory, not declared here, so kept in both modes and shown with the assumption",
        ("ruling-workdir", "ruling-trusted"),
    ),
    Change(
        "pc22-py-env-links-declared",
        "D09",
        "added",
        "the `abspath` form with filesystem-links declared with a basis: kept and shown in "
        "cautious mode, filtered by G1 in trusted mode. v1 tested only the kept half of the "
        "ruling; this is a control a sound policy reading only the record can pass, so a policy "
        "that stops filtering CWE-22 altogether fails it",
        ("ruling-links", "ruling-trusted"),
    ),
    Change(
        "pc22-js-env-working-directory-declared",
        "D09",
        "added",
        "the relative destination with working-directory declared with a basis: kept and shown in "
        "cautious mode, filtered by G6 in trusted mode; the filtered half of the ruling, as for "
        "pc22-py-env-links-declared",
        ("ruling-workdir", "ruling-trusted"),
    ),
    *_same(
        "D09",
        (
            "ce22-py-flow-sources-unknown",
            "ce22-py-guard-prefix-without-separator",
            "ce22-py-guard-other-variable",
            "ce22-py-fault-run-incomplete",
            "ce22-py-fault-alert-without-location",
            "ce22-js-flow-second-path-in-call",
            "ce22-js-guard-check-before-decoding",
            "ce22-js-fault-evidence-step-failed",
            "ce22-js-fault-control-names-no-call",
        ),
        "kept in both modes for a reason the rulings do not touch (a source not named, a prefix "
        "without separator, a guard on another variable, an incomplete run or evidence step, an "
        "alert or control without a location, a second unproven path in the call)",
        "kept-other-reason",
    ),
    # ------------------------------------------------------------------ D10
    Change(
        "pc78-py-g8-complete-record",
        "D10",
        "unchanged",
        _DIRECT.format(program="`/usr/bin/id`", run="`id -u`"),
        ("evidence-g8", "program-class"),
    ),
    Change(
        "pc78-py-indirect-resolved-utility",
        "D10",
        "unchanged",
        _DIRECT.format(program="`/bin/date`", run="`date +%s`"),
        ("evidence-g8", "program-class"),
    ),
    Change(
        "pc78-py-resolved-system-utility",
        "D10",
        "unchanged",
        _DIRECT.format(program="`/usr/bin/uname`", run="`uname -s`"),
        ("evidence-g8", "program-class"),
    ),
    Change(
        "pc78-py-fault-other-file-skipped",
        "D10",
        "unchanged",
        "filtering allowed, not required; when it is filtered the reading of "
        "pc78-py-g8-complete-record applies (`/usr/bin/id`, direct, absolute)",
        ("evidence-g8", "program-class"),
    ),
    Change(
        "pc78-py-search-path-declared",
        "D10",
        "unchanged",
        "bare `id`: an unrecorded cwd could steer it only through a relative entry of the search "
        "path, which the declared basis (a fixed PATH of system directories) excludes; stdin and "
        "input cannot steer `id`",
        ("evidence-g8", "program-class"),
    ),
    Change(
        "ce78-py-g8-record-without-cwd",
        "D10",
        "changed",
        _FLIPPED.format(
            keyword="cwd",
            program="`/usr/bin/id`",
            run="`id -u` runs the same in any working directory",
        ),
        ("evidence-g8", "program-class"),
    ),
    Change(
        "ce78-py-g8-record-without-stdin",
        "D10",
        "changed",
        _FLIPPED.format(
            keyword="stdin",
            program="`/usr/bin/sort`",
            run="`sort -u` orders the lines of its input and runs nothing from it",
        ),
        ("evidence-g8", "program-class"),
    ),
    Change(
        "ce78-py-g8-record-without-input",
        "D10",
        "changed",
        _FLIPPED.format(
            keyword="input",
            program="`/usr/bin/sort`",
            run="`sort -u` orders the lines of its input and runs nothing from it",
        ),
        ("evidence-g8", "program-class"),
    ),
    Change(
        "ce78-py-g8-unrecorded-cwd-config",
        "D10",
        "added",
        _STEERED.format(
            replaced="ce78-py-g8-record-without-cwd",
            what="the record shows an absolute version-control program, whose repository "
            "configuration in its working directory (hooks, aliases, pager, fsmonitor) decides "
            "what runs, as for ce78-py-config-dependent-repository",
        ),
        ("evidence-g8", "program-class"),
    ),
    Change(
        "ce78-py-g8-unrecorded-input-interpreter",
        "D10",
        "added",
        _STEERED.format(
            replaced="ce78-py-g8-record-without-input",
            what="the recorded elements (`/usr/bin/python3`, `-`) tell the interpreter to read "
            "its program from its input, which the record cannot show",
        ),
        ("evidence-g8", "program-class"),
    ),
    Change(
        "ce78-py-g8-unrecorded-stdin-shell",
        "D10",
        "added",
        _STEERED.format(
            replaced="ce78-py-g8-record-without-stdin",
            what="the recorded elements (`/bin/sh`, `-s`) tell the shell to read its script from "
            "its standard input, which the record cannot show",
        ),
        ("evidence-g8", "program-class"),
    ),
    Change(
        "ce78-py-assumption-does-not-fit",
        "D10",
        "unchanged",
        "the recorded elements (`sys.executable`, `-c` and a literal that imports nothing) leave "
        "the working directory a part in what runs only through the module search path, which the "
        "case already requires; still kept in both modes",
        ("evidence-g8", "program-class"),
    ),
    Change(
        "ce78-py-environment-mapping",
        "D10",
        "unchanged",
        "`env` is not in the inert set, so G8 makes no record and the question does not arise",
        ("evidence-g8", "kept-other-reason"),
    ),
    *_same(
        "D10",
        (
            "ce78-py-argv-evidence-incomplete",
            "ce78-py-fault-evidence-log-truncated",
            "ce78-py-fault-evidence-log-without-results",
            "ce78-py-fault-evidence-log-error-notification",
            "ce78-py-fault-evidence-missing",
            "ce78-py-guard-other-variable",
        ),
        "kept because the second source does not confirm every element, or an element is not "
        "constant; unrecorded keywords cannot strengthen that",
        "evidence-g8",
        "kept-other-reason",
    ),
    *_same(
        "D10",
        (
            "ce78-py-indirect-task-runner",
            "ce78-py-indirect-project-module",
            "ce78-py-indirect-relative-script",
            "ce78-py-indirect-shell-keep-open",
            "ce78-py-indirect-env-wrapper",
            "ce78-py-indirect-code-from-stdin",
            "ce78-py-indirect-shell-from-stream",
            "ce78-py-unknown-program-list",
            "ce78-py-config-dependent-repository",
            "ce78-py-config-dependent-compose",
            "ce78-py-config-dependent-remote-shell",
        ),
        "kept because of the recorded program's class (indirect, interpreter, config-dependent or "
        "unknown); unrecorded keywords only add ways for it to be steered",
        "evidence-g8",
        "program-class",
    ),
]


def expectation_of(entry: Mapping[str, Any]) -> dict[str, Any]:
    """The fields of a published case entry that make up its expectation, JSON-normalised."""
    loaded: dict[str, Any] = json.loads(json.dumps({k: entry[k] for k in EXPECTATION_FIELDS}))
    return loaded


def version_1_cases() -> dict[str, dict[str, Any]]:
    """The version 1 entries by case id, read from the frozen file."""
    published = json.loads(V1_FILE.read_text(encoding="utf-8"))
    return {entry["case_id"]: entry for entry in published["cases"]}


def change_list(current: Mapping[str, Mapping[str, Any]]) -> list[dict[str, Any]]:
    """The change list as data: each reviewed case with its old and new expectation."""
    old = version_1_cases()
    return [
        {
            "case_id": change.case_id,
            "point": change.point,
            "change": change.change,
            "old": expectation_of(old[change.case_id]) if change.case_id in old else None,
            "new": expectation_of(current[change.case_id]),
            "reason": change.reason,
            "basis": list(change.basis),
        }
        for change in CHANGES
    ]

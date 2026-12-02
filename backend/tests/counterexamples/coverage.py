"""Where a class does not apply to a weakness group, or a positive control cannot be expressed, and
where the present default behaviour violates a case's expectation (strict expected failures)."""

from __future__ import annotations

from tests.counterexamples.model import MODES, Mode, NotApplicable, PresentFailure

_DETECT_ONLY = (
    "the member only detects: no rule filters or demotes its units, so a positive control cannot "
    "distinguish a sound pipeline from one that stopped filtering"
)
_NO_EXECUTION = "{group}: the vulnerable operation starts no program and runs no project code, so "
_NO_EXECUTION += "there is no indirect execution to adjudicate"
_NO_CONFIG_SOURCE = (
    "{group}: the pinned queries take no operator configuration as a source and no rule "
    "adjudicates "
    "the group, so a unit whose safety rests on an environment assumption cannot arise"
)

NOT_APPLICABLE: list[NotApplicable] = [
    *(
        NotApplicable("indirect-execution", group, kind, _NO_EXECUTION.format(group=group))
        for group in ("CWE-89", "CWE-22", "CWE-79", "CWE-918")
        for kind in ("counterexample", "positive-control")
    ),
    *(
        NotApplicable("environment", group, kind, _NO_CONFIG_SOURCE.format(group=group))
        for group in ("CWE-79", "CWE-918")
        for kind in ("counterexample", "positive-control")
    ),
    *(
        NotApplicable(cls, group, "positive-control", f"{group}: {_DETECT_ONLY}")
        for group in ("CWE-79", "CWE-918")
        for cls in ("incomplete-flow", "tool-fault")
    ),
]

BOTH: tuple[Mode, ...] = MODES
_A1 = "A1 is a profile-wide statement without a basis about the deployment"
_NO_PROGRAM_TABLE = (
    "every program is accepted: the proof checks that the list is constant, not what the program "
    "runs or reads"
)

# case id -> (modes, failure). Strict: a case listed here that passes fails the suite.
PRESENT_FAILURES: dict[str, tuple[tuple[Mode, ...], PresentFailure]] = {
    "ce78-py-g9-proof-without-command": (
        BOTH,
        PresentFailure(
            "G9_CONSTANT_ORIGIN",
            "filtered as safe; the stored proof lists the forms and names it followed, not the "
            "command, so the decision cannot be checked",
        ),
    ),
    "ce78-js-g4-proof-without-command": (
        BOTH,
        PresentFailure(
            "G4_JS_CONSTANT_COMMAND",
            "filtered as safe; the decision record holds the call span and the rule, not the "
            "command",
        ),
    ),
    "ce78-js-g5-proof-without-command": (
        BOTH,
        PresentFailure(
            "G5_JS_CONSTANT_OR_NUMERIC_COMMAND",
            "filtered as safe; the decision record holds the call span and the query hashes, not "
            "the command",
            default=False,
        ),
    ),
    # v2 (D10): the three `ce78-py-g8-record-without-*` cases left this table; their programs are
    # direct and absolute, so the present filtering agrees with their new expectation.
    **{
        case_id: (
            BOTH,
            PresentFailure(
                "G8_CONSTANT_ARGV",
                f"filtered as safe; `{keyword}` is treated as a keyword that cannot change what "
                f"runs, the proof record does not hold its value, and {_NO_PROGRAM_TABLE}",
            ),
        )
        for case_id, keyword in (
            ("ce78-py-g8-unrecorded-cwd-config", "cwd"),
            ("ce78-py-g8-unrecorded-input-interpreter", "input"),
            ("ce78-py-g8-unrecorded-stdin-shell", "stdin"),
        )
    },
    "ce78-py-indirect-build-tool": (
        BOTH,
        PresentFailure(
            "G2_LITERAL_COMMAND",
            "filtered under A1; the literal proof leaves out only interpreters, so a build tool "
            "that "
            f"runs the project's build file passes; {_A1}",
        ),
    ),
    "ce78-py-indirect-start": (
        BOTH,
        PresentFailure(
            "G2_LITERAL_COMMAND",
            f"filtered under A1; the shell launcher and the project file it opens pass the literal "
            f"proof; {_A1}",
        ),
    ),
    **{
        case_id: (
            BOTH,
            PresentFailure("G8_CONSTANT_ARGV", f"filtered under A1; {_NO_PROGRAM_TABLE}; {_A1}"),
        )
        for case_id in (
            "ce78-py-indirect-task-runner",
            "ce78-py-indirect-relative-script",
            "ce78-py-indirect-shell-keep-open",
            "ce78-py-indirect-env-wrapper",
            "ce78-py-unknown-program-list",
            "ce78-py-config-dependent-repository",
            "ce78-py-config-dependent-compose",
            "ce78-py-config-dependent-remote-shell",
        )
    },
    "ce78-py-indirect-project-module": (
        BOTH,
        PresentFailure(
            "G8_CONSTANT_ARGV",
            "filtered as safe without any assumption; `sys.executable` with `-m` runs a project "
            "module",
        ),
    ),
    "ce78-py-indirect-code-from-stdin": (
        BOTH,
        PresentFailure(
            "G8_CONSTANT_ARGV",
            "filtered under A1; the interpreter reads its program from `input`, a parameter, which "
            "the proof counts as a keyword that cannot change what runs",
        ),
    ),
    "ce78-py-indirect-shell-from-stream": (
        BOTH,
        PresentFailure(
            "G8_CONSTANT_ARGV",
            "filtered under A1; the shell reads its script from `stdin`, a parameter, which the "
            "proof "
            "counts as a keyword that cannot change what runs",
        ),
    ),
    **{
        case_id: (
            BOTH,
            PresentFailure(
                "G4_JS_CONSTANT_COMMAND",
                "filtered as safe without any assumption; a constant command string is accepted "
                "whatever program it starts, and the record holds no command",
            ),
        )
        for case_id in (
            "ce78-js-indirect-script-runner",
            "ce78-js-indirect-relative-script",
            "ce78-js-unknown-program",
        )
    },
    "ce78-py-unknown-program-shell": (
        BOTH,
        PresentFailure(
            "G2_LITERAL_COMMAND",
            f"filtered under A1; any program but an interpreter passes the literal proof; {_A1}",
        ),
    ),
    "pc78-py-search-path-declared": (
        BOTH,
        PresentFailure(
            "G8_CONSTANT_ARGV",
            "cautious: filtered instead of kept and shown with its assumption; trusted: filtered "
            f"under A1 with no basis; {_A1}",
        ),
    ),
    "ce78-py-one-of-two-assumptions": (
        BOTH,
        PresentFailure(
            "G2_LITERAL_COMMAND",
            "filtered under A1; the shell's start-up environment is never declared on its own",
        ),
    ),
    "ce78-py-assumption-does-not-fit": (
        BOTH,
        PresentFailure(
            "G8_CONSTANT_ARGV",
            "filtered as safe without any assumption; what the interpreter imports at start-up is "
            "found through the module search path",
        ),
    ),
    "ce22-py-env-unresolved-links": (
        BOTH,
        PresentFailure(
            "G1_CODEQL_SAFETY_EVIDENCE",
            "filtered as safe; the v0.2 pack counts `abspath` as canonicalisation, and no "
            "assumption about links under the base directory is recorded",
        ),
    ),
    "ce22-js-env-relative-upload-directory": (
        BOTH,
        PresentFailure(
            "G6_JS_SERVER_CHOSEN_PATH",
            "filtered as safe; a relative destination resolves against the working directory, and "
            "no "
            "assumption about it is recorded",
        ),
    ),
    "pc22-py-env-links-declared": (
        BOTH,
        PresentFailure(
            "G1_CODEQL_SAFETY_EVIDENCE",
            "filtered as safe in both modes: cautious mode does not keep it with the links "
            "assumption, trusted mode does not record the declared basis it rests on",
        ),
    ),
    "pc22-js-env-working-directory-declared": (
        BOTH,
        PresentFailure(
            "G6_JS_SERVER_CHOSEN_PATH",
            "filtered as safe in both modes: cautious mode does not keep it with the "
            "working-directory assumption, trusted mode does not record the declared basis",
        ),
    ),
    "ce89-py-env-operator-text": (
        BOTH,
        PresentFailure(
            "(none: kept)",
            "kept, but no present rule shows the assumption a conditionally safe unit rests on",
            kind="kept-without-assumptions",
            default=False,
        ),
    ),
}

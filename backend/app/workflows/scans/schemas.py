"""Scan API models. Sources are named, never given as URLs: the server builds every URL."""

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.core.pagination import Page
from app.core.schemas import InputSchema, ReadSchema
from app.scanners.sources import validate_github, validate_npm
from app.workflows.data_lifecycle.schemas import LifecycleRead

Tier = Literal["P1", "P2", "U", "P3", "P4"]
TIERS: tuple[Tier, ...] = ("P1", "P2", "U", "P3", "P4")  # queue order, for display only
Tool = Literal["semgrep", "bandit", "eslint", "codeql"]
# "filtered": the candidate met a filter condition of its family, so it left the main review
# list and is kept on file. It is evidence against the alert, not a verified false positive.
# "out_of_scope": the unit lies in a file its family's declared review scope leaves out (test code
# for review-scope-v1). It is stored and traceable to SARIF, but neither reviewed nor filtered.
Disposition = Literal["review", "filtered", "out_of_scope"]
# The list a unit of review disposition sits on (bandit-base-list-v1): the "review" list or the
# "reference" list. A unit of a scan written without lists is on the review list.
ReviewListName = Literal["review", "reference"]
# Known reason codes: "semgrep_only" and "values_not_data_proven" (bandit-base-list-v1).
# evidence-list-v1 writes a free-text reason, so the field is a string.
DispositionCount = Literal["review", "filtered", "out_of_scope", "reference"]
# The order of a scan's unit list: the queue (tier, then unit key) or the evidence order.
ReviewOrder = Literal["queue", "evidence", "placement"]
# An analysis family of a scan; "unassigned" holds findings whose family could not be named.
FamilyName = Literal[
    "command-injection",
    "path-traversal",
    "sql-injection",
    "cross-site-scripting",
    "ssrf",
    "path-traversal-js",
    "parser-differential",
    "unassigned",
]
# What the evidence says about a unit. This is not the scan's status and not the filter
# decision (`disposition`): only "refuted" ever leads to "filtered".
#   refuted         a tool's evidence shows the alerts are false;
#   not_refuted     evidence was examined and does not refute the alerts, or contradicts it;
#   insufficient    no evidence, or evidence without the confirmation a filter rule needs;
#   unavailable     the run or an evidence step was incomplete, so nothing could be checked;
#   not_applicable  the unit has no analysis family, so no filter condition applies;
#   not_assessed    a scan written before filtering existed.
EvidenceState = Literal[
    "refuted", "not_refuted", "insufficient", "unavailable", "not_applicable", "not_assessed"
]
# A scan's state (app.workflows.scans.lifecycle). "queued" and "running" are the only states a
# scan leaves; the five terminal ones are never merged:
#   completed    every step completed;
#   partial      some steps did not complete; the results of the others are stored;
#   failed       ended with an error, or never started; no result;
#   interrupted  stopped from outside before it finished (its worker died or restarted, its lease
#                ran out, the processing time limit was reached); no result;
#   cancelled    cancelled by the user; no result.
ScanStatus = Literal[
    "queued", "running", "completed", "partial", "failed", "interrupted", "cancelled"
]


class NpmSource(InputSchema):
    kind: Literal["npm"]
    package: str = Field(max_length=214, examples=["curling"])
    version: str = Field(max_length=256, description="Exact SemVer version", examples=["0.2.0"])

    @model_validator(mode="after")
    def valid_coordinates(self) -> Self:
        validate_npm(self.package, self.version)
        return self


class GitHubSource(InputSchema):
    kind: Literal["github"]
    owner: str = Field(max_length=39)
    repo: str = Field(max_length=100)
    commit: str = Field(min_length=40, max_length=40, description="Full commit SHA-1")

    @model_validator(mode="after")
    def valid_coordinates(self) -> Self:
        validate_github(self.owner, self.repo, self.commit)
        return self


class SnapshotSource(InputSchema):
    """A source snapshot the project already holds: an upload, or a named source scanned before."""

    kind: Literal["snapshot"]
    snapshot_id: uuid.UUID


class ScanCreate(InputSchema):
    source: Annotated[NpmSource | GitHubSource | SnapshotSource, Field(discriminator="kind")]
    profile: Literal[
        "command-injection-v0.1",
        "command-injection-v0.2",
        "command-injection-v0.3",
        "command-injection-v0.4",
        "command-injection-v0.5",
        "command-injection-v0.6",
        "command-injection-v0.7",
        "command-injection-v0.8",
        "command-injection-v0.9",
        "command-injection-v0.10",
        "command-injection-v0.11",
        "command-injection-v0.12",
        "path-traversal-v0.2",
        "path-traversal-v0.4",
        "path-traversal-v0.5",
        "multi-cwe-v0.1",
        "multi-cwe-v0.2",
        "multi-cwe-v0.3",
        "multi-cwe-v0.4",
        "multi-cwe-v0.5",
        "multi-cwe-v0.6",
        "multi-cwe-v0.7",
        "multi-cwe-v0.8",
        "multi-cwe-v0.9",
        "multi-cwe-v0.10",
        "multi-cwe-v0.11",
        "multi-cwe-v0.12",
        "multi-cwe-v0.13",
        "multi-cwe-v0.14",
        "multi-cwe-v0.15",
        "multi-cwe-v0.16",
        "multi-cwe-v0.17",
        "multi-cwe-v0.18",
        "multi-cwe-v0.19",
        "multi-cwe-v0.20",
        "multi-cwe-v0.21",
        "multi-cwe-v0.22",
        "multi-cwe-v0.23",
        "multi-cwe-v0.24",
        "multi-cwe-v0.25",
        "multi-cwe-v0.31",
        "multi-cwe-v0.32",
        "multi-cwe-v0.26",
        "multi-cwe-v0.27",
        "minimal-v0.1",
        "minimal-v0.2",
        "minimal-v0.3",
    ] = Field(
        # The application's default since 2026-12-15 (before: command-injection-v0.1, which a
        # client that relies on it must now name).
        default="minimal-v0.3",
        description="command-injection-v0.1: CWE-78, JavaScript and Python, Semgrep and "
        "CodeQL, priority policy v0.1. command-injection-v0.2: the same with Bandit "
        "(Python) and eslint-plugin-security (JavaScript/TypeScript) added to the "
        "screening step, priority policy v0.2. command-injection-v0.3: v0.2 with the "
        "JavaScript sink locator v1, a Semgrep target selection the scanned source cannot "
        "change, and a constant-command filter rule for JavaScript/TypeScript. "
        "command-injection-v0.4 (experimental): v0.3 with a CodeQL evidence pack for "
        "JavaScript/TypeScript that proves an exec or execSync command line built only from "
        "constants and numbers (filter rule G5). command-injection-v0.5: v0.3 with Bandit "
        "writing JSON that the pass converts to SARIF (Bandit 1.9.4's SARIF formatter can fail "
        "and lose the run; a file Bandit skipped makes the pass partial). "
        "command-injection-v0.6 (experimental): v0.5 where a partial Python run is adjudicated "
        "per candidate: the local rule G2 (whole command a string literal) may filter a candidate "
        "whose file every detection scanner and the sink locator analysed, when every partial "
        "step names the files it skipped; anything else on a partial run is kept. "
        "command-injection-v0.7 (experimental): v0.6 adjudicated reason by reason on Python: "
        "every alert of a candidate is a reason with its own status, and a candidate is "
        "filtered only when every reason is refuted (flow claims by G1 or G3, pattern claims by "
        "a constant-command proof); rule G8 refutes pattern claims at a subprocess call whose "
        "argument list is constant, by the project's parser and Semgrep evidence rules. "
        "command-injection-v0.8 (experimental): v0.7 plus rule G9 on Python: a pattern claim is "
        "refuted when the project proves the command is built from constants only (literals, "
        "formatting of constants, a name bound once to a constant) and Joern, run after the "
        "merge on its own graph of the source, confirms the same call; without Joern in the "
        "worker image the step fails and G9 filters nothing. "
        "command-injection-v0.9 and command-injection-v0.10 (experimental): v0.7 and v0.8 with a "
        "review scope for Python (review-scope-v1): after adjudication, a unit still under "
        "review that lies in test code gets the disposition out_of_scope; it is stored, "
        "exported and counted apart, and a unit filtered by evidence keeps its record. "
        "path-traversal-v0.2: CWE-22, Python, CodeQL safety evidence. path-traversal-v0.4 "
        "(experimental): v0.2 with a reason ledger: each baseline alert and each of its flows "
        "(source) records whether the evidence query still reports it; decisions are v0.2's, "
        "and a location is kept when the run is incomplete or the comparison is not possible. "
        "path-traversal-v0.5 (experimental): v0.4 whose ledger also keeps a location where a "
        "flow cannot be named (an alert or evidence result without sources), even when the "
        "evidence query reports nothing there. "
        "multi-cwe-v0.1: "
        "command-injection-v0.3 and path-traversal-v0.2 in one scan on one CodeQL database; "
        "each alert is routed to one analysis family and assessed by that member profile. "
        "multi-cwe-v0.2: the same two members plus sql-injection-v0.1 (CWE-89, Python and "
        "JavaScript/TypeScript, CodeQL only), whose alerts are detected and kept for review: "
        "nothing ranks or filters them. multi-cwe-v0.3: the same three families, with "
        "sql-injection-v0.2 running Semgrep (unchanged upstream rules), Bandit (Python) and "
        "CodeQL for CWE-89; their alerts are merged only inside one located SQL execution "
        "call and are all kept for review. multi-cwe-v0.4 (experimental): as multi-cwe-v0.3, "
        "with sql-injection-v0.3, which also joins a Bandit B608 alert on the statement that "
        "builds a SQL string to the CodeQL or Semgrep alert at the one execution call that runs "
        "it (Python). multi-cwe-v0.5 (experimental): the three families of multi-cwe-v0.4 plus "
        "cross-site-scripting-v0.1 (CWE-79, JavaScript/TypeScript), the seven standard CodeQL "
        "queries under Security/CWE-079 run on the same database; their alerts are detected and "
        "kept for review: nothing ranks or filters them. multi-cwe-v0.6 (experimental): the four "
        "families of multi-cwe-v0.5 plus ssrf-v0.1 (CWE-918, server-side request forgery, Python "
        "and JavaScript/TypeScript), the standard CodeQL queries py/full-ssrf, py/partial-ssrf "
        "and js/request-forgery run on the same databases; their alerts are detected and kept "
        "for review: nothing ranks or filters them. multi-cwe-v0.7 (experimental): the five "
        "families of multi-cwe-v0.6 plus path-traversal-js-v0.1 (CWE-22, path traversal, "
        "JavaScript/TypeScript), the standard CodeQL queries js/path-injection and js/zipslip "
        "run on the same database; their alerts are detected and kept for review: nothing "
        "ranks or filters them. It is the measured experiment, kept to read and reproduce it: "
        "CWE-22 appears as two families. multi-cwe-v0.8 (experimental): the five families of "
        "multi-cwe-v0.6, with CWE-22 as one family (path-traversal) that has a member per "
        "language: path-traversal-v0.2 for Python (unchanged safety evidence) and "
        "path-traversal-js-v0.2 for JavaScript/TypeScript (the two queries of multi-cwe-v0.7, "
        "every alert kept for review). multi-cwe-v0.9 (experimental): multi-cwe-v0.8 with "
        "path-traversal-js-v0.3 as the JavaScript/TypeScript CWE-22 member: the same two queries, "
        "then a CodeQL evidence pack on the same database, and filter rule G6, which takes a "
        "js/path-injection alert out of the review list only when the pack proves its whole path "
        "chosen by the server (constants, server directories and the location a proven multer "
        "storage gave an upload). multi-cwe-v0.10 (experimental): multi-cwe-v0.9 plus "
        "parser-differential-js-v0.1 (CWE-1471, JavaScript/TypeScript): a query of the project "
        "reports each validation or security step that decides on the request Content-Type value "
        "together with the body readers of the same package, and filter rule G7 cross-checks the "
        "two on probe values of the media-type grammar; a step is kept for review with the value "
        "it does not recognise while a reader still accepts it. multi-cwe-v0.11 (experimental): "
        "multi-cwe-v0.9 with ssrf-v0.2 as the CWE-918 member: the standard queries of ssrf-v0.1 "
        "(byte copies) plus a query of the project that follows the input of an MCP tool call "
        "(Python MCP SDK and FastMCP, MCP TypeScript SDK) to the URL of an outbound request; "
        "every alert is kept for review. multi-cwe-v0.12: the standard scan mode until "
        "2026-11-22, v0.9 "
        "with sql-injection-v0.4 as the CWE-89 member: CodeQL and Semgrep on the same file "
        "selection, merged inside one located SQL call, without Bandit. multi-cwe-v0.13: the "
        "deep-review mode until 2026-11-24, v0.9 with sql-injection-v0.5 as the CWE-89 member: "
        "it also "
        "runs Bandit, which writes JSON that the pass converts to SARIF (Bandit 1.9.4's SARIF "
        "formatter can fail and lose the whole run), and joins a B608 alert to the call that runs "
        "its SQL string. multi-cwe-v0.9 is the measured deep-review profile, with Bandit writing "
        "SARIF itself. multi-cwe-v0.14 (experimental): multi-cwe-v0.13 whose review list is in "
        "evidence order by default (evidence-order-v1: a tool-reported data flow to the location, "
        "then an alert on a located execution call, then the number of tools; ties keep the queue "
        "order); units, tiers and filter decisions are those of multi-cwe-v0.13. "
        "multi-cwe-v0.15 and multi-cwe-v0.16 (experimental): multi-cwe-v0.12 and multi-cwe-v0.13 "
        "whose CWE-89 member (sql-injection-v0.6, sql-injection-v0.7) declares its file scope: its "
        "Semgrep pass reads the files the first member selects (the whole tree but node_modules), "
        "alone or in the composite, and its Python units in test code (review-scope-v1) are "
        "out of scope: stored and traceable to SARIF, but not in the review list. "
        "multi-cwe-v0.17 (experimental): multi-cwe-v0.16 whose CWE-89 member (sql-injection-v0.8) "
        "merges with sql-call-site-v3: a Bandit B608 alert the v2 merge leaves alone joins the one "
        "CodeQL or Semgrep unit at the same point of execution (the same expression outside a "
        "located call, or the one call its SQL text reaches); nothing leaves the review list. "
        "multi-cwe-v0.18 (the standard scan mode from 2026-11-23 to 2026-11-24): multi-cwe-v0.12 "
        "whose "
        "CWE-22 members carry a reason "
        "ledger: path-traversal-v0.5 for Python (a location with a flow that cannot be named is "
        "kept) and path-traversal-js-v0.4 for JavaScript/TypeScript (rule G6 with a ledger per "
        "alert; a call that still holds an unrefuted alert is kept). "
        "multi-cwe-v0.19 (the standard scan mode from 2026-11-24 to 2026-11-25): multi-cwe-v0.18 "
        "whose CWE-78 "
        "member is command-injection-v0.7 (Python: Bandit read from its JSON report, a reason "
        "ledger per alert and rule G8). "
        "multi-cwe-v0.20 (the deep-review mode from 2026-11-24 to 2026-11-25): multi-cwe-v0.13 "
        "whose CWE-78 "
        "member is command-injection-v0.8 (v0.7 plus rule G9, confirmed by Joern; a worker "
        "without Joern keeps every such candidate). "
        "multi-cwe-v0.21 and multi-cwe-v0.22 (the standard scan mode and the deep-review mode "
        "from 2026-11-25 to 2026-11-26): multi-cwe-v0.19 and multi-cwe-v0.20 "
        "whose CWE-78 members are command-injection-v0.9 and command-injection-v0.10: CWE-78 "
        "Python units of test code that are still under review leave the review list "
        "(out_of_scope, a decision about files, not evidence); every other family is unchanged. "
        "multi-cwe-v0.23 and multi-cwe-v0.24 (experimental): multi-cwe-v0.21 and multi-cwe-v0.22 "
        "whose CWE-89 members are sql-injection-v0.6 and sql-injection-v0.7, so the review scope "
        "for Python test code covers both families that run pattern tools (CWE-78 and CWE-89); "
        "every other family is unchanged. "
        "multi-cwe-v0.25 (experimental): multi-cwe-v0.24 whose CWE-89 member is "
        "sql-injection-v0.9: the same units and alerts, and rule G10 filters a Python unit that "
        "holds only Bandit B608 alerts when the system proves that no value put into the "
        "reported SQL text is data and a CodeQL evidence query confirms the same expression; "
        "accepted on development data, not measured on new data. "
        "multi-cwe-v0.31 (experimental): multi-cwe-v0.27 with sql-injection-v0.10, "
        "Python SQL value evidence L1 and bandit-base-list-v1; review units with only "
        "Semgrep alerts or proven non-data SQL values enter the reference list. "
        "multi-cwe-v0.32 (experimental): multi-cwe-v0.28 with command-injection-js-v0.2 as "
        "the CWE-78 JavaScript/TypeScript member (evidence-list-v2): a review unit at P1 or "
        "P2 stays on the review list only when two tools or a non-audit flow query report it; "
        "otherwise it enters the reference list. Measured once on the held-out set H5-JS. "
        "command-injection-v0.11 and multi-cwe-v0.26 (experimental): command-injection-v0.9, "
        "and multi-cwe-v0.21 with it as the CWE-78 member, whose JavaScript/TypeScript config "
        "adds four project Semgrep rules for shell commands built from non-literal parts "
        "(audit claims), sink locator v2 and the review scope for test folders; Python and "
        "every other family are unchanged. The member was measured once on a held-out set of 21 "
        "cases (2026-11-26): eligible by the pre-registered rule, 18 cases found against 13 for "
        "command-injection-v0.9, with a longer review list that holds more false positives "
        "than a single tool's. "
        "multi-cwe-v0.26 and multi-cwe-v0.27 are the standard scan mode and the deep-review mode "
        "since 2026-11-26: multi-cwe-v0.21 and multi-cwe-v0.22 whose CWE-78 members are "
        "command-injection-v0.11 and command-injection-v0.12 (the Python config of "
        "command-injection-v0.10 with the JavaScript/TypeScript config of v0.11). "
        "minimal-v0.2: the form's default from 2026-12-02 to 2026-12-15 (minimal-v0.3 is the "
        "default since 2026-12-15), five families with no rule that can "
        "filter a CWE-78 unit and the cautious safety policy, every unit with an evidence "
        "dossier. minimal-v0.3 (CF-10): minimal-v0.2 whose JavaScript/TypeScript CWE-78 member "
        "reads the sink locator's output with reader v2 (javascript-sinks-v2), so a located "
        "call whose arguments hold a comment, a string or a regular expression with a bracket "
        "stays located instead of making the run partial; no rule of that member can filter. "
        "minimal-v0.3 is the default since 2026-12-15 (a request without a profile runs it; "
        "before, command-injection-v0.1); minimal-v0.2 stays available to reproduce the "
        "thesis's experiments.",
    )


class ScanAccepted(BaseModel):
    scan_id: uuid.UUID
    snapshot_id: uuid.UUID
    status: ScanStatus


class SnapshotRead(ReadSchema):
    id: uuid.UUID
    status: str
    source_kind: str | None
    source_coordinate: str | None
    sha256: str | None
    provenance_kind: str | None
    error_message: str | None


class ToolRunRead(ReadSchema):
    tool: str
    language: str
    status: str
    tool_version: str | None
    exit_code: int | None
    error_message: str | None
    unanalysed_files: list[str] | None = Field(
        default=None,
        description="For a partial run: the files its stored SARIF says it did not analyse "
        "(tool execution notifications); None when the run completed or its log names none",
    )


class FamilyRun(BaseModel):
    """What one family did in one language of a composite scan, and which member did it."""

    language: str
    status: str = Field(description="State of the family's own run: completed, partial, failed")
    error: str | None
    raw_findings: int
    evidence_steps: dict[str, str] = Field(
        description="State of each step whose results are this family's evidence"
    )
    profile_id: str | None = Field(
        default=None, description="The pinned member profile of this language's run"
    )
    profile_sha256: str | None = None
    units: int = Field(default=0, description="Units of this language")
    review: int = 0
    filtered: int = 0
    out_of_scope: int = Field(default=0, description="Units outside the declared review scope")
    reference: int = Field(
        default=0, description="Review units on the reference list (not counted in review)"
    )
    held: int = 0


class FamilyRead(BaseModel):
    """One analysis family of a scan: who assessed it and how its units are disposed."""

    family: FamilyName
    cwe: str | None = Field(description="The family's CWE; none for unassigned findings")
    label: str
    profile_id: str | None = Field(
        description="The pinned member profile that assessed it; none when the family has a "
        "member per language (each run names its own)"
    )
    profile_sha256: str | None
    runs: list[FamilyRun] = Field(description="Per language; empty for a single-profile scan")
    units: int
    review: int
    filtered: int
    out_of_scope: int = Field(
        default=0, description="Units outside the family's declared review scope"
    )
    reference: int = Field(
        default=0, description="Review units on the reference list (not counted in review)"
    )
    held: int = Field(
        description="Units kept for review because no family could be named or the family "
        "ranked nothing"
    )


class ScanRead(BaseModel):
    id: uuid.UUID
    project_id: uuid.UUID
    status: ScanStatus
    profile: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    error_message: str | None
    worker: str | None = Field(
        default=None, description="Celery node of the attempt that holds or last held the scan"
    )
    lease_expires_at: datetime | None = Field(
        default=None,
        description="While running: the time by which the worker must renew its lease, or the "
        "scan is interrupted",
    )
    retry_of: uuid.UUID | None = Field(
        default=None, description="The failed, interrupted or cancelled scan this one repeats"
    )
    retried_by: uuid.UUID | None = Field(
        default=None, description="The scan that repeats this one, when it was started again"
    )
    reconciler_version: str | None
    policy_version: str | None
    snapshot: SnapshotRead
    tool_runs: list[ToolRunRead]
    unit_counts: dict[Tier, int]
    disposition_counts: dict[DispositionCount, int] = Field(
        description="Units in the main review list and units filtered on evidence; units "
        "outside a declared review scope, when the scan has any; review units on the "
        "reference list are counted as reference, not as review"
    )
    families: list[FamilyRead] = Field(
        description="Analysis families of the scan; one for a single-profile scan"
    )
    review_order: ReviewOrder = Field(
        description="Default order of the unit list: 'evidence' for a profile that names one "
        "(multi-cwe-v0.14), else 'queue'"
    )
    lifecycle: LifecycleRead | None = Field(
        default=None,
        description="Archived or in the trash (with its snapshot and project), and the project's "
        "protection",
    )


class ReviewOrderRead(BaseModel):
    """Why a unit has its place in the evidence order (`app.triage.review_order`)."""

    version: str = Field(description="The evidence order, e.g. evidence-order-v1")
    position: int = Field(description="1-based position in the evidence order of this list")
    queue_position: int = Field(description="1-based position of the unit in the queue order")
    data_flow: bool = Field(description="A tool reported a data-flow path to this location")
    data_flow_tools: list[str]
    call_site: bool = Field(description="The alert lies on an execution call the locator found")
    tools: int = Field(description="Number of tools that reported the unit")
    reason: str


class ReviewListRead(BaseModel):
    """Which list a review unit sits on, by which rule, and why it is a reference."""

    version: str = Field(description="The list rule, e.g. bandit-base-list-v1")
    list: ReviewListName
    reason: str | None = Field(
        description="Why the unit is a reference; none on review. bandit-base-list-v1 uses the "
        "codes semgrep_only and values_not_data_proven; evidence-list-v1 writes a sentence"
    )


class UnitSummary(BaseModel):
    id: uuid.UUID
    unit_key: str = Field(description="Canonical unit ID, comparable with the experiment CLI")
    path: str | None
    start_line: int | None
    end_line: int | None
    start_column: int | None
    end_column: int | None
    sink_kind: str | None
    argument_role: str | None
    mapping_status: str
    priority: Tier
    decision_id: str
    reason: str
    tools: list[str]
    disposition: Disposition
    candidate_key: str | None = Field(description="Shared by units of the same call")
    filter_rule: str | None = Field(description="Rule that filtered the candidate, if any")
    analysis_family: FamilyName | None = Field(
        description="The family that assessed the unit; follows from the profile for a "
        "single-profile scan"
    )
    cwe: str | None = Field(description="The family's CWE")
    evidence_state: EvidenceState
    kept_because: list[str] = Field(description="Why the unit stays in the review list")
    review_list: ReviewListRead | None = Field(
        default=None, description="The list of a review unit; none when the scan has no lists"
    )


class UnitListItem(UnitSummary):
    """A unit as the list gives it; in evidence order it also says why it has its place."""

    review_order: ReviewOrderRead | None = Field(
        default=None, description="Present when the list is in evidence order"
    )


class UnitPage(Page[UnitListItem]):
    """One page of a scan's location units, in queue order or in evidence order."""


class FindingRead(BaseModel):
    id: uuid.UUID
    tool: str
    language: str
    raw_id: str | None
    rule_id: str
    raw_rule_id: str | None
    file_path: str | None
    start_line: int | None
    end_line: int | None
    start_column: int | None
    end_column: int | None
    message: str
    cwe_ids: list[str] = Field(description="CWEs the tool reported, exactly as it wrote them")
    mapped_cwes: list[str] | None = Field(
        description="CWEs of the pinned rule definition; null when the scan did not classify"
    )
    analysis_family: str | None
    family_status: str | None = Field(description="resolved or unresolved")
    family_basis: str | None = Field(description="pass_provenance or pinned_rule_set")
    unresolved_reason: str | None
    tool_pass: str | None = Field(description="The tool pass that produced the finding")
    raw_result: dict[str, Any]
    sarif_run_index: int | None = Field(
        default=None, description="Run of this alert in the scan's /report.sarif"
    )
    sarif_result_index: int | None = Field(
        default=None, description="Index of this alert in that run of /report.sarif"
    )


class UnitDetail(UnitSummary):
    matched_conditions: list[str]
    predicate_values: dict[str, bool]
    unknown_fields: list[str]
    source_types: list[str]
    shell_state: str | None
    blocker_proof: dict[str, Any] | None
    finding_evidence: list[dict[str, Any]]
    candidate: dict[str, Any] | None = Field(
        description="Key, match basis, member units, tools and best priority"
    )
    adjudication: dict[str, Any] | None = Field(
        description="Filter decision: rule, reason, evidence, or why the unit was kept"
    )
    policy_id: str
    policy_version: str
    policy_sha256: str
    spec_sha256: str
    rule_claims_version: str
    rule_claims_sha256: str
    reconciler_version: str
    findings: list[FindingRead]


class ReportCandidate(BaseModel):
    candidate_key: str
    basis: str = Field(description="same_call_site, single_location or unmatched_location")
    path: str | None
    start_line: int | None
    sink_kind: str | None
    tools: list[str]
    priority: Tier
    disposition: Disposition
    review_list: ReviewListName | None = Field(
        default=None, description="reference when every unit of it is on the reference list"
    )
    filter_rule: str | None
    filter_rules: list[str] = Field(description="Every rule whose evidence filtered it")
    reason: str
    unit_ids: list[uuid.UUID]
    raw_alerts: int
    analysis_family: FamilyName | None
    cwe: str | None
    evidence_state: EvidenceState
    language: str | None = Field(
        default=None, description="Language of the tool run its alerts came from"
    )
    profile_id: str | None = Field(
        default=None,
        description="The member profile that assessed it: the family's member for that language",
    )


class ReportStep(BaseModel):
    """One step that ran for a family in one language: a tool pass, the shared database..."""

    name: str = Field(description="Step name, e.g. codeql-sql-injection, semgrep-sql-injection")
    kind: str | None = Field(description="detection, shared, evidence, member-evidence or locator")
    status: str | None = Field(description="completed, partial or failed")
    raw_findings: int | None = Field(description="Results the step reported, when it reports any")


class ReportFamilyLanguage(BaseModel):
    """The before/after counts of one analysis family in one language."""

    language: str
    profile_id: str | None = Field(description="The member profile of this language")
    status: str | None = Field(description="State of the family's run in this language")
    detection_alerts: int
    candidates: int
    main_list: int
    filtered: int
    out_of_scope: int = Field(default=0, description="Candidates outside the review scope")
    reference: int = Field(default=0, description="Candidates on the reference list")
    steps: list[ReportStep] = Field(
        default_factory=list,
        description="What ran for this family and language: every data step that served it, "
        "with its state (a failed or partial tool shows here)",
    )


class ReportScopeFile(BaseModel):
    """One file outside a family's declared review scope, with what its tools reported there."""

    path: str
    language: str | None
    scope: str = Field(description="The review scope that leaves it out, e.g. review-scope-v1")
    reason: str = Field(description="Why the scope leaves it out, in the report's words")
    candidates: int
    raw_alerts: int
    tools: list[str]


class ReportFamily(BaseModel):
    """The before/after counts of one analysis family."""

    family: FamilyName
    cwe: str | None
    label: str
    raw_alerts: int = Field(description="Every stored result of the family's units")
    evidence_results: int = Field(
        description="Of those, results of a safety-evidence query stored with a unit"
    )
    detection_alerts: int = Field(description="raw_alerts without evidence_results")
    units: int
    candidates: int
    main_list: int
    filtered: int
    reference: int = Field(
        default=0, description="Review candidates on the reference list (not in main_list)"
    )
    out_of_scope: int = Field(
        default=0,
        description="Candidates in files the family's declared review scope leaves out: stored "
        "and exported in SARIF, not in the review list, not filtered on evidence",
    )
    out_of_scope_files: list[ReportScopeFile] = Field(
        default_factory=list, description="Each file outside the review scope that holds alerts"
    )
    main_list_by_priority: dict[Tier, int]
    filtered_by_rule: dict[str, int]
    evidence_states: dict[EvidenceState, int] = Field(description="Candidates per state")
    languages: list[ReportFamilyLanguage] = Field(
        description="The same counts per language, with its member"
    )


class ReportStages(BaseModel):
    raw_alerts: int = Field(description="Every stored result of every tool pass")
    evidence_results: int = Field(
        description="Of those, results of a safety-evidence query that its member stores with "
        "the unit they belong to; they are not alerts of their own"
    )
    detection_alerts: int = Field(
        description="raw_alerts without evidence_results: the alerts the detection tools reported"
    )
    unranked_alerts: int = Field(
        description="Results in no unit, because an incomplete single-profile run ranked "
        "nothing. Not in the review list; counted here and exported in SARIF"
    )
    units: int = Field(description="Alerts merged by call and argument role")
    candidates: int = Field(description="Units merged by call: one review item each")
    main_list: int = Field(description="Candidates left after filtering")
    filtered: int = Field(
        description="Candidates that met a filter condition of their family; kept on file"
    )
    out_of_scope: int = Field(
        default=0,
        description="Candidates outside their family's declared review scope; kept on file, "
        "not in the review list and not filtered",
    )
    reference: int = Field(
        default=0, description="Review candidates on the reference list (not in main_list)"
    )
    demoted: int = Field(description="Main-list candidates ranked P3 or P4, not filtered")


class SourceContribution(BaseModel):
    candidates: int
    only: int = Field(description="Candidates no other tool reported")


class ScanReport(BaseModel):
    """Before/after report of one scan: detection, merging, filtering, timing."""

    scan_id: uuid.UUID
    status: str
    profile: str | None
    profile_sha256: str | None = Field(description="Hash of the pinned profile manifest")
    policy_version: str | None
    reconciler_version: str | None
    snapshot: SnapshotRead
    started_at: datetime | None
    finished_at: datetime | None
    tool_versions: dict[str, str]
    steps: dict[str, dict[str, dict[str, Any]]] = Field(
        description="Per language and step: status, seconds, alert count"
    )
    raw_alerts: dict[str, int]
    stages: ReportStages
    sources: dict[str, SourceContribution]
    main_list_by_priority: dict[Tier, int]
    filtered_by_rule: dict[str, int] = Field(
        description="Filtered candidates per rule; one candidate can satisfy several rules"
    )
    families: list[ReportFamily] = Field(description="The same counts per analysis family")
    composition: dict[str, Any] | None = Field(
        description="For a composite scan: composition version and the pinned member profiles"
    )
    candidates: list[ReportCandidate]
    incomplete_tool_runs: list[ToolRunRead] = Field(
        default_factory=list,
        description="Tool runs that did not complete, with their error and, for a partial run, "
        "the files its stored SARIF says it did not analyse",
    )


class ComparedAlert(BaseModel):
    tool: str
    tool_pass: str = Field(description="The pass that reported it, e.g. bandit-sql-injection")
    rule_id: str
    path: str | None
    start_line: int | None
    start_column: int | None
    raw_id: str | None = Field(description="pass:run:result in the tool's own stored SARIF")
    sarif_run_index: int | None = Field(
        description="Run of this result in the scan's /report.sarif"
    )
    sarif_result_index: int | None = Field(description="Index of this result in that run")
    in_baseline: bool | None = Field(
        default=None,
        description="Whether the baseline scan has the same alert (tool, rule, region)",
    )


class ComparedUnit(BaseModel):
    unit_id: uuid.UUID
    unit_key: str = Field(description="Its key: the SARIF results of this unit carry it as unitKey")
    baseline_unit_key: str | None = Field(
        description="For a merged unit, the baseline unit whose alerts it holds"
    )
    path: str | None
    start_line: int | None
    tools: list[str]
    disposition: Disposition = Field(
        default="review", description="review, filtered or out_of_scope in its own scan"
    )
    review_list: ReviewListName | None = Field(
        default=None, description="The list of a review unit in its own scan"
    )
    alerts: list[ComparedAlert]


class MissingData(BaseModel):
    scan: Literal["scan", "baseline"]
    step: str
    kind: str | None
    status: str | None
    error: str | None
    meaning: str
    unanalysed_files: list[str] | None = Field(
        description="For a partial step, files its stored SARIF names in warning or error "
        "notifications"
    )


class ComparisonFamily(BaseModel):
    family: str
    language: str
    scan_member: str | None
    baseline_member: str | None
    scan_steps: list[ReportStep]
    baseline_steps: list[ReportStep]
    complete: bool = Field(description="Every step serving this family completed in both scans")
    missing: list[MissingData]
    baseline_units: int
    scan_units: int
    unchanged: int = Field(description="Scan units whose alerts are exactly one baseline unit's")
    merged: list[ComparedUnit] = Field(
        description="Scan units that hold one baseline unit's alerts plus new ones"
    )
    new: list[ComparedUnit] = Field(description="Scan units with no alert of the baseline")
    regrouped: list[ComparedUnit] = Field(description="Scan units that regroup baseline alerts")
    removed: list[ComparedUnit] = Field(
        description="Baseline units none of whose alerts the scan has"
    )
    new_alerts: int
    new_alerts_in_merged: int
    new_alerts_in_new_units: int
    extra_review_items: int = Field(
        description="Items to review only in the scan: its new units that are not out of scope"
    )
    new_out_of_scope: int = Field(
        default=0, description="New units outside the scan's declared review scope"
    )
    new_reference: int = Field(
        default=0, description="New review units on the reference list, not items to review"
    )
    invariant_holds: bool = Field(
        description="scan units = baseline units + new - removed, with nothing regrouped"
    )


class ScanComparison(BaseModel):
    """What one scan reports beyond another scan of the same snapshot (two scan modes)."""

    version: str
    scan_id: uuid.UUID
    baseline_id: uuid.UUID
    scan_profile: str | None
    baseline_profile: str | None
    snapshot_sha256: str
    families: list[ComparisonFamily]


class SarifLog(BaseModel):
    """SARIF 2.1.0 log of every original alert, annotated with candidate and disposition."""

    model_config = ConfigDict(populate_by_name=True)

    schema_uri: str = Field(alias="$schema")
    version: str
    runs: list[dict[str, Any]]

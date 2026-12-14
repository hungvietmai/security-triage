"""The terms the application shows, applied where the API serves text.

The analysis modules wrote their reasons with the verb "gạn" until the interface settled on "lọc"
(filter). Those modules, some pinned by research lock manifests, and every stored record keep their
original text; the API changes the word only in what it serves, so a scan written before the change
reads the same as a new one.

Only the application's own prose is rewritten: string values under the keys in `TEXT_KEYS`
(the reasons, statements and labels the analysis writes in Vietnamese), as whole words. Everything
else is served as stored: file paths, project and upload names, a reviewer's note, rule ids, and
anything that quotes the scanned code or a tool (`QUOTED_KEYS` subtrees are never entered).
"""

import re
from typing import Any

# "gạn" / "Gạn" as a whole word: "ạ" precomposed (U+1EA1) or "a" + combining dot below (U+0323).
_TERM = re.compile("(?<!\\w)([gG])(?:ạ|ạ)n(?!\\w)")
_REPLACEMENT = {"g": "lọc", "G": "Lọc"}  # "lọc" / "Lọc", precomposed

# Keys whose string values are the application's own Vietnamese prose. Found on stored data
# (unit_assessments.reason, evidence.adjudication.reason, evidence.review_list.reason), in the
# writers (filter_assumptions statements, review_scope labels, SARIF suppression justifications)
# and by crawling every served payload of 42 profiles: any key ending in "reason" (the dossier's
# priority.list_reason) is prose too.
TEXT_KEYS = frozenset({"reason", "justification", "statement", "label"})


def _is_text_key(key: str | None) -> bool:
    return key is not None and (key in TEXT_KEYS or key.endswith("_reason"))


# Subtrees that quote the scanned code or a tool's own output: never entered, even under a text key.
QUOTED_KEYS = frozenset(
    {
        "findings",
        "message",
        "messages",
        "snippet",
        "code_evidence",
        "error_message",
        "error",
        "unanalysed_files",
        "locations",
        "location",
        "source_line",
        "line_text",
        "raw_result",
    }
)


def display_text(text: str) -> str:
    """The text with "gạn" replaced by "lọc" (case of the first letter kept)."""
    return _TERM.sub(lambda match: _REPLACEMENT[match.group(1)], text)


def display_terms(value: Any, *, key: str | None = None) -> Any:
    """`value` with `display_text` applied to the strings under a key in `TEXT_KEYS`, at any depth;
    `QUOTED_KEYS` subtrees and every other string are returned as they are."""
    if isinstance(value, str):
        return display_text(value) if _is_text_key(key) else value
    if isinstance(value, dict):
        return {
            name: item if name in QUOTED_KEYS else display_terms(item, key=name)
            for name, item in value.items()
        }
    if isinstance(value, list):
        return [display_terms(item, key=key) for item in value]
    if isinstance(value, tuple):
        return tuple(display_terms(item, key=key) for item in value)
    return value


def display_sarif(log: dict[str, Any]) -> dict[str, Any]:
    """The application's own text in an exported SARIF log: each result's suppression
    justification and the reasons of its `securityTriage` record. The tool's results are left
    verbatim."""
    for run in log.get("runs", []):
        for result in run.get("results", []):
            for suppression in result.get("suppressions", []):
                if isinstance(suppression.get("justification"), str):
                    suppression["justification"] = display_text(suppression["justification"])
            properties = result.get("properties")
            if isinstance(properties, dict) and "securityTriage" in properties:
                properties["securityTriage"] = display_terms(properties["securityTriage"])
    return log

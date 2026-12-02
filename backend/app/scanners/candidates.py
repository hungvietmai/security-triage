"""Registry of candidate members produced outside this checkout, and how they are plugged in.

A candidate is a member profile (with its rule packs, code and tests) that a development agent
built in its own worktree. A registry file (JSON, `"kind": "candidate-registry"`) describes each
candidate by what it must PROVIDE before it can be plugged into a cell:

    candidate_id      a name of its own, independent of any profile number
    origin            worktree, branch and base commit it was built on
    judgement         the verdict document (path and SHA-256) and the verdict: only "KEEP" counts
    selected          whether the owner selected it for integration
    members           each: profile_id, manifest path, manifest SHA-256, family, languages
    composites        composite profiles it adds (profile_id, manifest SHA-256), if any
    rule_packs        paths of the rule and query packs its members pin
    code              new files, and the shared files it edits (from its SHARED-EDITS.md)
    tests             the test files that come with it
    keys_off_proof    the document (path, SHA-256) showing existing outputs unchanged with its
                      keys off
    integrated_as     null, or the profile_id and manifest SHA-256 it has in this checkout

What a registry enforces:

- A candidate is identified by (profile_id, manifest SHA-256), never by the number alone.
  Several agents numbered new versions independently, so one profile_id can stand for different
  manifests: `collisions` lists them, and `numbering_proposal` gives every claimant but the
  first (in registry order, which is the order of judgement) the next free number of its
  series. A profile's ID is inside its manifest, so renumbering changes the hash: the owner of
  the candidate re-issues the manifest, and its keys-off proof must be run again.
- `require` refuses a candidate that was not judged KEEP, for any purpose, and one that is not
  selected, for integration. Replaying a judged candidate on development data does not need the
  selection.
- `load_member` loads a candidate's member where it lives (the origin worktree, or this
  checkout once integrated) with the ordinary profile loader and checks the manifest hash the
  registry pins, so a candidate that changed after its judgement is refused.

Stdlib and scanner modules only.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from app.scanners.profile import AnyProfile, ProfileError, load_member_profile

REGISTRY_KIND: Final = "candidate-registry"
REGISTRY_SCHEMA: Final = 1
KEEP: Final = "KEEP"
REPLAY: Final = "replay"
INTEGRATE: Final = "integrate"
PURPOSES: Final = (REPLAY, INTEGRATE)
_VERSIONED: Final = re.compile(r"^(?P<series>.+-v)(?P<major>\d+)\.(?P<minor>\d+)$")
_REQUIRED: Final = (
    "candidate_id",
    "origin",
    "judgement",
    "selected",
    "members",
    "code",
    "tests",
    "keys_off_proof",
)


class CandidateError(ProfileError):
    """The registry is malformed, or a candidate may not be used as asked."""


@dataclass(frozen=True, slots=True)
class CandidateMember:
    profile_id: str
    manifest: str
    manifest_sha256: str
    family: str
    languages: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Candidate:
    candidate_id: str
    origin: Mapping[str, Any]
    verdict: str
    judgement: Mapping[str, Any]
    selected: bool
    members: tuple[CandidateMember, ...]
    composites: tuple[Mapping[str, Any], ...]
    rule_packs: tuple[str, ...]
    code: Mapping[str, Any]
    tests: tuple[str, ...]
    keys_off_proof: Mapping[str, Any]
    integrated_as: Mapping[str, Any] | None

    def claims(self) -> list[tuple[str, str]]:
        """Every (profile_id, manifest SHA-256) the candidate adds: members and composites."""
        claimed = [(member.profile_id, member.manifest_sha256) for member in self.members]
        claimed += [
            (str(entry["profile_id"]), str(entry["manifest_sha256"])) for entry in self.composites
        ]
        return claimed


@dataclass(frozen=True, slots=True)
class Registry:
    candidates: tuple[Candidate, ...]

    def get(self, candidate_id: str) -> Candidate:
        for candidate in self.candidates:
            if candidate.candidate_id == candidate_id:
                return candidate
        raise CandidateError(f"Unknown candidate: {candidate_id}")

    def families(self) -> dict[str, str]:
        """Profile ID -> family of every member of a candidate judged KEEP."""
        return {
            member.profile_id: member.family
            for candidate in self.candidates
            if candidate.verdict == KEEP
            for member in candidate.members
        }


def _candidate(raw: Mapping[str, Any]) -> Candidate:
    missing = [key for key in _REQUIRED if key not in raw]
    if missing:
        raise CandidateError(
            f"Candidate {raw.get('candidate_id')!r} does not provide: {', '.join(missing)}"
        )
    judgement = raw["judgement"]
    proof = raw["keys_off_proof"]
    if not isinstance(judgement, Mapping) or not judgement.get("document"):
        raise CandidateError(f"Candidate {raw['candidate_id']} names no verdict document")
    if not isinstance(proof, Mapping) or not proof.get("document"):
        raise CandidateError(f"Candidate {raw['candidate_id']} names no keys-off proof")
    members = tuple(
        CandidateMember(
            profile_id=str(entry["profile_id"]),
            manifest=str(entry["manifest"]),
            manifest_sha256=str(entry["manifest_sha256"]),
            family=str(entry["family"]),
            languages=tuple(str(language) for language in entry["languages"]),
        )
        for entry in raw["members"]
    )
    if not members:
        raise CandidateError(f"Candidate {raw['candidate_id']} provides no member profile")
    if not isinstance(raw["selected"], bool):
        raise CandidateError(f"Candidate {raw['candidate_id']}: selected is true or false")
    return Candidate(
        candidate_id=str(raw["candidate_id"]),
        origin=dict(raw["origin"]),
        verdict=str(judgement.get("verdict")),
        judgement=dict(judgement),
        selected=raw["selected"],
        members=members,
        composites=tuple(dict(entry) for entry in raw.get("composites") or ()),
        rule_packs=tuple(str(path) for path in raw.get("rule_packs") or ()),
        code=dict(raw["code"]),
        tests=tuple(str(path) for path in raw["tests"]),
        keys_off_proof=dict(proof),
        integrated_as=dict(raw["integrated_as"]) if raw.get("integrated_as") else None,
    )


def parse_registry(raw: Mapping[str, Any]) -> Registry:
    try:
        if raw.get("kind") != REGISTRY_KIND or raw.get("schema") != REGISTRY_SCHEMA:
            raise CandidateError("Not a candidate registry of schema 1")
        candidates = tuple(_candidate(entry) for entry in raw["candidates"])
    except (KeyError, TypeError, AttributeError) as exc:
        raise CandidateError(f"Malformed candidate registry: {exc!r}") from exc
    names = [candidate.candidate_id for candidate in candidates]
    if len(set(names)) != len(names):
        raise CandidateError("Two candidates share a candidate_id")
    return Registry(candidates)


def load_registry(path: Path) -> Registry:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CandidateError(f"Candidate registry unreadable: {path}") from exc
    if not isinstance(raw, dict):
        raise CandidateError("A candidate registry is a JSON object")
    return parse_registry(raw)


def collisions(registry: Registry, existing: Mapping[str, str]) -> list[dict[str, Any]]:
    """Profile IDs that stand for more than one manifest.

    `existing` maps the profile IDs of this checkout to their manifest SHA-256. A collision is
    one profile_id claimed with different hashes by two candidates, or by a candidate and the
    checkout. The same ID with the same hash is the same profile and is no collision.
    """
    claimed: dict[str, dict[str, list[str]]] = {}
    for profile_id, sha256 in existing.items():
        claimed.setdefault(profile_id, {}).setdefault(sha256, []).append("checkout")
    for candidate in registry.candidates:
        for profile_id, sha256 in candidate.claims():
            owners = claimed.setdefault(profile_id, {}).setdefault(sha256, [])
            if candidate.candidate_id not in owners:
                owners.append(candidate.candidate_id)
    return [
        {
            "profile_id": profile_id,
            "claims": [
                {"manifest_sha256": sha256, "claimed_by": owners}
                for sha256, owners in by_hash.items()
            ],
        }
        for profile_id, by_hash in sorted(claimed.items())
        if len(by_hash) > 1
    ]


def _next_free(series: str, major: int, taken: set[str]) -> str:
    """The number after the highest one taken in the series (never a gap below it)."""
    minors = [
        int(match["minor"])
        for match in (_VERSIONED.match(name) for name in taken)
        if match is not None and match["series"] == series and int(match["major"]) == major
    ]
    return f"{series}{major}.{max(minors, default=-1) + 1}"


def numbering_proposal(registry: Registry, existing: Mapping[str, str]) -> list[dict[str, Any]]:
    """For every colliding claim but the first of its ID: the next free number of the series.

    `existing` maps the checkout's profile IDs to their manifest SHA-256. The checkout's own
    profiles keep their numbers; among candidates the earlier registry entry keeps its number.
    The proposal is deterministic and only a proposal: the candidate's owner re-issues the
    manifest under the new ID (new hash) and re-runs its keys-off proof.
    """
    # A proposed number must be free of every claim of the registry, later entries included.
    taken = set(existing) | {
        profile_id for candidate in registry.candidates for profile_id, _ in candidate.claims()
    }
    holder = dict(existing)
    reissued: dict[tuple[str, str], str] = {}
    proposals: list[dict[str, Any]] = []
    for candidate in registry.candidates:
        for profile_id, sha256 in candidate.claims():
            held = holder.get(profile_id)
            if held is None:
                holder[profile_id] = sha256
                continue
            if held == sha256:
                continue
            match = _VERSIONED.match(profile_id)
            if match is None:
                raise CandidateError(f"Cannot renumber {profile_id}: it has no version number")
            # The same manifest claimed by two candidates is re-issued once.
            proposed = reissued.get((profile_id, sha256)) or _next_free(
                match["series"], int(match["major"]), taken
            )
            reissued[(profile_id, sha256)] = proposed
            taken.add(proposed)
            proposals.append(
                {
                    "candidate_id": candidate.candidate_id,
                    "claimed_id": profile_id,
                    "manifest_sha256": sha256,
                    "proposed_id": proposed,
                    "reissue_by": "the candidate's owner (new manifest, new hash)",
                    "keys_off_proof": "must be run again after the re-issue",
                }
            )
    return proposals


def require(candidate: Candidate, purpose: str) -> None:
    """Refuse a candidate that may not be used for `purpose` (REPLAY or INTEGRATE)."""
    if purpose not in PURPOSES:
        raise CandidateError(f"Unknown purpose: {purpose!r}")
    if candidate.verdict != KEEP:
        raise CandidateError(
            f"Candidate {candidate.candidate_id} was not judged KEEP ({candidate.verdict!r})"
        )
    if purpose == INTEGRATE and not candidate.selected:
        raise CandidateError(
            f"Candidate {candidate.candidate_id} is judged but not selected for integration"
        )


def load_member(
    registry: Registry,
    candidate_id: str,
    profile_id: str,
    *,
    root: Path,
    purpose: str = REPLAY,
) -> AnyProfile:
    """Load a candidate's member from `root` and check it is the manifest the registry pins.

    `root` is the checkout that holds the member's files: the candidate's origin worktree for a
    replay, this checkout once the candidate is integrated. Its pinned files are verified by the
    ordinary profile loader, with this checkout's code.
    """
    candidate = registry.get(candidate_id)
    require(candidate, purpose)
    for member in candidate.members:
        if member.profile_id != profile_id:
            continue
        loaded = load_member_profile(root, member.manifest)
        if loaded.profile_id != profile_id or loaded.manifest_sha256 != member.manifest_sha256:
            raise CandidateError(
                f"Member {profile_id} of {candidate_id} differs from the registered manifest: "
                f"{loaded.manifest_sha256} != {member.manifest_sha256}"
            )
        return loaded
    raise CandidateError(f"Candidate {candidate_id} provides no member {profile_id}")

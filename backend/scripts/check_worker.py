"""Refuse to start a scan worker whose profiles or scanners differ from the pins.

Runs before Celery in the worker container: every file of every profile must match its hash,
and the installed Semgrep, CodeQL, Bandit and ESLint must be the versions in tools/pins.env
and the profiles. Bandit and ESLint are checked only when a profile uses them. Joern is optional
(tools/joern/): a profile that names it must name the pinned version, and an installed copy must
be that version; without Joern the worker starts and rule G9 keeps every candidate. The CodeQL
bundle's precompiled queries must be readable by the worker's user. What was found is written
for the worker's record in the registry (app.core.worker_registry).
"""

import os
import shutil
import sys
import tempfile
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path
from typing import Any

from app.core.config import get_settings
from app.core.worker_registry import write_capabilities
from app.scanners.joern import installed_version
from app.scanners.process import (
    InvokeCallable,
    ProcessRecord,
    ToolName,
    ToolVersionCallable,
    invoke,
    tool_version,
)
from app.scanners.profile import (
    AnyProfile,
    CompositeProfile,
    DetectionProfile,
    LoadedProfile,
    ProfileError,
    load_any_profile,
)
from app.workflows.scans.families import members_of

# Screening tools a profile config may add, and the pin that fixes each one's version.
SCREENING_PINS: dict[ToolName, str] = {"bandit": "BANDIT_VERSION", "eslint": "ESLINT_VERSION"}
JOERN_PINS = "tools/joern/pins.env"
JOERN_MISSING = "joern not installed (rule G9 keeps every candidate)"
PYRIGHT_PINS = "tools/pyright/pins.env"


def read_pins(path: Path) -> dict[str, str]:
    pins = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            key, _, value = line.partition("=")
            pins[key] = value
    return pins


def check_pins(profile: AnyProfile, pins: dict[str, str]) -> None:
    for language, config in profile.configs.items():
        expected = {
            "semgrep_version": pins["SEMGREP_VERSION"],
            "codeql_version": pins["CODEQL_VERSION"],
        }
        actual = {key: config[key] for key in expected}
        pack = config["codeql_bundle"][f"{language}_query_pack"]
        if actual != expected or pack != pins[f"CODEQL_{language.upper()}_QUERY_PACK"]:
            raise ProfileError(f"{language} profile config differs from tools/pins.env")
        for tool, pin in SCREENING_PINS.items():
            if tool in config and config[tool].get("version") != pins[pin]:
                raise ProfileError(f"{language} profile {tool} differs from tools/pins.env")


def names_joern(members: Sequence[AnyProfile]) -> bool:
    """Whether a member's rule G9 asks Joern for its second source."""
    return any(
        (config.get("adjudication", {}).get("constant_origin", {}).get("second_source") or {}).get(
            "tool"
        )
        == "joern"
        for member in members
        for config in member.configs.values()
    )


def check_joern(
    members: Sequence[AnyProfile],
    pinned: Callable[[], str],
    *,
    which_fn: Callable[[str], str | None] = shutil.which,
) -> str | None:
    """What the ready line says about Joern; None when no profile names it as a second source.

    `pinned` reads JOERN_VERSION of tools/joern/pins.env, and only when a profile needs it.
    """
    sources = [
        (language, config.get("adjudication", {}).get("constant_origin", {}).get("second_source"))
        for member in members
        for language, config in member.configs.items()
    ]
    named = sorted(
        (language, str(second.get("version")))
        for language, second in sources
        if second and second.get("tool") == "joern"
    )
    if not named:
        return None
    version = pinned()
    for language, declared in named:
        if declared != version:
            raise ProfileError(f"{language} profile joern differs from {JOERN_PINS}")
    binary = which_fn("joern")
    if binary is None:
        return JOERN_MISSING
    actual = installed_version(binary)
    if actual != version:
        raise ProfileError(f"joern version mismatch: {actual} != {version}")
    return f"joern {version}"


def member_profiles(profile: LoadedProfile) -> list[AnyProfile]:
    """The profiles whose rules a scan with `profile` runs: itself, or a composite's members."""
    if not isinstance(profile, CompositeProfile):
        return [profile]
    try:
        # A composite must name families this worker handles, or no scan could use it.
        return [member.profile for member in members_of(profile)]
    except ValueError as exc:
        raise ProfileError(str(exc)) from exc


def check_precompiled_queries(
    codeql_home: Path, *, readable: Callable[[Path], bool] = lambda path: os.access(path, os.R_OK)
) -> int:
    """Refuse a CodeQL bundle whose precompiled queries this user cannot read; count them.

    CodeQL silently compiles every query again when it cannot read the bundle's `.qlx` files,
    which made the first scan of a new worker container about three times slower (audit E, D2).
    """
    unreadable, count = [], 0
    for path in (codeql_home / "qlpacks").rglob("*.qlx"):
        count += 1
        if not readable(path):
            unreadable.append(path)
    if count == 0:
        # An unreadable or missing qlpacks folder must not pass as "nothing to read".
        raise ProfileError(f"No precompiled CodeQL queries found under {codeql_home / 'qlpacks'}")
    if unreadable:
        raise ProfileError(
            f"{len(unreadable)} of {count} precompiled CodeQL queries are not readable by this "
            f"user (first: {unreadable[0]}); fix the bundle's file modes in the image"
        )
    return count


def check(
    root: Path,
    manifests: str | Iterable[str],
    *,
    tool_version_fn: ToolVersionCallable = tool_version,
    which_fn: Callable[[str], str | None] = shutil.which,
    invoke_fn: InvokeCallable = invoke,
) -> str:
    return check_details(
        root, manifests, tool_version_fn=tool_version_fn, which_fn=which_fn, invoke_fn=invoke_fn
    )[0]


def check_details(
    root: Path,
    manifests: str | Iterable[str],
    *,
    tool_version_fn: ToolVersionCallable = tool_version,
    which_fn: Callable[[str], str | None] = shutil.which,
    invoke_fn: InvokeCallable = invoke,
) -> tuple[str, dict[str, Any]]:
    """The ready line and what the worker can run: tool versions (None: missing), profiles."""
    pins = read_pins(root / "tools/pins.env")
    profiles = [
        load_any_profile(root, manifest)
        for manifest in ([manifests] if isinstance(manifests, str) else manifests)
    ]
    members = [member for profile in profiles for member in member_profiles(profile)]
    for member in members:
        check_pins(member, pins)
    tools: dict[ToolName, str] = {
        "semgrep": pins["SEMGREP_VERSION"],
        "codeql": pins["CODEQL_VERSION"],
    }
    for tool, pin in SCREENING_PINS.items():
        if any(tool in config for member in members for config in member.configs.values()):
            tools[tool] = pins[pin]
    with tempfile.TemporaryDirectory() as folder:
        logs = Path(folder)
        steps: dict[str, ProcessRecord] = {}
        for tool, version in tools.items():
            tool_version_fn(
                tool, version, logs, tool, steps, working_directory=logs, invoke_fn=invoke
            )
        value_specs = [
            member.value_evidence
            for member in members
            if isinstance(member, DetectionProfile) and member.value_evidence is not None
        ]
        pyright = None
        if value_specs:
            version = read_pins(root / PYRIGHT_PINS)["PYRIGHT_VERSION"]
            if any(spec.pyright_version != version for spec in value_specs):
                raise ProfileError(f"Profile pyright differs from {PYRIGHT_PINS}")
            record = invoke_fn(["pyright", "--version"], logs, logs, "pyright-version", 60)
            if record["status"] != "completed":
                raise ProfileError("pyright unavailable; see version logs")
            actual = (logs / "pyright-version.stdout.log").read_text(encoding="utf-8").strip()
            if actual != f"pyright {version}":
                raise ProfileError(f"pyright version mismatch: {actual} != pyright {version}")
            pyright = actual
    joern = check_joern(
        members, lambda: read_pins(root / JOERN_PINS)["JOERN_VERSION"], which_fn=which_fn
    )
    loaded = ", ".join(f"{p.profile_id} sha256={p.manifest_sha256}" for p in profiles)
    versions = ", ".join(
        [f"{tool} {version}" for tool, version in tools.items()]
        + ([joern] if joern else [])
        + ([pyright] if pyright else [])
    )
    found: dict[str, str | None] = {str(tool): version for tool, version in tools.items()}
    if pyright is not None:
        found["pyright"] = pyright.removeprefix("pyright ")
    if joern is not None:
        found["joern"] = None if joern == JOERN_MISSING else joern.removeprefix("joern ")
    capabilities = {
        "tools": found,
        "profiles": sorted(p.profile_id for p in profiles),
        # Profiles whose rule G9 needs Joern: without it their joern-confirm step fails.
        "joern_profiles": sorted(p.profile_id for p in profiles if names_joern(member_profiles(p))),
    }
    return f"Worker ready: profiles {loaded}, {versions}", capabilities


if __name__ == "__main__":
    settings = get_settings()
    if sys.argv[1:] == ["--precompiled-only"]:
        # Run at image build as the worker's user: such an image is refused before it ships.
        count = check_precompiled_queries(settings.codeql_home)
        print(f"{count} precompiled CodeQL queries readable")
        raise SystemExit(0)
    manifests = {settings.scan_profile, *settings.scan_profiles.values()}
    check_precompiled_queries(settings.codeql_home)
    line, capabilities = check_details(settings.triage_root, sorted(manifests))
    # The worker publishes what it can run (app.core.worker_registry); the system page shows it.
    write_capabilities(capabilities)
    print(line)

"""Refuse to start a scan worker whose profiles or scanners differ from the pins.

Runs before Celery in the worker container: every file of every profile must match its hash,
and the installed Semgrep, CodeQL, Bandit and ESLint must be the versions in tools/pins.env
and the profiles. Bandit and ESLint are checked only when a profile uses them. Joern is optional
(tools/joern/): a profile that names it must name the pinned version, and an installed copy must
be that version; without Joern the worker starts and rule G9 keeps every candidate.
"""

import shutil
import tempfile
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path

from app.core.config import get_settings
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


def check(
    root: Path,
    manifests: str | Iterable[str],
    *,
    tool_version_fn: ToolVersionCallable = tool_version,
    which_fn: Callable[[str], str | None] = shutil.which,
    invoke_fn: InvokeCallable = invoke,
) -> str:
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
    return f"Worker ready: profiles {loaded}, {versions}"


if __name__ == "__main__":
    settings = get_settings()
    manifests = {settings.scan_profile, *settings.scan_profiles.values()}
    print(check(settings.triage_root, sorted(manifests)))

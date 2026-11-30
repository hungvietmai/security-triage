"""Check this pack's synthetic annotations with Semgrep 1.178.0.

Run from the pack directory in the worker: python tests/check.py
Only cases_*.py files are copied and scanned. Fixtures are never imported or executed.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

import yaml

PACK = Path(__file__).resolve().parents[1]
VERSION = "1.178.0"
RULES = ("st-py-asyncio-shell", "st-py-pexpect", "st-py-anyio-process")
FIXTURES = tuple(
    f"cases_{api}_{kind}.py"
    for api in ("asyncio", "pexpect", "anyio")
    for kind in ("positive", "negative")
)
ANNOTATION = re.compile(r"\s*#\s*(ruleid|ok):\s*(.+?)\s*$")


def verify_rules():
    """Reject changed rule identities or audit metadata before invoking the scanner."""
    paths = sorted(PACK.glob("*.yaml"))
    if {path.stem for path in paths} != set(RULES):
        raise ValueError("rule files do not match the three expected rule IDs")
    expected_metadata = {
        "cwe": "CWE-78", "confidence": "LOW", "category": "security",
        "subcategory": ["audit"], "technology": ["python"],
    }
    for path in paths:
        rules = yaml.safe_load(path.read_text(encoding="utf-8"))["rules"]
        if len(rules) != 1 or rules[0]["id"] != path.stem:
            raise ValueError(f"{path.name}: expected one rule whose ID equals the file name")
        rule = rules[0]
        if rule.get("languages") != ["python"] or rule.get("severity") != "WARNING":
            raise ValueError(f"{path.name}: unexpected language or severity")
        if not isinstance(rule.get("message"), str) or not rule["message"].strip():
            raise ValueError(f"{path.name}: missing message")
        metadata = rule.get("metadata", {})
        for field, value in expected_metadata.items():
            if metadata.get(field) != value:
                raise ValueError(f"{path.name}: metadata {field} must be {value!r}")


def expectations():
    expected = set()
    annotated = set()
    positive = negative = 0
    for name in FIXTURES:
        lines = (PACK / "tests" / name).read_text(encoding="utf-8").splitlines()
        count = 0
        for index, line in enumerate(lines):
            marker = ANNOTATION.fullmatch(line)
            if marker is None:
                continue
            kind, text = marker.groups()
            ids = {value.strip() for value in text.split(",")}
            if not ids or not ids <= set(RULES):
                raise ValueError(f"{name}:{index + 1}: unknown rule IDs: {sorted(ids)}")
            target = index + 1
            while target < len(lines) and (
                not lines[target].strip() or lines[target].lstrip().startswith("#")
            ):
                if ANNOTATION.fullmatch(lines[target]):
                    raise ValueError(f"{name}:{index + 1}: consecutive annotations")
                target += 1
            if target == len(lines):
                raise ValueError(f"{name}:{index + 1}: annotation has no following code")
            location = (name, target + 1)
            if location in annotated:
                raise ValueError(f"{name}:{target + 1}: duplicate annotation")
            annotated.add(location)
            count += 1
            if kind == "ruleid":
                expected.update((*location, rule) for rule in ids)
                positive += 1
            else:
                negative += 1
        if count == 0:
            raise ValueError(f"{name}: no annotated cases")
    return expected, annotated, positive, negative


def run(command, folder, environment):
    return subprocess.run(
        command,
        cwd=folder,
        env=environment,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=180,
        check=False,
    )


def main():
    try:
        verify_rules()
        expected, annotated, positive, negative = expectations()
        environment = {
            **os.environ,
            "SEMGREP_SEND_METRICS": "off",
            "SEMGREP_ENABLE_VERSION_CHECK": "0",
        }
        # All scanner inputs are isolated from the checkout, including frozen research data.
        with tempfile.TemporaryDirectory(prefix="st-py-semgrep-") as temporary:
            folder = Path(temporary)
            version = run(["semgrep", "--version"], folder, environment)
            if version.returncode != 0 or version.stdout.strip() != VERSION:
                print(
                    f"Expected Semgrep {VERSION}; got exit {version.returncode}, "
                    f"stdout={version.stdout.strip()!r}, stderr={version.stderr.strip()!r}",
                    file=sys.stderr,
                )
                return 1
            command = [
                "semgrep", "scan", "--json", "--quiet", "--strict",
                "--metrics=off", "--disable-version-check", "--no-git-ignore",
            ]
            for rule in RULES:
                name = f"{rule}.yaml"
                shutil.copyfile(PACK / name, folder / name)
                command += ["--config", name]
            for name in FIXTURES:
                shutil.copyfile(PACK / "tests" / name, folder / name)
            done = run([*command, *FIXTURES], folder, environment)
            if done.returncode != 0:
                print(f"Semgrep failed with exit {done.returncode}", file=sys.stderr)
                print(done.stderr.strip(), file=sys.stderr)
                print(done.stdout.strip(), file=sys.stderr)
                return 1
            output = json.loads(done.stdout)
            if not isinstance(output.get("results"), list):
                raise ValueError("Semgrep output has no results list")
            errors = output.get("errors", [])
            if errors:
                print(f"Semgrep errors: {json.dumps(errors)}", file=sys.stderr)
                return 1
            if output.get("version") != VERSION:
                raise ValueError(f"Unexpected scan version: {output.get('version')!r}")
            scanned = {Path(path).name for path in output.get("paths", {}).get("scanned", [])}
            if scanned != set(FIXTURES):
                raise ValueError(f"Expected all six fixtures to be scanned; got {sorted(scanned)}")
            actual = Counter(
                (
                    Path(result["path"]).name,
                    result["start"]["line"],
                    result["check_id"].rsplit(".", 1)[-1],
                )
                for result in output["results"]
            )
        # Multiset: a finding reported twice at the same (file, line, rule) counts as unexpected.
        missing = sorted(expected - set(actual))
        unexpected = sorted((actual - Counter(expected)).elements())
        for finding in missing:
            print(f"Missing (file, line, rule): {finding}")
        for finding in unexpected:
            print(f"Unexpected (file, line, rule): {finding}")
        wrong = {(name, line) for name, line, _ in missing + unexpected}
        correct = len(annotated - wrong)
        print(
            f"{correct}/{len(annotated)} cases as expected "
            f"({positive} positive, {negative} negative); "
            f"{len(missing)} missing, {len(unexpected)} unexpected; Semgrep {VERSION}"
        )
        return 1 if missing or unexpected else 0
    except (OSError, ValueError, KeyError, TypeError, yaml.YAMLError, subprocess.TimeoutExpired) as error:
        print(f"Check failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

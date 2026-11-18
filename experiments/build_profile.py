"""Regenerate a scan profile's compiled policy JSON and pinned file hashes.

The manifest's hand-written keys (languages, policy, specification, rule_claims) choose
the files; this script derives everything else from those files. Run it after changing
any of them; CI runs `--check`, which fails while the committed profile is stale.

    python experiments/build_profile.py [--check]

Every priority profile in MANIFESTS is rebuilt. Safety-evidence profiles
(profiles/path-traversal-v0.2) are written by hand and are not handled here.
"""

import argparse
import hashlib
import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = "profiles/command-injection-v0.1/profile.json"
MANIFESTS = (
    MANIFEST,
    "profiles/command-injection-v0.2/profile.json",
    "profiles/command-injection-v0.3/profile.json",
    "profiles/command-injection-v0.4/profile.json",
)
# Screening tools a language config may add, and the files each one pins.
SCREENING_FILES = {"bandit": ("config",), "eslint": ("config", "lockfile")}


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def compile_policy(source_bytes):
    return (json.dumps(yaml.safe_load(source_bytes), indent=2, ensure_ascii=False) + "\n").encode()


def build(manifest_path=MANIFEST):
    """Return {repository-relative path: expected bytes} for every generated file."""
    manifest = json.loads((ROOT / manifest_path).read_bytes())
    policy = manifest["policy"]
    compiled = compile_policy((ROOT / policy["source"]).read_bytes())
    paths = {policy["source"], manifest["specification"], manifest["rule_claims"]}
    rule_ids = {}
    for entry in manifest["languages"].values():
        paths.add(entry["config"])
        if "sink_locator" in entry:
            paths.add(entry["sink_locator"])
        config = json.loads((ROOT / entry["config"]).read_bytes())
        # KeyError for a URL rule is deliberate: a profile only pins local rule files.
        for rule in config["semgrep_rules"]:
            paths.add(rule["path"])
            # The worker has no YAML parser, so the rule ID that claims matching needs is
            # read here, from the same pinned bytes, and recorded in the manifest.
            (defined,) = yaml.safe_load((ROOT / rule["path"]).read_bytes())["rules"]
            rule_ids[rule["path"]] = defined["id"]
        for tool, names in SCREENING_FILES.items():
            for name in names if tool in config else ():
                paths.add(config[tool][name]["path"])
        semgrep_evidence = config.get("adjudication", {}).get("semgrep_evidence")
        if semgrep_evidence:
            paths.add(semgrep_evidence["rules"]["path"])
        for key in ("codeql_evidence", "codeql_construction_evidence"):
            evidence = config.get("adjudication", {}).get(key)
            if evidence:
                for name in [*evidence["pack_files"], *evidence["queries"]]:
                    paths.add(f"{evidence['query_pack']}/{name}")
    files = {path: _sha256((ROOT / path).read_bytes()) for path in paths}
    files[policy["compiled"]] = _sha256(compiled)
    manifest["semgrep_rule_ids"] = dict(sorted(rule_ids.items()))
    manifest["files"] = dict(sorted(files.items()))
    rendered = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode()
    return {policy["compiled"]: compiled, manifest_path: rendered}


def stale(manifest_path=MANIFEST):
    expected = build(manifest_path)
    return sorted(
        path
        for path, data in expected.items()
        if not (ROOT / path).is_file() or (ROOT / path).read_bytes() != data
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the profile is stale")
    args = parser.parse_args(argv)
    if args.check:
        outdated = [path for manifest in MANIFESTS for path in stale(manifest)]
        for path in outdated:
            print("stale:", path)
        return 1 if outdated else 0
    for manifest in MANIFESTS:
        for path, data in build(manifest).items():
            (ROOT / path).write_bytes(data)
            print("wrote", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())

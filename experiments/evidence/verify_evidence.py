"""Verify the evidence packages and a restored copy against the manifests kept in Git (standard library only).

Usage (from the repository root):
  python experiments/evidence/verify_evidence.py packages <folder-with-v1-packages>
      every package listed in experiments/evidence/packages.tsv (reserved ones included) must exist (searched
      recursively) and its SHA-256 must equal the recorded zip_sha256.
  python experiments/evidence/verify_evidence.py extract <package.zip> <restore-root>
      extract one package (long Windows paths supported); refuses to overwrite existing files.
  python experiments/evidence/verify_evidence.py restored <restore-root> [--private <bundle>]
      for every package extracted under <restore-root> (found by its _evidence/<package>/MANIFEST.sha256):
      the manifest's SHA-256 must equal manifest_sha256 in packages.tsv, and every listed file must exist with
      that SHA-256; class-A files are also checked against experiments/evidence/manifests/A/*.tsv.
      The detailed class-A manifests of the reserved evaluation folders are kept outside the repository (see
      private-manifests.sha256). With --private <bundle> they are checked against the bundle (whose aggregate hash
      must equal the one recorded in Git); without it, a note says so and only the package's own manifest is used.
  python experiments/evidence/verify_evidence.py private <bundle>
      the aggregate SHA-256 of the private bundle must equal private-manifests.sha256.
Exit status 0 only when nothing failed.
"""

import csv
import hashlib
import os
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
CHUNK = 4 * 1024 * 1024
# Reserved evaluation folders: their file-level manifests live in the private bundle, not in Git.
RESERVED_UNITS = ("artifacts/cwe78-js-h8", "artifacts/cwe78-js-h8-measure", "artifacts/cwe89-py-h8",
                  "artifacts/h9-prep")


def lp(path):
    p = os.path.abspath(str(path))
    if os.name == "nt" and not p.startswith("\\\\?\\"):
        return "\\\\?\\" + p
    return p


def sha256_file(path):
    h = hashlib.sha256()
    with open(lp(path), "rb") as fh:
        while True:
            block = fh.read(CHUNK)
            if not block:
                break
            h.update(block)
    return h.hexdigest()


def same(recorded, digest):
    """recorded is a full SHA-256, or 'prefix:<16 hex>' for copies of living repository files (see README)."""
    if recorded.startswith("prefix:"):
        return digest.startswith(recorded[len("prefix:"):])
    return recorded == digest


def read_tsv(path):
    with open(path, encoding="utf-8", newline="") as fh:
        return list(csv.DictReader((line for line in fh if not line.startswith("#")), delimiter="\t"))


def bundle_aggregate(bundle):
    """SHA-256 of one line '<sha256>  <relative path>\\n' per bundle file, sorted by relative path."""
    lines = []
    for root, _dirs, files in os.walk(bundle):
        for name in files:
            full = os.path.join(root, name)
            rel = os.path.relpath(full, bundle).replace("\\", "/")
            lines.append((rel, f"{sha256_file(full)}  {rel}\n"))
    lines.sort()
    return hashlib.sha256("".join(x for _rel, x in lines).encode("utf-8")).hexdigest(), len(lines)


def recorded_aggregate():
    values = {}
    for line in (HERE / "private-manifests.sha256").read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#"):
            key, _sep, value = line.partition("\t")
            values[key] = value
    return values


def cmd_private(bundle):
    want = recorded_aggregate()
    got, files = bundle_aggregate(bundle)
    if got != want.get("aggregate_sha256") or str(files) != want.get("files"):
        print(f"PRIVATE-BUNDLE-MISMATCH: {files} files, aggregate does not equal private-manifests.sha256")
        return 1
    print(f"private bundle OK: {files} files, aggregate {got}")
    return 0


def cmd_packages(folder):
    rows = read_tsv(HERE / "packages.tsv")
    found = {}
    for root, _dirs, files in os.walk(folder):
        for name in files:
            if name.endswith(".zip"):
                found[name[: -len(".zip")]] = os.path.join(root, name)
    bad = 0
    for row in rows:
        path = found.get(row["package"])
        if path is None:
            print(f"MISSING  {row['package']}")
            bad += 1
            continue
        digest = sha256_file(path)
        if digest != row["zip_sha256"]:
            print(f"MISMATCH {row['package']}")
            bad += 1
    print(f"{len(rows)} packages listed, {bad} missing or mismatched")
    return 1 if bad else 0


def cmd_extract(zip_path, root):
    with zipfile.ZipFile(zip_path) as zf:
        for info in zf.infolist():
            name = info.filename
            if name.startswith("/") or ".." in Path(name).parts or ":" in name:
                raise SystemExit(f"unsafe member name: {name}")
            target = Path(root, *name.split("/"))
            if info.is_dir():
                os.makedirs(lp(target), exist_ok=True)
                continue
            if os.path.exists(lp(target)):
                raise SystemExit(f"refusing to overwrite {target}")
            os.makedirs(lp(target.parent), exist_ok=True)
            with zf.open(info) as src, open(lp(target), "wb") as dst:
                while True:
                    block = src.read(CHUNK)
                    if not block:
                        break
                    dst.write(block)
    print(f"extracted {zip_path}")
    return 0


def load_a_hashes(folder):
    a_hashes = {}
    for manifest in sorted(Path(folder).glob("*.tsv")):
        for r in read_tsv(manifest):
            a_hashes[(r["package"], r["path"])] = r["sha256"]
    return a_hashes


def cmd_restored(root, bundle=None):
    rows = {r["package"]: r for r in read_tsv(HERE / "packages.tsv")}
    a_hashes = load_a_hashes(HERE / "manifests" / "A")
    if bundle is not None:
        if cmd_private(bundle) != 0:
            return 1
        a_hashes.update(load_a_hashes(Path(bundle, "manifests", "A")))
    evidence = Path(root, "_evidence")
    if not evidence.is_dir():
        print("no _evidence folder under the restore root")
        return 1
    bad = checked = 0
    for pkg_dir in sorted(p for p in evidence.iterdir() if p.is_dir()):
        pkg = pkg_dir.name
        manifest = pkg_dir / "MANIFEST.sha256"
        row = rows.get(pkg)
        if row is None:
            print(f"UNLISTED package {pkg}")
            bad += 1
            continue
        if sha256_file(manifest) != row["manifest_sha256"]:
            print(f"MANIFEST-MISMATCH {pkg}")
            bad += 1
            continue
        cross_check = row["class"] == "A"
        if cross_check and row["unit"] in RESERVED_UNITS and bundle is None:
            print(f"NOTE {pkg}: reserved evaluation folder; its detailed manifest is private (kept outside the "
                  f"repository). Files checked against the package's own manifest only; pass --private <bundle> "
                  f"to cross-check them too.")
            cross_check = False
        for line in manifest.read_text(encoding="utf-8").splitlines():
            digest, rel = line.split("  ", 1)
            path = Path(root, *rel.split("/"))
            checked += 1
            if not os.path.exists(lp(path)):
                print(f"MISSING  {rel}")
                bad += 1
            elif sha256_file(path) != digest:
                print(f"MISMATCH {rel}")
                bad += 1
            elif cross_check and not same(a_hashes.get((pkg, rel), digest), digest):
                print(f"GIT-MANIFEST-MISMATCH {rel}")
                bad += 1
            elif cross_check and (pkg, rel) not in a_hashes:
                print(f"NOT-IN-GIT-MANIFEST {rel}")
                bad += 1
    print(f"{checked} files checked, {bad} problems")
    return 1 if bad else 0


def main(argv):
    if len(argv) == 3 and argv[1] == "packages":
        return cmd_packages(argv[2])
    if len(argv) == 4 and argv[1] == "extract":
        return cmd_extract(argv[2], argv[3])
    if len(argv) == 3 and argv[1] == "restored":
        return cmd_restored(argv[2])
    if len(argv) == 5 and argv[1] == "restored" and argv[3] == "--private":
        return cmd_restored(argv[2], argv[4])
    if len(argv) == 3 and argv[1] == "private":
        return cmd_private(argv[2])
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))

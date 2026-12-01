# Evidence preservation manifests (v1, 2026-12-01)

This folder anchors in Git the research evidence that lives outside Git: the `artifacts/` tree (about
835 000 files, 52.8 GiB, ignored by `.gitignore`), the planning ledgers under `.superpowers/sdd/`, uncommitted files of
the main checkout and of the worktree `D:\security-triage-consol`, and the code that was measured but never committed.
The evidence itself is kept in versioned zip packages outside the repository (`D:\st-evidence\v1\` on the machine that
built them). Git holds only the hashes, so a restored copy can be checked byte for byte.

Overview in Vietnamese: [`TONG-QUAN.md`](TONG-QUAN.md). Backup plan, including the step-by-step guide for the
physical backup device: [`KE-HOACH-SAO-LUU.md`](KE-HOACH-SAO-LUU.md).

## Status: v1 is not complete

v1 does **not** preserve everything, and must not be described as complete:

- **There is no independent copy yet.** The packages sit on the same disk (D:) as the originals until the owner's
  physical-device copy has been made and verified (`KE-HOACH-SAO-LUU.md`, section 6).
- **12 measured-code entries are unrecoverable.** No copy with the locked hash exists anywhere that was searched; they
  are listed in `measured-code-missing.tsv`.
- **Class D is not packaged:** 435 CodeQL databases (13.86 GiB) plus caches. See `codeql-databases.tsv`, and the
  assessment in `TONG-QUAN.md`, section 10.
- **Not packaged:** the 12 local Docker volumes (about 28.9 GB, never read), `D:\st-clean` (used only as a hash
  source), `D:\st-audit\repro`, `.kilo/`, and `docs/thesis/de-an/out/`.
- **Not captured:** changes made after the last pass (2026-12-01 16:16) in the folders other agents were writing.

## Classes

| Class | Content | In Git | Packaged |
|---|---|---|---|
| A | Research records: protocols, freeze and lock manifests, selection lists, labels with the raw reader files, adjudications, label QA, scorer and harness scripts as run, results, reports, deviation notes, ledgers; plus `.superpowers/sdd/`, uncommitted repository files and the `-consol` worktree changes | full per-file manifest in `manifests/A/<unit>.tsv`, except the four reserved evaluation folders (see below) | yes |
| B | Raw tool and scan outputs, API responses and other raw inputs (SARIF, logs, `scan-out/`, `runs/`, `metadata/`, caches of API answers) | one line per directory tree, `manifests/trees-BC.tsv`; per-file manifest inside each package | yes |
| C | Third-party source: git clones, source archives, extracted snapshot trees, downloaded third-party tools and data | as B, plus `c-sources.tsv` (re-download record and licence per source root or archive) | yes |
| D | Re-creatable: CodeQL databases, `__pycache__`, test temp folders | sizes only, `inventory.tsv` | no |
| E | Container images used by the measurements | `images.tsv` (image id, tags, size, rounds, saved package) | where saved |
| M | Measured code recovered by hash (task "measured code not in Git") | `measured-code*.tsv` | `M--*` packages |

The classification is made by path and structure rules (`artifacts/evidence-preservation-2026-12/scripts/classify.py`
on the machine that built v1): class D only by marker files or cache-folder names, never inside a third-party tree.
When a file was unclear it went to A or B, never to D.

## Files

| File | Content |
|---|---|
| `packages.tsv` | one line per package: name, version, class, unit, files, bytes, relative zip path, zip size, `zip_sha256`, `manifest_sha256` (SHA-256 of the package's internal `MANIFEST.sha256`), sharing label, note |
| `manifests/A/<unit>.tsv` | every class-A file: `sha256`, `size`, `path` (relative to the repository root, or `worktrees/security-triage-consol/...`), `package` |
| `manifests/trees-BC.tsv` | per class and directory (`artifacts/<round>/<subfolder>`): files, bytes, `tree_sha256` = SHA-256 of the sorted lines `"<sha256>  <path>\n"` of that tree, packages |
| `results.tsv` | result, score, label-lock and report files of every round with their SHA-256 (a subset of the A manifests, for quick lookup) |
| `inventory.tsv` | files and bytes per location and class, including class D and the local-only places outside `artifacts/` |
| `c-sources.tsv` | per third-party source root or archive: kind, files, bytes, whether the round records a re-download identifier (`sha256` of the archive or the commit), licence when evident |
| `measured-code-locks.tsv` | per lock/freeze manifest with repository-code entries: entries, recovered, not found, `complete`/`partial`/`none`, the `M--*` package |
| `measured-code-summary.tsv`, `measured-code.tsv`, `measured-code-missing.tsv` | every freeze/lock entry (code, round files, other), where bytes with the same hash were found (`variant` tells whether the bytes are as stored or derived by LF/CRLF conversion or by applying a saved diff), and what was not found |
| `images.tsv` | container images named by the rounds |
| `findings-summary.tsv` | counts of possible secrets and personal data per package and kind (no values, no paths) |
| `tool-versions.tsv` | scanner and runtime versions and where each is pinned |
| `codeql-databases.tsv` | the 435 CodeQL databases (class D, not packaged): root, files, bytes, lock entries inside (all 0), whether a packaged source was matched by case name, group and keep priority |
| `private-manifests.sha256` | aggregate hash, file count and row count of the private bundle that holds the detailed manifests of the reserved evaluation folders |
| `verify_evidence.py` | standard-library verifier used below |

### Reserved evaluation folders

The file-level detail of the four folders reserved for independent evaluation is kept **outside the repository**:
`artifacts/cwe78-js-h8`, `artifacts/cwe78-js-h8-measure`, `artifacts/cwe89-py-h8`, `artifacts/h9-prep`. The detail is
their class-A manifests, the sub-folder rows of `trees-BC.tsv` and the rows naming their lock files.

- It lives in a private bundle, at `D:\st-vault\evidence-private\v1\` on the machine that built v1, and in the encrypted
  part of the backup device.
- Git keeps only aggregates for these folders: package rows in `packages.tsv` (so every zip, reserved ones included, is
  still checked), folder totals in `inventory.tsv` and `trees-BC.tsv`, and finding counts.
- `private-manifests.sha256` anchors the bundle. Its aggregate is the SHA-256 of the UTF-8 text made of one line
  `"<sha256>  <relative path>\n"` per bundle file, with `/` separators and lines sorted by path.
- `verify_evidence.py private <bundle>` checks the bundle against that aggregate.
- `verify_evidence.py restored <root> --private <bundle>` also cross-checks restored reserved packages against the bundle.
  Without `--private`, it prints a `NOTE` and checks those packages against their own internal manifest only.

The repository treats a file as locked when its full SHA-256 appears in a tracked file (`AGENTS.md`, "Documentation").
To keep living source files unlocked:

- hashes of repository code in the `measured-code*` tables are 16-hex prefixes;
- in `manifests/A/` and `results.tsv` an entry is written as `prefix:<16 hex>` when its bytes equal a file of a
  worktree that is not already locked, or when the entry is itself a repository or worktree file (`repo-local`,
  `worktree-*` packages).

The full hashes are in each package's internal manifest, whose own SHA-256 is in `packages.tsv`, so every packaged
byte stays anchored. Anchoring covers only what was packaged; see "Status" above for what was not. `verify_evidence.py` compares `prefix:` entries by prefix. The hashes of `artifacts/` files listed here are
meant to lock those files: never edit them.

## Package format

- Standard zip (Deflate, or Stored for already-compressed members), Zip64 where needed; opens with Windows Explorer,
  7-Zip, `unzip` and Python `zipfile`. File bytes are stored unchanged (no newline translation).
- Member paths are relative to the repository root (`artifacts/...`, `.superpowers/sdd/...`, `experiments/...`);
  the `-consol` worktree is under `worktrees/security-triage-consol/`.
- Each package contains `_evidence/<package>/MANIFEST.sha256` (`sha256sum -c` format), `MANIFEST.tsv` (path, size,
  mtime, sha256, class, reason) and `PACKAGE.json`.
- Next to each zip: `<package>.zip.sha256`. `INDEX.tsv` in the package root folder lists every package.
- Packages named `--fNN` were made in later passes for files that changed or appeared while v1 was being built
  (`--f01` at 15:35, `--f02` at 16:16 on 2026-12-01); they complement the `--pNN` packages of the same unit (see
  `TONG-QUAN.md`). A later `--fNN` holds the newer version of a changed file. `A--repo-local--f01` also holds an
  interim draft of this folder; the committed version is the reference.
- `M--<unit>--p01` holds, per lock, `measured-code/<lock path>/<repository path>` and `_STATUS.tsv`.
- `E--<prefix>--pNN` packages hold a `docker save` OCI layout split into parts. To load, extract all parts of one prefix
  into one empty folder, then `tar -C <folder> --exclude=./_evidence -cf - . | docker load`. v1 did not test
  `docker load`: writing to the Docker store was outside its rules. It only checked that every
  `blobs/sha256/<digest>` member hashes to its own name.
- The classes in a package's `MANIFEST.tsv` are those used when it was built; 1 342 CodeQL-database files and 29 `.git`
  files were packed into pass-1 A/B packages by a lookup bug fixed before the final pass (nothing was left out).

## Verify a restored copy

1. Check the packages against Git (any OS):

   ```
   python experiments/evidence/verify_evidence.py packages <folder holding the v1 packages>
   ```

   or on Linux, in the package folder: `sha256sum -c */*.zip.sha256` and compare `zip_sha256` with `packages.tsv`.
2. Extract into an empty folder. Windows paths can exceed 260 characters; use the script (it uses `\\?\` paths) or
   7-Zip:

   ```
   python experiments/evidence/verify_evidence.py extract <package.zip> <restore-root>
   ```

   On Linux: `unzip -q <package.zip> -d <restore-root>`.
3. Check every file:

   ```
   python experiments/evidence/verify_evidence.py restored <restore-root>
   ```

   It checks that each internal manifest has the `manifest_sha256` recorded in Git, every file against it, and
   class-A files also against `manifests/A/`. For restored packages of the reserved folders, add
   `--private <bundle>`. On Linux, per package: `cd <restore-root> && sha256sum -c _evidence/<package>/MANIFEST.sha256`.
4. Put `artifacts/` back as `<repository>/artifacts/` to run the round scripts; never re-scan held-out sets.

A `--fNN` package may hold a newer version of a file that is also in a `--pNN` package; extract the `--fNN` package
into its own root (the script refuses to overwrite).

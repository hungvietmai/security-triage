"""Turn an uploaded ZIP archive into a snapshot archive, refusing anything unsafe.

An upload is hostile input. Nothing in it is executed or installed, and it is never extracted to
disk here: each member is checked and streamed straight into a new gzip tar. The checks are made
before and while reading:

- the upload's own size (`MAX_ARCHIVE`, as for a downloaded snapshot), and the number of entries
  its end-of-central-directory record announces, before the directory itself is parsed;
- every member name: relative, no `..`, no drive letter, no control character, not empty, each part
  at most 255 bytes, unique (backslashes, which some Windows tools write, are read as separators);
- encrypted members and unsupported compression are refused;
- symbolic links are never extracted or followed; they are skipped and counted, as are the macOS
  metadata entries a Finder ZIP adds (`__MACOSX/`, `._*`, `.DS_Store`);
- the number of files (`MAX_FILES`) and the unpacked size (`MAX_UNPACKED`), from the declared sizes
  and again while each member is decompressed: a member that yields fewer bytes than it declares,
  a CRC mismatch, damaged compressed data or a name that is not valid UTF-8 is refused (422, never
  500);
- the archive written must itself fit `MAX_ARCHIVE`, the limit the worker applies when it reads a
  snapshot back.

The result is the archive format of every snapshot (`snapshots.prepare_snapshot` and the pinned
`acquisition.unpack` read it unchanged): a gzip tar whose members all lie under one top folder,
`upload/`. When every file of the ZIP sits in one folder (the usual "zip of a project folder"),
that folder is dropped, so paths start at the project root. The tar is deterministic (sorted
members, fixed times, owners and modes), so the same files give the same SHA-256 on one build.
"""

import gzip
import hashlib
import re
import stat
import tarfile
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import IO

from app.scanners.acquisition import MAX_ARCHIVE, MAX_FILES, MAX_UNPACKED

ROOT = "upload"
MAX_NAME = 1024
MAX_PART_BYTES = 255  # NAME_MAX of the worker's file system: a longer part fails at extraction
# Entries (files, folders, skipped links) the directory may announce before it is parsed: well
# above MAX_FILES, so only an archive that could never pass is refused this early.
MAX_ENTRIES = 4 * MAX_FILES
_CHUNK = 1024 * 1024
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_DRIVE = re.compile(r"^[A-Za-z]:")
# Stored and deflated members only; bzip2/lzma are refused (rare, and decompressors to audit).
_SUPPORTED = {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}
# Errors a damaged or crafted ZIP raises while it is read: the upload is refused, not a 500.
_DAMAGED = (zipfile.BadZipFile, zlib.error, EOFError, UnicodeDecodeError, NotImplementedError)


class ArchiveRejected(ValueError):
    """The upload cannot become a snapshot; the message says why, for the user."""


@dataclass(frozen=True, slots=True)
class SnapshotArchive:
    path: Path
    sha256: str
    size_bytes: int
    file_count: int
    unpacked_bytes: int
    skipped_symlinks: int
    skipped_metadata: int
    stripped_folder: str | None


def _member_path(name: str) -> PurePosixPath:
    normalized = name.replace("\\", "/")
    if not normalized or len(normalized) > MAX_NAME or _CONTROL.search(normalized):
        raise ArchiveRejected(f"Unsupported file name in the archive: {name!r}")
    if normalized.startswith("/") or _DRIVE.match(normalized):
        raise ArchiveRejected(f"Absolute path in the archive: {name!r}")
    parts = [part for part in normalized.split("/") if part not in ("", ".")]
    if not parts:
        raise ArchiveRejected(f"Unsupported file name in the archive: {name!r}")
    if ".." in parts:
        raise ArchiveRejected(f"Path leaves the archive folder (..): {name!r}")
    if any(len(part.encode("utf-8")) > MAX_PART_BYTES for part in parts):
        raise ArchiveRejected(
            f"A file or folder name is longer than {MAX_PART_BYTES} bytes: {name!r}"
        )
    return PurePosixPath(*parts)


def _is_symlink(info: zipfile.ZipInfo) -> bool:
    return stat.S_ISLNK(info.external_attr >> 16)


def _is_metadata(path: PurePosixPath) -> bool:
    """Entries a macOS Finder ZIP adds beside the files: never source code."""
    return "__MACOSX" in path.parts or path.name.startswith("._") or path.name == ".DS_Store"


def _announced_entries(upload: Path) -> int | None:
    """The entry count of the end-of-central-directory record (ZIP64 aware), or None."""
    try:
        with upload.open("rb") as handle:
            # CPython's own reader of that record; private, hence the broad guard around it.
            record = zipfile._EndRecData(handle)  # type: ignore[attr-defined]
    except (OSError, ValueError, AttributeError):
        return None
    if not record:
        return None
    return int(record[zipfile._ECD_ENTRIES_TOTAL])  # type: ignore[attr-defined]


def _plan(
    bundle: zipfile.ZipFile,
) -> tuple[list[tuple[zipfile.ZipInfo, PurePosixPath]], int, int]:
    """The file members to copy with their checked paths, and the skipped links and metadata."""
    members: list[tuple[zipfile.ZipInfo, PurePosixPath]] = []
    seen: set[str] = set()
    links = metadata = 0
    declared = 0
    for info in bundle.infolist():
        path = _member_path(info.filename)
        if info.is_dir() or info.filename.replace("\\", "/").endswith("/"):
            continue
        if _is_symlink(info):
            links += 1
            continue
        if _is_metadata(path):
            metadata += 1
            continue
        if info.flag_bits & 0x1:
            raise ArchiveRejected(f"Encrypted file in the archive: {info.filename!r}")
        if info.compress_type not in _SUPPORTED:
            raise ArchiveRejected(
                f"Unsupported compression in the archive (use ZIP deflate): {info.filename!r}"
            )
        key = path.as_posix()
        if key in seen:
            raise ArchiveRejected(f"Duplicate file in the archive: {info.filename!r}")
        seen.add(key)
        declared += info.file_size
        if len(members) + 1 > MAX_FILES:
            raise ArchiveRejected(f"The archive has more than {MAX_FILES:,} files")
        if declared > MAX_UNPACKED:
            raise ArchiveRejected(
                f"The archive unpacks to more than {MAX_UNPACKED // (1024 * 1024)} MB"
            )
        members.append((info, path))
    if not members:
        raise ArchiveRejected("The archive contains no files")
    # A file path may not also be a folder of another file (a/b and a/b/c).
    folders = {parent.as_posix() for _, path in members for parent in path.parents}
    clash = next((path for _, path in members if path.as_posix() in folders), None)
    if clash is not None:
        raise ArchiveRejected(f"A file and a folder share the name {clash.as_posix()!r}")
    return members, links, metadata


def _common_folder(paths: list[PurePosixPath]) -> str | None:
    """The one top folder every file lies in, if there is one and no file sits at the top."""
    firsts = {path.parts[0] for path in paths}
    if len(firsts) == 1 and all(len(path.parts) > 1 for path in paths):
        return next(iter(firsts))
    return None


def snapshot_archive(upload: Path, target: Path) -> SnapshotArchive:
    """Check the ZIP at `upload` and write the snapshot archive (gzip tar) to `target`."""
    size = upload.stat().st_size
    if size > MAX_ARCHIVE:
        raise ArchiveRejected(f"The archive is larger than {MAX_ARCHIVE // (1024 * 1024)} MB")
    if not zipfile.is_zipfile(upload):
        raise ArchiveRejected("The file is not a ZIP archive")
    announced = _announced_entries(upload)
    if announced is not None and announced > MAX_ENTRIES:
        raise ArchiveRejected(f"The archive has more than {MAX_FILES:,} files")
    try:
        with zipfile.ZipFile(upload) as bundle:
            members, links, metadata = _plan(bundle)
            stripped = _common_folder([path for _, path in members])
            members.sort(key=lambda member: member[1].as_posix())
            unpacked = 0
            with (
                target.open("wb") as raw,
                # Level 6: close to 9 in size, several times faster on a 200 MB tree.
                gzip.GzipFile(
                    filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=6
                ) as compressed,
                tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as tar,
            ):
                for info, path in members:
                    relative = PurePosixPath(*path.parts[1:]) if stripped else path
                    unpacked = _copy_member(bundle, info, tar, relative, unpacked)
    except _DAMAGED as error:
        raise ArchiveRejected(f"The ZIP archive is damaged or cannot be read: {error}") from error
    except RuntimeError as error:  # zipfile: a password is required
        raise ArchiveRejected(f"The ZIP archive cannot be read: {error}") from error
    written = target.stat().st_size
    if written > MAX_ARCHIVE:
        raise ArchiveRejected(
            f"The archive converted for scanning is larger than {MAX_ARCHIVE // (1024 * 1024)} MB "
            "(the files compress poorly); leave out large binary files"
        )
    digest = hashlib.sha256()
    with target.open("rb") as stored:
        while chunk := stored.read(_CHUNK):
            digest.update(chunk)
    return SnapshotArchive(
        path=target,
        sha256=digest.hexdigest(),
        size_bytes=written,
        file_count=len(members),
        unpacked_bytes=unpacked,
        skipped_symlinks=links,
        skipped_metadata=metadata,
        stripped_folder=stripped,
    )


def _copy_member(
    bundle: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    tar: tarfile.TarFile,
    relative: PurePosixPath,
    unpacked: int,
) -> int:
    """Stream one member into the tar. zipfile never yields more than the declared size and checks
    the CRC at the end; a member that ends early is refused by `_BoundedReader`."""
    entry = tarfile.TarInfo(f"{ROOT}/{relative.as_posix()}")
    entry.size = info.file_size
    entry.mtime = 0
    entry.mode = 0o644
    entry.uid = entry.gid = 0
    entry.uname = entry.gname = ""
    with bundle.open(info) as source:
        tar.addfile(entry, _BoundedReader(source, info.file_size, info.filename))
    unpacked += info.file_size
    if unpacked > MAX_UNPACKED:
        raise ArchiveRejected(
            f"The archive unpacks to more than {MAX_UNPACKED // (1024 * 1024)} MB"
        )
    return unpacked


class _BoundedReader:
    """Reads a member for tarfile, which asks for exactly the declared size: a member that ends
    early is refused here, before tarfile would raise a bare OSError."""

    def __init__(self, source: IO[bytes], declared: int, name: str) -> None:
        self._source = source
        self._declared = declared
        self._name = name
        self._read = 0

    def read(self, size: int = -1) -> bytes:
        wanted = self._declared - self._read if size < 0 else size
        data = self._source.read(wanted)
        self._read += len(data)
        if len(data) < wanted and self._read < self._declared:
            raise ArchiveRejected(f"A file is shorter than the archive declares: {self._name!r}")
        return data

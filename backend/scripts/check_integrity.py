"""Check the integrity of PostgreSQL, the object store and Redis, and repair it on request.

    python -m scripts.check_integrity                 # report only; exit 1 when there are problems
    python -m scripts.check_integrity --json          # the report as JSON
    python -m scripts.check_integrity --retry-pending # retry the removals deletions recorded
    python -m scripts.check_integrity --delete-orphans          # list orphans, ask, delete
    python -m scripts.check_integrity --delete-orphans --yes    # delete the listed orphans

Always read the report first. `--retry-pending` is safe: it only carries out removals a permanent
deletion already recorded (`storage_deletions`). `--delete-orphans` removes objects no row names
and queue messages of scans that do not exist; it prints them, then needs `--yes` or the answer
"yes" at the prompt, and refuses without a terminal. Both end with the report again.

Run it in the API container: `docker compose -p <project> exec api python -m
scripts.check_integrity`. What is checked: app.workflows.data_lifecycle.integrity.
"""

import argparse
import json
import sys
from collections.abc import Sequence
from datetime import timedelta
from typing import TYPE_CHECKING

from app.core.config import get_settings
from app.core.database import SessionLocal
from app.core.storage import get_s3_client
from app.core.worker_registry import redis_client
from app.workflows.data_lifecycle import integrity

if TYPE_CHECKING:
    from redis import Redis

REPAIR_SPLIT = (
    "--repair was split in two: --retry-pending (retry the removals deletions recorded; safe) "
    "and --delete-orphans (delete what no row names; lists it and asks first). Run the report "
    "without options first."
)
CONFIRM = "yes"


def _broker(skip: bool) -> "Redis | None":
    return None if skip else redis_client(get_settings().redis_url)


def _confirmed(answer: str | None) -> bool:
    return (answer or "").strip().lower() == CONFIRM


def _ask(prompt: str) -> str | None:
    """The operator's answer, or None when there is no terminal to ask (`compose exec -T`)."""
    if not sys.stdin.isatty():
        return None
    try:
        return input(prompt)
    except EOFError:
        return None


def _print(report: integrity.Report) -> None:
    checked = ", ".join(f"{name}={count}" for name, count in sorted(report.checked.items()))
    print(f"Đã kiểm: {checked}")
    for title, entries in (("VẤN ĐỀ", report.problems), ("Ghi chú", report.notes)):
        for entry in entries:
            print(f"{title}: [{entry.code}] {entry.message}: {len(entry.items)}")
            for item in entry.items[:20]:
                print(f"    {item}")
            if len(entry.items) > 20:
                print(f"    … và {len(entry.items) - 20} mục khác")
    print("Kết quả: sạch" if report.clean else f"Kết quả: {len(report.problems)} loại vấn đề")


def _delete_orphans(
    broker: "Redis | None", *, bucket: str, grace: timedelta, assume_yes: bool
) -> int | None:
    """List the orphans, ask, delete. None when done (or nothing to do); an exit code when not."""
    storage = get_s3_client()
    with SessionLocal() as session:
        found = integrity.orphans(session, storage, broker, bucket=bucket, grace=grace)
    if found.empty:
        print("Không có tệp mồ côi hay thông điệp mồ côi nào để xóa.")
        return None
    lines = found.lines()
    print(f"Sẽ xóa {len(lines)} mục không thuộc dòng nào:")
    for line in lines:
        print(f"    {line}")
    if not assume_yes:
        answer = _ask(f'Gõ "{CONFIRM}" để xóa đúng các mục trên: ')
        if answer is None:
            print(
                "Không có terminal để hỏi: không xóa gì. Xem danh sách rồi chạy lại với --yes.",
                file=sys.stderr,
            )
            return 2
        if not _confirmed(answer):
            print("Không xóa gì.")
            return 1
    deleted = integrity.delete_orphans(
        SessionLocal, storage, broker, found, bucket=bucket, grace=grace
    )
    print(f"Đã xóa {deleted.objects} tệp mồ côi, gỡ {deleted.messages} thông điệp hàng đợi.")
    return None


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument(
        "--retry-pending",
        action="store_true",
        help="carry out the removals permanent deletions recorded and that are due (safe)",
    )
    parser.add_argument(
        "--delete-orphans",
        action="store_true",
        help="delete objects no row names and queue messages of missing scans: lists them and "
        "asks first",
    )
    parser.add_argument(
        "--yes", action="store_true", help="with --delete-orphans: delete without asking"
    )
    parser.add_argument("--repair", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument("--no-redis", action="store_true", help="skip the queue checks")
    parser.add_argument(
        "--grace-minutes",
        type=float,
        default=integrity.DEFAULT_GRACE.total_seconds() / 60,
        help="objects and queued scans newer than this are not judged (default 10)",
    )
    args = parser.parse_args(argv)
    if args.repair:
        parser.error(REPAIR_SPLIT)
    if args.yes and not args.delete_orphans:
        parser.error("--yes only applies to --delete-orphans")
    if args.json and args.delete_orphans and not args.yes:
        parser.error("--json with --delete-orphans needs --yes: the prompt would mix with the JSON")
    settings = get_settings()
    broker = _broker(args.no_redis)
    grace = timedelta(minutes=args.grace_minutes)
    if args.retry_pending:
        drained = integrity.retry_pending(SessionLocal, get_s3_client())
        if not args.json:
            print(
                f"Thử lại: {len(drained.done)} lần xóa chờ đã xong, {len(drained.failed)} còn lỗi, "
                f"{len(drained.kept)} được giữ lại vì một dòng lại dùng tệp đó"
            )
    if args.delete_orphans:
        refused = _delete_orphans(
            broker, bucket=settings.s3_bucket, grace=grace, assume_yes=args.yes
        )
        if refused is not None:
            return refused
    with SessionLocal() as session:
        report = integrity.check(
            session, get_s3_client(), broker, bucket=settings.s3_bucket, grace=grace
        )
    if args.json:
        print(json.dumps(report.as_dict(), ensure_ascii=False, indent=1, sort_keys=True))
    else:
        _print(report)
    return 0 if report.clean else 1


if __name__ == "__main__":
    sys.exit(main())

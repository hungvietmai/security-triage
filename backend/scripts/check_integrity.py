"""Check (and with --repair, restore) the integrity of PostgreSQL, the object store and Redis.

    python -m scripts.check_integrity            # report only; exit 1 when there are problems
    python -m scripts.check_integrity --repair   # retry pending removals, remove orphan objects
                                                 # and queue messages of missing scans, then check
    python -m scripts.check_integrity --json     # the report as JSON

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


def _broker(skip: bool) -> "Redis | None":
    return None if skip else redis_client(get_settings().redis_url)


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


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repair", action="store_true", help="repair what can be repaired first")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument("--no-redis", action="store_true", help="skip the queue checks")
    parser.add_argument(
        "--grace-minutes",
        type=float,
        default=integrity.DEFAULT_GRACE.total_seconds() / 60,
        help="objects and queued scans newer than this are not judged (default 10)",
    )
    args = parser.parse_args(argv)
    settings = get_settings()
    storage = get_s3_client()
    broker = _broker(args.no_redis)
    grace = timedelta(minutes=args.grace_minutes)
    if args.repair:
        repaired = integrity.repair(
            SessionLocal, storage, broker, bucket=settings.s3_bucket, grace=grace
        )
        if not args.json:
            print(
                f"Sửa: {repaired.drained} lần xóa chờ đã xong ({repaired.drain_failed} còn lỗi), "
                f"{repaired.orphans_removed} tệp mồ côi đã xóa, "
                f"{repaired.messages_removed} thông điệp hàng đợi đã gỡ"
            )
    with SessionLocal() as session:
        report = integrity.check(session, storage, broker, bucket=settings.s3_bucket, grace=grace)
    if args.json:
        print(json.dumps(report.as_dict(), ensure_ascii=False, indent=1, sort_keys=True))
    else:
        _print(report)
    return 0 if report.clean else 1


if __name__ == "__main__":
    sys.exit(main())

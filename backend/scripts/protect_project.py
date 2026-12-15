"""Mark a project as research data, or list the projects and their protection (operator only).

    python -m scripts.protect_project --list
    python -m scripts.protect_project --research <project-id> --reason "<why>"

The research protection keeps a project, and everything in it, out of the trash and away from
permanent deletion; it can still be archived. The API never sets or removes it (only a user
protection, which anyone using the interface can remove), so a measurement round that needs its
project kept marks it here, from a shell on the server:

    docker compose -p <project> exec api python -m scripts.protect_project --research <id> \\
        --reason "Vòng đo H10, 2026-12-20"

Migration 0014 marked every project stored before 2026-12-15 this way. A project in the trash is
refused (restore it first). There is no command to remove a research protection: when one was set
by mistake, change the row in PostgreSQL by hand (docs/van-hanh.md, section 8.2).
"""

import argparse
import sys
import uuid
from collections.abc import Callable, Sequence

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import SessionLocal
from app.core.lifecycle import state_of
from app.features.projects.models import Project

REASON_MAX = 500
ORDER = {"research": 0, "user": 1, None: 2}


def _list(session: Session) -> int:
    projects = sorted(
        session.scalars(select(Project)),
        key=lambda project: (ORDER.get(project.protection, 2), project.name, str(project.id)),
    )
    print("bảo vệ    trạng thái  id                                    tên (lý do)")
    for project in projects:
        reason = f" ({project.protection_reason})" if project.protection_reason else ""
        print(
            f"{project.protection or '-':<9} {state_of(project):<11} {project.id}  "
            f"{project.name}{reason}"
        )
    counted = {name: 0 for name in ("research", "user", None)}
    for project in projects:
        counted[project.protection] = counted.get(project.protection, 0) + 1
    print(
        f"Tổng: {len(projects)} dự án; research {counted['research']}, user {counted['user']}, "
        f"không bảo vệ {counted[None]}"
    )
    return 0


def _protect(session: Session, project_id: uuid.UUID, reason: str) -> int:
    project = session.scalars(
        select(Project)
        .where(Project.id == project_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).one_or_none()
    if project is None:
        print(f"Không có dự án {project_id}.", file=sys.stderr)
        return 2
    if project.trashed_at is not None:
        print(
            f"Dự án «{project.name}» đang ở Thùng rác; khôi phục nó trước khi bảo vệ.",
            file=sys.stderr,
        )
        return 1
    before = f"{project.protection or 'không bảo vệ'}"
    if project.protection_reason:
        before += f" ({project.protection_reason})"
    project.protection, project.protection_reason = "research", reason
    session.commit()
    print(f"Dự án «{project.name}» ({project.id}): {before} -> research ({reason})")
    return 0


def main(
    argv: Sequence[str] | None = None, session_factory: Callable[[], Session] | None = None
) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--list", action="store_true", help="list every project's protection")
    action.add_argument(
        "--research", type=uuid.UUID, metavar="PROJECT_ID", help="mark this project as research"
    )
    parser.add_argument("--reason", help="why it is research data (required with --research)")
    args = parser.parse_args(argv)
    reason = (args.reason or "").strip()
    if args.research is not None and not reason:
        parser.error("--research needs --reason with the measurement round it belongs to")
    if len(reason) > REASON_MAX:
        parser.error(f"--reason is longer than {REASON_MAX} characters")
    with (session_factory or SessionLocal)() as session:
        if args.list:
            return _list(session)
        return _protect(session, args.research, reason)


if __name__ == "__main__":
    sys.exit(main())

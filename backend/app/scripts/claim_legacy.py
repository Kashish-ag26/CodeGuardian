"""Admin utility to inspect or assign legacy scans created before multi-user authentication.

Legacy rows have `user_id IS NULL` and are strictly inaccessible to ordinary users.

Usage:
    python -m app.scripts.claim_legacy --list
    python -m app.scripts.claim_legacy --assign-to admin@example.com
"""
from __future__ import annotations

import argparse
import sys

from sqlalchemy import select, update

from app.database import SessionLocal, init_db
from app.models import Scan, User


def main() -> int:
    parser = argparse.ArgumentParser(description="Inspect or assign legacy unowned scans.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--list", action="store_true", help="List scans with user_id IS NULL.")
    group.add_argument("--assign-to", metavar="EMAIL", help="Assign all unowned scans to this registered user email.")
    args = parser.parse_args()

    init_db()
    with SessionLocal() as db:
        if args.list:
            rows = db.scalars(select(Scan).where(Scan.user_id.is_(None)).order_by(Scan.started_at.desc())).all()
            if not rows:
                print("No legacy unowned scans found.")
                return 0
            print(f"Found {len(rows)} legacy unowned scan(s):")
            for s in rows:
                print(f"  - {s.id} | {s.project_name} | {s.scan_type} | {s.status} | {s.started_at}")
            return 0

        email = args.assign_to.strip().lower()
        user = db.scalar(select(User).where(User.email == email))
        if user is None:
            print(f"User not found: {email}", file=sys.stderr)
            return 1
        result = db.execute(update(Scan).where(Scan.user_id.is_(None)).values(user_id=user.id))
        db.commit()
        print(f"Assigned {result.rowcount or 0} legacy scan(s) to {user.email} ({user.id}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

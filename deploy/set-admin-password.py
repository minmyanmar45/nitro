#!/usr/bin/env python3
"""Reset one console password on the server. Dry run unless --apply is given.

  sudo python3 deploy/set-admin-password.py --password 'New#Password2026!'
  sudo python3 deploy/set-admin-password.py --password 'New#Password2026!' --apply

The reset does not need the old password. It writes one audit row. Use
--must-change if the user must pick another password at the next login.
"""
from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

PROJECT = Path(__file__).resolve().parent.parent
for root in (Path("/opt/nitro"), PROJECT):
    if (root / "nitro").is_dir():
        sys.path.insert(0, str(root))
        break

from nitro.webui import auth  # noqa: E402
from nitro.webui.store import Store  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--user", default=auth.DEFAULT_ADMIN)
    parser.add_argument("--password", help="new password (prompt when omitted)")
    parser.add_argument("--db", help="SQLite path (default /var/lib/nitro/nitro.db as root)")
    parser.add_argument("--must-change", action="store_true",
                        help="ask the user to pick another password at the next login")
    parser.add_argument("--apply", action="store_true", help="write the change")
    args = parser.parse_args()

    password = args.password
    if not password:
        password = getpass.getpass("New password: ")
        if password != getpass.getpass("Repeat password: "):
            print("The two passwords do not match.", file=sys.stderr)
            return 2
    if not password:
        print("The password is empty.", file=sys.stderr)
        return 2

    with Store(Path(args.db) if args.db else None) as store:
        if not auth.get_user(store, args.user):
            print(f"User not found: {args.user}", file=sys.stderr)
            return 1
        if not args.apply:
            print(f"Dry run. Password for {args.user} would be replaced.")
            print(f"Database: {store.path}")
            print("Add --apply to write the change.")
            return 0
        store.db.execute(
            "UPDATE users SET pw_hash=?, must_change=?, force_change_reason=? "
            "WHERE username=?",
            (auth.hash_password(password), 1 if args.must_change else 0,
             "password reset from the command line" if args.must_change else "",
             args.user),
        )
        store.db.commit()
        store.audit("cli", "auth.password-reset",
                    f"user={args.user} must_change={bool(args.must_change)}")
        print(f"Password replaced for {args.user}.")
        print(f"Database: {store.path}")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Users, password policy and login sessions."""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import time
from typing import Any, Dict, List, Optional, Tuple

from .store import Store

DEFAULT_ADMIN = "saturnmgmg"
# Legacy policy sentinel for tests/migrations, never a production credential.
DEFAULT_PASSWORD = "Change-this-test-password!1"
POLICY_TEXT = ("At least 14 characters, with upper case, lower case, a digit and a "
               "symbol. No username, no common word.")
COMMON = {
    "password", "password1", "passw0rd", "admin", "administrator", "letmein",
    "welcome", "qwerty", "qwerty123", "123456", "12345678", "changeme",
    "iloveyou", "monkey", "dragon", "football", "sunshine", "princess",
    "saturnmgmg", "nitro", "cyber", "security", "ubuntu", "server",
}
SESSION_TTL = 8 * 3600
MAX_FAILS = 5
LOCK_SECONDS = 900
ITERATIONS = 260_000


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), ITERATIONS)
    return f"pbkdf2_sha256${ITERATIONS}${salt}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, rounds, salt, digest = stored.split("$", 3)
    except ValueError:
        return False
    if algo != "pbkdf2_sha256":
        return False
    calc = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), int(rounds))
    return hmac.compare_digest(calc.hex(), digest)


def password_problems(password: str, username: str = "") -> List[str]:
    """Return policy failures. An empty list means the password is OK."""
    problems: List[str] = []
    if len(password) < 14:
        problems.append("Use at least 14 characters.")
    if not re.search(r"[A-Z]", password):
        problems.append("Add an upper case letter.")
    if not re.search(r"[a-z]", password):
        problems.append("Add a lower case letter.")
    if not re.search(r"[0-9]", password):
        problems.append("Add a digit.")
    if not re.search(r"[^A-Za-z0-9]", password):
        problems.append("Add a symbol.")
    if username and username.lower() in password.lower():
        problems.append("Do not use the username.")
    if password.lower() in COMMON:
        problems.append("This password is a common word.")
    if password == DEFAULT_PASSWORD:
        problems.append("The default password must be replaced.")
    if len(set(password)) < 6:
        problems.append("Use more different characters.")
    return problems


def seed_admin(store: Store, password: Optional[str] = None) -> bool:
    row = store.db.execute("SELECT COUNT(*) c FROM users").fetchone()
    if row["c"]:
        return False
    generated = password is None
    password = password or (secrets.token_urlsafe(24) + '!aA1')
    credentials = store.path.parent / 'bootstrap-credentials.txt'
    if generated:
        # No shared default and no password in stdout or the journal.
        fd = os.open(credentials, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w') as handle:
            handle.write('Username: ' + DEFAULT_ADMIN + '\nTemporary password: ' + password +
                         '\nChange it at first sign-in.\n')
    try:
        store.db.execute(
            "INSERT INTO users(username, pw_hash, is_admin, must_change, created, force_change_reason) "
            "VALUES(?,?,1,1,?,'default install password')",
            (DEFAULT_ADMIN, hash_password(password), time.time()),
        )
        store.db.commit()
    except Exception:
        store.db.rollback()
        if generated:
            credentials.unlink(missing_ok=True)
        raise
    return True


def get_user(store: Store, username: str) -> Optional[Dict[str, Any]]:
    row = store.db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    return dict(row) if row else None


def create_user(store: Store, username: str, password: str, is_admin: bool,
                must_change: bool = True) -> Tuple[bool, str]:
    username = username.strip()
    if not re.fullmatch(r"[A-Za-z0-9._-]{3,32}", username):
        return False, "Use 3-32 letters, digits, dot, dash or underscore."
    problems = password_problems(password, username)
    if problems:
        return False, " ".join(problems)
    if get_user(store, username):
        return False, "This user already exists."
    store.db.execute(
        "INSERT INTO users(username, pw_hash, is_admin, must_change, created, force_change_reason) "
        "VALUES(?,?,?,?,?,?)",
        (username, hash_password(password), 1 if is_admin else 0, 1 if must_change else 0,
         time.time(), "set by an administrator"),
    )
    store.db.commit()
    store.audit(username, "user.create", f"admin={is_admin}")
    return True, "User created."


def set_password(store: Store, username: str, password: str,
                 must_change: bool = False, reason: str = "") -> Tuple[bool, str]:
    problems = password_problems(password, username)
    if problems:
        return False, " ".join(problems)
    store.db.execute(
        "UPDATE users SET pw_hash=?, must_change=?, force_change_reason=? WHERE username=?",
        (hash_password(password), 1 if must_change else 0, reason, username))
    store.db.execute("DELETE FROM sessions WHERE username=?", (username,))
    store.db.commit()
    store.audit(username, "password.change", reason)
    return True, "Password updated. Other sessions were closed."


def set_flags(store: Store, username: str, is_admin: Optional[bool] = None,
              disabled: Optional[bool] = None) -> None:
    if is_admin is not None:
        store.db.execute("UPDATE users SET is_admin=? WHERE username=?",
                         (1 if is_admin else 0, username))
    if disabled is not None:
        store.db.execute("UPDATE users SET disabled=? WHERE username=?",
                         (1 if disabled else 0, username))
        if disabled:
            store.db.execute("DELETE FROM sessions WHERE username=?", (username,))
    store.db.commit()


def delete_user(store: Store, username: str) -> bool:
    admins = store.db.execute(
        "SELECT COUNT(*) c FROM users WHERE is_admin=1 AND disabled=0").fetchone()["c"]
    user = get_user(store, username)
    if not user:
        return False
    if user["is_admin"] and admins <= 1:
        return False
    store.db.execute("DELETE FROM users WHERE username=?", (username,))
    store.db.execute("DELETE FROM sessions WHERE username=?", (username,))
    store.db.commit()
    return True


def list_users(store: Store) -> List[Dict[str, Any]]:
    rows = store.db.execute(
        "SELECT username, is_admin, must_change, disabled, created, last_login "
        "FROM users ORDER BY username").fetchall()
    return [dict(r) for r in rows]


def recent_failures(store: Store, username: str, ip: str) -> int:
    since = time.time() - LOCK_SECONDS
    row = store.db.execute(
        "SELECT COUNT(*) c FROM login_attempts WHERE username=? AND ip=? AND ts>=?",
        (username, ip, since)).fetchone()
    return int(row["c"])


def note_failure(store: Store, username: str, ip: str) -> None:
    store.write("INSERT INTO login_attempts(username, ip, ts) VALUES(?,?,?)",
                (username, ip, time.time()))
    store.commit()


def clear_failures(store: Store, username: str, ip: str) -> None:
    store.write("DELETE FROM login_attempts WHERE username=? AND ip=?", (username, ip))
    store.commit()


def login(store: Store, username: str, password: str,
          ip: str) -> Tuple[Optional[Dict[str, Any]], str]:
    """Return (session, error). A session is {'token', 'csrf', 'username', 'admin'}."""
    username = username.strip()
    if recent_failures(store, username, ip) >= MAX_FAILS:
        return None, "Too many failures. Wait 15 minutes and try again."
    user = get_user(store, username)
    if not user or not verify_password(password, user["pw_hash"]):
        note_failure(store, username, ip)
        store.audit(username, "login.fail", f"ip={ip}")
        return None, "Wrong username or password."
    if user["disabled"]:
        return None, "This account is disabled."
    clear_failures(store, username, ip)
    token = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(32)
    now = time.time()
    store.write(
        "INSERT INTO sessions(token, username, csrf, created, expires, ip) VALUES(?,?,?,?,?,?)",
        (token, username, csrf, now, now + SESSION_TTL, ip))
    store.write("UPDATE users SET last_login=? WHERE username=?", (now, username))
    store.commit()
    store.audit(username, "login.ok", f"ip={ip}")
    return {"token": token, "csrf": csrf, "username": username,
            "admin": bool(user["is_admin"]), "must_change": bool(user["must_change"]),
            "reason": user.get("force_change_reason") or ""}, ""


def session(store: Store, token: str) -> Optional[Dict[str, Any]]:
    if not token:
        return None
    row = store.db.execute(
        "SELECT s.*, u.is_admin, u.must_change, u.disabled FROM sessions s "
        "JOIN users u ON u.username = s.username WHERE s.token=?", (token,)).fetchone()
    if not row or row["expires"] < time.time() or row["disabled"]:
        return None
    return {"token": token, "csrf": row["csrf"], "username": row["username"],
            "admin": bool(row["is_admin"]), "must_change": bool(row["must_change"])}


def logout(store: Store, token: str) -> None:
    store.write("DELETE FROM sessions WHERE token=?", (token,))
    store.commit()


def prune(store: Store) -> None:
    now = time.time()
    store.write("DELETE FROM sessions WHERE expires<?", (now,))
    store.write("DELETE FROM login_attempts WHERE ts<?", (now - 86400,))
    store.commit()

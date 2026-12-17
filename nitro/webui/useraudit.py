"""Read OS users, login sessions and command history. Control history tampering.

Standard library only. Reads /etc/passwd, runs `who` and `last`, and reads
each user's .bash_history. History protection toggles chattr append-only
on the history files and drops a profile.d script.
"""
from __future__ import annotations

import datetime
import os
import pwd
import re
import shutil
import subprocess
from typing import Any, Dict, List, Optional

PROFILE_SCRIPT = "/etc/profile.d/nitro-history.sh"
PROFILE_CONTENT = '''# Nitro Bash history hardening; kernel audit remains the command evidence source.
# Future interactive Bash sessions only. Existing sessions must reconnect.
if [ -n "${BASH_VERSION:-}" ]; then
 case $- in *i*)
  export HISTCONTROL="" HISTIGNORE="" HISTSIZE=100000 HISTFILESIZE=100000
  export HISTTIMEFORMAT="%F %T %z "
  shopt -s histappend
  # Preserve existing prompt hooks instead of overwriting them.
  if ! declare -p PROMPT_COMMAND 2>/dev/null | grep -q "declare -a"; then
   PROMPT_COMMAND="history -a${PROMPT_COMMAND:+; $PROMPT_COMMAND}"
  else
   PROMPT_COMMAND=("history -a" "${PROMPT_COMMAND[@]}")
  fi
  ;;
 esac
fi
'''



def _run(argv: List[str], timeout: int = 15) -> Dict[str, Any]:
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        out = ((proc.stdout or "") + (proc.stderr or "")).strip()
        return {"argv": argv, "returncode": proc.returncode, "output": out}
    except (OSError, subprocess.SubprocessError) as exc:
        return {"argv": argv, "returncode": -1, "output": f"{type(exc).__name__}: {exc}"}


def _home_users() -> List[pwd.struct_passwd]:
    users = []
    try:
        for u in pwd.getpwall():
            users.append(u)
    except KeyError:
        pass
    return users


def os_users() -> Dict[str, Any]:
    rows: List[Dict[str, Any]] = []
    for u in _home_users():
        rows.append({
            "username": u.pw_name,
            "uid": u.pw_uid,
            "gid": u.pw_gid,
            "home": u.pw_dir,
            "shell": u.pw_shell,
            "gecos": u.pw_gecos,
            "system": u.pw_uid < 1000 and u.pw_name != "root",
        })
    rows.sort(key=lambda r: (r["uid"], r["username"]))
    return {"count": len(rows), "users": rows}


def logged_in() -> Dict[str, Any]:
    out = _run(["who"], timeout=10)
    rows: List[Dict[str, Any]] = []
    for line in out["output"].splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        user = parts[0]
        tty = parts[1]
        # who prints "2026-12-11 13:08" or "Dec 11 13:08"
        rest = " ".join(parts[2:])
        ip = ""
        if "(" in rest and ")" in rest:
            ip = rest[rest.rfind("(") + 1:rest.rfind(")")]
            rest = rest[:rest.rfind("(")].strip()
        rows.append({"user": user, "tty": tty, "when": rest.strip(), "ip": ip})
    # also try w for load
    wout = _run(["w", "-h"], timeout=10)
    return {"count": len(rows), "users": rows, "raw_w": wout["output"]}


def _parse_last_dt(text: str) -> Optional[datetime.datetime]:
    text = text.strip()
    if not text:
        return None
    formats = (
        "%a %b %d %H:%M:%S %Y",
        "%a %b  %d %H:%M:%S %Y",
    )
    for fmt in formats:
        try:
            return datetime.datetime.strptime(text, fmt)
        except ValueError:
            continue
    # try with single space collapsed
    try:
        return datetime.datetime.strptime(" ".join(text.split()), "%a %b %d %H:%M:%S %Y")
    except ValueError:
        return None


def _login_history_from_wtmp(username: str = "", day: Optional[int] = None,
                            month: Optional[int] = None, year: Optional[int] = None,
                            all_users: bool = False) -> Dict[str, Any]:
    import glob as _glob
    files = []
    for path in ("/var/log/wtmp",) + tuple(sorted(_glob.glob("/var/log/wtmp.*"))):
        if os.path.isfile(path):
            files.append(path)
    records: List[Dict[str, Any]] = []
    for path in files:
        try:
            with open(path, "rb") as handle:
                while True:
                    chunk = handle.read(384)
                    if not chunk:
                        break
                    if len(chunk) < 384:
                        break
                    ut_type = int.from_bytes(chunk[0:2], "little", signed=True)
                    ut_pid = int.from_bytes(chunk[4:8], "little", signed=True)
                    ut_line = chunk[8:40].split(b"\x00", 1)[0].decode("utf-8", "replace")
                    ut_id = chunk[40:44].split(b"\x00", 1)[0].decode("utf-8", "replace")
                    ut_user = chunk[44:76].split(b"\x00", 1)[0].decode("utf-8", "replace")
                    ut_host = chunk[76:332].split(b"\x00", 1)[0].decode("utf-8", "replace")
                    ut_session = int.from_bytes(chunk[336:340], "little", signed=True)
                    tv_sec = int.from_bytes(chunk[340:344], "little", signed=True)
                    dt = None
                    if tv_sec > 0:
                        try:
                            dt = datetime.datetime.fromtimestamp(tv_sec)
                        except (ValueError, OSError, OverflowError):
                            dt = None
                    records.append({"type": ut_type, "pid": ut_pid, "line": ut_line,
                                    "id": ut_id, "user": ut_user, "host": ut_host,
                                    "session": ut_session, "epoch": tv_sec, "dt": dt})
        except OSError:
            continue
    # pair user processes with dead processes
    used_dead: set = set()
    rows: List[Dict[str, Any]] = []
    user_procs = [r for r in records if r["type"] == 7 and r["user"]]
    for up in user_procs:
        if username and not all_users and up["user"] != username:
            continue
        if day or month or year:
            if up["dt"]:
                if day and up["dt"].day != day:
                    continue
                if month and up["dt"].month != month:
                    continue
                if year and up["dt"].year != year:
                    continue
            else:
                if day or month or year:
                    continue
        # find logout
        logout_dt = None
        logout_txt = "still logged in"
        dur = ""
        still = True
        candidates = [r for r in records
                      if r["type"] == 8 and r["line"] == up["line"]
                      and r["epoch"] >= up["epoch"]]
        candidates.sort(key=lambda r: r["epoch"])
        for c in candidates:
            if id(c) in used_dead:
                continue
            used_dead.add(id(c))
            logout_dt = c["dt"]
            logout_txt = (c["dt"].strftime("%a %b %d %H:%M:%S %Y")
                          if c["dt"] else "")
            still = False
            if logout_dt:
                delta = logout_dt - up["dt"] if up["dt"] else None
                if delta is not None:
                    secs = int(delta.total_seconds())
                    dur = f"{secs // 3600:02d}:{(secs % 3600) // 60:02d}"
            break
        login_txt = (up["dt"].strftime("%a %b %d %H:%M:%S %Y") if up["dt"] else "unknown")
        rows.append({"user": up["user"], "tty": up["line"], "host": up["host"],
                     "login": login_txt, "logout": logout_txt, "duration": dur,
                     "login_epoch": up["epoch"] if up["epoch"] > 0 else None,
                     "logout_epoch": (logout_dt.timestamp() if logout_dt else None),
                     "still_logged_in": still})
    rows.sort(key=lambda r: (r["login_epoch"] or 0, r["user"]))
    return {"count": len(rows), "rows": rows, "raw": "parsed from wtmp"}


def login_history(username: str = "", day: Optional[int] = None,
                  month: Optional[int] = None, year: Optional[int] = None,
                  all_users: bool = False) -> Dict[str, Any]:
    if shutil.which("last") is None:
        return _login_history_from_wtmp(username=username, day=day, month=month,
                                       year=year, all_users=all_users)
    cmd = ["last", "-F", "-w"]
    if not all_users and username:
        cmd.append(username)
    out = _run(cmd, timeout=15)
    rows: List[Dict[str, Any]] = []
    if out["returncode"] != 0 or not out["output"]:
        # fallback: try `last` without -F
        cmd2 = ["last", "-w"]
        if not all_users and username:
            cmd2.append(username)
        out = _run(cmd2, timeout=15)
    for line in out["output"].splitlines():
        line = line.rstrip()
        if not line.strip() or line.startswith("wtmp begins") or line.startswith("btmp begins"):
            continue
        m = re.match(r"^(\S+)\s+(\S+)\s+(\S+)\s+(.+?)\s+-\s+(.+?)\s+\(([^)]*)\)\s*$", line)
        still = re.match(r"^(\S+)\s+(\S+)\s+(\S+)\s+(.+?)\s+still logged in\s*$", line)
        if m:
            user, tty, host, login_txt, logout_txt, dur = m.groups()
            login_dt = _parse_last_dt(login_txt)
            logout_dt = _parse_last_dt(logout_txt)
            row = {"user": user, "tty": tty, "host": host,
                   "login": login_txt.strip(), "logout": logout_txt.strip(),
                   "duration": dur.strip(),
                   "login_epoch": login_dt.timestamp() if login_dt else None,
                   "logout_epoch": logout_dt.timestamp() if logout_dt else None,
                   "still_logged_in": False}
        elif still:
            user, tty, host, login_txt = still.groups()
            login_dt = _parse_last_dt(login_txt)
            row = {"user": user, "tty": tty, "host": host,
                   "login": login_txt.strip(), "logout": "still logged in",
                   "duration": "", "login_epoch": login_dt.timestamp() if login_dt else None,
                   "logout_epoch": None, "still_logged_in": True}
        else:
            continue
        if username and not all_users and row["user"] != username:
            continue
        if day or month or year:
            dt = _parse_last_dt(row["login"])
            if not dt:
                continue
            if day and dt.day != day:
                continue
            if month and dt.month != month:
                continue
            if year and dt.year != year:
                continue
        rows.append(row)
    return {"count": len(rows), "rows": rows, "raw": out["output"][-2000:] if out["output"] else ""}


def _history_files(users: List[str]) -> List[str]:
    paths: List[str] = []
    wanted = set(users) if users else None
    for u in _home_users():
        if wanted is not None and u.pw_name not in wanted:
            continue
        home = u.pw_dir
        if not home:
            continue
        path = os.path.join(home, ".bash_history")
        try:
            stat=os.lstat(path)
            import stat as stat_module
            if stat_module.S_ISREG(stat.st_mode) and stat.st_uid==u.pw_uid and stat.st_nlink==1 and os.path.realpath(home)==home.rstrip('/'):
                paths.append(path)
        except OSError:pass
    return paths


def _parse_bash_history(path: str, user: str) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            lines = handle.read().splitlines()
    except OSError:
        return rows
    pending_ts: Optional[int] = None
    for line in lines:
        if line.startswith("#") and line[1:].isdigit():
            try:
                pending_ts = int(line[1:])
            except ValueError:
                pending_ts = None
            continue
        if line.strip() == "":
            pending_ts = None
            continue
        ts = pending_ts
        pending_ts = None
        dt = None
        if ts is not None:
            try:
                dt = datetime.datetime.fromtimestamp(ts)
            except (ValueError, OSError, OverflowError):
                dt = None
        rows.append({
            "user": user,
            "command": line,
            "epoch": ts,
            "when": dt.strftime("%Y-%m-%d %H:%M:%S") if dt else "unknown",
            "dt": dt,
        })
    return rows


def command_history(username: str = "", day: Optional[int] = None,
                    month: Optional[int] = None, year: Optional[int] = None) -> Dict[str, Any]:
    if username:
        users = [username]
    else:
        users = [u.pw_name for u in _home_users()
                 if u.pw_uid == 0 or u.pw_uid >= 1000]
    rows: List[Dict[str, Any]] = []
    for user in users:
        # resolve home
        home = None
        for u in _home_users():
            if u.pw_name == user:
                home = u.pw_dir
                break
        if not home:
            continue
        path = os.path.join(home, ".bash_history")
        for r in _parse_bash_history(path, user):
            if day or month or year:
                dt = r["dt"]
                if dt:
                    if day and dt.day != day:
                        continue
                    if month and dt.month != month:
                        continue
                    if year and dt.year != year:
                        continue
                else:
                    # no timestamp: keep only when no date filter
                    if day or month or year:
                        continue
            rows.append({k: v for k, v in r.items() if k != "dt"})
    rows.sort(key=lambda r: (r["epoch"] or 0, r["user"]))
    return {"count": len(rows), "rows": rows}


def _history_files_all() -> List[str]:
    users = [u.pw_name for u in _home_users() if u.pw_uid == 0 or u.pw_uid >= 1000]
    return _history_files(users)


def _chattr_flags(path: str) -> str:
    out = _run(["lsattr", "-d", path], timeout=10) if False else _run(["lsattr", path], timeout=10)
    text = out["output"]
    # lsattr output: "----a--------e------- /path"
    for line in text.splitlines():
        parts = line.split()
        if parts and parts[-1] == path:
            return parts[0]
    # fallback: first token
    first = text.split()
    return first[0] if first else ""


def history_protection_status() -> Dict[str, Any]:
    files = []
    for path in _history_files_all():
        flags = _chattr_flags(path)
        files.append({
            "path": path,
            "flags": flags,
            "append_only": "a" in flags,
            "immutable": "i" in flags,
        })
    script_exists = os.path.isfile(PROFILE_SCRIPT)
    on = script_exists and all(f["append_only"] for f in files) if files else script_exists
    return {"on": bool(on), "files": files, "profile_script": script_exists,
            "profile_path": PROFILE_SCRIPT}


def _set_append_only(path: str, enabled: bool) -> Dict[str, Any]:
    """Apply flags on an already-open inode, avoiding pathname substitution."""
    import array,fcntl,struct,stat
    fd=None
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:raise ValueError('History must be a regular file with one link.')
        owner=next((u.pw_uid for u in _home_users() if os.path.join(u.pw_dir,'.bash_history')==path),None)
        if owner is None or info.st_uid!=owner:raise ValueError('History owner changed; refusing to modify flags.')
        size=struct.calcsize('l');getflags=0x80000000|(size<<16)|(ord('f')<<8)|1;setflags=0x40000000|(size<<16)|(ord('f')<<8)|2
        flags=array.array('l',[0]);fcntl.ioctl(fd,getflags,flags,True)
        flags[0]=(flags[0]|0x20) if enabled else (flags[0]&~0x20)
        fcntl.ioctl(fd,setflags,flags,True)
        checked=array.array('l',[0]);fcntl.ioctl(fd,getflags,checked,True)
        if bool(checked[0]&0x20)!=enabled:raise ValueError('Append-only verification failed.')
        return {'argv':['append-only',path], 'returncode':0, 'output':'verified'}
    except (OSError,ValueError) as exc:return {'argv':['append-only',path],'returncode':-1,'output':str(exc)}
    finally:
        if fd is not None:os.close(fd)


def history_protection_set(store: Any, action: str, actor: str = "system",
                           dry: bool = True) -> Dict[str, Any]:
    action = str(action or "").strip().lower()
    if action not in ("on", "off"):
        return {"ok": False, "error": "Use on or off."}
    files = _history_files_all()
    commands: List[List[str]] = []
    if action == "on":
        for path in files:
            commands.append(["chattr", "+a", path])
        # write profile script (handled separately)
    else:
        for path in files:
            commands.append(["chattr", "-a", path])
    # profile script handling
    profile_cmd = None
    if action == "on":
        profile_cmd = ["tee", PROFILE_SCRIPT]
    else:
        profile_cmd = ["rm", "-f", PROFILE_SCRIPT]

    dry_run = dry
    # respect store dry_run if provided
    try:
        from .store import Store
        if isinstance(store, Store):
            dry_run = store.get_bool("dry_run", False)
    except Exception:
        pass

    results: List[Dict[str, Any]] = []
    ok = True
    if dry_run:
        results = [{"argv": c, "returncode": 0, "output": "dry run, not run"} for c in commands]
    else:
        import os as _os
        if _os.geteuid() != 0:
            return {"ok": False, "error": "Not root.", "dry_run": dry_run, "commands": commands}
        for command in commands:
            one = _set_append_only(command[-1], action == "on")
            results.append(one)
            if one["returncode"] != 0:
                ok = False
        # profile script
        if action == "on":
            try:
                with open(PROFILE_SCRIPT, "w", encoding="utf-8") as handle:
                    handle.write(PROFILE_CONTENT)
                os.chmod(PROFILE_SCRIPT, 0o644)
            except OSError as exc:
                ok = False
                results.append({"argv": [PROFILE_SCRIPT], "returncode": -1,
                                "output": str(exc)})
        else:
            try:
                if os.path.exists(PROFILE_SCRIPT):
                    os.unlink(PROFILE_SCRIPT)
            except OSError as exc:
                ok = False
                results.append({"argv": ["rm", PROFILE_SCRIPT], "returncode": -1,
                                "output": str(exc)})
    try:
        store.audit(actor, f"history.protection.{action}",
                    f"files={len(files)} dry_run={dry_run} ok={ok}")
    except Exception:
        pass
    return {"ok": ok, "dry_run": dry_run, "action": action,
            "files": files, "results": results, "commands": commands,
            "status": history_protection_status() if not dry_run else None}

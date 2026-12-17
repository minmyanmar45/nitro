"""Detect and install the host packages the console uses (Ubuntu/Debian)."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List

try:
    from .. import nginx as _nginx  # type: ignore
    MODSEC_INCLUDES = _nginx.MODSEC_RULES
    MODSEC_INCLUDES_CONTENT = _nginx.MODSEC_INCLUDES_CONTENT
except Exception:  # pragma: no cover - package import fallback
    MODSEC_INCLUDES = "/etc/nginx/modsecurity_includes.conf"
    MODSEC_INCLUDES_CONTENT = ""  # read from deploy/modsecurity/ at call time

PACKAGES: List[Dict[str, str]] = [
    {"pkg": "nginx", "name": "nginx", "why": "web server to protect"},
    {"pkg": "fail2ban", "name": "fail2ban", "why": "automatic login-failure bans"},
    {"pkg": "ufw", "name": "ufw", "why": "simple host firewall"},
    {"pkg": "iptables", "name": "iptables", "why": "block rules used by the console"},
    {"pkg": "ipset", "name": "ipset", "why": "country block ranges"},
    {"pkg": "libnginx-mod-http-modsecurity", "name": "ModSecurity module",
     "why": "WAF for nginx"},
    {"pkg": "modsecurity-crs", "name": "OWASP CRS rules", "why": "WAF rule set"},
    {"pkg": "python3", "name": "python3", "why": "runs Nitro"},
    {"pkg": "openssh-server", "name": "SSH server", "why": "remote login control"},
    {"pkg": "apparmor", "name": "AppArmor", "why": "mandatory access control"},
    {"pkg": "unattended-upgrades", "name": "Unattended upgrades",
     "why": "automatic security patching"},
]

PACKAGES_RHEL: List[Dict[str, str]] = [
    {"pkg": "nginx", "name": "nginx", "why": "web server to protect"},
    {"pkg": "fail2ban", "name": "fail2ban", "why": "automatic login-failure bans"},
    {"pkg": "firewalld", "name": "firewalld", "why": "host firewall"},
    {"pkg": "iptables", "name": "iptables", "why": "block rules used by the console"},
    {"pkg": "ipset", "name": "ipset", "why": "country block ranges"},
    {"pkg": "python3", "name": "python3", "why": "runs Nitro"},
    {"pkg": "openssh-server", "name": "SSH server", "why": "remote login control"},
    {"pkg": "policycoreutils-python-utils", "name": "SELinux tools",
     "why": "SELinux policy checks"},
]

CONSOLE_HOST = "0.0.0.0"  # bind address written into the systemd unit
CONSOLE_PORT = 8787
SERVICE_PATH = "/etc/systemd/system/nitro.service"


def lan_source() -> Dict[str, Any]:
    """Auto-detect the host LAN from its IPv4 address. Env overrides.

    Env names: NITRO_LAN_SOURCE (network), NITRO_HOST_IP (address).
    If no address is found, return an empty network. The installer then
    runs the ufw rule only when a network is known. It never guesses.
    """
    try:
        from . import netdetect  # type: ignore
        found = netdetect.detect_lan()
    except Exception:  # pragma: no cover - host dependent
        found = {"ip": "", "network": "", "source": "none"}
    return found


def console_firewall_command(port: int = CONSOLE_PORT,
                             source: str = "") -> List[str]:
    """ufw rule that opens the console to one LAN network.
    Empty source means: use the auto-detected LAN network."""
    src = source or str(lan_source().get("network") or "")
    if not src:
        return []
    return ["ufw", "allow", "proto", "tcp", "from", src, "to", "any",
            "port", str(port), "comment", "nitro console LAN"]


def console_firewall_commands(port: int = CONSOLE_PORT,
                              source: str = "") -> List[List[str]]:
    """One ufw rule per detected LAN network. Empty source = auto-detect all."""
    if source:
        cmd = console_firewall_command(port, source)
        return [cmd] if cmd else []
    found = lan_source()
    nets = list(found.get("networks") or [])
    if not nets and found.get("network"):
        nets = [str(found["network"])]
    return [console_firewall_command(port, net) for net in nets if net]


def firewalld_console_command(port: int = CONSOLE_PORT,
                              source: str = "") -> List[str]:
    """A permanent firewalld rich rule for one LAN network."""
    src = source or str(lan_source().get("network") or "")
    if not src:
        return []
    rule = (f'rule family="ipv4" source address="{src}" '
            f'port port="{port}" protocol="tcp" accept')
    return ["firewall-cmd", "--permanent", "--add-rich-rule", rule]


def firewalld_console_commands(port: int = CONSOLE_PORT,
                               source: str = "") -> List[List[str]]:
    """One permanent rich rule per LAN network, then one reload."""
    nets: List[str] = []
    if source:
        nets = [source]
    else:
        found = lan_source()
        nets = list(found.get("networks") or [])
        if not nets and found.get("network"):
            nets = [str(found["network"])]
    commands = [firewalld_console_command(port, net) for net in nets if net]
    commands = [cmd for cmd in commands if cmd]
    if commands:
        commands.append(["firewall-cmd", "--reload"])
    return commands


def services_for_host() -> List[List[str]]:
    if package_manager() in ("dnf", "yum"):
        return [
            ["systemctl", "enable", "--now", "nginx"],
            ["systemctl", "enable", "--now", "fail2ban"],
            ["systemctl", "enable", "--now", "firewalld"],
        ]
    return [
        ["systemctl", "enable", "--now", "nginx"],
        ["systemctl", "enable", "--now", "fail2ban"],
        ["systemctl", "enable", "--now", "apparmor"],
        ["systemctl", "enable", "--now", "unattended-upgrades"],
    ]

SERVICES = [
    ["systemctl", "enable", "--now", "nginx"],
    ["systemctl", "enable", "--now", "fail2ban"],
    ["systemctl", "enable", "--now", "apparmor"],
    ["systemctl", "enable", "--now", "unattended-upgrades"],
]


def console_service_text(host: str = CONSOLE_HOST, port: int = CONSOLE_PORT,
                         src_dir: Any = None, db_path: str = "/var/lib/nitro/nitro.db") -> str:
    """Systemd unit text. Must match deploy/install-ubuntu.sh."""
    root = str(src_dir or Path(__file__).resolve().parents[2])
    return (
        "[Unit]\n"
        "Description=Nitro security console\n"
        "After=network.target nginx.service\n\n"
        "[Service]\n"
        "Type=simple\n"
        f"WorkingDirectory={root}\n"
        f"Environment=PYTHONPATH={root}\n"
        f"Environment=NITRO_DB={db_path}\n"
        f"ExecStart=/usr/bin/python3 -m nitro web --host {host} --port {port}\n"
        "Restart=on-failure\n"
        "RestartSec=5\n"
        "NoNewPrivileges=yes\n"
        "PrivateTmp=yes\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def ensure_console_unit(host: str = CONSOLE_HOST, port: int = CONSOLE_PORT,
                        source: str = "") -> Dict[str, Any]:
    """Write the systemd unit with the LAN bind, restart, then open ufw.

    This does the same work as deploy/install-ubuntu.sh.
    A reinstall therefore does not lose direct LAN access.
    """
    messages: List[str] = []
    target = Path(SERVICE_PATH)
    text = console_service_text(host, port)
    try:
        if target.is_file() and target.read_text(encoding="utf-8") == text:
            messages.append(f"{SERVICE_PATH} already has --host {host} --port {port}")
        else:
            if target.is_file() and not Path(str(target) + ".nitro.bak").exists():
                Path(str(target) + ".nitro.bak").write_bytes(target.read_bytes())
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
            messages.append(f"wrote {SERVICE_PATH} with --host {host} --port {port}")
    except OSError as exc:
        messages.append(f"console unit not written: {exc}")
        return {"ok": False, "changed": False, "messages": messages}
    if detect_firewall()["firewalld"]:
        fw_commands = firewalld_console_commands(port, source)
    else:
        fw_commands = console_firewall_commands(port, source)
    if not fw_commands:
        fw_commands = [[]]
    for command in (["systemctl", "daemon-reload"],
                    ["systemctl", "enable", "--now", "nitro"],
                    *fw_commands):
        if not command:
            messages.append("no LAN network was detected; the console firewall rule was not added. "
                            "Set NITRO_LAN_SOURCE and run the installer again.")
            continue
        out = _run(command)
        messages.append(("$ " + " ".join(command) + " -> " + (out.strip().splitlines()[-1] if out.strip() else "done")))
    return {"ok": True, "changed": True, "messages": messages}


def _run(argv: List[str], timeout: int = 30) -> str:
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return ""
    return (proc.stdout or "") + (proc.stderr or "")


def package_manager() -> str:
    for name, binary in (("apt", "apt-get"), ("dnf", "dnf"), ("yum", "yum")):
        if shutil.which(binary):
            return name
    return ""


def package_installed(package: str) -> bool:
    if shutil.which("dpkg-query"):
        proc = subprocess.run(["dpkg-query", "-W", "-f=${Status}", package],
                              capture_output=True, text=True, timeout=15)
        return proc.returncode == 0 and "install ok installed" in proc.stdout
    if shutil.which("rpm"):
        proc = subprocess.run(["rpm", "-q", package], capture_output=True,
                              text=True, timeout=15)
        return proc.returncode == 0
    return False


def dpkg_installed(package: str) -> bool:
    return package_installed(package)


def packages_for_host() -> List[Dict[str, str]]:
    return PACKAGES_RHEL if package_manager() in ("dnf", "yum") else PACKAGES


def detect() -> List[Dict[str, Any]]:
    rows = []
    for item in packages_for_host():
        row = dict(item)
        row["installed"] = package_installed(item["pkg"])
        row["binary"] = bool(shutil.which(item["pkg"]) or
                             shutil.which({"libnginx-mod-http-modsecurity": "nginx",
                                           "modsecurity-crs": "modsecurity"}.get(
                                               item["pkg"], item["pkg"])))
        rows.append(row)
    return rows


def plan() -> Dict[str, Any]:
    rows = detect()
    missing = [row["pkg"] for row in rows if not row["installed"]]
    fw = detect_firewall()
    manager = package_manager()
    commands: List[List[str]] = []
    if missing:
        if manager == "apt":
            commands.append(["apt-get", "update"])
            commands.append(["apt-get", "install", "-y"] + missing)
        elif manager == "dnf":
            commands.append(["dnf", "install", "-y", "epel-release"])
            commands.append(["dnf", "install", "-y"] + missing)
        elif manager == "yum":
            commands.append(["yum", "install", "-y", "epel-release"])
            commands.append(["yum", "install", "-y"] + missing)
    commands.extend(services_for_host())
    # LAN rule is always in the plan when a network is known.
    # It runs after the packages install, so it works even when ufw is new.
    lan = lan_source()
    if fw["firewalld"]:
        lan_cmds = firewalld_console_commands()
        if lan_cmds:
            commands.extend(lan_cmds[:-1])
        commands.append(["firewall-cmd", "--permanent", "--add-service=ssh"])
        commands.append(["firewall-cmd", "--reload"])
    else:
        for lan_cmd in console_firewall_commands():
            commands.append(lan_cmd)
        if fw["ufw"]:
            commands.append(["ufw", "allow", "OpenSSH"])
            if not fw["ufw_active"]:
                commands.append(["ufw", "--force", "enable"])
    notes: List[str] = []
    if not manager:
        notes.append("No apt, dnf or yum package manager was found. Install the "
                     "packages with your own package manager.")
    elif manager != "apt":
        notes.append("This host uses " + manager + ". Epel is enabled for fail2ban.")
    if os.geteuid() != 0:
        notes.append("Run the install as root (sudo).")
    if os.path.exists("/usr/share/modsecurity-crs") and not os.path.exists(
            "/etc/modsecurity/crs"):
        commands.append(["ln", "-s", "/usr/share/modsecurity-crs", "/etc/modsecurity/crs"])
        notes.append("OWASP CRS is linked into /etc/modsecurity/crs.")
    # Native CRS includes for ModSecurity-nginx. The text lives in one
    # place (deploy/modsecurity/modsecurity_includes.conf); ensure_modsec_includes
    # copies it verbatim, exactly like deploy/install-ubuntu.sh does.
    if manager == "apt":
        notes.append(
            "The native ModSecurity CRS includes are written to "
            f"{MODSEC_INCLUDES} after the packages install. The DVWA lab rules "
            "(dvwa-rules.conf), the Juice Shop rules (juice-rules.conf), the "
            "bWAPP rules (bwapp-rules.conf), the WebGoat rules "
            "(webgoat-rules.conf) and the DoS rules (dos-rules.conf) are "
            "written to /etc/modsecurity first.")
    engine = "firewalld" if fw["firewalld"] else "ufw"
    if lan.get("network"):
        notes.append(
            f"The console binds to {CONSOLE_HOST}:{CONSOLE_PORT} "
            f"({SERVICE_PATH}) and {engine} allows {lan['network']} only. "
            f"Host IP {lan.get('ip') or 'unknown'} was auto-detected ({lan.get('source', '')}); "
            f"networks: {', '.join(lan.get('networks') or [lan.get('network', '')])}. "
            "A reinstall keeps direct LAN access.")
    else:
        notes.append(
            f"The console binds to {CONSOLE_HOST}:{CONSOLE_PORT}. "
            f"No LAN network was detected, so no {engine} console rule is in the plan. "
            "Set NITRO_LAN_SOURCE to your network and run the installer again.")
    if any(row["pkg"] == "libnginx-mod-http-modsecurity" and not row["installed"]
           for row in rows):
        notes.append("After modsecurity is installed, set 'modsecurity on;' in each "
                     "nginx server block. The nginx audit shows where.")
    return {
        "packages": rows,
        "missing": missing,
        "commands": commands,
        "notes": notes,
        "os": _os_name(),
        "root": os.geteuid() == 0,
        "console_host": CONSOLE_HOST,
        "console_port": CONSOLE_PORT,
        "lan_source": lan.get("network", ""),
        "lan_networks": lan.get("networks", []),
        "host_ip": lan.get("ip", ""),
    }


def detect_firewall() -> Dict[str, bool]:
    firewalld = bool(shutil.which("firewall-cmd"))
    return {
        "ufw": bool(shutil.which("ufw")),
        "ufw_active": _run(["ufw", "status"]).lower().__contains__("status: active"),
        "firewalld": firewalld,
        "firewalld_active": (firewalld and
                             _run(["firewall-cmd", "--state"]).strip().lower() == "running"),
        "iptables": bool(shutil.which("iptables")),
        "fail2ban": bool(shutil.which("fail2ban-client")),
    }


def _os_name() -> str:
    try:
        with open("/etc/os-release", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if line.startswith("PRETTY_NAME="):
                    return line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return "unknown"


def apply(plan_data: Dict[str, Any], confirmed: bool = False) -> List[str]:
    """Run the install commands. Needs root and an explicit confirmation."""
    if not confirmed:
        raise PermissionError("install needs an explicit confirmation")
    if os.geteuid() != 0:
        raise PermissionError("install needs root")
    if not package_manager():
        raise RuntimeError("No apt, dnf or yum package manager was found on this host")
    results: List[str] = []
    for command in plan_data["commands"]:
        proc = subprocess.run(command, capture_output=True, text=True, timeout=900)
        results.append(f"$ {' '.join(command)} -> exit {proc.returncode}")
        if proc.returncode != 0:
            tail = (proc.stderr or proc.stdout or "").strip().splitlines()[-3:]
            results.append("  " + " | ".join(tail))
    # Write the native CRS includes now that the packages are in place.
    try:
        from .. import nginx as _nginx_mod  # type: ignore
        ensured = _nginx_mod.ensure_modsec_includes()
        for message in ensured.get("messages", []):
            results.append("  " + str(message))
    except Exception as exc:  # pragma: no cover - host dependent
        results.append(f"  native CRS includes not written: {exc}")
    # Write the systemd unit with the 0.0.0.0 bind and restart the console.
    # Same text and steps as deploy/install-ubuntu.sh.
    try:
        ensured_unit = ensure_console_unit()
        for message in ensured_unit.get("messages", []):
            results.append("  " + str(message))
    except Exception as exc:  # pragma: no cover - host dependent
        results.append(f"  console unit not written: {exc}")
    return results


def install_hint() -> str:
    """The shell installer that also creates the systemd service."""
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    one_click = os.path.join(root, "nitro-install.sh")
    if os.path.isfile(one_click):
        return one_click
    return os.path.join(root, "deploy", "install-ubuntu.sh")

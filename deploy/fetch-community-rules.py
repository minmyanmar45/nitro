#!/usr/bin/env python3
"""Fetch and install open-source Suricata community rules for Nitro.

Sources:
- Proofpoint Emerging Threats Open (BSD license):
  https://rules.emergingthreats.net/open/suricata-<version>/emerging.rules.tar.gz
- OWASP Core Rule Set (Apache-2.0) is a ModSecurity WAF set for nginx/apache:
  https://github.com/coreruleset/coreruleset (install package modsecurity-crs)

The script stores selected ET Open categories as alert-only rules in
/etc/nitro/community.rules. Nitro own drop rules stay in nitro-ips.rules.
No live service is changed unless --restart is passed.
"""
import argparse, io, json, os, shutil, subprocess, sys, tarfile, urllib.request
from pathlib import Path

ET_BASE = "https://rules.emergingthreats.net/open/suricata-{version}"
ET_CATEGORIES = (
    "emerging-web_server.rules",
    "emerging-web_specific_apps.rules",
    "emerging-scan.rules",
    "emerging-dos.rules",
    "emerging-exploit.rules",
)
FALLBACK_VERSION = "7.0.3"


def suricata_version():
    """Return installed Suricata version like 7.0.3, or fallback."""
    binary = shutil.which("suricata")
    if not binary:
        return FALLBACK_VERSION
    try:
        out = subprocess.run([binary, "--build-info"], capture_output=True, text=True, timeout=10).stdout
        for line in out.splitlines():
            if "Suricata version" in line:
                return line.split("Suricata version", 1)[1].strip().split()[0]
    except (OSError, subprocess.SubprocessError):
        pass
    return FALLBACK_VERSION


def extract_rules(tar_bytes, categories=ET_CATEGORIES):
    """Return combined alert rules text and category counts from a tarball."""
    rules, counts = [], {}
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tar:
        members = {Path(m.name).name: m for m in tar.getmembers() if m.isfile()}
        for name in categories:
            member = members.get(name)
            if member is None:
                continue
            text = tar.extractfile(member).read().decode("utf-8", "replace")
            kept = []
            for line in text.splitlines():
                if not line.strip() or line.lstrip().startswith("#"):
                    continue
                # Keep alert rules only; drop/reject promotions must be explicit.
                if line.startswith("drop ") or line.startswith("reject "):
                    line = "alert " + line.split(" ", 1)[1]
                if line.startswith("alert "):
                    kept.append(line)
            counts[name] = len(kept)
            rules.append("# Source: Proofpoint Emerging Threats Open (BSD) - " + name)
            rules.extend(kept)
    return "\n".join(rules) + "\n", counts


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", default=suricata_version())
    parser.add_argument("--output", default="/etc/nitro/community.rules")
    parser.add_argument("--categories", default=",".join(ET_CATEGORIES))
    parser.add_argument("--restart", action="store_true")
    args = parser.parse_args()
    categories = tuple(c.strip() for c in args.categories.split(",") if c.strip())
    url = ET_BASE.format(version=args.version) + "/emerging.rules.tar.gz"
    request = urllib.request.Request(url, headers={"User-Agent": "Nitro community-rules fetch"})
    with urllib.request.urlopen(request, timeout=60) as response:
        tar_bytes = response.read(64*1024*1024+1)
        if len(tar_bytes)>64*1024*1024:raise RuntimeError('Community rule archive too large')
    text, counts = extract_rules(tar_bytes, categories)
    if not counts:
        raise RuntimeError("No matching ET Open categories found in " + url)
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    header = ("# Community Suricata rules fetched by Nitro.\n"
              "# License: Proofpoint Emerging Threats Open (BSD). Source: " + url + "\n"
              "# Rules are alert-only except Nitro-owned nitro-ips.rules drop rules.\n")
    previous=out.read_bytes() if out.exists() else None
    temporary=out.with_suffix('.pending');temporary.write_text(header+text);temporary.replace(out)
    if os.geteuid() != 0:
        print(json.dumps({"ok": True, "output": str(out), "counts": counts,
                          "restart": False, "note": "run as root to restart nitro-sensor"}))
        return
    test = subprocess.run(["suricata", "-T", "-c", "/etc/nitro/sensor.yaml"],
                          capture_output=True, text=True, timeout=120)
    if test.returncode:
        if previous is None:out.unlink(missing_ok=True)
        else:out.write_bytes(previous)
        raise RuntimeError("Suricata validation failed: " + (test.stdout + test.stderr)[-2000:])
    reloaded = False
    if args.restart:
        # Suricata reloads its rule set on USR2 without restarting capture,
        # so an inline NFQUEUE sensor keeps processing queued packets.
        sent = subprocess.run(["systemctl", "kill", "--signal=USR2", "nitro-sensor"],
                              capture_output=True, text=True, timeout=30)
        reloaded = sent.returncode == 0
        if not reloaded:
            subprocess.run(["systemctl", "restart", "nitro-sensor"], check=True)
    print(json.dumps({"ok": True, "output": str(out), "counts": counts,
                      "restart": args.restart, "reloaded": reloaded}))


if __name__ == "__main__":
    main()

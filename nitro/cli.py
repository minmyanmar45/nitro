from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __version__, ai, demo, nginx, report
from .config import load_config, write_default_config
from .engine import analyze, coverage
from .hardening import run_checks, summarize
from .models import HostCheck
from .parsers import parse_dir
from .responder import apply_iptables, build_plan, write_plan


def _load_hardening(path: Path) -> List[HostCheck]:
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return [HostCheck(**item) for item in data.get("checks", [])]
    except (json.JSONDecodeError, TypeError):
        return []


def _print_table(checks: List[HostCheck]) -> None:
    order = {"fail": 0, "warn": 1, "skip": 2, "pass": 3}
    for check in sorted(checks, key=lambda c: (order.get(c.status, 9), c.check_id)):
        print(f"  [{check.status.upper():4}] {check.check_id:<16} {check.severity:<8} {check.title}")
        if check.status in ("fail", "warn", "skip"):
            if check.source:
                print(f"         source: {check.source}")
            print(f"         {check.detail}")
            if check.status == "fail":
                print(f"         fix: {check.remediation}")


def cmd_init(args: argparse.Namespace) -> int:
    path = write_default_config(args.config, force=args.force)
    print(f"Config ready: {path}")
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    files = demo.write_demo_logs(args.out)
    print("Sample logs written:")
    for path in files:
        print(f"  {path}")
    print("\nNext: nitro analyze")
    return 0


def cmd_analyze(args: argparse.Namespace) -> int:
    started = time.perf_counter()
    cfg = load_config(args.config)
    logs_dir = Path(args.logs or cfg.get("logs_dir", "sample_logs"))
    if not logs_dir.exists():
        print(f"Log directory not found: {logs_dir}", file=sys.stderr)
        print("Run 'nitro demo' to create sample logs, or pass --logs DIR.", file=sys.stderr)
        return 2

    out_dir = Path(args.out or cfg.get("output_dir", "out"))
    out_dir.mkdir(parents=True, exist_ok=True)

    entries = parse_dir(logs_dir)
    result = analyze(entries, cfg)
    plan = build_plan(result["incidents"], cfg)
    write_plan(out_dir, plan)

    hardening = _load_hardening(out_dir / "hardening.json")
    nginx_checks = _load_hardening(out_dir / "nginx" / "nginx-audit.json")
    if args.no_ai:
        cfg["ai"]["enabled"] = False
    ai_result = ai.enrich(result["incidents"], hardening, result["stats"], cfg)

    findings = [d.to_dict() for d in result["detections"]]
    incidents = [i.to_dict() for i in result["incidents"]]
    cover = coverage(result["detections"])
    log_files = len({e.file for e in entries if e.file})

    (out_dir / "findings.json").write_text(json.dumps(findings, indent=2), encoding="utf-8")
    (out_dir / "incidents.json").write_text(json.dumps(incidents, indent=2), encoding="utf-8")
    (out_dir / "plan.json").write_text(json.dumps(plan, indent=2), encoding="utf-8")
    (out_dir / "analysis.json").write_text(
        json.dumps({"stats": result["stats"], "coverage": cover, "ai_source": ai_result["source"]},
                   indent=2),
        encoding="utf-8",
    )

    meta = {
        "logs_dir": str(logs_dir),
        "log_files": log_files,
        "alert_score": cfg["thresholds"].get("alert_score"),
        "ban_score": cfg["thresholds"].get("ban_score"),
        "ai_source": ai_result["source"],
    }
    report_text = report.render(result, plan, hardening, ai_result["text"], meta,
                                nginx_checks=nginx_checks)
    (out_dir / "report.md").write_text(report_text, encoding="utf-8")

    elapsed = time.perf_counter() - started
    severity = Counter(i.severity for i in result["incidents"])
    if args.json:
        print(json.dumps({
            "stats": result["stats"],
            "incidents_by_severity": dict(severity),
            "targets": plan["targets"],
            "report": str(out_dir / "report.md"),
            "ai_source": ai_result["source"],
        }, indent=2))
        return 0

    print(f"Nitro {__version__} finished in {elapsed:.2f}s")
    print(f"  logs      : {logs_dir} ({log_files} files, {len(entries)} entries)")
    print(f"  detections: {result['stats']['detections']}  "
          f"incidents: {len(result['incidents'])}")
    if severity:
        print("  severity  : " + ", ".join(f"{k}={v}" for k, v in severity.items()))
    if result["incidents"]:
        top = result["incidents"][0]
        print(f"  top source: {top.ip} (score {top.score}, {top.severity})")
    print(f"  ban plan  : {len(plan['targets'])} IP(s) -> {out_dir / 'response'}")
    print(f"  AI layer  : {ai_result['source']}")
    print(f"  report    : {out_dir / 'report.md'}")
    return 0


def cmd_harden(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    checks = run_checks()
    summary = summarize(checks)
    out_dir = Path(args.out or cfg.get("output_dir", "out"))
    out_dir.mkdir(parents=True, exist_ok=True)
    payload = {"summary": summary, "checks": [c.to_dict() for c in checks]}
    (out_dir / "hardening.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")

    if args.json:
        print(json.dumps(payload, indent=2))
        return 0
    print(f"Host audit: {summary['pass']} pass, {summary['fail']} fail, "
          f"{summary['warn']} warn, {summary['skip']} skip")
    _print_table(checks)
    print(f"\nSaved: {out_dir / 'hardening.json'}")
    return 0


def cmd_nginx(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    path = Path(args.path)
    http_conf = Path(args.http_conf) if args.http_conf else None
    result = nginx.audit(path, http_conf)
    payload = nginx.audit_payload(result)

    out_dir = Path(args.out or cfg.get("output_dir", "out")) / "nginx"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "nginx-audit.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    snippet_path = out_dir / "nitro-security.conf"
    snippet_path.write_text(str(result["snippet"]), encoding="utf-8")

    if args.json:
        print(json.dumps(payload, indent=2))
        return 0

    summary = payload["summary"]
    print(f"Nginx audit: {path} ({len(payload['files'])} file(s), "
          f"{len(payload['servers'])} server block(s))")
    if not payload["files"]:
        print("No config file was found. Pass --path /etc/nginx/sites-enabled as root.")
        return 2
    print(f"  {summary['pass']} pass, {summary['fail']} fail, "
          f"{summary['warn']} warn, {summary['skip']} skip")
    _print_table([HostCheck(**c) for c in payload["checks"]])
    print(f"\nFix snippet: {snippet_path}")
    print(f"Audit JSON : {out_dir / 'nginx-audit.json'}")

    if not args.apply:
        print("\nDry run. Review the snippet, then pass --apply to install it as root.")
        return 0

    answer = input(f"Type APPLY to write {nginx.SNIPPET_PATH} and add the include line: ")
    if answer.strip() != "APPLY":
        print("Aborted. No nginx file was changed.")
        return 1
    try:
        messages = nginx.apply_snippet([str(f) for f in payload["files"]],
                                       confirmed=True, checks=result["checks"],
                                       http_conf=args.http_conf or None)
    except (PermissionError, RuntimeError, OSError) as exc:
        print(f"Cannot apply: {exc}", file=sys.stderr)
        return 1
    for message in messages:
        print(f"  {message}")
    return 0


def cmd_rules(args: argparse.Namespace) -> int:
    run_dir = Path(args.run)
    plan_path = run_dir / "plan.json"
    if not plan_path.is_file():
        print(f"No plan found at {plan_path}. Run 'nitro analyze' first.", file=sys.stderr)
        return 2
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    if not plan.get("iptables"):
        print("The plan has no firewall changes.")
        return 0

    print(f"Ban candidates ({plan.get('threshold')} score):")
    for target in plan.get("targets", []):
        print(f"  {target['ip']:<40} score={target['score']} {target['severity']}")
    print("\nFirewall commands:")
    for line in plan["iptables"]:
        print(f"  {line}")

    if not args.apply:
        print("\nDry run. Review the files, then pass --apply to run these commands as root.")
        return 0

    answer = input(f"Type APPLY to add {len(plan['iptables'])} rule(s): ")
    if answer.strip() != "APPLY":
        print("Aborted. No firewall change was made.")
        return 1
    try:
        results = apply_iptables(plan["iptables"], confirmed=True)
    except (PermissionError, RuntimeError) as exc:
        print(f"Cannot apply: {exc}", file=sys.stderr)
        return 1
    for line in results:
        print(f"  {line}")
    return 0




def cmd_web(args: argparse.Namespace) -> int:
    from .webui import server
    server.serve(host=args.host, port=args.port,
                 db_path=Path(args.db) if args.db else None,
                 watch=not args.no_watch, demo=args.demo,
                 cert=args.cert, key=args.key)
    return 0


def cmd_setup(args: argparse.Namespace) -> int:
    from .webui import install
    plan = install.plan()
    if args.json:
        print(json.dumps(plan, indent=2))
        return 0
    print(f"Host: {plan['os']}")
    for row in plan["packages"]:
        mark = "ok  " if row["installed"] else "miss"
        print(f"  [{mark}] {row['pkg']:<34} {row['why']}")
    print()
    if plan["missing"]:
        print("Missing: " + ", ".join(plan["missing"]))
    else:
        print("All packages are installed.")
    print("\nCommands:")
    for command in plan["commands"]:
        print("  " + " ".join(command))
    for note in plan["notes"]:
        print(f"\nNote: {note}")
    print(f"\nFull installer with the systemd unit: {install.install_hint()}")
    print("Dry run only. Add --apply to run the commands as root.")
    if not args.apply:
        return 0
    answer = input("Type APPLY to install and change this host: ")
    if answer.strip() != "APPLY":
        print("Aborted. No change was made.")
        return 1
    try:
        results = install.apply(plan, confirmed=True)
    except (PermissionError, RuntimeError) as exc:
        print(f"Cannot install: {exc}", file=sys.stderr)
        return 1
    for line in results:
        print("  " + line)
    return 0


def cmd_vuln(args: argparse.Namespace) -> int:
    from .webui import scanner
    from .webui.store import Store
    with Store(Path(args.db) if args.db else None) as store:
        result = scanner.scan_cves(store, refresh=args.refresh)
        payload = {"scan": result, "cves": store.list_cves(),
                   "pending": scanner.pending_updates()[:50],
                   "os": scanner.os_info()}
    print(json.dumps(payload, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nitro",
        description="Defensive security agent: logs -> detections -> kill chain -> response plan.",
    )
    parser.add_argument("--version", action="version", version=f"nitro {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    engine = sub.add_parser('engine', help='Compile NitroWAF policy for nginx or Apache')
    engine.add_argument('args', nargs=argparse.REMAINDER)
    from . import wafconfig
    engine.set_defaults(func=lambda args: wafconfig.main(args.args))

    p_init = sub.add_parser("init", help="write the default config file")
    p_init.add_argument("--config", default="config/config.json")
    p_init.add_argument("--force", action="store_true")
    p_init.set_defaults(func=cmd_init)

    p_demo = sub.add_parser("demo", help="generate sample logs with attack traffic")
    p_demo.add_argument("--out", default="sample_logs")
    p_demo.set_defaults(func=cmd_demo)

    p_an = sub.add_parser("analyze", help="parse logs, detect, correlate and write a report")
    p_an.add_argument("--logs", help="log directory (default: config logs_dir)")
    p_an.add_argument("--config", help="config JSON path")
    p_an.add_argument("--out", help="output directory")
    p_an.add_argument("--no-ai", action="store_true", help="skip AI enrichment")
    p_an.add_argument("--json", action="store_true", help="print a JSON summary")
    p_an.set_defaults(func=cmd_analyze)

    p_hd = sub.add_parser("harden", help="audit the local Ubuntu host (read-only)")
    p_hd.add_argument("--config")
    p_hd.add_argument("--out")
    p_hd.add_argument("--json", action="store_true")
    p_hd.set_defaults(func=cmd_harden)

    p_ng = sub.add_parser("nginx", help="audit nginx site configs and build a security snippet")
    p_ng.add_argument("--path", default="/etc/nginx/sites-enabled",
                      help="file or directory to audit (default: /etc/nginx/sites-enabled)")
    p_ng.add_argument("--http-conf", default="/etc/nginx/nginx.conf",
                      help="http-level config, used to find limit_req_zone")
    p_ng.add_argument("--config")
    p_ng.add_argument("--out")
    p_ng.add_argument("--apply", action="store_true",
                      help="install the snippet and add the include line (needs root)")
    p_ng.add_argument("--json", action="store_true")
    p_ng.set_defaults(func=cmd_nginx)

    p_rl = sub.add_parser("rules", help="show the firewall plan, or apply it with --apply")
    p_rl.add_argument("--run", default="out", help="directory that holds plan.json")
    p_rl.add_argument("--apply", action="store_true", help="run iptables rules (needs root)")
    p_rl.set_defaults(func=cmd_rules)

    p_web = sub.add_parser("web", help="start the web console and the live log reader")
    p_web.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1)")
    p_web.add_argument("--port", type=int, default=8787)
    p_web.add_argument("--db", help="SQLite path (default /var/lib/nitro as root)")
    p_web.add_argument("--demo", action="store_true", help="seed synthetic attack events")
    p_web.add_argument("--no-watch", action="store_true", help="do not read logs")
    p_web.add_argument("--cert", help="TLS certificate for HTTPS")
    p_web.add_argument("--key", help="TLS private key for HTTPS")
    p_web.set_defaults(func=cmd_web)

    p_setup = sub.add_parser("setup", help="detect and install nginx, fail2ban, ufw, modsecurity")
    p_setup.add_argument("--apply", action="store_true", help="run the install (needs root)")
    p_setup.add_argument("--json", action="store_true")
    p_setup.set_defaults(func=cmd_setup)

    p_vuln = sub.add_parser("vuln", help="scan installed packages for known CVEs")
    p_vuln.add_argument("--db", help="SQLite path")
    p_vuln.add_argument("--refresh", action="store_true", help="ignore the 6 hour cache")
    p_vuln.set_defaults(func=cmd_vuln)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    raw = sys.argv[1:] if argv is None else argv
    if raw and raw[0] == 'engine':
        from . import wafconfig
        return wafconfig.main(raw[1:])
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())

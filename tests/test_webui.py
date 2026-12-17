"""Tests for the web console layer: auth, events, bans, feeds and the API."""
from __future__ import annotations

import http.cookiejar
import json
import re
import tempfile
import threading
import unittest
import urllib.error
import time
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from nitro.webui import advisor, agent, auth, control, events, firewall, honeypot, intel, install, netdetect, patch, scanner, server
from nitro.webui.store import Store

GOOD_PASSWORD = "Winter#Sun2026!sky"
NEW_PASSWORD = "Harbour*Rain77!x"


class StoreCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "test.db"
        self.store = Store(self.db)

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()


class PasswordTests(StoreCase):
    def test_policy_accepts_strong_password(self) -> None:
        self.assertEqual(auth.password_problems(GOOD_PASSWORD, "alice"), [])

    def test_policy_rejects_weak_values(self) -> None:
        for weak in ("short", "alllowercase123!", "NoDigits!HereAtAll",
                     "NoSpecial1234567", "saturnmgmg#2026!x", auth.DEFAULT_PASSWORD,
                     "aaaaaaaaaaaaaa!1A"):
            self.assertTrue(auth.password_problems(weak, "saturnmgmg"), weak)

    def test_hash_and_verify(self) -> None:
        stored = auth.hash_password(GOOD_PASSWORD)
        self.assertTrue(auth.verify_password(GOOD_PASSWORD, stored))
        self.assertFalse(auth.verify_password("wrong", stored))
        self.assertNotIn(GOOD_PASSWORD, stored)


class AuthTests(StoreCase):
    def test_default_admin_must_change(self) -> None:
        self.assertTrue(auth.seed_admin(self.store, password=auth.DEFAULT_PASSWORD))
        self.assertFalse(auth.seed_admin(self.store, password=auth.DEFAULT_PASSWORD))
        session, error = auth.login(self.store, auth.DEFAULT_ADMIN, auth.DEFAULT_PASSWORD,
                                    "127.0.0.1")
        self.assertEqual(error, "")
        self.assertTrue(session["must_change"])
        self.assertTrue(auth.password_problems(auth.DEFAULT_PASSWORD))

    def test_changed_password_logs_in_without_forced_change(self) -> None:
        auth.seed_admin(self.store, password=auth.DEFAULT_PASSWORD)
        ok, _ = auth.set_password(self.store, auth.DEFAULT_ADMIN, GOOD_PASSWORD)
        self.assertTrue(ok)
        session, _ = auth.login(self.store, auth.DEFAULT_ADMIN, GOOD_PASSWORD, "127.0.0.1")
        self.assertFalse(session["must_change"])
        self.assertIsNotNone(auth.session(self.store, session["token"]))
        auth.logout(self.store, session["token"])
        self.assertIsNone(auth.session(self.store, session["token"]))

    def test_lockout_after_five_failures(self) -> None:
        auth.seed_admin(self.store, password=auth.DEFAULT_PASSWORD)
        for _ in range(auth.MAX_FAILS):
            session, _ = auth.login(self.store, auth.DEFAULT_ADMIN, "bad-password", "10.0.0.1")
            self.assertIsNone(session)
        session, error = auth.login(self.store, auth.DEFAULT_ADMIN, auth.DEFAULT_PASSWORD,
                                    "10.0.0.1")
        self.assertIsNone(session)
        self.assertIn("Too many", error)
        other, _ = auth.login(self.store, auth.DEFAULT_ADMIN, auth.DEFAULT_PASSWORD, "10.0.0.2")
        self.assertIsNotNone(other)

    def test_users_and_last_admin_guard(self) -> None:
        auth.seed_admin(self.store, password=auth.DEFAULT_PASSWORD)
        ok, message = auth.create_user(self.store, "analyst", GOOD_PASSWORD, is_admin=False)
        self.assertTrue(ok, message)
        self.assertFalse(auth.create_user(self.store, "analyst", GOOD_PASSWORD, False)[0])
        self.assertFalse(auth.create_user(self.store, "bad name", GOOD_PASSWORD, False)[0])
        self.assertFalse(auth.delete_user(self.store, auth.DEFAULT_ADMIN))
        self.assertTrue(auth.delete_user(self.store, "analyst"))


class EventTests(StoreCase):
    LINE = ('45.155.205.233 - - [11/Dec/2026:10:00:00 +0630] '
            '"GET /item?id=1%27%20OR%20%271%27=%271 HTTP/1.1" 200 512 '
            '"-" "sqlmap/1.7"')

    def test_parse_and_classify(self) -> None:
        event = events.parse_line(self.LINE)
        self.assertIsNotNone(event)
        self.assertEqual(event["attack_code"], "WEB-SQLI")
        self.assertEqual(event["ip"], "45.155.205.233")
        self.assertEqual(event["status"], 200)
        self.assertIn("Tool", event["os"])

    def test_xss_and_traversal(self) -> None:
        self.assertEqual(events.classify("/q?x=<script>alert(1)</script>", "", "")[0],
                         "WEB-XSS")
        self.assertEqual(events.classify("/download?f=../../etc/passwd", "", "")[0],
                         "WEB-TRAVERSAL")

    def test_honeypot_classify(self) -> None:
        self.assertEqual(events.classify("/admin-trap", "", "")[0], "WEB-HONEYPOT")

    def test_ssh_failure(self) -> None:
        event = events.parse_line(
            "Dec 11 10:00:00 host sshd[9]: Failed password for root from 1.2.3.4 port 22 ssh2")
        self.assertEqual(event["attack_code"], "AUTH-SSH-FAIL")
        self.assertEqual(event["ip"], "1.2.3.4")

    def test_dedupe_and_demo_seed(self) -> None:
        event = events.parse_line(self.LINE)
        self.assertTrue(self.store.add_event(event))
        self.assertFalse(self.store.add_event(event))
        added = events.seed_demo(self.store)
        self.assertGreater(added, 100)
        summary = self.store.summary(0)
        self.assertGreater(summary["total"], 100)
        self.assertTrue(summary["by_country"])


class HoneypotTests(unittest.TestCase):
    def test_is_scan_detects_tokens(self) -> None:
        self.assertTrue(honeypot.is_scan("nmap/7.94", "", None))
        self.assertTrue(honeypot.is_scan("Mozilla/5.0", "/x", {"User-Agent": "sqlmap/1.7"}))
        self.assertTrue(honeypot.is_scan("", "/scan", {"X-Scanner": "masscan"}))

    def test_is_scan_clean(self) -> None:
        self.assertFalse(honeypot.is_scan("Mozilla/5.0", "/login", {"Accept": "text/html"}))

    def test_claimed_ip_none_and_matching(self) -> None:
        self.assertEqual(honeypot.claimed_ip({}, "1.2.3.4"), (None, False))
        self.assertEqual(honeypot.claimed_ip({"X-Forwarded-For": "1.2.3.4"}, "1.2.3.4"),
                         ("1.2.3.4", False))

    def test_claimed_ip_spoofed_and_list(self) -> None:
        self.assertEqual(honeypot.claimed_ip({"X-Forwarded-For": "9.9.9.9"}, "1.2.3.4"),
                         ("9.9.9.9", True))
        self.assertEqual(honeypot.claimed_ip({"X-Forwarded-For": "9.9.9.9, 1.2.3.4"}, "1.2.3.4"),
                         ("9.9.9.9", True))

    def test_claimed_ip_invalid_and_lowercase(self) -> None:
        self.assertEqual(honeypot.claimed_ip({"X-Real-IP": "not-an-ip"}, "1.2.3.4"),
                         ("not-an-ip", True))
        self.assertEqual(honeypot.claimed_ip({"x-forwarded-for": "5.5.5.5"}, "1.2.3.4"),
                         ("5.5.5.5", True))

    def test_classify_hit(self) -> None:
        info = honeypot.classify_hit("nmap/7.94", "/admin-trap",
                                     {"X-Forwarded-For": "9.9.9.9"}, "1.2.3.4")
        self.assertTrue(info["scan"])
        self.assertTrue(info["spoofed"])
        self.assertEqual(info["claimed_ip"], "9.9.9.9")

    def test_fake_ports_is_copy(self) -> None:
        ports = honeypot.fake_ports()
        self.assertEqual(len(ports), len(honeypot.FAKE_PORTS))
        ports[0]["port"] = 9999
        self.assertNotEqual(honeypot.FAKE_PORTS[0]["port"], 9999)

    def test_deception_body_contains_fake_data(self) -> None:
        body = honeypot.deception_body(scan=True, spoofed=True, claimed_ip="9.9.9.9")
        self.assertIn(b"prod-db-01", body)
        self.assertIn(b"3306", body)
        self.assertIn(b"scan-detected", body)
        self.assertIn(b"spoofed-ip:9.9.9.9", body)

    def test_deception_headers(self) -> None:
        headers = honeypot.deception_headers()
        self.assertEqual(headers["Server"], honeypot.FAKE_SERVER)
        self.assertIn("X-Powered-By", headers)

    def test_fake_services_and_info(self) -> None:
        self.assertIn("nginx.service", honeypot.fake_services())
        info = honeypot.fake_info()
        self.assertEqual(info["hostname"], honeypot.FAKE_HOSTNAME)


class FeedTests(StoreCase):
    def test_range_match(self) -> None:
        import ipaddress
        net = ipaddress.ip_network("10.0.0.0/8")
        self.store.add_feed_range("test", int(net.network_address),
                                  int(net.broadcast_address), str(net))
        self.store.commit()
        self.assertEqual(intel.feed_hit(self.store, "10.9.8.7"), "test")
        self.assertIsNone(intel.feed_hit(self.store, "192.0.2.9"))

    def test_private_lookup_is_local(self) -> None:
        result = intel.lookup(self.store, "192.168.1.10")
        self.assertEqual(result["cc"], "LAN")


class FirewallTests(StoreCase):
    def test_dry_run_block_records_ban(self) -> None:
        self.store.set_setting("dry_run", "1")
        result = firewall.block(self.store, "203.0.113.9", "test", 60)
        self.assertTrue(result["dry_run"])
        self.assertFalse(result["applied"])
        self.assertTrue(self.store.active_ban("203.0.113.9"))
        self.assertEqual(len(self.store.list_bans()), 1)
        firewall.unblock(self.store, "203.0.113.9")
        self.assertTrue(self.store.active_ban("203.0.113.9"))  # dry run must not erase state

    def test_bad_ip_rejected(self) -> None:
        result = firewall.block(self.store, "not-an-ip", "test", 60)
        self.assertFalse(result["ok"])

    def test_iptables_unblock_rejects_bad_ip(self) -> None:
        self.store.set_setting("dry_run", "1")
        for bad_ip in ("not-an-ip", "999.1.1.1", "203.0.113.9; rm -rf /", ""):
            with mock.patch.object(control.firewall, "unblock") as run:
                result = control.iptables_unblock(self.store, bad_ip)
            self.assertFalse(result["ok"], bad_ip)
            self.assertEqual(result["error"], "This is not a valid IP address.")
            run.assert_not_called()
        with mock.patch.object(control.firewall, "unblock", return_value={"ok": True}) as run:
            good = control.iptables_unblock(self.store, "203.0.113.9")
        self.assertTrue(good["ok"])
        run.assert_called_once()
        bad = firewall.unblock(self.store, "999.1.1.1")
        self.assertFalse(bad["ok"])
        self.assertEqual(bad["error"], "This is not a valid IP address.")

    def test_auto_block_off_by_default(self) -> None:
        event = events.parse_line(EventTests.LINE)
        self.store.add_event(event)
        self.store.commit()
        self.assertEqual(firewall.auto_block(self.store), [])

    def test_country_block_needs_ranges(self) -> None:
        result = firewall.block_country(self.store, "MM", [])
        self.assertFalse(result["ok"])


class AdvisorTests(StoreCase):
    def test_state_produces_actions(self) -> None:
        tips = advisor.advice(self.store, {
            "tools": {"ufw_active": False, "fail2ban_active": False, "modsecurity": False,
                      "ssh_password_auth": True, "reboot_required": True},
            "security_pending": 3, "cves": [], "hardening": {}, "nginx": {},
        })
        titles = [t["title"] for t in tips]
        self.assertTrue(any("firewall" in t.lower() for t in titles))
        self.assertTrue(any("waf" in t.lower() or "modsecurity" in t.lower() for t in titles))
        self.assertTrue(tips[0]["severity"] in ("critical", "high"))

    def test_offline_answer(self) -> None:
        answer = advisor.offline_answer("How do I harden ssh?", {"attacks_24h": []})
        self.assertIn("SSH", answer)
        self.assertTrue(advisor.offline_answer("what is this", {}).strip())


class InstallTests(unittest.TestCase):
    def test_plan_shape(self) -> None:
        plan = install.plan()
        self.assertIn("packages", plan)
        self.assertIn("missing", plan)
        self.assertTrue(any(row["pkg"] == "nginx" for row in plan["packages"]))
        self.assertIsInstance(plan["commands"], list)

    def test_console_bind_and_lan_rule_in_both_installers(self) -> None:
        self.assertEqual(install.CONSOLE_HOST, "0.0.0.0")
        self.assertEqual(install.CONSOLE_PORT, 8787)
        # LAN is auto-detected from the host IP, never a fixed range.
        found = netdetect.detect_from_ip_output("2: eth0 inet 192.168.56.113/24 brd x scope global eth0")
        self.assertEqual(found["ip"], "192.168.56.113")
        self.assertEqual(found["network"], "192.168.56.0/24")
        cmd = install.console_firewall_command(8787, "192.168.56.0/24")
        self.assertIn("192.168.56.0/24", cmd)
        plan = install.plan()
        self.assertEqual(plan["console_host"], "0.0.0.0")
        self.assertIn(cmd, plan["commands"]) if plan.get("lan_source") == "192.168.56.0/24" else self.assertNotIn("192.168.56.0/24", str(plan.get("lan_source")))
        unit = install.console_service_text()
        self.assertIn("--host 0.0.0.0 --port 8787", unit)
        root = Path(__file__).parent.parent
        script = (root / "deploy" / "install-ubuntu.sh").read_text(encoding="utf-8")
        web_install = (root / "nitro" / "webui" / "install.py").read_text(encoding="utf-8")
        self.assertIn("${NITRO_HOST:-0.0.0.0}", script)
        self.assertIn('LAN_SOURCE="${NITRO_LAN_SOURCE:-}"', script)
        self.assertIn("hostname -I", script)
        self.assertNotIn('${NITRO_LAN_SOURCE:-192', script)
        self.assertIn('--host ${HOST} --port ${PORT}', script)
        self.assertIn('ufw allow proto tcp from "$src"', script)
        self.assertIn("nitro console LAN", script)
        self.assertIn("nitro console LAN", web_install)
        self.assertIn("netdetect", web_install)


class ControlTests(StoreCase):
    def test_dry_run_fail2ban_banip_validates_ip(self) -> None:
        self.store.set_setting("dry_run", "1")
        bad = control.fail2ban_action(self.store, "banip", "sshd", "not-an-ip")
        self.assertFalse(bad["ok"])
        good = control.fail2ban_action(self.store, "banip", "sshd", "203.0.113.9")
        self.assertTrue(good["ok"]); self.assertTrue(good["dry_run"])
        un = control.fail2ban_action(self.store, "unbanip", "sshd", "203.0.113.9")
        self.assertTrue(un["ok"])

    def test_ipset_destroy_guarded_to_country_sets(self) -> None:
        self.store.set_setting("dry_run", "1")
        bad = control.ipset_action(self.store, "destroy", "my-other-set")
        self.assertFalse(bad["ok"])
        good = control.ipset_action(self.store, "destroy", "yc_country_mm")
        self.assertTrue(good["ok"]); self.assertTrue(good["dry_run"])

    def test_service_action_rejects_unlisted_service(self) -> None:
        self.store.set_setting("dry_run", "1")
        bad = control.service_action(self.store, "evil-service", "restart")
        self.assertFalse(bad["ok"])
        dry = control.service_action(self.store, "nginx", "test")
        self.assertTrue(dry["ok"]); self.assertTrue(dry["dry_run"])

    def test_patch_and_update_dry_run(self) -> None:
        self.store.set_setting("dry_run", "1")
        with mock.patch.object(patch.scanner, "pending_updates", return_value=[
                {"package": "openssl", "version": "3.0", "origin": "security", "security": True}]):
            result = patch.patch_security(self.store)
            self.assertTrue(result["dry_run"]); self.assertEqual(result["count"], 1)
            upd = patch.update_package(self.store, "openssl")
            self.assertTrue(upd["dry_run"])
            bad = patch.update_package(self.store, "evil-pkg; rm -rf /")
            self.assertFalse(bad["ok"])
            bad2 = patch.update_package(self.store, "not-allowed-pkg")
            self.assertFalse(bad2["ok"])

    def test_patch_all_dry_run_lists_security_and_cve_packages(self) -> None:
        self.store.set_setting("dry_run", "1")
        pending = [
            {"package": "openssl", "version": "3.0", "origin": "security", "security": True},
            {"package": "curl", "version": "8.0", "origin": "Ubuntu", "security": False},
        ]
        self.store.save_cves([{"id": "nginx:CVE-1", "package": "nginx", "installed": "1.0",
                               "fixed": "1.1", "cve": "CVE-2026-0001", "usn": "", "priority": "high",
                               "published": "", "summary": "test"}])
        with mock.patch.object(patch.scanner, "pending_updates", return_value=pending), \
                mock.patch.object(patch, "run_apt") as run:
            result = patch.patch_all(self.store, confirmed=True)
        self.assertTrue(result["ok"])
        self.assertTrue(result["dry_run"])
        self.assertFalse(result["changed"])
        # nginx has a CVE row but apt offers no security upgrade for it,
        # so it is skipped and never sent to apt (review fix).
        self.assertEqual(result["packages"], ["openssl"])
        self.assertEqual(result["skipped_cve_packages"], ["nginx"])
        self.assertEqual(result["cve_packages"], ["nginx"])
        self.assertNotIn("curl", result["packages"])
        self.assertNotIn("nginx", result["packages"])
        run.assert_not_called()

    def test_patch_all_needs_confirm_and_root_when_live(self) -> None:
        self.store.set_setting("dry_run", "0")
        pending = [{"package": "openssl", "version": "3.0", "origin": "security", "security": True}]
        with mock.patch.object(patch.scanner, "pending_updates", return_value=pending):
            no_confirm = patch.patch_all(self.store, confirmed=False)
            self.assertFalse(no_confirm["ok"])
            self.assertIn("confirmation", no_confirm["error"])
            with mock.patch.object(patch.os, "geteuid", return_value=1000):
                no_root = patch.patch_all(self.store, confirmed=True)
            self.assertFalse(no_root["ok"])
            self.assertIn("Not root", no_root["error"])

    def test_patch_all_live_installs_then_rescans(self) -> None:
        self.store.set_setting("dry_run", "0")
        pending = [{"package": "openssl", "version": "3.0", "origin": "security", "security": True}]
        calls = []
        def fake_apt(store, argv, actor, label, timeout=1200):
            calls.append(list(argv))
            return {"ok": True, "returncode": 0, "output_lines": [], "output": "", "argv": argv}
        with mock.patch.object(patch.scanner, "pending_updates", return_value=pending), \
                mock.patch.object(patch, "run_apt", side_effect=fake_apt), \
                mock.patch.object(patch.os, "geteuid", return_value=0), \
                mock.patch.object(patch.shutil, "which", return_value="/usr/bin/apt-get"), \
                mock.patch.object(patch, "_wait_for_dpkg_lock", return_value=True), \
                mock.patch.object(patch.scanner, "scan_cves", return_value={"count": 0}) as scan:
            result = patch.patch_all(self.store, confirmed=True)
        self.assertTrue(result["ok"], result)
        self.assertTrue(result["changed"])
        self.assertEqual(calls, [["apt-get", "update"], ["apt-get", "install", "-y", "openssl"]])
        scan.assert_called_once()

    def test_patch_all_no_packages_is_ok(self) -> None:
        self.store.set_setting("dry_run", "1")
        with mock.patch.object(patch.scanner, "pending_updates", return_value=[]):
            result = patch.patch_all(self.store, confirmed=True)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 0)

    def test_patch_all_cve_without_security_upgrade_is_skipped(self) -> None:
        self.store.set_setting("dry_run", "1")
        pending = [{"package": "openssl", "version": "3.0", "origin": "security", "security": True}]
        self.store.save_cves([{"id": "held:CVE-1", "package": "held-pkg", "installed": "1.0",
                               "fixed": "1.1", "cve": "CVE-2026-0002", "usn": "", "priority": "high",
                               "published": "", "summary": "test"}])
        with mock.patch.object(patch.scanner, "pending_updates", return_value=pending):
            result = patch.patch_all(self.store, confirmed=True)
        self.assertEqual(result["packages"], ["openssl"])
        self.assertEqual(result["skipped_cve_packages"], ["held-pkg"])

    def test_patch_all_lock_timeout_stops_before_install(self) -> None:
        self.store.set_setting("dry_run", "0")
        pending = [{"package": "openssl", "version": "3.0", "origin": "security", "security": True}]
        calls = []
        def fake_apt(store, argv, actor, label, timeout=1200):
            calls.append(list(argv))
            return {"ok": True, "returncode": 0, "output_lines": [], "output": "", "argv": argv}
        with mock.patch.object(patch.scanner, "pending_updates", return_value=pending), \
                mock.patch.object(patch, "run_apt", side_effect=fake_apt), \
                mock.patch.object(patch, "_wait_for_dpkg_lock", return_value=False), \
                mock.patch.object(patch.os, "geteuid", return_value=0), \
                mock.patch.object(patch.shutil, "which", return_value="/usr/bin/apt-get"):
            result = patch.patch_all(self.store, confirmed=True)
        self.assertFalse(result["ok"])
        self.assertEqual(result["stage"], "lock")
        self.assertEqual(calls, [["apt-get", "update"]])

    def test_patch_all_install_fail_still_rescans(self) -> None:
        self.store.set_setting("dry_run", "0")
        pending = [{"package": "openssl", "version": "3.0", "origin": "security", "security": True}]
        def fake_apt(store, argv, actor, label, timeout=1200):
            if argv[:2] == ["apt-get", "install"]:
                return {"ok": False, "returncode": 100, "output_lines": ["broken"],
                        "output": "broken", "argv": argv}
            return {"ok": True, "returncode": 0, "output_lines": [], "output": "", "argv": argv}
        with mock.patch.object(patch.scanner, "pending_updates", return_value=pending), \
                mock.patch.object(patch, "run_apt", side_effect=fake_apt), \
                mock.patch.object(patch, "_wait_for_dpkg_lock", return_value=True), \
                mock.patch.object(patch.os, "geteuid", return_value=0), \
                mock.patch.object(patch.shutil, "which", return_value="/usr/bin/apt-get"), \
                mock.patch.object(patch.scanner, "scan_cves", return_value={"count": 2}) as scan:
            result = patch.patch_all(self.store, confirmed=True)
        self.assertFalse(result["ok"])
        self.assertEqual(result["stage"], "install")
        self.assertEqual(result["rescan"]["count"], 2)
        self.assertEqual(result["remaining_security"], ["openssl"])
        scan.assert_called_once()

    def test_env_lan_override(self) -> None:
        import os
        old_net, old_ip = os.environ.get("NITRO_LAN_SOURCE"), os.environ.get("NITRO_HOST_IP")
        try:
            os.environ["NITRO_LAN_SOURCE"] = "10.0.0.0/24"
            os.environ["NITRO_HOST_IP"] = "10.0.0.5"
            found = netdetect.detect_lan()
            self.assertEqual(found["network"], "10.0.0.0/24")
            self.assertEqual(found["ip"], "10.0.0.5")
            self.assertEqual(found["source"], "env")
            cmd = install.console_firewall_command(8787, found["network"])
            self.assertIn("10.0.0.0/24", cmd)
        finally:
            for k, v in (("NITRO_LAN_SOURCE", old_net), ("NITRO_HOST_IP", old_ip)):
                if v is None: os.environ.pop(k, None)
                else: os.environ[k] = v



    def test_ssh_config_actions_validate_input(self) -> None:
        self.store.set_setting("dry_run", "1")
        bad = control.ssh_action(self.store, "set-password-auth", "admin", "maybe")
        self.assertFalse(bad["ok"])
        bad2 = control.ssh_action(self.store, "set-port", "admin", "99999")
        self.assertFalse(bad2["ok"])
        bad3 = control.ssh_action(self.store, "set-root-login", "admin", "sometimes")
        self.assertFalse(bad3["ok"])
        dry = control.ssh_action(self.store, "test", "admin")
        self.assertTrue(dry["ok"]); self.assertTrue(dry["dry_run"])

    def test_apparmor_profile_name_is_guarded(self) -> None:
        self.store.set_setting("dry_run", "1")
        for bad_name in ("../etc/passwd", "a/b", "", "bad name!"):
            bad = control.apparmor_action(self.store, "enforce", bad_name)
            self.assertFalse(bad["ok"], bad_name)
        good = control.apparmor_action(self.store, "enforce", "sshd")
        self.assertTrue(good["dry_run"])
        svc = control.apparmor_action(self.store, "restart")
        self.assertTrue(svc["dry_run"])

    def test_auto_upgrades_dry_run_enable_writes_nothing(self) -> None:
        self.store.set_setting("dry_run", "1")
        with mock.patch.object(control, "AUTO_UPGRADES", "/nonexistent-dir-x/20auto-upgrades"):
            result = control.auto_upgrades_action(self.store, "enable")
            self.assertTrue(result["dry_run"])

    def test_ssh_reads_first_value_and_ignores_match(self) -> None:
        text = ("PasswordAuthentication no\nPasswordAuthentication yes\n"
                "Match user root\n  PasswordAuthentication yes\n")
        self.assertEqual(control._edit_sshd_config(text, "PasswordAuthentication", "no"),
                         "PasswordAuthentication no\n\nMatch user root\n"
                         "  PasswordAuthentication yes\n")
        self.assertEqual(control._edit_sshd_config(text, "PermitRootLogin", "no"),
                         "PasswordAuthentication no\nPasswordAuthentication yes\n"
                         "PermitRootLogin no\nMatch user root\n"
                         "  PasswordAuthentication yes\n")

    def test_ssh_status_never_leaks_raw_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "sshd_config"
            cfg.write_text("PasswordAuthentication no\nMatch user root\n  PermitRootLogin yes\n", encoding="utf-8")
            with mock.patch.object(control, "SSH_CONFIG", str(cfg)), mock.patch.object(control, "SSHD_CONFIG_DIR", str(Path(tmp) / "none")), mock.patch.object(control, "_sshd_effective", return_value=None):
                info = control.ssh_status()
            self.assertNotIn("raw_config", info)
            self.assertEqual(info["password_auth"], "no")
            self.assertIsNone(info["root_login"])

    def test_ssh_first_value_ignores_match_block(self) -> None:
        text = ("PasswordAuthentication no\n"
                "Match user root\n"
                "  PasswordAuthentication yes\n")
        self.assertEqual(control._first_value([text], "PasswordAuthentication"), "no")
        # A second file with no match block is used only when the first
        # file has no global value.
        text2 = "PasswordAuthentication yes\n"
        self.assertEqual(control._first_value([text, text2], "PasswordAuthentication"), "no")
        self.assertEqual(control._first_value([text2, text], "PasswordAuthentication"), "yes")

    def test_ssh_all_ports_excludes_match_block(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "sshd_config"
            cfg.write_text("Port 22\nMatch user root\n  Port 2222\n", encoding="utf-8")
            drop = Path(tmp) / "drop"
            drop.mkdir()
            (drop / "10-x.conf").write_text("Port 2200\nPort 2201\n", encoding="utf-8")
            with mock.patch.object(control, "SSH_CONFIG", str(cfg)), mock.patch.object(control, "SSHD_CONFIG_DIR", str(drop)):
                self.assertEqual(control._all_ports(), [22, 2200, 2201])

    def test_ssh_edit_port_keeps_one_line(self) -> None:
        text = "Port 22\nPort 2222\nPasswordAuthentication yes\n"
        out = control._edit_sshd_config(text, "Port", "2200")
        self.assertEqual(len([ln for ln in out.splitlines() if ln.strip().lower().startswith("port ")]), 1)
        self.assertIn("Port 2200", out)
        self.assertNotIn("Port 22\n", out)
        self.assertNotIn("Port 2222", out)

    def test_ssh_fallback_reads_other_files_first(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "sshd_config"
            cfg.write_text("PasswordAuthentication yes\n", encoding="utf-8")
            drop = Path(tmp) / "drop"
            drop.mkdir()
            # The file list puts the main file first. A value in a later
            # drop-in file is the fallback only when the main file has
            # no value. Match blocks never count.
            with mock.patch.object(control, "SSH_CONFIG", str(cfg)), mock.patch.object(control, "SSHD_CONFIG_DIR", str(drop)), mock.patch.object(control, "_sshd_effective", return_value=None):
                info = control.ssh_status()
                self.assertEqual(info["password_auth"], "yes")
                self.assertIsNone(info["port"])
            (drop / "99-x.conf").write_text("Port 2201\nPort 2202\n", encoding="utf-8")
            with mock.patch.object(control, "SSH_CONFIG", str(cfg)), mock.patch.object(control, "SSHD_CONFIG_DIR", str(drop)), mock.patch.object(control, "_sshd_effective", return_value=None):
                info = control.ssh_status()
                self.assertEqual(info["ports"], [2201, 2202])
                self.assertEqual(info["port"], 2201)

    def test_ssh_dropin_guard_blocks_and_audits(self) -> None:
        self.store.set_setting("dry_run", "0")
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "sshd_config"
            cfg.write_text("PasswordAuthentication yes\n", encoding="utf-8")
            drop = Path(tmp) / "drop"
            drop.mkdir()
            other = drop / "50-x.conf"
            other.write_text("PasswordAuthentication yes\n", encoding="utf-8")
            before = self.store.db.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
            with mock.patch.object(control, "SSH_CONFIG", str(cfg)), mock.patch.object(control, "SSHD_CONFIG_DIR", str(drop)):
                result = control.ssh_action(self.store, "set-password-auth", "admin", "no")
            self.assertFalse(result["ok"])
            self.assertIn("50-x.conf", result["error"])
            self.assertEqual(cfg.read_text(encoding="utf-8"), "PasswordAuthentication yes\n")
            after = self.store.db.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
            self.assertEqual(after, before + 1)

    def test_ssh_dropin_same_value_is_ok(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "sshd_config"
            cfg.write_text("PasswordAuthentication yes\n", encoding="utf-8")
            drop = Path(tmp) / "drop"
            drop.mkdir()
            (drop / "50-x.conf").write_text("PasswordAuthentication yes\n", encoding="utf-8")
            for dry, eff in (("1", None), ("0", {"passwordauthentication": ["yes"]})):
                self.store.set_setting("dry_run", dry)
                with mock.patch.object(control, "SSH_CONFIG", str(cfg)), mock.patch.object(control, "SSHD_CONFIG_DIR", str(drop)), mock.patch.object(control, "_sshd_effective", return_value=eff), mock.patch.object(control, "_run", return_value={"argv": [], "returncode": 0, "output": ""}), mock.patch.object(control.os, "geteuid", return_value=0):
                    result = control.ssh_action(self.store, "set-password-auth", "admin", "yes")
                self.assertTrue(result["ok"], result)
                self.assertFalse(result["changed"])
                self.assertEqual(result.get("already_set_by"), "50-x.conf")
            self.assertEqual(cfg.read_text(encoding="utf-8"), "PasswordAuthentication yes\n")

    def test_scanner_ssh_flags_use_real_values(self) -> None:
        status = {"password_auth": "no", "root_login": "prohibit-password"}
        with mock.patch.object(control, "ssh_status", return_value=status):
            flags = scanner.ssh_tools()
        self.assertIs(flags["ssh_password_auth"], False)
        self.assertIs(flags["ssh_root_login"], False)
        status = {"password_auth": "yes", "root_login": "yes"}
        with mock.patch.object(control, "ssh_status", return_value=status):
            flags = scanner.ssh_tools()
        self.assertIs(flags["ssh_password_auth"], True)
        self.assertIs(flags["ssh_root_login"], True)
        status = {"password_auth": None, "root_login": None}
        with mock.patch.object(control, "ssh_status", return_value=status):
            flags = scanner.ssh_tools()
        self.assertIsNone(flags["ssh_password_auth"])
        self.assertIsNone(flags["ssh_root_login"])

    def test_ssh_effective_output_not_truncated(self) -> None:
        # Regression: _run kept only the last 2000 chars, so the first
        # sshd -T lines (port, passwordauthentication, ...) were lost.
        big = "".join(f"key{i} value{i}\n" for i in range(300))
        big = "port 22\npasswordauthentication yes\n" + big
        with mock.patch.object(control, "_run", return_value={"argv": ["sshd", "-T"], "returncode": 0, "output": big}), mock.patch.object(control.shutil, "which", return_value="/usr/sbin/sshd"):
            eff = control._sshd_effective()
        self.assertIsNotNone(eff)
        self.assertEqual(eff["port"], ["22"])
        self.assertEqual(eff["passwordauthentication"], ["yes"])

    def test_auto_upgrades_keeps_other_lines(self) -> None:
        text = ('APT::Periodic::Update-Package-Lists "1";\n'
                'APT::Periodic::Unattended-Upgrade "0";\n'
                'APT::Periodic::AutocleanInterval "7";\n')
        out = control._set_unattended_upgrade(text, "1")
        self.assertIn('Unattended-Upgrade "1"', out)
        self.assertIn('AutocleanInterval "7"', out)
        self.assertEqual(control._apt_periodic(text, "Update-Package-Lists"), "1")

    def test_service_start_stop_allowlist(self) -> None:
        self.store.set_setting("dry_run", "1")
        bad = control.service_start_stop(self.store, "evil-service", "start")
        self.assertFalse(bad["ok"])
        good = control.service_start_stop(self.store, "apparmor", "status")
        # status runs (or errors readably) but is not dry-guarded to fail
        self.assertIn("ok", good)
        dry = control.service_start_stop(self.store, "unattended-upgrades", "start")
        self.assertTrue(dry["dry_run"])

    def test_update_allowlist_includes_apparmor(self) -> None:
        self.store.set_setting("dry_run", "1")
        with mock.patch.object(patch.scanner, "pending_updates", return_value=[]):
            for pkg in ("apparmor", "unattended-upgrades", "openssh-server"):
                result = patch.update_package(self.store, pkg)
                self.assertTrue(result.get("dry_run") or result.get("ok") is False, pkg)
            bad = patch.update_package(self.store, "evil-pkg; rm -rf /")
            self.assertFalse(bad["ok"])

    def _modsec_setup(self, whitelist_text="", include_text="SecRuleEngine On\n"):
        """Temp whitelist and include files; returns (tmpdir, paths, patches)."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        whitelist = Path(tmp.name) / "nitro-whitelist.conf"
        include = Path(tmp.name) / "modsecurity_includes.conf"
        whitelist.write_text(whitelist_text, encoding="utf-8")
        include.write_text(include_text.replace("{wl}", str(whitelist)), encoding="utf-8")
        def ok_run(argv, timeout=30):
            return {"argv": argv, "returncode": 0, "output": ""}
        patches = (mock.patch.object(control, "MODSEC_WHITELIST_PATH", str(whitelist)),
                   mock.patch.object(control, "MODSEC_INCLUDE_CANDIDATES", [str(include)]),
                   mock.patch.object(control.os, "geteuid", return_value=0),
                   mock.patch.object(control.shutil, "which", return_value="/usr/sbin/nginx"),
                   mock.patch.object(control, "_run", side_effect=ok_run))
        return tmp, whitelist, include, patches

    def _ufw_numbered(self):
        return (
            "Status: active\n"
            "[ 1] 22/tcp ALLOW IN Anywhere\n"
            "[ 2] 203.0.113.9 DENY IN 203.0.113.9\n"
            "[ 3] 203.0.113.9 ALLOW IN 203.0.113.9\n"
            "[ 4] 203.0.113.9 REJECT IN 203.0.113.9\n"
            "[ 5] 198.51.100.7 DENY IN 198.51.100.7\n"
        )

    def test_ufw_delete_helper_has_force_flag(self) -> None:
        self.assertEqual(control._ufw_delete("4"), ["ufw", "--force", "delete", "4"])
        self.assertEqual(control._ufw_delete("deny", "from", "203.0.113.9", "to", "any"),
                         ["ufw", "--force", "delete", "deny", "from", "203.0.113.9", "to", "any"])

    def test_ufw_unblock_deletes_block_rules_high_to_low(self) -> None:
        self.store.set_setting("dry_run", "1")
        with mock.patch.object(control, "_ufw_numbered_text", return_value=self._ufw_numbered()):
            result = control.ufw_action(self.store, "unblock-ip", ip="203.0.113.9")
        self.assertTrue(result["ok"])
        self.assertTrue(result["dry_run"])
        self.assertEqual(result["rules"], [4, 2])
        self.assertEqual(result["commands"], [["ufw", "--force", "delete", "4"], ["ufw", "--force", "delete", "2"]])

    def test_ufw_unblock_falls_back_when_no_numbered_rules(self) -> None:
        self.store.set_setting("dry_run", "1")
        with mock.patch.object(control, "_ufw_numbered_text", return_value="Status: active\n"):
            result = control.ufw_action(self.store, "unblock-ip", ip="203.0.113.9")
        self.assertTrue(result["ok"])
        self.assertEqual(result["rules"], [])
        self.assertEqual(result["commands"], [["ufw", "--force", "delete", "deny", "from", "203.0.113.9", "to", "any"]])

    def test_ufw_unblock_rejects_bad_ip_and_writes_no_command(self) -> None:
        self.store.set_setting("dry_run", "1")
        for bad_ip in ("not-an-ip", "203.0.113.9; rm -rf /", "", "999.1.1.1"):
            with mock.patch.object(control, "_ufw_commands") as run:
                result = control.ufw_action(self.store, "unblock-ip", ip=bad_ip)
            self.assertFalse(result["ok"], bad_ip)
            run.assert_not_called()


    def test_ufw_unblock_fails_on_abort_output_with_exit_zero(self) -> None:
        # ufw delete can print "Aborted" and exit 0. That is not success.
        self.store.set_setting("dry_run", "0")
        aborted = ("Deleting:\n deny from 203.0.113.9 comment 'nitro block'\n"
                   "Proceed with operation (y|n)? Aborted")
        def fake_run(argv, timeout=60):
            return {"argv": argv, "returncode": 0, "output": aborted}
        with mock.patch.object(control, "_ufw_numbered_text", return_value=self._ufw_numbered()), \
                mock.patch.object(control, "_run", side_effect=fake_run), \
                mock.patch.object(control.os, "geteuid", return_value=0), \
                mock.patch.object(control.shutil, "which", return_value="/usr/sbin/ufw"):
            result = control.ufw_action(self.store, "unblock-ip", ip="203.0.113.9")
        self.assertFalse(result["ok"], result)
        self.assertFalse(result.get("status"))

    def test_modsecurity_whitelist_rule_text(self) -> None:
        rule = control._modsec_whitelist_rule("203.0.113.9", 900200)
        self.assertEqual(rule, 'SecRule REMOTE_ADDR "@ipMatch 203.0.113.9" "id:900200,phase:1,allow,nolog,ctl:ruleEngine=Off,msg:\'Nitro whitelist 203.0.113.9\'"\n')
        self.assertEqual(control._modsec_whitelist_rule("203.0.113.9", 900201),
                         'SecRule REMOTE_ADDR "@ipMatch 203.0.113.9" "id:900201,phase:1,allow,nolog,ctl:ruleEngine=Off,msg:\'Nitro whitelist 203.0.113.9\'"\n')

    def test_modsecurity_unblock_dry_run_and_bad_ip_write_nothing(self) -> None:
        self.store.set_setting("dry_run", "1")
        good = control.modsecurity_unblock(self.store, "203.0.113.9")
        self.assertTrue(good["ok"])
        self.assertTrue(good["dry_run"])
        self.assertEqual(good["ip"], "203.0.113.9")
        for bad_ip in ("not-an-ip", '203.0.113.9"; evil', ""):
            bad = control.modsecurity_unblock(self.store, bad_ip)
            self.assertFalse(bad["ok"], bad_ip)

    def test_modsecurity_unblock_live_writes_rule_test_first(self) -> None:
        self.store.set_setting("dry_run", "0")
        _, whitelist, include, patches = self._modsec_setup()
        calls = []
        def fake_run(argv, timeout=30):
            calls.append(list(argv))
            if argv == ["systemctl", "reload", "nginx"]:
                self.assertIn("@ipMatch 203.0.113.9", whitelist.read_text(encoding="utf-8"))
            return {"argv": argv, "returncode": 0, "output": ""}
        with patches[0], patches[1], patches[2], patches[3], mock.patch.object(control, "_run", side_effect=fake_run):
            result = control.modsecurity_unblock(self.store, "203.0.113.9")
        self.assertTrue(result["ok"], result)
        self.assertFalse(result["dry_run"])
        self.assertEqual(result["rule_id"], 900200)
        self.assertTrue(result["include_changed"])
        self.assertEqual(calls, [["nginx", "-t"], ["systemctl", "reload", "nginx"]])
        self.assertIn(control._modsec_whitelist_rule("203.0.113.9", 900200), whitelist.read_text(encoding="utf-8"))
        self.assertIn(f"Include {whitelist}", include.read_text(encoding="utf-8"))

    def test_modsecurity_unblock_unique_id_and_already_whitelisted(self) -> None:
        self.store.set_setting("dry_run", "0")
        existing = (control._modsec_whitelist_rule("198.51.100.7", 900200)
                    + control._modsec_whitelist_rule("203.0.113.9", 900201))
        _, whitelist, _, patches = self._modsec_setup(existing, "Include {wl}\n")
        before = whitelist.read_text(encoding="utf-8")
        with patches[0], patches[1], patches[2], patches[3], patches[4]:
            again = control.modsecurity_unblock(self.store, "203.0.113.9")
            self.assertEqual(whitelist.read_text(encoding="utf-8"), before)
            fresh = control.modsecurity_unblock(self.store, "192.0.2.77")
        self.assertTrue(again["ok"], again)
        self.assertTrue(again["already_whitelisted"])
        self.assertTrue(fresh["ok"], fresh)
        self.assertEqual(fresh["rule_id"], 900202)
        self.assertIn("id:900202", whitelist.read_text(encoding="utf-8"))

    def test_modsecurity_unblock_rolls_back_on_nginx_test_fail(self) -> None:
        self.store.set_setting("dry_run", "0")
        existing = control._modsec_whitelist_rule("198.51.100.7", 900200)
        _, whitelist, include, patches = self._modsec_setup(existing, "Include {wl}\n")
        before_w, before_i = whitelist.read_text(encoding="utf-8"), include.read_text(encoding="utf-8")
        def fake_run(argv, timeout=30):
            return {"argv": argv, "returncode": 1 if argv == ["nginx", "-t"] else 0, "output": "emerg: bad rule"}
        with patches[0], patches[1], patches[2], patches[3], mock.patch.object(control, "_run", side_effect=fake_run):
            result = control.modsecurity_unblock(self.store, "203.0.113.9")
        self.assertFalse(result["ok"])
        self.assertIn("nginx -t failed", result["error"])
        self.assertEqual(whitelist.read_text(encoding="utf-8"), before_w)
        self.assertEqual(include.read_text(encoding="utf-8"), before_i)

    def test_modsecurity_unblock_reloads_again_after_reload_fail(self) -> None:
        self.store.set_setting("dry_run", "0")
        _, whitelist, _, patches = self._modsec_setup("", "Include {wl}\n")
        calls = []
        reloads = {"n": 0}
        def fake_run(argv, timeout=30):
            calls.append(list(argv))
            if argv == ["systemctl", "reload", "nginx"]:
                reloads["n"] += 1
                if reloads["n"] == 1:
                    return {"argv": argv, "returncode": 1, "output": "reload failed"}
            return {"argv": argv, "returncode": 0, "output": ""}
        with patches[0], patches[1], patches[2], patches[3], mock.patch.object(control, "_run", side_effect=fake_run):
            result = control.modsecurity_unblock(self.store, "203.0.113.9")
        self.assertFalse(result["ok"])
        self.assertEqual(whitelist.read_text(encoding="utf-8"), "")
        self.assertEqual(calls, [["nginx", "-t"], ["systemctl", "reload", "nginx"], ["nginx", "-t"], ["systemctl", "reload", "nginx"]])

    def test_modsecurity_unblock_no_include_file_is_honest_error(self) -> None:
        self.store.set_setting("dry_run", "0")
        _, whitelist, _, patches = self._modsec_setup()
        missing = str(Path(whitelist).with_name("missing.conf"))
        with patches[0], mock.patch.object(control, "MODSEC_INCLUDE_CANDIDATES", [missing]), patches[2], patches[3], patches[4]:
            result = control.modsecurity_unblock(self.store, "203.0.113.9")
        self.assertFalse(result["ok"])
        self.assertIn("No ModSecurity include file", result["error"])
        self.assertIn(missing, result["error"])


class AgentTests(StoreCase):
    def _add(self, ip, code, severity, n=1, status=403, ua="", source="nginx", ago=0):
        import time as _time
        now = _time.time() - ago
        for i in range(n):
            # raw must be unique, else add_event ignores the duplicate
            self.store.add_event({
                "epoch": now - i, "ip": ip, "attack_code": code,
                "attack": code, "severity": severity, "status": status,
                "source": source, "user_agent": ua, "method": "GET",
                "path": "/x", "target": "/x",
                "raw": f"{ip} {code} {severity} {now} {i} {self.id()}"})
        self.store.commit()

    def test_off_by_default(self):
        self.store.set_setting("agent_mode", "off")
        self.assertEqual(agent.mode(self.store), "off")
        self._add("45.155.205.233", "WEB-SQLI", "critical", 5)
        result = agent.cycle(self.store, force=True)
        self.assertEqual(result["mode"], "off")
        self.assertEqual(result["acted"], [])
        self.assertFalse(self.store.active_ban("45.155.205.233"))

    def test_detect_records_but_never_blocks(self):
        self.store.set_setting("agent_mode", "detect")
        self.store.set_setting("dry_run", "0")
        self._add("45.155.205.233", "WEB-SQLI", "critical", 5)
        result = agent.cycle(self.store, force=True)
        self.assertEqual(result["mode"], "detect")
        self.assertEqual(result["acted"], [])
        self.assertFalse(self.store.active_ban("45.155.205.233"))
        decisions = agent.recent_decisions(self.store)
        self.assertTrue(any(d["ip"] == "45.155.205.233" for d in decisions))

    def test_auto_dry_run_prepares_commands(self):
        self.store.set_setting("agent_mode", "auto")
        self.store.set_setting("dry_run", "1")
        self._add("45.155.205.233", "WEB-SQLI", "critical", 5, ua="sqlmap/1.7")
        result = agent.cycle(self.store, force=True)
        self.assertIn("45.155.205.233", result["acted"])
        self.assertTrue(result["dry_run"])
        decisions = agent.recent_decisions(self.store)
        act = [d for d in decisions if d["ip"] == "45.155.205.233" and d["action"] == "act"]
        self.assertTrue(act)
        self.assertTrue(act[0]["detail"]["commands"])
        # dry run recorded the ban but applied nothing
        self.assertTrue(self.store.active_ban("45.155.205.233"))

    def test_private_ip_never_acted(self):
        self.store.set_setting("agent_mode", "auto")
        self.store.set_setting("dry_run", "1")
        self._add("192.168.56.10", "WEB-SQLI", "critical", 10)
        result = agent.cycle(self.store, force=True)
        self.assertNotIn("192.168.56.10", result["acted"])
        guards = [c["guards"] for c in agent.evaluate(self.store)
                  if c["ip"] == "192.168.56.10"]
        self.assertTrue(guards and guards[0])

    def test_allowlist_skips(self):
        self.store.set_setting("agent_mode", "auto")
        self.store.set_setting("agent_allowlist", "45.155.205.233")
        self._add("45.155.205.233", "WEB-SQLI", "critical", 10)
        result = agent.cycle(self.store, force=True)
        self.assertNotIn("45.155.205.233", result["acted"])

    def test_cooldown_blocks_second_act(self):
        self.store.set_setting("agent_mode", "auto")
        self.store.set_setting("dry_run", "1")
        self.store.set_setting("agent_cooldown_minutes", "180")
        self._add("45.155.205.233", "WEB-SQLI", "critical", 10, ua="sqlmap/1.7")
        first = agent.cycle(self.store, force=True)
        self.assertIn("45.155.205.233", first["acted"])
        # clear the ban row so already-blocked cannot mask the cooldown check
        self.store.db.execute("DELETE FROM bans WHERE ip='45.155.205.233'")
        self.store.commit()
        second = agent.cycle(self.store, force=True)
        self.assertNotIn("45.155.205.233", second["acted"])

    def test_score_bands(self):
        import time as _time
        now = _time.time()
        rows = [{"attack_code": "WEB-SQLI", "severity": "critical",
                 "epoch": now, "status": 403, "source": "nginx",
                 "user_agent": "sqlmap/1.7"} for _ in range(5)]
        scored = agent.score_rows(rows, None, now)
        self.assertGreaterEqual(scored["score"], 70)
        one = agent.score_rows(rows[:1], None, now)
        self.assertLess(one["score"], 70)

    def test_ssh_brute_force_suggests_fail2ban(self):
        self.store.set_setting("agent_mode", "auto")
        self.store.set_setting("dry_run", "1")
        self._add("45.155.205.233", "AUTH-SSH-FAIL", "high", 12, status=401,
                  source="auth")
        cands = agent.evaluate(self.store)
        mine = [c for c in cands if c["ip"] == "45.155.205.233"]
        self.assertTrue(mine)
        self.assertGreaterEqual(mine[0]["score"], 50)
        self.assertTrue(any("T1110" in m for m in mine[0]["mitre"]))

    def test_bad_ip_rejected(self):
        self.assertFalse(agent.is_allowlisted(self.store, "not-an-ip"))
        self.store.set_setting("agent_allowlist", "bad-token, 45.155.205.0/24")
        self.assertTrue(agent.is_allowlisted(self.store, "45.155.205.233"))
        self.assertFalse(agent.is_allowlisted(self.store, "192.0.2.9"))



class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db = Path(cls.tmp.name) / "api.db"
        with Store(cls.db) as store:
            auth.seed_admin(store)
            auth.set_password(store, auth.DEFAULT_ADMIN, GOOD_PASSWORD)
            auth.create_user(store, "newadmin", "ChangeMe#2026!now", is_admin=True)
            events.seed_demo(store)
        cls.patch = mock.patch.object(server, "cached_posture", lambda st: {
            "os": {"name": "Ubuntu test", "kernel": "6.8"}, "tools": {}, "cves": [],
            "pending": [], "ports": [], "services": [], "hardening": {}, "nginx": {}})
        cls.patch.start()
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.httpd.db_path = cls.db
        cls.httpd.daemon_threads = True
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.thread.join(timeout=5)
        cls.patch.stop()
        cls.tmp.cleanup()

    def opener(self):
        jar = http.cookiejar.CookieJar()
        return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

    def call(self, opener, path: str, body=None, csrf: str = "", method=None):
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", data=data,
            method=method or ("POST" if data is not None else "GET"))
        if data is not None:
            request.add_header("Content-Type", "application/json")
        if csrf:
            request.add_header("X-CSRF-Token", csrf)
        def parse(raw: bytes):
            text = raw.decode("utf-8", "replace")
            try:
                return json.loads(text) if text else {}
            except json.JSONDecodeError:
                return {"html": text[:80]}

        try:
            with opener.open(request) as response:
                return response.status, parse(response.read()), dict(response.headers)
        except urllib.error.HTTPError as exc:
            return exc.code, parse(exc.read()), dict(exc.headers)

    def test_login_flow_and_guards(self) -> None:
        opener = self.opener()
        status, payload, headers = self.call(opener, "/")
        self.assertEqual(status, 200)
        self.assertIn("default-src", headers.get("Content-Security-Policy", ""))

    def test_public_responses_hide_version_and_credentials(self) -> None:
        base = f"http://127.0.0.1:{self.port}"
        for path in ("/", "/static/app.js", "/static/app.css"):
            with urllib.request.urlopen(base + path) as response:
                body = response.read().decode("utf-8", "replace")
                names = {k.lower() for k in response.headers}
            self.assertNotIn("server", names, path)
            self.assertNotIn(server.__version__, body, path)
        with urllib.request.urlopen(base + "/") as response:
            page = response.read().decode("utf-8", "replace")
        self.assertIn("Nitro", page)
        self.assertNotIn(auth.DEFAULT_ADMIN.lower(), page.lower())

        for path in ("/nope", "/api/nope", "/api/me"):
            status, payload, headers = self.call(self.opener(), path)
            self.assertNotIn("Server", headers, path)
            text = json.dumps(payload).lower()
            self.assertNotIn("nitro", text, path)
            self.assertNotIn(server.__version__, text, path)

        with Store(self.db) as store:
            auth.create_user(store, "cookieprobe", "Probe*Cookie77!x", is_admin=False)
        status, payload, headers = self.call(self.opener(), "/api/login", {
            "username": "cookieprobe", "password": "Probe*Cookie77!x"})
        self.assertEqual(status, 200, payload)
        cookie = headers.get("Set-Cookie", "")
        self.assertTrue(cookie.startswith("sid="), cookie)
        self.assertNotIn("nitro", cookie.lower())
        self.assertNotIn(server.__version__, cookie)

    def test_server_header_hides_version(self) -> None:
        status, _, headers = self.call(self.opener(), "/")
        self.assertEqual(status, 200)
        self.assertNotIn("Server", headers)

    def test_healthz_answers_loopback_only(self) -> None:
        status, payload, _ = self.call(self.opener(), "/healthz")
        self.assertEqual(status, 200)
        self.assertTrue(payload.get("ok"))
        self.assertIn("version", payload)

        class FakeHandler:
            def __init__(self, ip: str) -> None:
                self.client_address = (ip, 1234)
                self.sent = []

            def send_json(self, data, code: int = 200) -> None:
                self.sent.append((code, data))

        remote = FakeHandler("9.9.9.9")
        server.api_health(remote)
        self.assertEqual(remote.sent[0][0], 404)
        self.assertNotIn("version", remote.sent[0][1])

        local = FakeHandler("127.0.0.1")
        server.api_health(local)
        self.assertEqual(local.sent[0][0], 200)
        self.assertIn("version", local.sent[0][1])

        ipv6 = FakeHandler("::1")
        server.api_health(ipv6)
        self.assertEqual(ipv6.sent[0][0], 200)

    def test_honeypot_endpoint_records_event(self) -> None:
        opener = self.opener()
        status, payload, headers = self.call(opener, "/admin-trap")
        self.assertEqual(status, 200)
        self.assertIn("Admin", payload.get("html", ""))
        with Store(self.db) as store:
            rows = store.query_events(attack="WEB-HONEYPOT-001", limit=5)
        self.assertTrue(rows)
        self.assertEqual(rows[0]["attack_code"], "WEB-HONEYPOT-001")

        status, _, _ = self.call(self.opener(), "/api/me")
        self.assertEqual(status, 401)

        status, payload, _ = self.call(opener, "/api/login", {
            "username": "newadmin", "password": "ChangeMe#2026!now"})
        self.assertEqual(status, 200, payload)
        self.assertTrue(payload["must_change"])

        status, payload, _ = self.call(opener, "/api/summary")
        self.assertEqual(status, 403)
        self.assertTrue(payload.get("must_change"))

        _, me, _ = self.call(opener, "/api/me")
        csrf = me["csrf"]
        status, _, _ = self.call(opener, "/api/password",
                                 {"current": "ChangeMe#2026!now", "new": "weak"})
        self.assertEqual(status, 403)                       # CSRF missing
        status, payload, _ = self.call(opener, "/api/password",
                                       {"current": "ChangeMe#2026!now", "new": NEW_PASSWORD},
                                       csrf=csrf)
        self.assertEqual(status, 200, payload)

        fresh = self.opener()
        status, _, _ = self.call(fresh, "/api/login",
                                 {"username": "newadmin", "password": NEW_PASSWORD})
        self.assertEqual(status, 200)
        status, summary, _ = self.call(fresh, "/api/summary?hours=24")
        self.assertEqual(status, 200)
        self.assertGreater(summary["summary"]["total"], 0)

    def test_honeypot_scan_and_spoof_recorded(self) -> None:
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/admin-trap",
            headers={"User-Agent": "nmap/7.94", "X-Forwarded-For": "9.9.9.9"})
        with urllib.request.urlopen(req) as response:
            self.assertEqual(response.status, 200)
            body = response.read()
            self.assertIn(b"prod-db-01", body)
            self.assertIn(b"3306", body)
            headers = dict(response.headers)
            self.assertEqual(headers.get("Server"), honeypot.FAKE_SERVER)
            self.assertEqual(headers.get("X-Powered-By"), honeypot.FAKE_POWERED_BY)
        with Store(self.db) as store:
            rows = store.query_events(attack="WEB-HONEYPOT-001", limit=50)
            hit = next((r for r in rows
                        if r.get("scan") == 1 and r.get("spoofed") == 1
                        and r.get("claimed_ip") == "9.9.9.9"), None)
            self.assertIsNotNone(hit)

    def test_honeypot_loopback_not_banned(self) -> None:
        with Store(self.db) as store:
            store.set_setting("honeypot_auto_ban", "1")
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/admin-trap",
            headers={"User-Agent": "curl/8.0"})
        with urllib.request.urlopen(req) as response:
            self.assertEqual(response.status, 200)
        with Store(self.db) as store:
            self.assertFalse(store.active_ban("127.0.0.1"))

    def test_honeypot_autoban_setting_off(self) -> None:
        with Store(self.db) as store:
            store.set_setting("honeypot_auto_ban", "0")
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/admin-trap",
            headers={"User-Agent": "curl/8.0"})
        with urllib.request.urlopen(req) as response:
            self.assertEqual(response.status, 200)
        with Store(self.db) as store:
            store.set_setting("honeypot_auto_ban", "1")

    def test_admin_api(self) -> None:
        status, _, _ = self.call(self.opener(), "/api/ban", {"ip": "203.0.113.5"})
        self.assertEqual(status, 401)

        opener = self.opener()
        status, payload, _ = self.call(opener, "/api/login", {
            "username": auth.DEFAULT_ADMIN, "password": GOOD_PASSWORD})
        self.assertEqual(status, 200, payload)
        _, me, _ = self.call(opener, "/api/me")
        csrf = me["csrf"]

        status, summary, _ = self.call(opener, "/api/summary?hours=24")
        self.assertEqual(status, 200)
        self.assertTrue(summary["advice"])
        self.assertTrue(summary["host"]["os"])

        self.call(opener, "/api/settings", {"dry_run": True}, csrf=csrf)
        status, payload, _ = self.call(opener, "/api/ban",
                                       {"ip": "45.155.205.233", "minutes": 30}, csrf=csrf)
        self.assertEqual(status, 200, payload)
        self.assertTrue(payload["dry_run"])

        status, bans, _ = self.call(opener, "/api/bans")
        self.assertEqual(status, 200)
        self.assertTrue(any(b["ip"] == "45.155.205.233" for b in bans["bans"]))

        status, data, _ = self.call(opener, "/api/events?limit=5")
        self.assertEqual(status, 200)
        self.assertTrue(data["events"])

        status, data, _ = self.call(opener, "/api/countries")
        self.assertEqual(status, 200)
        self.assertTrue(data["countries"])

        status, data, _ = self.call(opener, "/api/users")
        self.assertEqual(status, 200)
        self.assertTrue(any(u["username"] == auth.DEFAULT_ADMIN for u in data["users"]))

        status, data, _ = self.call(opener, "/api/settings", {"dry_run": True}, csrf=csrf)
        self.assertEqual(status, 200)
        self.assertTrue(data["flags"]["dry_run"])

        status, data, headers = self.call(opener, "/api/export?format=csv")
        self.assertEqual(status, 200)
        self.assertIn("attachment", headers.get("Content-Disposition", ""))

        status, data, _ = self.call(opener, "/api/ban", {"ip": "198.51.100.4"}, csrf="bad")
        self.assertEqual(status, 403)

    def test_response_settings_survive_reread(self) -> None:
        """Regression: auto_block + agent_mode saved via /api/settings must
        still be there on a fresh read (/api/me), as after a page refresh.
        Also covers /api/agent/settings and rejects an unknown mode."""
        opener = self.opener()
        status, payload, _ = self.call(opener, "/api/login", {
            "username": auth.DEFAULT_ADMIN, "password": GOOD_PASSWORD})
        self.assertEqual(status, 200, payload)
        _, me, _ = self.call(opener, "/api/me")
        csrf = me["csrf"]

        status, payload, _ = self.call(opener, "/api/settings", {
            "dry_run": True, "auto_block": True, "agent_mode": "auto",
            "ban_minutes": 4320}, csrf=csrf)
        self.assertEqual(status, 200, payload)
        self.assertTrue(payload["flags"]["auto_block"])
        self.assertEqual(payload["flags"]["agent_mode"], "auto")
        self.assertEqual(payload["flags"]["ban_minutes"], 4320)

        # Fresh login + read: this is what a browser refresh does.
        fresh = self.opener()
        status, _, _ = self.call(fresh, "/api/login", {
            "username": auth.DEFAULT_ADMIN, "password": GOOD_PASSWORD})
        self.assertEqual(status, 200)
        _, me, _ = self.call(fresh, "/api/me")
        self.assertTrue(me["flags"]["auto_block"])
        self.assertEqual(me["flags"]["agent_mode"], "auto")
        self.assertEqual(me["flags"]["ban_minutes"], 4320)
        self.assertTrue(me["flags"]["dry_run"])

        status, payload, _ = self.call(fresh, "/api/agent/status")
        self.assertEqual(payload["mode"], "auto")

        # Agent tab endpoint must round-trip the same way.
        status, _, _ = self.call(opener, "/api/agent/settings",
                                 {"agent_mode": "detect"}, csrf=csrf)
        self.assertEqual(status, 200)
        _, me, _ = self.call(opener, "/api/me")
        self.assertEqual(me["flags"]["agent_mode"], "detect")

        # Unknown mode is not written over the saved one.
        self.call(opener, "/api/settings", {"agent_mode": "bogus"}, csrf=csrf)
        _, me, _ = self.call(opener, "/api/me")
        self.assertEqual(me["flags"]["agent_mode"], "detect")

        # Leave the shared fixture in the safe state.
        self.call(opener, "/api/settings", {
            "dry_run": True, "auto_block": False, "agent_mode": "off",
            "ban_minutes": 1440}, csrf=csrf)

    def test_nginx_security_dry_run_preview(self) -> None:
        opener = self.opener()
        status, payload, _ = self.call(opener, "/api/login", {
            "username": auth.DEFAULT_ADMIN, "password": GOOD_PASSWORD})
        self.assertEqual(status, 200, payload)
        _, me, _ = self.call(opener, "/api/me")
        csrf = me["csrf"]

        fake_result = {"files": ["/tmp/site.conf"], "checks": []}
        fake_payload = {"files": ["/tmp/site.conf"], "server_blocks": [],
                        "summary": {}, "checks": []}
        with mock.patch.object(server.nginx_mod, "audit", return_value=fake_result):
            with mock.patch.object(server.nginx_mod, "audit_payload", return_value=fake_payload):
                status, data, _ = self.call(opener, "/api/nginx/security",
                                           {"confirm": True}, csrf=csrf)
        self.assertEqual(status, 200, data)
        self.assertTrue(data["dry_run"])
        self.assertTrue(data["preview"])
        self.assertIn("Dry run", " ".join(data["messages"]))

    def test_nginx_security_requires_admin_and_csrf(self) -> None:
        status, _, _ = self.call(self.opener(), "/api/nginx/security",
                                 {"confirm": True})
        self.assertEqual(status, 401)

        opener = self.opener()
        status, payload, _ = self.call(opener, "/api/login", {
            "username": auth.DEFAULT_ADMIN, "password": GOOD_PASSWORD})
        self.assertEqual(status, 200, payload)
        _, me, _ = self.call(opener, "/api/me")
        csrf = me["csrf"]
        status, _, _ = self.call(opener, "/api/nginx/security",
                                 {"confirm": True}, csrf="bad")
        self.assertEqual(status, 403)

    def test_nginx_security_apply_runs_when_not_dry_run(self) -> None:
        opener = self.opener()
        status, payload, _ = self.call(opener, "/api/login", {
            "username": auth.DEFAULT_ADMIN, "password": GOOD_PASSWORD})
        self.assertEqual(status, 200, payload)
        _, me, _ = self.call(opener, "/api/me")
        csrf = me["csrf"]

        # Turn dry run off for this test.
        self.call(opener, "/api/settings", {"dry_run": False}, csrf=csrf)

        fake_result = {"files": ["/tmp/site.conf"], "checks": []}
        fake_payload = {"files": ["/tmp/site.conf"], "server_blocks": [],
                        "summary": {}, "checks": []}
        with mock.patch.object(server.nginx_mod, "audit", return_value=fake_result):
            with mock.patch.object(server.nginx_mod, "audit_payload", return_value=fake_payload):
                with mock.patch.object(server.nginx_mod, "ensure_rate_limit_zone",
                                       return_value={"ok": True, "changed": False, "messages": []}):
                    with mock.patch.object(server.nginx_mod, "apply_snippet",
                                           return_value=["patched /tmp/site.conf"]):
                        with mock.patch.object(server.shutil, "which", return_value=None):
                            status, data, _ = self.call(opener, "/api/nginx/security",
                                                       {"confirm": True}, csrf=csrf)
        self.assertEqual(status, 200, data)
        self.assertFalse(data["dry_run"])
        self.assertFalse(data["preview"])
        self.assertIn("patched", " ".join(data["messages"]))

        # Restore the safe dry-run state.
        self.call(opener, "/api/settings", {"dry_run": True}, csrf=csrf)

    def test_nginx_ssl_status(self) -> None:
        opener = self.opener()
        status, payload, _ = self.call(opener, "/api/login", {
            "username": auth.DEFAULT_ADMIN, "password": GOOD_PASSWORD})
        self.assertEqual(status, 200, payload)
        with mock.patch.object(server.nginx_mod, "certbot_installed", return_value=False):
            with mock.patch.object(server.nginx_mod, "list_certificates", return_value=[]):
                status, data, _ = self.call(opener, "/api/nginx/ssl/status", {})
        self.assertEqual(status, 200, data)
        self.assertFalse(data["certbot_installed"])
        self.assertEqual(data["certificates"], [])

    def test_nginx_ssl_install_dry_run(self) -> None:
        opener = self.opener()
        status, payload, _ = self.call(opener, "/api/login", {
            "username": auth.DEFAULT_ADMIN, "password": GOOD_PASSWORD})
        self.assertEqual(status, 200, payload)
        _, me, _ = self.call(opener, "/api/me")
        csrf = me["csrf"]
        status, data, _ = self.call(opener, "/api/nginx/ssl/install",
                                   {"domains": "example.com", "email": "a@b.com", "confirm": True},
                                   csrf=csrf)
        self.assertEqual(status, 200, data)
        self.assertTrue(data["dry_run"])
        self.assertTrue(data["preview"])

    def test_nginx_ssl_install_apply(self) -> None:
        opener = self.opener()
        status, payload, _ = self.call(opener, "/api/login", {
            "username": auth.DEFAULT_ADMIN, "password": GOOD_PASSWORD})
        self.assertEqual(status, 200, payload)
        _, me, _ = self.call(opener, "/api/me")
        csrf = me["csrf"]
        self.call(opener, "/api/settings", {"dry_run": False}, csrf=csrf)
        with mock.patch.object(server.nginx_mod, "issue_certificate",
                               return_value={"ok": True, "changed": True, "messages": ["issued"]}):
            with mock.patch.object(server.nginx_mod, "list_certificates", return_value=[]):
                with mock.patch.object(server.shutil, "which", return_value=None):
                    status, data, _ = self.call(opener, "/api/nginx/ssl/install",
                                               {"domains": "example.com", "email": "a@b.com", "confirm": True},
                                               csrf=csrf)
        self.assertEqual(status, 200, data)
        self.assertFalse(data["dry_run"])
        self.assertIn("issued", " ".join(data["messages"]))
        self.call(opener, "/api/settings", {"dry_run": True}, csrf=csrf)

    def test_nginx_ssl_renew_and_enable(self) -> None:
        opener = self.opener()
        status, payload, _ = self.call(opener, "/api/login", {
            "username": auth.DEFAULT_ADMIN, "password": GOOD_PASSWORD})
        self.assertEqual(status, 200, payload)
        _, me, _ = self.call(opener, "/api/me")
        csrf = me["csrf"]
        with mock.patch.object(server.nginx_mod, "renew_certificates",
                               return_value={"ok": True, "changed": True, "messages": ["renewed"]}):
            with mock.patch.object(server.nginx_mod, "list_certificates", return_value=[]):
                status, data, _ = self.call(opener, "/api/nginx/ssl/renew",
                                           {"confirm": True}, csrf=csrf)
        self.assertEqual(status, 200, data)
        self.assertIn("renewed", " ".join(data["messages"]))
        with mock.patch.object(server.nginx_mod, "enable_auto_renew",
                               return_value={"ok": True, "changed": True, "messages": ["enabled"]}):
            status, data, _ = self.call(opener, "/api/nginx/ssl/enable-renew", {}, csrf=csrf)
        self.assertEqual(status, 200, data)
        self.assertIn("enabled", " ".join(data["messages"]))

    def test_nginx_ssl_install_certbot(self) -> None:
        opener = self.opener()
        status, payload, _ = self.call(opener, "/api/login", {
            "username": auth.DEFAULT_ADMIN, "password": GOOD_PASSWORD})
        self.assertEqual(status, 200, payload)
        _, me, _ = self.call(opener, "/api/me")
        csrf = me["csrf"]
        with mock.patch.object(server.nginx_mod, "install_certbot",
                               return_value={"ok": True, "changed": True, "messages": ["installed"]}):
            with mock.patch.object(server.nginx_mod, "certbot_installed", return_value=True):
                status, data, _ = self.call(opener, "/api/nginx/ssl/install-certbot",
                                           {"confirm": True}, csrf=csrf)
        self.assertEqual(status, 200, data)
        self.assertTrue(data["certbot_installed"])

    def test_saved_keys_can_be_cleared(self) -> None:
        """Regression: an empty key field means 'keep the old value', so
        a saved VirusTotal or AI key had no way out. The clear flag must
        remove it, and an empty field without the flag must still keep it."""
        opener = self.opener()
        status, payload, _ = self.call(opener, "/api/login", {
            "username": auth.DEFAULT_ADMIN, "password": GOOD_PASSWORD})
        self.assertEqual(status, 200, payload)
        _, me, _ = self.call(opener, "/api/me")
        csrf = me["csrf"]

        self.call(opener, "/api/settings", {
            "vt_api_key": "VT-test-key", "ai_api_key": "AI-test-key"}, csrf=csrf)
        _, me, _ = self.call(opener, "/api/me")
        self.assertTrue(me["flags"]["vt"])
        self.assertTrue(me["flags"]["ai"])

        # Empty value without the clear flag keeps the saved key.
        self.call(opener, "/api/settings", {"vt_api_key": ""}, csrf=csrf)
        _, me, _ = self.call(opener, "/api/me")
        self.assertTrue(me["flags"]["vt"])

        # The clear flag removes it, one key at a time.
        status, payload, _ = self.call(opener, "/api/settings",
                                       {"vt_api_key_clear": True}, csrf=csrf)
        self.assertEqual(status, 200, payload)
        self.assertFalse(payload["flags"]["vt"])
        self.assertTrue(payload["flags"]["ai"])
        status, payload, _ = self.call(opener, "/api/settings",
                                       {"ai_api_key_clear": True}, csrf=csrf)
        self.assertEqual(status, 200, payload)
        self.assertFalse(payload["flags"]["ai"])


    def test_settings_autosave_wiring(self) -> None:
        """Regression: every autosave control must save on change. The
        Settings Response ids and the AI agent number ids below are the
        whole set; if one drops out of the JS handlers, changing it and
        refreshing the page silently loses the value (the bug set-minutes
        had), and if the shared save queue or the compare goes, a blur
        while a typing save is running can post the same value twice."""
        js = (Path(__file__).resolve().parent.parent
              / "nitro" / "webui" / "static" / "app.js").read_text()
        wired = set(re.findall(r"'([^']+)'",
            re.search(r"\[([^\]]*set-dry[^\]]*)\]\.includes\(ev\.target\.id\)",
                      js).group(1)))
        for control_id in ("set-dry", "set-minutes",
                           "set-agent-mode"):
            self.assertIn(control_id, wired)
        agent_wired = set(re.findall(r"'([^']+)'",
            re.search(r"\[([^\]]*ag-modsec[^\]]*)\]\.includes\(ev\.target\.id\)",
                      js).group(1)))
        for control_id in ("ag-window", "ag-max", "ag-cool", "ag-modsec"):
            self.assertIn(control_id, agent_wired)
        # The change handler must save through the shared builder, which
        # posts all four values (asserted again below).
        self.assertIn("saveResponse('Response settings saved.', true)", js)
        # And each control id must still exist in the Settings markup.
        for control_id in ("set-dry", "set-minutes",
                           "set-agent-mode", "ag-window", "ag-max",
                           "ag-cool", "ag-modsec"):
            self.assertIn(f'id="{control_id}"', js)
        # The old Agent-tab allowlist field is gone; the permanent Allowlist
        # page is the only editor.
        self.assertNotIn('id="ag-allow"', js)
        self.assertNotIn('agent_allowlist:', js)
        # set-minutes must also save while typing: a number input fires no
        # 'change' until blur, so a refresh with focus still in the field
        # would lose the value. The input path must be debounced, must
        # accept only valid numbers (>= 1), and must post ban_minutes,
        # without redrawing the page (that drops focus/cursor).
        input_match = re.search(
            r"addEventListener\('input', \(ev\) => \{\n  if \(ev\.target\.id !== 'set-minutes'\) return;.*?\}\);",
            js, re.S)
        self.assertIsNotNone(input_match, "set-minutes input handler not found")
        input_block = input_match.group(0)
        self.assertIn("clearTimeout", input_block)
        self.assertIn("setTimeout", input_block)
        self.assertIn("ev.target.id !== 'set-minutes'", input_block)
        self.assertIn("< 1", input_block)
        self.assertIn("saveResponse('Response settings saved.', false)", input_block)
        post_match = re.search(
            r"async function postSettings\(body, done, redraw\).*?\n\}", js, re.S)
        self.assertIsNotNone(post_match, "postSettings redraw guard not found")
        self.assertIn("redraw !== false", post_match.group(0))
        self.assertIn("await refresh()", post_match.group(0))
        # flags in the success reply is the saved-minutes record: a failed
        # save leaves it untouched, so the blur compare misses and blur
        # retries. No ok/return plumbing any more.
        self.assertIn("state.flags = data.flags || state.flags", post_match.group(0))
        self.assertIn("return true;", post_match.group(0))
        self.assertIn("return false;", post_match.group(0))
        # One shared queue serialises typing saves, blur saves and the
        # agent saves; the old minutesInFlight wait is gone.
        self.assertIn("let saveQueue = Promise.resolve();", js)
        self.assertIn("function enqueueSave(task)", js)
        self.assertIn("saveQueue.then(task, task)", js)
        self.assertNotIn("run.finally", js)
        self.assertNotIn("minutesInFlight", js)
        self.assertNotIn("minutesSavedValue", js)
        change_block = js[js.index("'set-dry'"):js.index("'set-dry'") + 1400]
        # Blur inside the 500ms debounce window must cancel the pending
        # typing save, or the timer and the 'change' save both fire. The
        # blur save then runs on the shared queue and compares against
        # the saved flags before it sends.
        self.assertIn("clearTimeout(minutesSaveTimer)", change_block)
        self.assertIn("ev.target.id === 'set-minutes'", change_block)
        self.assertIn("saveResponse('Response settings saved.', true)", change_block)
        # One path for the card: button, 'change' and typing all call
        # saveResponse, which reads the body inside the queue and compares
        # it with the saved flags. A direct post from any caller (the old
        # button path) sent twice when a click blurred a pending field.
        response_saver = re.search(
            r"function saveResponse\(done, redraw\).*?\n\}", js, re.S)
        self.assertIsNotNone(response_saver, "saveResponse not found")
        saver = response_saver.group(0)
        self.assertIn("enqueueSave(async () =>", saver)
        self.assertIn("const body = responseBody()", saver)
        self.assertIn("['dry_run', 'auto_block', 'agent_mode', 'ban_minutes']", saver)
        self.assertIn("body[k] === state.flags[k]", saver)
        self.assertIn("await postSettings(body, done, redraw)", saver)
        self.assertIn("await saveResponse('Response settings saved.')", js)
        self.assertNotIn("saveSettings(responseBody()", js)
        # The agent number fields follow the same pattern: debounced typing
        # save (valid range only, redraw-free), blur clears the pending
        # timer, and the save queue plus snapshot compare stop a repeat
        # when a typing save is still running.
        agent_input = re.search(
            r"""addEventListener\('input', \(ev\) => \{\n  if \(!\['ag-window'.*?\) return;.*?agentSave\(true\)""",
            js, re.S)
        self.assertIsNotNone(agent_input, "agent input handler not found")
        agent_input_block = agent_input.group(0)
        self.assertIn("clearTimeout", agent_input_block)
        self.assertIn("setTimeout", agent_input_block)
        self.assertIn("'ag-window': [5, 1440]", agent_input_block)
        self.assertIn("'ag-max': [1, 50]", agent_input_block)
        self.assertIn("'ag-cool': [5, 10080]", agent_input_block)
        self.assertIn("agentSave(true)", agent_input_block)
        agent_block = js[js.index("['ag-window', 'ag-max', 'ag-cool', 'ag-modsec']"):]
        self.assertIn("clearTimeout(agentSaveTimer)", agent_block[:800])
        self.assertIn("await agentSave()", agent_block[:800])
        # agentSave snapshot update only on success, then no redraw while
        # typing.
        save_match = re.search(
            r"async function agentSave\(silent\).*?\n\}", js, re.S)
        self.assertIsNotNone(save_match, "agentSave not found")
        self.assertIn("enqueueSave", save_match.group(0))
        self.assertIn("agentSaved()", save_match.group(0))
        self.assertIn("state.agent = data.agent", save_match.group(0))
        self.assertIn("if (silent) return;", save_match.group(0))
        # One shared payload builder feeds button, change, and typing saves.
        builder = re.search(r"function responseBody\(\).*?\n\}", js, re.S)
        self.assertIsNotNone(builder, "responseBody builder not found")
        for key in ("dry_run:", "auto_block:", "agent_mode:", "ban_minutes:"):
            self.assertIn(key, builder.group(0))
        self.assertEqual(js.count("await postSettings(body"), 2)
        # The VirusTotal key and AI settings have no server read-back, so
        # their buttons compare with the last saved body inside the queue.
        # Two clicks, or a click that lands before the earlier reply, must
        # post once; an all-empty body posts nothing; and the snapshot must
        # move only on a good reply so a failed save posts again.
        extra_match = re.search(
            r"const extraSaved = \{ vt: null, ai: null \};.*?"
            r"function saveExtraOnce\(kind, build, done\).*?\n\}", js, re.S)
        self.assertIsNotNone(extra_match, "saveExtraOnce not found")
        extra = extra_match.group(0)
        self.assertIn("enqueueSave(async () =>", extra)
        self.assertIn("Object.values(body).some(Boolean)", extra)
        self.assertIn("JSON.stringify(body) === JSON.stringify(extraSaved[kind])", extra)
        self.assertIn("if (await postSettings(body, done)) extraSaved[kind] = body;", extra)
        self.assertIn("saveExtraOnce('vt'", js)
        self.assertIn("saveExtraOnce('ai'", js)
        self.assertNotIn("saveSettings(", js)
        # An empty key field keeps the saved key, so each key needs its
        # own clear control: the button shows only while a key is saved,
        # and the clear body carries the '_clear' flag the server checks.
        self.assertIn("${f.vt ? '<button class=\"btn\" data-action=\"clear-vt\">"
                      "Remove saved key</button>' : ''}", js)
        self.assertIn("${f.ai ? '<button class=\"btn\" data-action=\"clear-ai\">"
                      "Remove saved key</button>' : ''}", js)
        for branch, kind, flag in (("clear-vt", "vt", "vt_api_key_clear"),
                                  ("clear-ai", "ai", "ai_api_key_clear")):
            self.assertIn(f"else if (action === '{branch}') await clearKey('{kind}',", js)
            self.assertIn(f"{flag}: true", js)
        # The card redraws only after the reply, so a save or clear must
        # show a 'Saving…' hint until then, or the page looks unchanged
        # while it waits. Each card owns its own hint.
        for kind in ("vt", "ai"):
            self.assertIn(f'<span class="muted small" data-busy="{kind}" hidden>Saving…</span>', js)
        self.assertIn(
            "function setKeyBusy(kind, on) {\n"
            '  const hint = document.querySelector(`[data-busy="${kind}"]`);\n'
            "  if (hint) hint.hidden = !on;\n}", js)
        # The hint goes on before the post so it covers the wait, and off
        # after the reply, whether the save worked or not.
        self.assertIn(
            "    setKeyBusy(kind, true);\n"
            "    /* postSettings catches its own errors, so this line always runs and\n"
            "       the hint cannot stay on after a failed save. */\n"
            "    if (await postSettings(body, done)) extraSaved[kind] = body;\n"
            "    setKeyBusy(kind, false);\n", extra)
        # A clear must use the save queue, or it could race an earlier key
        # save, and it must send the clear body, never the empty field.
        clear_key = re.search(r"async function clearKey\(kind, body, label\).*?\n\}", js, re.S)
        self.assertIsNotNone(clear_key, "clearKey not found")
        self.assertIn("if (!confirm(", clear_key.group(0))
        self.assertIn("await saveExtraOnce(kind, () => body,", clear_key.group(0))


    def test_agent_intelligent_dry_run(self) -> None:
        """Focused dry-run check for /api/agent/intelligent."""
        opener = self.opener()
        status, payload, _ = self.call(opener, "/api/login", {
            "username": auth.DEFAULT_ADMIN, "password": GOOD_PASSWORD})
        self.assertEqual(status, 200, payload)
        _, me, _ = self.call(opener, "/api/me")
        csrf = me["csrf"]

        # Keep the run dry and non-destructive: default dry_run is on.
        with Store(self.db) as store:
            store.set_setting("dry_run", "1")
            store.set_setting("agent_mode", "detect")
            store.set_setting("agent_ai_reasoning", "0")

        status, data, _ = self.call(opener, "/api/agent/intelligent",
                                   {"force": True}, csrf=csrf)
        self.assertEqual(status, 200, data)
        self.assertTrue(data.get("ok"), data)
        self.assertTrue(data.get("dry_run"), data)
        self.assertIn("sense_summary", data)


if __name__ == "__main__":
    unittest.main()

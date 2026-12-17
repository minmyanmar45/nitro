import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from nitro import wafconfig
from nitro.webui import agent, firewall, jails, server, trust_policy, trusted
from nitro.webui.store import Store


class AllowlistPolicyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Store(Path(self.tmp.name) / "db")
        self.db.set_setting("dry_run", "0")

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def test_parse_accepts_single_ip_cidr_and_ranges(self):
        entries = trust_policy.parse(
            "203.0.113.10, 198.51.100.0/24; 2001:db8::/32 10.0.0.1-10.0.0.2")
        self.assertIn("203.0.113.10", entries)
        self.assertIn("198.51.100.0/24", entries)
        self.assertIn("2001:db8::/32", entries)
        self.assertIn("10.0.0.1", entries)
        self.assertIn("10.0.0.2", entries)
        self.assertEqual(entries, trust_policy.parse("\n".join(entries)))

    def test_parse_rejects_dangerous_and_invalid_entries(self):
        for raw in ("0.0.0.0/0", "::/0", "bad-token", "10.0.0.5-10.0.0.1",
                    "224.0.0.1", "255.255.255.255", "0.0.0.0"):
            with self.assertRaises(ValueError, msg=raw):
                trust_policy.parse(raw)
        with self.assertRaises(ValueError):
            trust_policy.parse(",".join(f"198.51.100.{i}" for i in range(129)))

    def test_cidr_is_stored_and_guards_nitroban_and_agent(self):
        self.db.set_setting("trusted_ips", json.dumps(["198.51.100.0/24", "2001:db8::/32"]))
        self.assertTrue(trust_policy.contains(self.db, "198.51.100.20"))
        self.assertTrue(trust_policy.contains(self.db, "2001:db8::5"))
        self.assertFalse(trust_policy.contains(self.db, "198.51.101.1"))
        self.assertTrue(agent.is_allowlisted(self.db, "198.51.100.20"))
        self.assertIn("permanent trusted IP allowlist",
                      firewall.guard_reasons(self.db, "198.51.100.20"))
        blocked = firewall.block(self.db, "198.51.100.20", "unit test")
        self.assertFalse(blocked["ok"])
        self.assertIn("permanently trusted", blocked["error"])
        jails._ensure_tables(self.db)
        self.assertIsNone(jails.record_failure(self.db, "nitro-web", "198.51.100.20"))

    def test_dry_run_returns_preview_without_database_change(self):
        self.db.set_setting("dry_run", "1")
        before = trusted.status(self.db)
        result = trusted.apply(self.db, "203.0.113.10\n198.51.100.0/24", "admin",
                               revision=before["revision"])
        self.assertTrue(result["ok"])
        self.assertTrue(result["dry_run"])
        self.assertEqual(result["preview"], ["198.51.100.0/24", "203.0.113.10"])
        self.assertEqual(trusted.status(self.db)["entries"], [])

    def test_configure_writes_waf_and_suricata_rules(self):
        root = Path(self.tmp.name) / "waf"
        (root / "nginx").mkdir(parents=True)
        (root / "root.conf").write_text("SecRuleEngine On\n")
        (root / "nginx" / "site.on.conf").write_text(
            "modsecurity on;\nmodsecurity_rules_file " + str(root / "nitro-crs.conf") +
            ";\nlimit_conn nitrowaf_connections 40;\n")
        (root / "nitro-crs.conf").write_text("SecRuleEngine On\n")
        rate = Path(self.tmp.name) / "rate.conf"
        rate.write_text("old\n")
        sensor = Path(self.tmp.name) / "sensor.yaml"
        sensor.write_text("rule-files:\n  - nitro.rules\naction-order: [drop, alert]\n")
        rules = Path(self.tmp.name) / "trusted.rules"
        entries = ["198.51.100.0/24", "203.0.113.10"]
        with patch.object(wafconfig, "ROOT", root), \
                patch.object(trusted, "RATE", rate), \
                patch.object(trusted, "SENSOR", sensor), \
                patch.object(trusted, "RULES", rules), \
                patch.object(trusted.shutil, "which", return_value="/bin/tool"):
            files, layers = trusted.configure(entries)
        trusted_conf = str(files[root / "trusted.conf"])
        self.assertIn("@ipMatch 198.51.100.0/24,203.0.113.10", trusted_conf)
        self.assertIn("ctl:ruleEngine=Off", trusted_conf)
        self.assertIn("Include " + str(root / "trusted.conf"), files[root / "root.conf"])
        self.assertIn(str(root / "trusted.conf"), files[root / "nginx" / "site.on.conf"])
        self.assertIn("nitrowaf_trusted_connections", files[root / "nginx" / "site.on.conf"])
        self.assertIn("198.51.100.0/24 1", files[rate])
        self.assertIn("pass ip 198.51.100.0/24 any -> any any", files[rules])
        self.assertIn("pass ip any any -> 203.0.113.10 any", files[rules])
        self.assertIn("  - " + str(rules), files[sensor])
        self.assertTrue(files[sensor].rstrip().endswith("action-order: [pass, drop, reject, alert]"))
        self.assertEqual(layers["nitrowaf"]["state"], "configuration-tested")
        self.assertEqual(layers["suricata"]["state"], "configuration-tested")

    def test_apply_validates_all_layers_and_reports_per_layer_status(self):
        self.db.set_setting("agent_allowlist", "203.0.113.10")
        before = trusted.status(self.db)
        self.assertEqual(before["entries"], ["203.0.113.10"])
        fake_layers = {
            "nitrowaf": {"state": "configuration-tested", "validated": True, "count": 2},
            "suricata": {"state": "configuration-tested", "validated": True, "count": 2},
        }
        run = Mock(return_value=subprocess.CompletedProcess([], 0, "", ""))
        with patch.object(trusted, "configure", return_value=({}, fake_layers)), \
                patch.object(trusted, "LOCK_PATH", Path(self.tmp.name) / "update.lock"), \
                patch.object(trusted, "STATE", Path(self.tmp.name) / "state.json"), \
                patch.object(trusted, "firewall_rules",
                             return_value={"4": {"state": "verified", "count": 2}}), \
                patch.object(trusted, "ufw_rules",
                             return_value={"state": "verified", "validated": True, "count": 2}), \
                patch.object(trusted, "firewalld_rules",
                             return_value={"state": "inactive", "validated": False, "count": 0}), \
                patch.object(trusted, "release_owned",
                             return_value={"removed": ["203.0.113.10"], "errors": []}), \
                patch.object(trusted, "active",
                             side_effect=lambda unit: unit in ("nginx", "nitro-sensor")), \
                patch.object(trusted, "run", run), \
                patch.object(trusted.os, "geteuid", return_value=0):
            result = trusted.apply(
                self.db, "203.0.113.10\n198.51.100.0/24", "admin",
                revision=before["revision"])
        self.assertTrue(result["ok"], result)
        self.assertTrue(result["applied"])
        self.assertEqual(result["entries"], ["198.51.100.0/24", "203.0.113.10"])
        self.assertEqual(self.db.setting("agent_allowlist"), "")
        layers = result["layers"]
        self.assertEqual(set(layers), set(trusted.LAYERS))
        self.assertEqual(layers["nitroban"]["state"], "applied")
        self.assertEqual(layers["nitroban"]["unbanned"], ["203.0.113.10"])
        self.assertIn("Removed 1 Nitro-owned firewall ban", layers["nitroban"]["detail"])
        self.assertEqual(layers["nitrowaf"]["state"], "applied")
        self.assertEqual(layers["suricata"]["state"], "reload-requested")
        self.assertEqual(layers["ufw"]["state"], "verified")
        self.assertEqual(layers["iptables"]["state"], "verified")
        self.assertEqual(layers["firewalld"]["state"], "inactive")
        self.assertTrue(all(item["name"] for item in layers.values()))
        commands = [call.args[0] for call in run.call_args_list]
        self.assertIn(["nginx", "-t"], commands)
        self.assertIn(["systemctl", "reload", "nginx"], commands)
        self.assertTrue(any(command[:2] == ["suricata", "-T"] for command in commands))
        self.assertEqual(json.loads(self.db.setting("trusted_ips")), result["entries"])
        status = trusted.status(self.db)
        self.assertEqual(status["revision"], result["revision"])
        self.assertFalse(status["layers"]["nitroban"].get("stale"))

    def test_failed_apply_rolls_back_database_and_files(self):
        self.db.set_setting("trusted_ips", json.dumps(["192.0.2.10"]))
        changed = Path(self.tmp.name) / "changed.conf"
        fake_layers = {
            "nitrowaf": {"state": "not-configured", "validated": False, "count": 0},
            "suricata": {"state": "not-configured", "validated": False, "count": 0},
        }
        with patch.object(trusted, "configure", return_value=({changed: "new rule\n"}, fake_layers)), \
                patch.object(trusted, "LOCK_PATH", Path(self.tmp.name) / "update.lock"), \
                patch.object(trusted, "STATE", Path(self.tmp.name) / "state.json"), \
                patch.object(trusted, "firewall_rules", side_effect=[RuntimeError("kernel denied"), None]), \
                patch.object(trusted, "ufw_rules", return_value={"state": "inactive"}), \
                patch.object(trusted, "firewalld_rules", return_value={"state": "inactive"}), \
                patch.object(trusted.os, "geteuid", return_value=0):
            result = trusted.apply(self.db, "203.0.113.10", "admin")
        self.assertFalse(result["ok"])
        self.assertIn("kernel denied", result["error"])
        self.assertEqual(trusted.status(self.db)["entries"], ["192.0.2.10"])
        self.assertFalse(changed.exists())

    def test_ufw_adds_and_removes_only_owned_allow_rules(self):
        rows = [{"number": 1, "source": "192.0.2.9", "action": "ALLOW", "owned": True}]
        calls = []

        def fake_run(argv, **kwargs):
            calls.append(argv)
            if argv == ["ufw", "status"]:
                return subprocess.CompletedProcess(argv, 0, "Status: active\n", "")
            if argv == ["ufw", "status", "numbered"]:
                lines = "\n".join(
                    f"[{i + 1}] Anywhere ALLOW IN {row['source']} # nitro-trusted"
                    if row["owned"] else
                    f"[{i + 1}] 9090/tcp ALLOW IN {row['source']} # user rule"
                    for i, row in enumerate(rows)) + "\n"
                return subprocess.CompletedProcess(argv, 0, lines, "")
            if "-C" in argv:
                return subprocess.CompletedProcess(argv, 0, "", "")
            if argv[:2] == ["ufw", "--force"] and argv[2] == "delete":
                rows.pop(int(argv[3]) - 1)
                return subprocess.CompletedProcess(argv, 0, "", "")
            if argv[:3] == ["ufw", "allow", "from"]:
                rows.append({"number": len(rows) + 1, "source": argv[3],
                             "action": "ALLOW", "owned": True})
                return subprocess.CompletedProcess(argv, 0, "", "")
            raise AssertionError(argv)

        with patch.object(trusted.shutil, "which", return_value="/usr/sbin/ufw"), \
                patch.object(trusted, "run", side_effect=fake_run):
            result = trusted.ufw_rules(["203.0.113.10", "198.51.100.0/24"])
        self.assertEqual(result["state"], "verified")
        self.assertEqual(result["count"], 2)
        self.assertNotIn("192.0.2.9", [row["source"] for row in rows])
        self.assertIn(["ufw", "--force", "delete", "1"], calls)
        self.assertIn(["ufw", "allow", "from", "203.0.113.10", "comment", "nitro-trusted"], calls)

    def test_iptables_chain_places_accept_before_input_deny(self):
        applied = {}

        def fake_run(argv, **kwargs):
            binary = argv[0]
            if binary.endswith("-restore"):
                applied[binary] = kwargs.get("input", "")
                return subprocess.CompletedProcess(argv, 0, "", "")
            if binary in ("iptables", "ip6tables"):
                if "-S" in argv and "INPUT" in argv:
                    chain = "NITRO_TRUST4" if binary == "iptables" else "NITRO_TRUST6"
                    first = (f"-A INPUT -m comment --comment nitro-trusted -j {chain}\n"
                             if applied.get(binary + "-restore") else "")
                    return subprocess.CompletedProcess(argv, 0, first, "")
                if "-C" in argv:
                    return subprocess.CompletedProcess(argv, 0, "", "")
            raise AssertionError(argv)

        with patch.object(trusted.shutil, "which", side_effect=lambda name: "/bin/" + name), \
                patch.object(trusted, "run", side_effect=fake_run):
            result = trusted.firewall_rules(["198.51.100.0/24", "203.0.113.10"])
        self.assertEqual(result["4"]["state"], "verified")
        self.assertEqual(result["6"]["state"], "verified")
        script = applied["iptables-restore"]
        self.assertIn("-A NITRO_TRUST4 -s 198.51.100.0/24", script)
        self.assertIn("-A NITRO_TRUST4 -s 203.0.113.10", script)
        self.assertIn("-I INPUT 1 -m comment --comment nitro-trusted -j NITRO_TRUST4", script)
        self.assertIn("-j ACCEPT", script)
        self.assertNotIn("DROP", script)

    def test_firewalld_adds_and_removes_priority_accept_rules(self):
        state_path = Path(self.tmp.name) / "state.json"
        added = set()

        def fake_run(argv, **kwargs):
            if "--get-zones" in argv:
                return subprocess.CompletedProcess(argv, 0, "public\n", "")
            for prefix, operation in (("--query-rich-rule=", "query"),
                                      ("--add-rich-rule=", "add"),
                                      ("--remove-rich-rule=", "remove")):
                if any(item.startswith(prefix) for item in argv):
                    rule = next(item for item in argv if item.startswith(prefix)).split("=", 1)[1]
                    key = ("--permanent" in argv, rule)
                    if operation == "query":
                        return subprocess.CompletedProcess(argv, 0 if key in added else 1, "", "")
                    if operation == "add":
                        added.add(key)
                    else:
                        added.discard(key)
                    return subprocess.CompletedProcess(argv, 0, "", "")
            raise AssertionError(argv)

        with patch.object(trusted.shutil, "which", return_value="/bin/firewall-cmd"), \
                patch.object(trusted, "active", return_value=True), \
                patch.object(trusted, "STATE", state_path), \
                patch.object(trusted, "run", side_effect=fake_run):
            result = trusted.firewalld_rules(["198.51.100.0/24"], [])
            self.assertEqual(result["state"], "verified")
            self.assertEqual(len(added), 2)
            rule = ('rule family="ipv4" priority="-32768" '
                    'source address="198.51.100.0/24" accept')
            self.assertIn((True, rule), added)
            self.assertIn((False, rule), added)
            removed = trusted.firewalld_rules([], ["198.51.100.0/24"])
        self.assertEqual(removed["state"], "verified")
        self.assertEqual(added, set())

    def test_release_owned_removes_only_allowlisted_nitro_bans(self):
        self.db.add_ban("203.0.113.5", "manual", "manual", 60, applied=True)
        self.db.add_ban("198.51.100.9", "manual", "manual", 60, applied=True)
        jails._ensure_tables(self.db)
        self.db.db.execute(
            "INSERT INTO jail_bans(ip,jail,created,expires,times_banned,applied) "
            "VALUES(?,?,?,?,1,1)", ("203.0.113.6", "nitro-ssh", 1.0, 9999999999.0))
        self.db.commit()
        calls = []

        def fake_unblock(store, ip, actor="system"):
            calls.append((ip, actor))
            store.remove_ban(ip)
            return {"ok": True, "removed": True}

        with patch.object(firewall, "unblock", side_effect=fake_unblock), \
                patch.object(trusted, "_native_bans", return_value=set()):
            result = trusted.release_owned(self.db, ["203.0.113.0/24"], "admin")
        self.assertEqual(result["removed"], ["203.0.113.5", "203.0.113.6"])
        self.assertEqual(result["errors"], [])
        self.assertEqual(calls, [("203.0.113.5", "admin"), ("203.0.113.6", "admin")])
        self.assertFalse(self.db.active_ban("203.0.113.5"))
        self.assertTrue(self.db.active_ban("198.51.100.9"))
        row = self.db.db.execute("SELECT applied FROM jail_bans WHERE ip=?",
                                 ("203.0.113.6",)).fetchone()
        self.assertEqual(row["applied"], 0)

    def test_release_owned_reports_removal_errors(self):
        self.db.add_ban("203.0.113.5", "manual", "manual", 60, applied=True)
        with patch.object(firewall, "unblock",
                          return_value={"ok": False, "error": "kernel denied"}), \
                patch.object(trusted, "_native_bans", return_value=set()):
            result = trusted.release_owned(self.db, ["203.0.113.5"], "admin")
        self.assertEqual(result["removed"], [])
        self.assertIn("kernel denied", result["errors"][0])
        self.assertTrue(self.db.active_ban("203.0.113.5"))

    def test_allowlist_api_requires_admin_for_changes_but_read_is_available(self):
        class Handler:
            admin_required = False

            def require(self, admin=False):
                self.admin_required = admin
                return None if admin else {"username": "viewer", "admin": False}

        handler = Handler()
        server.api_allowlist_save(handler)
        self.assertTrue(handler.admin_required)

        handler = Handler()
        handler.store = self.db
        handler.send_json = lambda data, code=200: setattr(handler, "result", (data, code))
        server.api_allowlist(handler)
        self.assertEqual(handler.result[1], 200)
        self.assertFalse(handler.result[0]["can_edit"])
        self.assertIn("layers", handler.result[0])
        self.assertEqual(set(handler.result[0]["layers"]), set(trusted.LAYERS))


if __name__ == "__main__":
    unittest.main()

import copy
import shutil
import tempfile
import unittest
from pathlib import Path

from nitro import demo, nginx, report
from nitro.config import DEFAULTS
from nitro.engine import analyze, behavioral, correlate, match_rules
from nitro.models import LogEntry
from nitro.parsers import parse_dir, parse_line, parse_lines
from nitro.responder import build_plan
from nitro.rules import API_RULE_MAP, API_TOP10


def cfg():
    return copy.deepcopy(DEFAULTS)


class ParserTests(unittest.TestCase):
    def test_combined_log(self):
        line = ('198.51.100.23 - - [11/Dec/2026:10:01:10 +0000] '
                '"GET /?id=1 HTTP/1.1" 500 512 "-" "sqlmap/1.8"')
        entry = parse_line(line)
        self.assertIsNotNone(entry)
        self.assertEqual(entry.ip, "198.51.100.23")
        self.assertEqual(entry.method, "GET")
        self.assertEqual(entry.status, 500)

    def test_ssh_line(self):
        line = "Dec 11 10:01:10 web01 sshd[3001]: Failed password for root from 198.51.100.23 port 4401 ssh2"
        entry = parse_line(line)
        self.assertEqual(entry.source, "auth")
        self.assertEqual(entry.ip, "198.51.100.23")
        self.assertEqual(entry.user, "root")

    def test_mariadb_line(self):
        line = "2026-12-11 10:02:11 42 [Warning] Access denied for user 'root'@'192.0.2.77' (using password: YES)"
        entry = parse_line(line)
        self.assertEqual(entry.source, "mariadb")
        self.assertEqual(entry.ip, "192.0.2.77")


class RuleTests(unittest.TestCase):
    def test_sqli(self):
        line = ('198.51.100.23 - - [11/Dec/2026:10:01:10 +0000] '
                '"GET /?id=1%20UNION%20SELECT%20password%20FROM%20users HTTP/1.1" '
                '500 512 "-" "sqlmap/1.8"')
        ids = {d.rule_id for d in match_rules([parse_line(line)])}
        self.assertIn("WEB-SQLI-001", ids)
        self.assertIn("WEB-SCANNER-001", ids)

    def test_xss_and_traversal(self):
        xss = parse_line('1.2.3.4 - - [11/Dec/2026:10:00:00 +0000] '
                         '"GET /s?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1" 200 10 "-" "curl"')
        trav = parse_line('1.2.3.5 - - [11/Dec/2026:10:00:00 +0000] '
                          '"GET /../../etc/passwd HTTP/1.1" 400 10 "-" "curl"')
        self.assertIn("WEB-XSS-001", {d.rule_id for d in match_rules([xss])})
        self.assertIn("WEB-TRAVERSAL-001", {d.rule_id for d in match_rules([trav])})

    def test_jwt_none(self):
        line = ('1.2.3.6 - - [11/Dec/2026:10:00:00 +0000] '
                '"GET /me?t=eyJhbGciOiJub25lIn0.abc.def HTTP/1.1" 200 10 "-" "curl"')
        self.assertIn("API-JWT-NONE-001", {d.rule_id for d in match_rules([parse_line(line)])})

    def test_nosqli(self):
        line = ('1.2.3.7 - - [11/Dec/2026:10:00:00 +0000] '
                '"GET /api/login?user[$ne]=admin HTTP/1.1" 200 10 "-" "curl"')
        self.assertIn("WEB-NOSQLI-001", {d.rule_id for d in match_rules([parse_line(line)])})

    def test_honeypot(self):
        line = ('1.2.3.8 - - [11/Dec/2026:10:00:00 +0000] '
                '"GET /admin-trap HTTP/1.1" 200 10 "-" "curl"')
        self.assertIn("WEB-HONEYPOT-001", {d.rule_id for d in match_rules([parse_line(line)])})


class BehaviourTests(unittest.TestCase):
    def test_ssh_bruteforce(self):
        lines = [f"Dec 11 10:0{i}:10 h sshd[1]: Failed password for root from 198.51.100.23 port 4{i} ssh2"
                 for i in range(1, 7)]
        detections = behavioral(parse_lines(lines), cfg())
        ids = {d.rule_id for d in detections}
        self.assertIn("AUTH-SSH-BRUTE-001", ids)

    def test_bola_probe(self):
        lines = [f'192.0.2.77 - - [11/Dec/2026:10:{i:02d}:00 +0000] "GET /api/users/{i} HTTP/1.1" 401 10 "-" "curl"'
                 for i in range(1, 13)]
        ids = {d.rule_id for d in behavioral(parse_lines(lines), cfg())}
        self.assertIn("API-BOLA-PROBE-001", ids)

    def test_incident_score_and_ban(self):
        line = ('198.51.100.23 - - [11/Dec/2026:10:01:10 +0000] '
                '"GET /?id=1%20UNION%20SELECT%20password%20FROM%20users HTTP/1.1" '
                '500 512 "-" "sqlmap/1.8"')
        detections = match_rules([parse_line(line)])
        incidents = correlate(detections, cfg())
        self.assertEqual(len(incidents), 1)
        self.assertGreaterEqual(incidents[0].score, 55)
        plan = build_plan(incidents, cfg())
        self.assertTrue(any("198.51.100.23" in cmd for cmd in plan["iptables"]))
        self.assertTrue(any("iptables-rollback" not in f for f in plan["iptables"]))

    def test_low_score_is_not_banned(self):
        line = ('203.0.113.10 - - [11/Dec/2026:10:00:00 +0000] '
                '"GET /index.html HTTP/1.1" 200 100 "-" "Mozilla/5.0"')
        detections = match_rules([parse_line(line)])
        plan = build_plan(correlate(detections, cfg()), cfg())
        self.assertEqual(plan["iptables"], [])


def _web_line(path: str, method: str = "GET", status: int = 200,
              ip: str = "1.2.3.9") -> str:
    return (f'{ip} - - [11/Dec/2026:10:00:00 +0000] "{method} {path} HTTP/1.1" '
            f'{status} 10 "-" "curl"')


def _rule_ids(line: str) -> set:
    return {d.rule_id for d in match_rules([parse_line(line)])}


class ApiTop10Tests(unittest.TestCase):
    def test_catalog_has_all_ten_items(self):
        self.assertEqual(len(API_TOP10), 10)
        self.assertEqual({item[0].split(":")[0] for item in API_TOP10},
                         {f"API{i}" for i in range(1, 11)})

    def test_every_item_has_a_rule_or_behaviour_check(self):
        for item, title, _why in API_TOP10:
            self.assertTrue(API_RULE_MAP.get(f"{item} {title}"), msg=item)

    def test_property_write_in_json_body(self):
        entry = LogEntry(ts="", source="web", message='{"is_admin": true}',
                         raw="", ip="1.2.3.9", method="POST", path="/api/v2/users/7")
        self.assertIn("API-PROP-JSON-001", {d.rule_id for d in match_rules([entry])})

    def test_function_level_probe(self):
        ids = _rule_ids(_web_line("/api/v2/admin/users", status=403))
        self.assertIn("API-FUNC-PROBE-001", ids)

    def test_resource_amplification(self):
        ids = _rule_ids(_web_line("/api/v2/products?limit=50000&page=12000"))
        self.assertIn("API-RESOURCE-001", ids)

    def test_debug_and_dangerous_method(self):
        self.assertIn("API-DEBUG-001", _rule_ids(_web_line("/api/v2/debug?debug=1")))
        self.assertIn("API-METHOD-001", _rule_ids(
            _web_line("/api/v2/orders/1", method="TRACE", status=405)))

    def test_deprecated_version(self):
        ids = _rule_ids(_web_line("/api/beta/login", method="POST"))
        self.assertIn("API-VERSION-001", ids)

    def test_current_version_is_not_flagged(self):
        for path in ("/api/v1/users", "/api/v1/orders/12", "/api/v2/products"):
            self.assertNotIn("API-VERSION-001", _rule_ids(_web_line(path)))

    def test_third_party_url(self):
        ids = _rule_ids(_web_line(
            "/api/v2/orders/1?callback_url=http://collect.attacker.example/hook"))
        self.assertIn("API-THIRDPARTY-001", ids)

    def test_sequential_object_ids(self):
        lines = [_web_line(f"/api/v2/orders/{i}", ip="198.51.100.90") for i in range(101, 109)]
        ids = {d.rule_id for d in behavioral(parse_lines(lines), cfg())}
        self.assertIn("API-BOLA-ENUM-001", ids)

    def test_business_flow_abuse(self):
        lines = [_web_line("/api/v2/checkout", method="POST", status=201,
                           ip="198.51.100.91") for _ in range(18)]
        ids = {d.rule_id for d in behavioral(parse_lines(lines), cfg())}
        self.assertIn("API-FLOW-ABUSE-001", ids)


class NginxAuditTests(unittest.TestCase):
    FIXTURES = Path(__file__).parent / "fixtures" / "nginx"

    def _audit(self, name: str):
        return nginx.audit(self.FIXTURES / name, self.FIXTURES / "nginx.conf")

    @staticmethod
    def _status(result, check_id: str) -> str:
        for check in result["checks"]:
            if check.check_id == check_id:
                return check.status
        raise AssertionError(f"{check_id} missing")

    def test_hardened_site_passes_core_checks(self):
        result = self._audit("site.conf")
        for check_id in ("NGX-CATCHALL", "NGX-HOSTCHECK", "NGX-TOKENS", "NGX-TLS",
                         "NGX-HSTS", "NGX-METHODS", "NGX-HIDDEN", "NGX-SENSITIVE",
                         "NGX-APP-DIRS", "NGX-BUILD-FILES", "NGX-UPLOAD", "NGX-RATELIMIT"):
            self.assertEqual(self._status(result, check_id), "pass", msg=check_id)

    def test_waf_bypass_and_header_reset_are_flagged(self):
        result = self._audit("site.conf")
        self.assertEqual(self._status(result, "NGX-WAF-BYPASS"), "fail")
        self.assertEqual(self._status(result, "NGX-HEADER-RESET"), "warn")

    def test_weak_tls_and_listing_are_flagged(self):
        result = self._audit("weak.conf")
        self.assertEqual(self._status(result, "NGX-TLS"), "fail")
        self.assertEqual(self._status(result, "NGX-CIPHERS"), "fail")
        self.assertEqual(self._status(result, "NGX-AUTOINDEX"), "fail")
        self.assertEqual(self._status(result, "NGX-HSTS"), "fail")
        self.assertEqual(self._status(result, "NGX-CATCHALL"), "fail")

    def test_snippet_holds_only_missing_directives(self):
        snippet = str(self._audit("weak.conf")["snippet"])
        self.assertIn("Strict-Transport-Security", snippet)
        self.assertIn("ssl_protocols TLSv1.2 TLSv1.3;", snippet)
        self.assertNotIn("default_server", snippet)

    def test_empty_path_is_a_skip_not_a_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = nginx.audit(Path(tmp))
        self.assertEqual(self._status(result, "NGX-FILES"), "skip")

    def test_apply_needs_confirmation(self):
        with self.assertRaises(PermissionError):
            nginx.apply_snippet([], confirmed=False)

    def test_problem_points_to_file_and_server_block(self):
        result = self._audit("weak.conf")
        checks = {c.check_id: c for c in result["checks"]}
        hsts = checks["NGX-HSTS"]
        self.assertEqual(hsts.status, "fail")
        self.assertIn("weak.conf", hsts.source)
        self.assertIn("old.example.test", hsts.source)
        self.assertEqual(checks["NGX-HSTS"].source, checks["NGX-TLS"].source)
        self.assertIn("weak.conf", checks["NGX-CIPHERS"].source)
        self.assertIn("old.example.test", checks["NGX-CIPHERS"].source)
        self.assertEqual(checks["NGX-MODSECURITY"].status, "fail")
        self.assertIn("nginx.conf", checks["NGX-MODSECURITY"].source)

    def test_missing_modsecurity_is_flagged(self):
        self.assertEqual(self._status(self._audit("weak.conf"), "NGX-MODSECURITY"), "fail")
        self.assertEqual(self._status(self._audit("site.conf"), "NGX-MODSECURITY"), "pass")

    def test_apply_does_not_repeat_present_headers(self):
        with tempfile.TemporaryDirectory() as tmp:
            site = Path(tmp) / "site.conf"
            shutil.copy2(self.FIXTURES / "site.conf", site)
            result = nginx.audit(site, self.FIXTURES / "nginx.conf")
            include = Path(tmp) / "snippets" / "nitro-security.conf"
            messages = nginx.apply_snippet(
                [str(site)], include_path=str(include), confirmed=True,
                run_test=False, checks=result["checks"],
                http_conf=str(self.FIXTURES / "nginx.conf"))
            text = include.read_text(encoding="utf-8")
            self.assertNotIn("Strict-Transport-Security", text)
            self.assertNotIn("X-Frame-Options", text)
            self.assertNotIn("Content-Security-Policy", text)
            self.assertIn("ssl_ciphers", text)
            self.assertIn(f"include {include};", site.read_text(encoding="utf-8"))
            self.assertTrue(any("patched" in m for m in messages))

    def test_modsec_includes_content_is_native(self):
        content = nginx.MODSEC_INCLUDES_CONTENT
        self.assertIn("include modsecurity.conf", content)
        self.assertIn("Include /etc/modsecurity/crs/crs-setup.conf", content)
        self.assertIn("Include /usr/share/modsecurity-crs/rules/*.conf", content)
        active = [ln for ln in content.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
        joined = "\n".join(active)
        self.assertNotIn("IncludeOptional", joined)
        self.assertNotIn("owasp-crs.load", joined)

    def test_modsec_includes_single_source(self):
        # One file only: deploy/modsecurity/modsecurity_includes.conf.
        # nginx.py reads it, and the shell installer copies it verbatim.
        root = Path(__file__).parent.parent
        source = root / "deploy" / "modsecurity" / "modsecurity_includes.conf"
        self.assertTrue(source.is_file(), "single-source includes file missing")
        self.assertEqual(source.read_text(encoding="utf-8"),
                         nginx.modsec_includes_content())
        script = (root / "deploy" / "install-ubuntu.sh").read_text(encoding="utf-8")
        self.assertIn("deploy/modsecurity/modsecurity_includes.conf", script)
        self.assertIn('install -m 644 "$MODSEC_SOURCE" "$MODSEC_INCLUDES"', script)
        # The active lines must not be duplicated inside the shell script.
        self.assertNotIn("Include /usr/share/modsecurity-crs/rules/*.conf\nEOF", script)
        # The web installer must not carry its own copy of the text.
        web_install = (root / "nitro" / "webui" / "install.py").read_text(encoding="utf-8")
        self.assertNotIn("Include /usr/share/modsecurity-crs/rules/*.conf", web_install)

    def test_dvwa_rules_go_with_the_includes(self):
        root = Path(__file__).parent.parent
        includes = (root / "deploy" / "modsecurity" / "modsecurity_includes.conf").read_text(
            encoding="utf-8")
        self.assertIn("Include /etc/modsecurity/dvwa-rules.conf", includes)
        self.assertEqual(
            nginx.dvwa_rules_content(),
            (root / "deploy" / "modsecurity" / "dvwa-rules.conf").read_text(encoding="utf-8"))
        self.assertIn("Include /etc/modsecurity/dvwa-rules.conf", nginx.MODSEC_INCLUDES_CONTENT)
        script = (root / "deploy" / "install-ubuntu.sh").read_text(encoding="utf-8")
        self.assertIn("deploy/modsecurity/dvwa-rules.conf", script)
        self.assertIn('install -m 644 "$MODSEC_DVWA_SOURCE" "$MODSEC_DVWA"', script)
        # The shell installer copies the rules before it writes the includes.
        self.assertLess(script.index('install -m 644 "$MODSEC_DVWA_SOURCE"'),
                        script.index('install -m 644 "$MODSEC_SOURCE"'))
        web_install = (root / "nitro" / "webui" / "install.py").read_text(encoding="utf-8")
        self.assertIn("dvwa-rules.conf", web_install)

    def test_ensure_dvwa_rules_writes_and_keeps_existing(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "dvwa-rules.conf"
            first = nginx.ensure_dvwa_rules(target)
            self.assertTrue(first["ok"])
            self.assertTrue(first["changed"])
            self.assertEqual(target.read_text(encoding="utf-8"), nginx.dvwa_rules_content())
            again = nginx.ensure_dvwa_rules(target)
            self.assertFalse(again["changed"])
            target.write_text("custom\n", encoding="utf-8")
            kept = nginx.ensure_dvwa_rules(target)
            self.assertFalse(kept["changed"])
            self.assertEqual(target.read_text(encoding="utf-8"), "custom\n")
            forced = nginx.ensure_dvwa_rules(target, force=True)
            self.assertTrue(forced["changed"])
            self.assertTrue((Path(tmp) / "dvwa-rules.conf.nitro.bak").is_file())

    def test_includes_write_the_dvwa_rules_too(self):
        with tempfile.TemporaryDirectory() as tmp:
            includes = Path(tmp) / "modsecurity_includes.conf"
            dvwa = Path(tmp) / "dvwa-rules.conf"
            result = nginx.ensure_modsec_includes(includes, dvwa_path=dvwa)
            self.assertTrue(result["ok"])
            self.assertTrue(dvwa.is_file())
            self.assertEqual(dvwa.read_text(encoding="utf-8"), nginx.dvwa_rules_content())
            self.assertEqual(includes.read_text(encoding="utf-8"),
                             nginx.modsec_includes_content())

    def test_ensure_modsec_includes_writes_and_keeps_existing(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "modsecurity_includes.conf"
            first = nginx.ensure_modsec_includes(target)
            self.assertTrue(first["ok"])
            self.assertTrue(first["changed"])
            self.assertEqual(target.read_text(encoding="utf-8"),
                             nginx.MODSEC_INCLUDES_CONTENT)
            again = nginx.ensure_modsec_includes(target)
            self.assertFalse(again["changed"])
            target.write_text("custom\n", encoding="utf-8")
            kept = nginx.ensure_modsec_includes(target)
            self.assertFalse(kept["changed"])
            self.assertEqual(target.read_text(encoding="utf-8"), "custom\n")
            forced = nginx.ensure_modsec_includes(target, force=True)
            self.assertTrue(forced["changed"])
            self.assertTrue((Path(tmp) / "modsecurity_includes.conf.nitro.bak").is_file())

    def test_set_modsecurity_on_off_and_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            site = Path(tmp) / "one.conf"
            site.write_text("server {\n listen 80;\n server_name t.test;\n}\n",
                            encoding="utf-8")
            on = nginx.set_modsecurity(site, 0, True, run_test=False, reload_nginx=False)
            self.assertTrue(on["changed"])
            self.assertEqual(on["block"]["modsecurity"], "on")
            self.assertTrue(on["block"]["has_rules_file"])
            self.assertIn("modsecurity on;", site.read_text(encoding="utf-8"))
            self.assertEqual(site.read_text(encoding="utf-8").count("modsecurity on;"), 1)
            again = nginx.set_modsecurity(site, 0, True, run_test=False, reload_nginx=False)
            self.assertFalse(again["changed"])
            off = nginx.set_modsecurity(site, 0, False, run_test=False, reload_nginx=False)
            self.assertEqual(off["block"]["modsecurity"], "off")
            self.assertNotIn("modsecurity_rules_file", site.read_text(encoding="utf-8"))
            self.assertEqual(site.read_text(encoding="utf-8").count("Nitro ModSecurity"), 1)
            with self.assertRaises(IndexError):
                nginx.set_modsecurity(site, 9, True, run_test=False, reload_nginx=False)

    def test_server_blocks_have_per_file_index(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "a.conf").write_text(
                "server {\n listen 80;\n server_name a.test;\n}\n", encoding="utf-8")
            (Path(tmp) / "b.conf").write_text(
                "server {\n listen 81;\n server_name b.test;\n modsecurity on;\n}\n",
                encoding="utf-8")
            result = nginx.audit(Path(tmp), Path("/nonexistent/nginx.conf"))
            blocks = nginx.audit_payload(result)["server_blocks"]
            self.assertEqual([(b["index"], b["file_index"], b["modsecurity"]) for b in blocks],
                             [(0, 0, "unset"), (1, 0, "on")])

    def test_apply_adds_missing_headers(self):
        with tempfile.TemporaryDirectory() as tmp:
            site = Path(tmp) / "weak.conf"
            shutil.copy2(self.FIXTURES / "weak.conf", site)
            result = nginx.audit(site, self.FIXTURES / "nginx.conf")
            include = Path(tmp) / "snippets" / "nitro-security.conf"
            nginx.apply_snippet([str(site)], include_path=str(include), confirmed=True,
                                run_test=False, checks=result["checks"],
                                http_conf=str(self.FIXTURES / "nginx.conf"))
            text = include.read_text(encoding="utf-8")
            self.assertIn("Strict-Transport-Security", text)
            self.assertIn("ssl_protocols TLSv1.2 TLSv1.3;", text)
            self.assertNotIn("modsecurity", text.lower())


class Fail2BanTests(unittest.TestCase):
    ROOT = Path(__file__).parent.parent
    FILTER = ROOT / "deploy" / "fail2ban" / "filter.d" / "nitro-brute.conf"
    WEB_FILTER = ROOT / "deploy" / "fail2ban" / "filter.d" / "nitro-web.conf"
    JAIL = ROOT / "deploy" / "fail2ban" / "jail.d" / "nitro-brute.local"

    def _regex(self) -> str:
        for line in self.FILTER.read_text(encoding="utf-8").splitlines():
            if line.startswith("failregex"):
                return line.split("=", 1)[1].strip().replace(
                    "<HOST>", r"(?P<host>\d{1,3}(?:\.\d{1,3}){3})")
        raise AssertionError("failregex missing from " + str(self.FILTER))

    def test_filter_matches_login_posts(self):
        pattern = self._regex()
        for path in ("/vulnerabilities/brute/", "/login.php",
                     "/api/v1/login?user=a", "/vulnerabilities/login/"):
            self.assertRegex(_web_line(path, method="POST"), pattern, msg=path)

    def test_filter_ignores_reads_and_other_posts(self):
        pattern = self._regex()
        self.assertNotRegex(_web_line("/vulnerabilities/brute/", method="GET"), pattern)
        self.assertNotRegex(_web_line("/products", method="POST"), pattern)
        self.assertNotRegex(_web_line("/vulnerabilities/sqli/", method="POST"), pattern)

    def test_web_filter_matches_honeypot_path(self):
        line = ('1.2.3.4 - - [12/Dec/2026:10:00:00 +0000] '
                '"GET /admin-trap HTTP/1.1" 200 10 "-" "curl/8.0"')
        import re
        text = self.WEB_FILTER.read_text(encoding="utf-8")
        # rebuild the filter regex lines the same way fail2ban reads them
        patterns = []
        for ln in text.splitlines():
            if ln.startswith("failregex"):
                patterns.append(ln.split("=", 1)[1].strip())
            elif ln.strip().startswith("^<HOST>"):
                patterns.append(ln.strip())
        joined = "|".join("(?:" + p.replace("<HOST>", r"\d+\.\d+\.\d+\.\d+") + ")" for p in patterns)
        self.assertRegex(line, joined)

    def test_web_filter_datepattern_reads_the_nginx_date(self):
        text = self.WEB_FILTER.read_text(encoding="utf-8")
        line = next(ln for ln in text.splitlines() if ln.startswith("datepattern"))
        self.assertIn("%%d/%%b/%%Y:%%H:%%M:%%S", line)
        self.assertNotIn("%%ExY", line)

    def test_datepattern_reads_the_nginx_date(self):
        text = self.FILTER.read_text(encoding="utf-8")
        line = next(ln for ln in text.splitlines() if ln.startswith("datepattern"))
        # nginx logs 12/Dec/2026:10:00:00 +0000, not an ISO date.
        self.assertIn("%%d/%%b/%%Y:%%H:%%M:%%S", line)
        self.assertNotIn("%%ExY", line)

    def test_jail_settings(self):
        text = self.JAIL.read_text(encoding="utf-8")
        self.assertTrue(text.startswith("[nitro-brute]"))
        values = {}
        for line in text.splitlines():
            if "=" in line and not line.lstrip().startswith(("[", "#")):
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip()
        self.assertEqual(values["filter"], "nitro-brute")
        self.assertEqual(values["logpath"], "/var/log/nginx/*access.log")
        self.assertEqual(values["maxretry"], "8")
        self.assertEqual(values["findtime"], "600")
        self.assertGreater(int(values["bantime"]), 0)

    def test_generated_plan_filter_covers_brute(self):
        plan = build_plan([], cfg())
        self.assertIn("brute|login", plan["fail2ban_filter"])


class EndToEndTests(unittest.TestCase):
    def test_demo_pipeline(self):
        with tempfile.TemporaryDirectory() as tmp:
            logs = Path(tmp) / "logs"
            demo.write_demo_logs(str(logs))
            entries = parse_dir(logs)
            self.assertGreater(len(entries), 60)
            result = analyze(entries, cfg())
            ips = {i.ip for i in result["incidents"]}
            self.assertIn("198.51.100.23", ips)
            self.assertIn("192.0.2.77", ips)
            plan = build_plan(result["incidents"], cfg())
            self.assertTrue(plan["targets"])
            meta = {"logs_dir": str(logs), "log_files": 4, "alert_score": 20,
                    "ban_score": 55, "ai_source": "offline"}
            text = report.render(result, plan, [], "offline summary", meta)
            self.assertIn("Nitro security report", text)
            self.assertIn("Cyber kill chain coverage", text)
            self.assertIn("OWASP API Top 10 (2023) coverage", text)
            self.assertIn("Nginx configuration", text)
            for item, _title, _why in API_TOP10:
                self.assertIn(item, text)


if __name__ == "__main__":
    unittest.main()

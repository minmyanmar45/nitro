"""bWAPP coverage: every category has a detection, a WAF rule or a fix."""
import re
import unittest
from pathlib import Path

from nitro.bwapp import BWAPP_MODULES, WAF_FILE
from nitro.engine import match_rules
from nitro.parsers import parse_line
from nitro.rules import BY_ID

ROOT = Path(__file__).parent.parent
BEHAVIOUR_RULES = {"WEB-BRUTE-001"}


def web_line(path: str, method: str = "GET", status: int = 200,
             ip: str = "10.0.0.9", ua: str = "curl") -> str:
    return (f'{ip} - - [12/Dec/2026:10:00:00 +0000] "{method} {path} HTTP/1.1" '
            f'{status} 10 "-" "{ua}"')


def rule_ids(line: str) -> set:
    return {d.rule_id for d in match_rules([parse_line(line)])}


class BwappCoverageTests(unittest.TestCase):
    def test_all_categories_are_listed(self):
        keys = {m.key for m in BWAPP_MODULES}
        self.assertEqual(keys, {
            "a1_injection", "a2_broken_auth", "a3_xss", "a4_idor",
            "a5_misconfig", "a6_sensitive_data", "a7_missing_access_control",
            "a8_csrf", "a9_vulnerable_components", "a10_redirects",
            "other_bugs", "extras",
        })
        for module in BWAPP_MODULES:
            self.assertTrue(module.control, msg=module.key)

    def test_named_rules_exist(self):
        for module in BWAPP_MODULES:
            for rule_id in module.detection:
                self.assertTrue(rule_id in BY_ID or rule_id in BEHAVIOUR_RULES,
                                msg=f"{module.key}: {rule_id}")

    def test_waf_ids_exist_once(self):
        text = (ROOT / WAF_FILE).read_text(encoding="utf-8")
        ids = re.findall(r"id:(\d+)", text)
        self.assertEqual(len(ids), len(set(ids)))
        for module in BWAPP_MODULES:
            for waf_id in module.waf:
                self.assertIn(str(waf_id), ids, msg=module.key)


class BwappPayloadTests(unittest.TestCase):
    def _ids(self, path, method="GET", ua="curl"):
        return rule_ids(web_line(path, method=method, ua=ua))

    def test_sqli(self):
        self.assertIn("WEB-SQLI-001", self._ids("/sqli_1.php?id=1'+OR+'1'='1"))

    def test_xss(self):
        self.assertIn("WEB-XSS-001", self._ids("/xss_get.php?name=%3Cscript%3Ealert(1)%3C/script%3E"))

    def test_command_injection(self):
        self.assertIn("WEB-CMDI-001", self._ids("/commandi.php?ip=127.0.0.1;cat+/etc/passwd"))

    def test_traversal(self):
        self.assertIn("WEB-TRAVERSAL-001", self._ids("/directory_traversal_1.php?page=../../etc/passwd"))

    def test_ssrf(self):
        self.assertIn("WEB-SSRF-001", self._ids("/ssrf.php?url=http://169.254.169.254/"))

    def test_redirect(self):
        self.assertIn("WEB-REDIRECT-001", self._ids("/unvalidated_redir_fwd_1.php?goto=http://evil.example/"))

    def test_scanner(self):
        self.assertIn("WEB-SCANNER-001", self._ids("/aim.php", ua="sqlmap/1.7"))

    def test_csrf(self):
        self.assertIn("WEB-CSRF-001", self._ids("/csrf_1.php?password_new=x&password_conf=x", method="POST"))


if __name__ == "__main__":
    unittest.main()

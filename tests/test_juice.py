"""OWASP Juice Shop coverage: every category has a detection, a WAF rule or a fix."""
import copy
import re
import unittest
from pathlib import Path

from nitro.config import DEFAULTS
from nitro.juice import JUICE_MODULES, WAF_FILE
from nitro.engine import behavioral, match_rules
from nitro.parsers import parse_line
from nitro.rules import BY_ID

ROOT = Path(__file__).parent.parent
BEHAVIOUR_RULES = {"WEB-BRUTE-001"}


def web_line(path: str, method: str = "GET", status: int = 200,
             ip: str = "10.0.0.9") -> str:
    return (f'{ip} - - [12/Dec/2026:10:00:00 +0000] "{method} {path} HTTP/1.1" '
            f'{status} 10 "-" "Mozilla/5.0"')


def rule_ids(line: str) -> set:
    return {d.rule_id for d in match_rules([parse_line(line)])}


class JuiceCoverageTests(unittest.TestCase):
    def test_all_categories_are_listed(self):
        keys = {m.key for m in JUICE_MODULES}
        self.assertEqual(keys, {
            "broken_access_control", "broken_anti_automation",
            "broken_authentication", "cryptographic_issues",
            "improper_input_validation", "injection",
            "insecure_deserialization", "miscellaneous",
            "observability_failures", "security_misconfiguration",
            "security_through_obscurity", "sensitive_data_exposure",
            "unvalidated_redirects", "vulnerable_components", "xss", "xxe",
        })
        for module in JUICE_MODULES:
            self.assertTrue(module.control, msg=module.key)

    def test_named_rules_exist(self):
        for module in JUICE_MODULES:
            for rule_id in module.detection:
                self.assertTrue(rule_id in BY_ID or rule_id in BEHAVIOUR_RULES,
                                msg=f"{module.key}: {rule_id}")

    def test_waf_ids_exist_once(self):
        text = (ROOT / WAF_FILE).read_text(encoding="utf-8")
        ids = re.findall(r"id:(\d+)", text)
        self.assertEqual(len(ids), len(set(ids)))
        for module in JUICE_MODULES:
            for waf_id in module.waf:
                self.assertIn(str(waf_id), ids, msg=module.key)


if __name__ == "__main__":
    unittest.main()


class JuicePayloadTests(unittest.TestCase):
    """Common Juice Shop attack payloads that Nitro must detect."""

    def _ids(self, path, method="GET", ua="curl"):
        line = (f'10.0.0.9 - - [12/Dec/2026:10:00:00 +0000] "{method} {path} HTTP/1.1" '
                f'200 10 "-" "{ua}"')
        return {d.rule_id for d in match_rules([parse_line(line)])}

    def test_sqli_login(self):
        self.assertIn("WEB-SQLI-001", self._ids(
            "/rest/user/login?email=admin'%20OR%20'1'='1&password=x", method="POST"))

    def test_nosqli_operator(self):
        self.assertIn("WEB-NOSQLI-001", self._ids("/api/Users?user[$ne]=admin"))

    def test_xss_search(self):
        self.assertIn("WEB-XSS-001", self._ids(
            "/rest/products/search?q=%3Cscript%3Ealert(1)%3C/script%3E"))

    def test_path_traversal_ftp(self):
        self.assertIn("WEB-TRAVERSAL-001", self._ids("/ftp/..%2F..%2Fetc%2Fpasswd"))

    def test_ssrf_metadata(self):
        self.assertIn("WEB-SSRF-001", self._ids(
            "/profile/image/url?url=http://169.254.169.254/latest/meta-data"))

    def test_open_redirect(self):
        self.assertIn("WEB-REDIRECT-001", self._ids("/redirect?to=http://evil.example/"))

    def test_jwt_none(self):
        ids = self._ids("/rest/user/whoami?t=eyJhbGciOiJub25lIn0.abc.def")
        self.assertIn("API-JWT-NONE-001", ids)

    def test_scanner_user_agent(self):
        ids = self._ids("/rest/products/search?q=test", ua="sqlmap/1.7")
        self.assertIn("WEB-SCANNER-001", ids)

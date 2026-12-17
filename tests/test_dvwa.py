"""DVWA lab coverage: every module has a detection, a WAF rule or a fix."""
import copy
import re
import unittest
from pathlib import Path

from nitro.config import DEFAULTS
from nitro.dvwa import DVWA_MODULES, WAF_FILE
from nitro.engine import behavioral, match_rules
from nitro.parsers import parse_line, parse_lines
from nitro.rules import BY_ID

ROOT = Path(__file__).parent.parent
BEHAVIOUR_RULES = {"WEB-BRUTE-001"}


def web_line(path: str, method: str = "GET", status: int = 200,
             ip: str = "10.0.0.9") -> str:
    return (f'{ip} - - [12/Dec/2026:10:00:00 +0000] "{method} {path} HTTP/1.1" '
            f'{status} 10 "-" "Mozilla/5.0"')


def rule_ids(line: str) -> set:
    return {d.rule_id for d in match_rules([parse_line(line)])}


class DvwaPayloadTests(unittest.TestCase):
    """Real low-security DVWA payloads, one per observable module."""

    PAYLOADS = [
        ("command injection",
         "/vulnerabilities/exec/?ip=127.0.0.1%3Bcat+%2Fetc%2Fpasswd&Submit=Submit",
         "WEB-CMDI-001"),
        ("csrf",
         "/vulnerabilities/csrf/?password_new=password&password_conf=password&Change=Change",
         "WEB-CSRF-001"),
        ("file inclusion",
         "/vulnerabilities/fi/?page=..%2F..%2F..%2F..%2Fetc%2Fpasswd",
         "WEB-TRAVERSAL-001"),
        ("webshell access", "/hackable/uploads/shell.php?cmd=id", "WEB-WEBSHELL-001"),
        ("captcha step 2",
         "/vulnerabilities/captcha/?step=2&password_new=x&password_conf=x",
         "WEB-CAPTCHA-001"),
        ("sql injection",
         "/vulnerabilities/sqli/?id=1%27+OR+%271%27%3D%271&Submit=Submit",
         "WEB-SQLI-001"),
        ("blind sql injection",
         "/vulnerabilities/sqli_blind/?id=1%27+AND+SLEEP%285%29%23&Submit=Submit",
         "WEB-SQLI-001"),
        ("reflected xss",
         "/vulnerabilities/xss_r/?name=%3Cscript%3Ealert%281%29%3C%2Fscript%3E",
         "WEB-XSS-001"),
        ("dom xss",
         "/vulnerabilities/xss_d/?default=%3Cimg+src%3Dx+onerror%3Dalert%281%29%3E",
         "WEB-XSS-001"),
        ("authorisation bypass",
         "/vulnerabilities/authbypass/change_user_details.php", "WEB-AUTHZ-001"),
        ("open redirect",
         "/vulnerabilities/open_redirect/source/low.php?redirect=//evil.example/",
         "WEB-REDIRECT-001"),
    ]

    def test_dvwa_payloads(self):
        for name, path, rule_id in self.PAYLOADS:
            with self.subTest(name):
                method = "POST" if "captcha" in path or "authbypass" in path else "GET"
                self.assertIn(rule_id, rule_ids(web_line(path, method)))

    def test_weak_session_id(self):
        line = (web_line("/vulnerabilities/weak_id/")
                + ' "Cookie: dvwaSession=3; security=low"')
        self.assertIn("WEB-WEAK-SESSION-001", rule_ids(line))

    def test_brute_force(self):
        lines = [web_line("/vulnerabilities/brute/?username=admin&password=pass",
                          method="POST", ip="10.0.0.50") for _ in range(8)]
        ids = {d.rule_id for d in behavioral(parse_lines(lines), cfg())}
        self.assertIn("WEB-BRUTE-001", ids)

    def test_a_few_login_posts_are_not_brute_force(self):
        lines = [web_line("/vulnerabilities/brute/?username=admin&password=pass",
                          method="POST", ip="10.0.0.51") for _ in range(3)]
        ids = {d.rule_id for d in behavioral(parse_lines(lines), cfg())}
        self.assertNotIn("WEB-BRUTE-001", ids)

    def test_clean_requests_stay_clean(self):
        for path in ("/", "/login.php", "/vulnerabilities/sqli/?id=1&Submit=Submit",
                     "/instructions.php"):
            self.assertEqual(rule_ids(web_line(path)), set(), msg=path)


def cfg() -> dict:
    return copy.deepcopy(DEFAULTS)


class DvwaCoverageTests(unittest.TestCase):
    def test_all_lab_modules_are_listed(self):
        keys = {m.key for m in DVWA_MODULES}
        self.assertEqual(keys, {
            "brute_force", "command_injection", "csrf", "file_inclusion",
            "file_upload", "insecure_captcha", "sql_injection",
            "sql_injection_blind", "weak_session_ids", "xss_dom",
            "xss_reflected", "xss_stored", "csp_bypass", "javascript_attacks",
            "authorisation_bypass", "open_http_redirect", "cryptography", "api",
        })
        for module in DVWA_MODULES:
            self.assertTrue(module.control, msg=module.key)

    def test_named_rules_exist(self):
        for module in DVWA_MODULES:
            for rule_id in module.detection:
                self.assertTrue(rule_id in BY_ID or rule_id in BEHAVIOUR_RULES,
                                msg=f"{module.key}: {rule_id}")

    def test_waf_ids_exist_once(self):
        text = (ROOT / WAF_FILE).read_text(encoding="utf-8")
        ids = re.findall(r"id:(\d+)", text)
        self.assertEqual(len(ids), len(set(ids)))
        for module in DVWA_MODULES:
            for waf_id in module.waf:
                self.assertIn(str(waf_id), ids, msg=module.key)


if __name__ == "__main__":
    unittest.main()

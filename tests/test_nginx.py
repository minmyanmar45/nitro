"""Focused tests for nginx SSL validation and certbot fallback paths."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from nitro import nginx


class NginxSslTests(unittest.TestCase):
    def test_domain_validation_accepts_common_forms(self) -> None:
        self.assertTrue(nginx._valid_domain("example.com"))
        self.assertTrue(nginx._valid_domain("*.example.com"))
        self.assertTrue(nginx._valid_domain("a-b.example.co.uk"))

    def test_domain_validation_rejects_bad_forms(self) -> None:
        for bad in ("bad domain", "example", "-example.com", "example-.com",
                    "example..com", "*.bad domain", "example .com"):
            self.assertFalse(nginx._valid_domain(bad), bad)

    def test_email_validation(self) -> None:
        self.assertTrue(nginx._valid_email(None))
        self.assertTrue(nginx._valid_email(""))
        self.assertTrue(nginx._valid_email("admin@example.com"))
        self.assertFalse(nginx._valid_email("not-an-email"))
        self.assertFalse(nginx._valid_email("a@b"))

    def test_issue_certificate_rejects_invalid_domain(self) -> None:
        result = nginx.issue_certificate(["bad domain"], email="a@b.com")
        self.assertFalse(result["ok"])
        self.assertIn("Invalid domain", " ".join(result["messages"]))

    def test_issue_certificate_rejects_invalid_email(self) -> None:
        result = nginx.issue_certificate(["example.com"], email="not-an-email")
        self.assertFalse(result["ok"])
        self.assertIn("Invalid email", " ".join(result["messages"]))

    def test_issue_certificate_requires_domain(self) -> None:
        result = nginx.issue_certificate([])
        self.assertFalse(result["ok"])
        self.assertIn("No domain", " ".join(result["messages"]))

    def test_issue_certificate_rejects_relative_webroot(self) -> None:
        with mock.patch.object(nginx, "certbot_installed", return_value=True), \
             mock.patch.object(nginx, "certbot_nginx_plugin_available", return_value=True), \
             mock.patch.object(nginx.shutil, "which", return_value="/bin/certbot"):
            result = nginx.issue_certificate(["example.com"], webroot="relative/path")
        self.assertFalse(result["ok"])
        self.assertIn("absolute path", " ".join(result["messages"]))

    def test_issue_certificate_reports_webroot_mkdir_failure(self) -> None:
        fake_path = mock.MagicMock()
        fake_path.is_absolute.return_value = True
        fake_path.mkdir.side_effect = OSError("permission denied")
        with mock.patch.object(nginx, "certbot_installed", return_value=True), \
             mock.patch.object(nginx, "certbot_nginx_plugin_available", return_value=True), \
             mock.patch.object(nginx.shutil, "which", return_value="/bin/certbot"), \
             mock.patch.object(nginx, "Path", return_value=fake_path):
            result = nginx.issue_certificate(["example.com"], webroot="/no/such/root")
        self.assertFalse(result["ok"])
        self.assertIn("Cannot create webroot", " ".join(result["messages"]))

    def test_issue_certificate_reports_non_directory_webroot(self) -> None:
        fake_path = mock.MagicMock()
        fake_path.is_absolute.return_value = True
        fake_path.is_dir.return_value = False
        with mock.patch.object(nginx, "certbot_installed", return_value=True), \
             mock.patch.object(nginx, "certbot_nginx_plugin_available", return_value=True), \
             mock.patch.object(nginx.shutil, "which", return_value="/bin/certbot"), \
             mock.patch.object(nginx, "Path", return_value=fake_path):
            result = nginx.issue_certificate(["example.com"], webroot="/not/a/dir")
        self.assertFalse(result["ok"])
        self.assertIn("not a directory", " ".join(result["messages"]))

    def test_issue_certificate_falls_back_to_install_when_certbot_missing(self) -> None:
        with mock.patch.object(nginx, "certbot_installed", return_value=False), \
             mock.patch.object(nginx, "install_certbot",
                               return_value={"ok": False, "changed": False,
                                             "messages": ["install failed"]}) as install:
            result = nginx.issue_certificate(["example.com"])
        self.assertFalse(result["ok"])
        self.assertIn("install failed", " ".join(result["messages"]))
        install.assert_called_once()

    def test_issue_certificate_falls_back_to_install_when_plugin_missing(self) -> None:
        with mock.patch.object(nginx, "certbot_installed", return_value=True), \
             mock.patch.object(nginx, "certbot_nginx_plugin_available", return_value=False), \
             mock.patch.object(nginx.shutil, "which", return_value="/usr/sbin/nginx"), \
             mock.patch.object(nginx, "install_certbot",
                               return_value={"ok": False, "changed": False,
                                             "messages": ["plugin missing"]}) as install:
            result = nginx.issue_certificate(["example.com"])
        self.assertFalse(result["ok"])
        self.assertIn("plugin missing", " ".join(result["messages"]))
        install.assert_called_once()

    def test_issue_certificate_reports_missing_certbot_executable(self) -> None:
        with mock.patch.object(nginx, "certbot_installed", return_value=True), \
             mock.patch.object(nginx, "certbot_nginx_plugin_available", return_value=True), \
             mock.patch.object(nginx.shutil, "which", return_value=None):
            result = nginx.issue_certificate(["example.com"])
        self.assertFalse(result["ok"])
        self.assertIn("certbot executable", " ".join(result["messages"]))

    def test_issue_certificate_uses_nginx_plugin_when_available(self) -> None:
        completed = subprocess.CompletedProcess(args=[], returncode=0,
                                               stdout="issued", stderr="")
        with mock.patch.object(nginx, "certbot_installed", return_value=True), \
             mock.patch.object(nginx, "certbot_nginx_plugin_available", return_value=True), \
             mock.patch.object(nginx.shutil, "which",
                               side_effect=lambda name: "/bin/" + name
                               if name in ("nginx", "certbot") else None), \
             mock.patch.object(nginx.subprocess, "run", return_value=completed) as run:
            result = nginx.issue_certificate(["example.com"], email="a@b.com")
        self.assertTrue(result["ok"])
        command = run.call_args.args[0]
        self.assertIn("--nginx", command)
        self.assertIn("-m", command)
        self.assertIn("a@b.com", command)

    def test_issue_certificate_uses_webroot_without_nginx(self) -> None:
        completed = subprocess.CompletedProcess(args=[], returncode=0,
                                               stdout="issued", stderr="")
        fake_path = mock.MagicMock()
        fake_path.is_absolute.return_value = True
        fake_path.is_dir.return_value = True
        with mock.patch.object(nginx, "certbot_installed", return_value=True), \
             mock.patch.object(nginx, "certbot_nginx_plugin_available", return_value=True), \
             mock.patch.object(nginx.shutil, "which", return_value="/bin/certbot"), \
             mock.patch.object(nginx, "Path", return_value=fake_path), \
             mock.patch.object(nginx.subprocess, "run", return_value=completed) as run:
            result = nginx.issue_certificate(["example.com"], webroot="/var/www/html",
                                            staging=True)
        self.assertTrue(result["ok"])
        command = run.call_args.args[0]
        self.assertIn("certonly", command)
        self.assertIn("--webroot", command)
        self.assertIn("--staging", command)
        self.assertIn("--register-unsafely-without-email", command)

    def test_issue_certificate_reports_subprocess_timeout(self) -> None:
        with mock.patch.object(nginx, "certbot_installed", return_value=True), \
             mock.patch.object(nginx, "certbot_nginx_plugin_available", return_value=True), \
             mock.patch.object(nginx.shutil, "which", return_value="/bin/certbot"), \
             mock.patch.object(nginx.subprocess, "run",
                               side_effect=subprocess.TimeoutExpired(cmd="certbot", timeout=1)):
            result = nginx.issue_certificate(["example.com"])
        self.assertFalse(result["ok"])
        self.assertIn("certbot failed", " ".join(result["messages"]))

    def test_renew_certificates_dry_run_flag(self) -> None:
        completed = subprocess.CompletedProcess(args=[], returncode=0,
                                               stdout="renewed", stderr="")
        with mock.patch.object(nginx, "certbot_installed", return_value=True), \
             mock.patch.object(nginx.subprocess, "run", return_value=completed) as run:
            result = nginx.renew_certificates(dry_run=True)
        self.assertTrue(result["ok"])
        self.assertIn("--dry-run", run.call_args.args[0])

    def test_renew_certificates_reports_failure(self) -> None:
        completed = subprocess.CompletedProcess(args=[], returncode=1,
                                               stdout="", stderr="boom")
        with mock.patch.object(nginx, "certbot_installed", return_value=True), \
             mock.patch.object(nginx.subprocess, "run", return_value=completed):
            result = nginx.renew_certificates(dry_run=False)
        self.assertFalse(result["ok"])

    def test_install_certbot_requires_apt_get(self) -> None:
        with mock.patch.object(nginx, "certbot_installed", return_value=False), \
             mock.patch.object(nginx, "certbot_nginx_plugin_available", return_value=False), \
             mock.patch.object(nginx.shutil, "which", return_value=None):
            result = nginx.install_certbot()
        self.assertFalse(result["ok"])
        self.assertIn("apt-get", " ".join(result["messages"]))

    def test_install_certbot_reports_apt_update_failure(self) -> None:
        failed = subprocess.CompletedProcess(args=[], returncode=1,
                                            stdout="", stderr="update failed")
        with mock.patch.object(nginx, "certbot_installed", return_value=False), \
             mock.patch.object(nginx, "certbot_nginx_plugin_available", return_value=False), \
             mock.patch.object(nginx.shutil, "which", return_value="/usr/bin/apt-get"), \
             mock.patch.object(nginx.subprocess, "run", return_value=failed):
            result = nginx.install_certbot()
        self.assertFalse(result["ok"])
        self.assertIn("apt-get update failed", " ".join(result["messages"]))

    def test_install_certbot_success(self) -> None:
        update = subprocess.CompletedProcess(args=[], returncode=0, stdout="updated", stderr="")
        install = subprocess.CompletedProcess(args=[], returncode=0, stdout="installed", stderr="")
        with mock.patch.object(nginx, "certbot_installed", return_value=False), \
             mock.patch.object(nginx, "certbot_nginx_plugin_available", return_value=False), \
             mock.patch.object(nginx.shutil, "which", return_value="/usr/bin/apt-get"), \
             mock.patch.object(nginx.subprocess, "run", side_effect=[update, install]):
            result = nginx.install_certbot()
        self.assertTrue(result["ok"])
        self.assertTrue(result["changed"])

    def test_enable_auto_renew_uses_systemd_when_available(self) -> None:
        completed = subprocess.CompletedProcess(args=[], returncode=0,
                                               stdout="enabled", stderr="")
        with mock.patch.object(nginx.shutil, "which", return_value="/bin/systemctl"), \
             mock.patch.object(nginx.subprocess, "run", return_value=completed):
            result = nginx.enable_auto_renew()
        self.assertTrue(result["ok"])

    def test_enable_auto_renew_falls_back_to_cron(self) -> None:
        failed = subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="no timer")
        cron_dir = Path(tempfile.mkdtemp())
        cron_file = cron_dir / "nitro-certbot"
        fake_path = mock.MagicMock()
        fake_path.write_text = lambda text, encoding="utf-8": cron_file.write_text(text, encoding=encoding)
        with mock.patch.object(nginx.shutil, "which", return_value="/bin/systemctl"), \
             mock.patch.object(nginx.subprocess, "run", return_value=failed), \
             mock.patch.object(nginx, "Path", return_value=fake_path):
            result = nginx.enable_auto_renew()
        self.assertTrue(result["ok"])
        self.assertIn("certbot renew", cron_file.read_text())

    def test_enable_auto_renew_reports_cron_failure(self) -> None:
        failed = subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="no timer")
        fake_path = mock.MagicMock()
        fake_path.write_text.side_effect = OSError("read only")
        with mock.patch.object(nginx.shutil, "which", return_value=None), \
             mock.patch.object(nginx, "Path", return_value=fake_path):
            result = nginx.enable_auto_renew()
        self.assertFalse(result["ok"])
        self.assertIn("Cannot enable auto-renew", " ".join(result["messages"]))

    def test_list_certificates_parses_certbot_output(self) -> None:
        output = (
            "Certificate Name: example.com\n"
            "    Domains: example.com www.example.com\n"
            "    Expiry Date: 2027-01-01 00:00:00+00:00 (VALID: 90 days)\n"
            "    Certificate Path: /etc/letsencrypt/live/example.com/fullchain.pem\n"
            "    Private Key Path: /etc/letsencrypt/live/example.com/privkey.pem\n"
        )
        completed = subprocess.CompletedProcess(args=[], returncode=0,
                                               stdout=output, stderr="")
        with mock.patch.object(nginx, "certbot_installed", return_value=True), \
             mock.patch.object(nginx.subprocess, "run", return_value=completed):
            certs = nginx.list_certificates()
        self.assertEqual(len(certs), 1)
        self.assertEqual(certs[0]["name"], "example.com")
        self.assertIn("example.com", certs[0]["domains"])


class NitroEngineToggleTests(unittest.TestCase):
    def test_set_nitroengine_on_off_and_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            site = Path(tmp) / "one.conf"
            site.write_text("server {\n listen 80;\n server_name t.test;\n}\n",
                            encoding="utf-8")
            on = nginx.set_nitroengine(site, 0, True, run_test=False, reload_nginx=False, rules_path=str(Path(tmp)/"nitro-rules.conf"))
            self.assertTrue(on["changed"])
            self.assertTrue(on["block"]["nitroengine_on"])
            self.assertIn(nginx.NITROENGINE_MARKER, site.read_text(encoding="utf-8"))
            self.assertIn("modsecurity_rules_file " + str(Path(tmp)/"nitro-rules.conf") + ";",
                          site.read_text(encoding="utf-8"))
            again = nginx.set_nitroengine(site, 0, True, run_test=False, reload_nginx=False, rules_path=str(Path(tmp)/"nitro-rules.conf"))
            self.assertFalse(again["changed"])
            off = nginx.set_nitroengine(site, 0, False, run_test=False, reload_nginx=False)
            self.assertFalse(off["block"]["nitroengine_on"])
            self.assertNotIn(nginx.NITROENGINE_MARKER, site.read_text(encoding="utf-8"))
            with self.assertRaises(IndexError):
                nginx.set_nitroengine(site, 9, True, run_test=False, reload_nginx=False)

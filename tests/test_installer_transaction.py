"""Exercise the real installer file operations in a disposable, non-root tree.

Only the test copy's absolute system paths/root check are redirected. Systemd
and SELinux commands are simulated; HTTP readiness uses a real local server.
This does not substitute for a booted distribution installation test.
"""
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from nitro.webui.store import Store
from nitro.webui import auth

ROOT=Path(__file__).resolve().parents[1]


class InstallTransactionTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.base=Path(self.tmp.name);self.source=self.base/'source';self.system=self.base/'system';self.source.mkdir()
        for name in ['nitro','deploy','config','docs']:
            shutil.copytree(ROOT/name,self.source/name,ignore=shutil.ignore_patterns('__pycache__','*.pyc'))
        for name in ['README.md','pyproject.toml','nitro-install.sh','nitro-agent-install.sh','LICENSE']:shutil.copy2(ROOT/name,self.source/name)
        script=(self.source/'deploy/install-console.sh').read_text()
        for path in ['/opt/nitro','/var/lib/nitro','/etc/systemd/system','/usr/local/bin','/run/systemd/system']:
            script=script.replace(path,str(self.system)+path)
        script=script.replace('[[ $EUID -eq 0 ]]','true').replace('--timeout 45','--timeout .5')
        (self.source/'deploy/install-console.sh').write_text(script)
        self.app=self.system/'opt/nitro';self.unit=self.system/'etc/systemd/system/nitro.service';self.data=self.system/'var/lib/nitro';self.data.mkdir(parents=True)
        (self.system/'run/systemd/system').mkdir(parents=True)
        self.bin=self.base/'bin';self.bin.mkdir()
        (self.bin/'systemctl').write_text('#!/bin/bash\ncase "$1" in\nshow) echo "${FAKE_PID:-0}";;\nis-active) exit 0;;\nstop) [[ "${FAIL_STOP:-0}" == 0 ]];;\n*) exit 0;;\nesac\n')
        (self.bin/'restorecon').write_text('#!/bin/sh\nexit 0\n')
        for p in self.bin.iterdir():p.chmod(0o755)
        self.env={**os.environ,'PATH':str(self.bin)+':'+os.environ['PATH']}
        with Store(self.data/'nitro.db') as store:
            auth.seed_admin(store,password='TransactionTest!12345');store.set_setting('dry_run','1');store.set_setting('keep-me','preserved')
        self.process=None

    def tearDown(self):
        if self.process:self.process.terminate();self.process.wait(timeout=5)
        self.tmp.cleanup()

    def prior_install(self):
        self.app.mkdir(parents=True);(self.app/'obsolete.txt').write_text('prior exact tree')
        self.unit.parent.mkdir(parents=True,exist_ok=True);self.unit.write_text('[Service]\n# Existing TLS and binding must survive\nExecStart=/custom/python -m nitro web --port 9443\n')
        return self.unit.read_bytes()

    def serve(self):
        helper=self.base/'serve.py';helper.write_text('import sys\nsys.path.insert(0,'+repr(str(ROOT))+')\nfrom nitro.webui.server import make_server\nfrom pathlib import Path\nmake_server("127.0.0.1",int(sys.argv[-1]),Path('+repr(str(self.base/'http.db'))+')).serve_forever()\n')
        with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
        self.process=subprocess.Popen([sys.executable,str(helper),'web','--host','127.0.0.1','--port',str(port)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        self.env['FAKE_PID']=str(self.process.pid)

    def run_install(self):
        return subprocess.run(['bash',str(self.source/'nitro-install.sh'),'--yes','--no-packages','--no-firewall'],env=self.env,capture_output=True,text=True,timeout=30)

    def assert_database_preserved(self):
        with Store(self.data/'nitro.db') as store:
            self.assertEqual(store.setting('keep-me'),'preserved');self.assertEqual(store.db.execute('SELECT COUNT(*) FROM users').fetchone()[0],1)

    def test_upgrade_replaces_exact_tree_and_preserves_service_and_accounts(self):
        unit=self.prior_install();self.serve();result=self.run_install()
        self.assertEqual(result.returncode,0,result.stderr+result.stdout)
        self.assertFalse((self.app/'obsolete.txt').exists());self.assertTrue((self.app/'nitro/__init__.py').exists());self.assertEqual(self.unit.read_bytes(),unit)
        self.assertEqual(len(list(self.data.glob('install-backup.*/app/obsolete.txt'))),1);self.assert_database_preserved()

    def test_fresh_install_generates_private_one_time_credentials(self):
        self.serve()
        with Store(self.data/'nitro.db') as store:store.db.execute('DELETE FROM users');store.db.commit()
        result=self.run_install();self.assertEqual(result.returncode,0,result.stderr+result.stdout)
        self.assertTrue(self.unit.exists());credentials=self.data/'bootstrap-credentials.txt'
        self.assertEqual(credentials.stat().st_mode&0o777,0o600)
        self.assertNotIn(credentials.read_text().split('Temporary password: ')[1].splitlines()[0],result.stdout)

    def test_readiness_failure_restores_exact_previous_app(self):
        unit=self.prior_install();result=self.run_install()
        self.assertNotEqual(result.returncode,0);self.assertIn('readiness check failed',result.stderr)
        self.assertEqual((self.app/'obsolete.txt').read_text(),'prior exact tree');self.assertFalse((self.app/'nitro').exists());self.assertEqual(self.unit.read_bytes(),unit);self.assert_database_preserved()

    def test_failed_stop_does_not_move_or_delete_previous_app(self):
        unit=self.prior_install();self.env['FAIL_STOP']='1';result=self.run_install()
        self.assertNotEqual(result.returncode,0);self.assertEqual((self.app/'obsolete.txt').read_text(),'prior exact tree');self.assertEqual(self.unit.read_bytes(),unit);self.assert_database_preserved()

"""Native jail safety, real backend delegation and persistent HTTP framing."""
import http.client
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock
from subprocess import CompletedProcess
from nitro.webui import jails,firewall,server,events
from nitro.webui.store import Store
from nitro import nginx

class JailTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.s=Store(Path(self.tmp.name)/'qa.db')
        self.s.set_setting('dry_run','0');self.s.set_setting('agent_mode','auto')
        self.rules=set();self.hook=False;self.calls=[]
        self.patches=[mock.patch('nitro.webui.backends.selected',return_value='iptables'),
            mock.patch('nitro.webui.cloudflare.is_proxy_ip',return_value=False),
            mock.patch('nitro.webui.firewall.os.geteuid',return_value=0),
            mock.patch('nitro.webui.firewall.shutil.which',return_value='/mock/iptables'),
            mock.patch('nitro.webui.firewall._run',side_effect=self.run_command)]
        for p in self.patches:p.start()
    def tearDown(self):
        for p in reversed(self.patches):p.stop()
        self.s.close();self.tmp.cleanup()
    def run_command(self,args):
        self.calls.append(args);rc=0
        if '-C' in args:
            rc=0 if (self.hook if 'INPUT' in args else args[args.index('-s')+1] in self.rules) else 1
        elif '-I' in args:self.hook=True
        elif '-A' in args:self.rules.add(args[args.index('-s')+1])
        elif '-D' in args:self.rules.discard(args[args.index('-s')+1])
        return CompletedProcess(args,rc,'','')
    def test_block_verifies_kernel_rule_and_hook(self):
        r=jails.jail_action(self.s,'banip','nitro-ssh','8.8.4.4')
        self.assertTrue(r['applied']);self.assertTrue(r['verified']);self.assertIn('8.8.4.4',self.rules)
        self.assertTrue(self.hook);self.assertEqual(len(jails.jail_blocked(self.s)),1)
    def test_failed_firewall_never_claims_verified(self):
        with mock.patch('nitro.webui.firewall._run',return_value=CompletedProcess([],1,'','denied')):
            r=jails.jail_action(self.s,'banip','nitro-ssh','8.8.4.4')
        self.assertFalse(r['applied']);self.assertFalse(r['verified']);self.assertEqual(jails.jail_blocked(self.s),[])
    def test_default_90_days_and_admin_override(self):
        jails.jail_action(self.s,'banip','nitro-ssh','8.8.4.4')
        self.assertAlmostEqual(self.s.db.execute('SELECT expires-created FROM jail_bans').fetchone()[0],90*86400)
        self.s.set_setting('ban_minutes','30');jails.sync_jail_policy(self.s)
        jails.jail_action(self.s,'banip','nitro-ssh','9.9.9.9')
        self.assertAlmostEqual(self.s.db.execute('SELECT expires-created FROM jail_bans WHERE ip=?',('9.9.9.9',)).fetchone()[0],1800)
    def test_dry_unban_preserves_db_and_kernel(self):
        jails.jail_action(self.s,'banip','nitro-ssh','8.8.4.4');before=self.s.db.execute('SELECT * FROM jail_bans').fetchall()
        self.s.set_setting('dry_run','1');self.calls=[]
        jails.jail_action(self.s,'unbanip','nitro-ssh','8.8.4.4')
        self.assertEqual(before,self.s.db.execute('SELECT * FROM jail_bans').fetchall());self.assertTrue(self.s.applied_ban('8.8.4.4'));self.assertEqual(self.calls,[])
    def test_unban_removes_owned_rule(self):
        jails.jail_action(self.s,'banip','nitro-ssh','8.8.4.4');r=jails.jail_action(self.s,'unbanip','nitro-ssh','8.8.4.4')
        self.assertTrue(r['ok']);self.assertNotIn('8.8.4.4',self.rules);self.assertFalse(self.s.applied_ban('8.8.4.4'))
    def test_external_policy_not_claimed_or_removed(self):
        self.s.add_ban('8.8.4.4','manual','manual',60,True)
        r=jails.jail_action(self.s,'banip','nitro-ssh','8.8.4.4');self.assertTrue(r['unchanged'])
        self.assertFalse(jails.jail_action(self.s,'unbanip','nitro-ssh','8.8.4.4')['ok']);self.assertEqual(self.calls,[])
    def test_ingested_ssh_failures_trigger_once_and_cursor_survives_restart(self):
        jails.initialize(self.s);path=Path(self.tmp.name)/'auth.log'
        path.write_text(''.join(f'{time.strftime("%b %d %H:%M:%S")} host sshd[{i}]: Failed password for bad from 8.8.4.4 port {200+i} ssh2\n' for i in range(5)))
        events.ingest(self.s,[str(path)]);jails.cycle(self.s)
        self.assertTrue(self.s.applied_ban('8.8.4.4'));self.calls=[];jails.cycle(self.s);self.assertEqual(self.calls,[])
    def test_web_threshold_and_detect_mode_never_block(self):
        self.s.set_setting('agent_mode','detect')
        for _ in range(3):jails.record_failure(self.s,'nitro-web','8.8.4.4')
        self.assertEqual(self.calls,[]);self.assertFalse(self.s.applied_ban('8.8.4.4'))
    def test_allowlist_private_old_event_and_pause_guard(self):
        self.s.set_setting('agent_allowlist','8.8.4.4')
        self.assertFalse(jails.jail_action(self.s,'banip','nitro-ssh','8.8.4.4')['ok'])
        self.assertFalse(jails.jail_action(self.s,'banip','nitro-ssh','127.0.0.1')['ok'])
        self.s.set_setting('agent_allowlist','');self.assertIsNone(jails.record_failure(self.s,'nitro-ssh','8.8.4.4',time.time()-700))
        self.s.set_setting('agent_pause_until',str(time.time()+300))
        for _ in range(5):jails.record_failure(self.s,'nitro-ssh','8.8.4.4')
        self.assertEqual(self.calls,[])
    def test_legacy_rows_are_not_presented_as_verified(self):
        jails._ensure_tables(self.s);self.s.db.execute('INSERT INTO jail_bans VALUES(?,?,?,?,?,?)',('8.8.4.4','nitro-ssh',time.time(),time.time()+100,1,0));self.s.commit()
        self.assertEqual(jails.jail_blocked(self.s),[])

class HTTPFramingTests(unittest.TestCase):
    def test_logout_then_get_and_unauthorized_post_keepalive(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/'qa.db'
            with Store(db):pass
            srv=server.make_server('127.0.0.1',0,db);thread=threading.Thread(target=srv.serve_forever,daemon=True);thread.start()
            try:
                c=http.client.HTTPConnection('127.0.0.1',srv.server_port,timeout=5)
                for route in ['/api/logout','/api/settings','/api/missing']:
                    c.request('POST',route,body='{}',headers={'Content-Type':'application/json'})
                    response=c.getresponse();response.read();self.assertIn(response.status,[200,401,404])
                    c.request('GET','/');r=c.getresponse();self.assertEqual(r.status,200);self.assertIn(b'<!doctype',r.read().lower())
                c.close()
            finally:srv.shutdown();srv.server_close();thread.join()

class EngineRollbackTests(unittest.TestCase):
    def test_failed_validation_restores_immediate_config_not_old_backup(self):
        with tempfile.TemporaryDirectory() as d:
            site=Path(d)/'site.conf';old='server {\n listen 80;\n server_name fresh.test;\n}\n';site.write_text(old)
            site.with_name('site.conf.nitro.bak').write_text('ancient configuration')
            with mock.patch('nitro.nginx.shutil.which',return_value='/mock/nginx'),mock.patch('nitro.nginx.subprocess.run',return_value=CompletedProcess([],1,'','bad config')):
                with self.assertRaises(RuntimeError):nginx.set_nitroengine(site,0,True,rules_path=str(Path(d)/'nitro-rules.conf'))
            self.assertEqual(site.read_text(),old)

"""Regressions for current enforcement, custom sensors and cached host checks."""
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from nitro.webui import statuscache, store, firewall, webservers, events, control


class SnapshotTests(unittest.TestCase):
    def test_requests_never_wait_and_invalidated_worker_cannot_publish(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'db';entered=threading.Event();release=threading.Event()
            def collect(_):entered.set();release.wait(2);return {'value':'old'}
            start=time.monotonic()
            self.assertTrue(statuscache.read(path,collect)['pending'])
            self.assertLess(time.monotonic()-start,.2)
            self.assertTrue(entered.wait(1))
            for _ in range(10):self.assertTrue(statuscache.read(path,collect)['pending'])
            statuscache.invalidate(path);release.set()
            key=str(path.resolve())
            deadline=time.monotonic()+2
            while key in statuscache._RUNNING and time.monotonic()<deadline:time.sleep(.01)
            self.assertNotIn('data',statuscache._CACHE.get(key,{}))
            statuscache.read(path,lambda _: {'value':'new'})
            deadline=time.monotonic()+2
            while key in statuscache._RUNNING and time.monotonic()<deadline:time.sleep(.01)
            data=statuscache.read(path,lambda _:self.fail('cache miss'))
            self.assertEqual(data['value'],'new')
            data['value']='mutated'
            self.assertEqual(statuscache.read(path,lambda _:None)['value'],'new')


class EnforcementTests(unittest.TestCase):
    def test_dry_run_failed_and_expired_bans_are_not_applied_state(self):
        with tempfile.TemporaryDirectory() as folder,store.Store(Path(folder)/'db') as db:
            db.set_setting('dry_run','1')
            with patch('nitro.webui.backends.selected',return_value='iptables'),patch('nitro.webui.cloudflare.is_proxy_ip',return_value=False):
                result=firewall.block(db,'8.8.4.4','test')
            self.assertTrue(result['dry_run']);self.assertFalse(db.applied_ban('8.8.4.4'))
            db.add_ban('8.8.4.4','test','manual',90,applied=True)
            self.assertTrue(db.applied_ban('8.8.4.4'))
            db.db.execute('UPDATE bans SET expires=?',(time.time()-1,));db.db.commit()
            self.assertFalse(db.applied_ban('8.8.4.4'))

    def test_all_active_firewalld_zones_are_inspected(self):
        def run(args,**_):
            output={'--state':'running','--get-active-zones':'public\n  interfaces: eth0\ninternal\n  interfaces: eth1',
                    '--list-ports':'443/tcp','--list-rich-rules':'rule source address="8.8.4.4" log prefix="NITRO_DROP" drop'}
            return {'returncode':0,'output':output.get(args[-1],'')}
        with patch.object(control.shutil,'which',return_value='/bin/firewall-cmd'),patch.object(control,'_run',side_effect=run):
            state=control.firewalld_status();rows=control.firewalld_blocked(state)
        self.assertEqual({r['zone'] for r in rows},{'public','internal'})

    def test_ssh_controls_select_installed_unit(self):
        with patch.object(control,'_unit_exists',side_effect=lambda name:name=='sshd'):
            self.assertEqual(control.ssh_service(),'sshd')


class SensorTests(unittest.TestCase):
    def test_discovered_custom_vhost_log_is_ingested(self):
        with tempfile.TemporaryDirectory() as folder,store.Store(Path(folder)/'db') as db:
            path=Path(folder)/'site-access.log'
            path.write_text('8.8.4.4 - - [14/Dec/2026:10:00:00 +0000] "GET /?x=../../etc/passwd HTTP/1.1" 403 10 "-" "curl/8.0"\n')
            inventory={'sections':[{'server':'nginx','access':[{'path':str(path)}],'error':[]}]}
            with patch.object(webservers,'detect',return_value=inventory),patch.object(webservers,'LOG_ROOTS',(folder,)),patch.object(events,'DEFAULT_SOURCES',[]):
                self.assertIn(str(path),events.source_paths(db))
                self.assertEqual(events.ingest(db)['added'],1)
            row=db.db.execute('SELECT attack_code FROM events').fetchone()
            self.assertNotEqual(row['attack_code'],'WEB-OTHER')

    def test_cached_web_tail_respects_each_requested_limit(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'access.log'
            line='8.8.4.4 - - [14/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 10 "-" "curl/8.0"\n'
            path.write_text(line*40)
            section={'server':'nginx','label':'nginx','access':[{'path':str(path),'readable':True}],'error':[]}
            webservers.clear_cache()
            with patch.object(webservers,'detect',return_value={'sections':[section],'servers':[]}):
                small=webservers.live(limit=10);large=webservers.live(limit=200)
            self.assertEqual(len(small['sections'][0]['access']),10)
            self.assertEqual(len(large['sections'][0]['access']),40)

class ApiResultTests(unittest.TestCase):
    def test_unban_failure_is_http_error_and_requires_admin(self):
        from nitro.webui import server
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'db'
            class Handler:
                admin_required=False
                def require(self,admin=False):self.admin_required=admin;return {'username':'review'}
                def check_csrf(self,_):return True
                def body_json(self):return {'ip':'8.8.4.4'}
                @property
                def store(self):return store.Store(path)
                def send_json(self,data,code=200):self.result=(data,code)
            handler=Handler()
            with patch.object(server.firewall,'unblock',return_value={'ok':False,'error':'Kernel removal failed'}):
                server.api_unban(handler)
            self.assertTrue(handler.admin_required)
            self.assertEqual(handler.result[1],400)

class InstallerPlanTests(unittest.TestCase):
    def test_distribution_plans_and_legacy_rejection_without_mutations(self):
        import subprocess
        root=Path(__file__).resolve().parents[1]
        import os
        fixtures=[('ubuntu','22.04','Ubuntu',0),('ubuntu','24.04','Ubuntu',0),('debian','12','Debian',0),
                  ('debian','13','Debian',0),('rocky','8.10','Rocky Linux',0),('rocky','9.6','Rocky Linux',0),
                  ('rhel','9.6','Red Hat Enterprise Linux',0),('almalinux','10','AlmaLinux',0),
                  ('fedora','43','Fedora',0),('amzn','2023','Amazon Linux',0),('amzn','2','Amazon Linux',1),
                  ('centos','9','CentOS Stream',0),('centos','10','CentOS Stream',0),
                  ('centos','7','CentOS Linux',1),('centos','8','CentOS Linux',1),('debian','10','Debian',1)]
        with tempfile.TemporaryDirectory() as folder:
            fixture=Path(folder)/'os-release'
            for distro,version,name,code in fixtures:
                fixture.write_text(f'ID={distro}\nVERSION_ID="{version}"\nNAME="{name}"\nPRETTY_NAME="{name}"\n')
                result=subprocess.run(['bash',str(root/'nitro-install.sh'),'--dry-run','--no-packages','--no-firewall'],
                    env={**os.environ,'NITRO_TEST_OS_RELEASE':str(fixture)},capture_output=True,text=True)
                self.assertEqual(result.returncode,code,(distro,result.stderr))
                if code==0:
                    self.assertIn('Dry run: no changes made.',result.stdout)
                    self.assertIn('Package installation disabled',result.stdout)
                    self.assertIn('All firewall changes disabled.',result.stdout)

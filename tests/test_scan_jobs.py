import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from nitro.webui import scanjobs,scanner,store

class ScanJobTests(unittest.TestCase):
    def wait_done(self,path):
        deadline=time.monotonic()+3
        while scanjobs.status(path)['state']=='running' and time.monotonic()<deadline:time.sleep(.01)
        return scanjobs.status(path)

    def test_background_progress_single_job_and_saved_result(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'db';entered=threading.Event();release=threading.Event()
            with store.Store(path):pass
            def scan(db,refresh=False,progress=None):
                self.assertTrue(refresh);progress(25,'Reading notices');entered.set();release.wait(2)
                progress(10,'A slower stage cannot reverse progress')
                self.assertEqual(scanjobs.status(path)['percent'],25)
                progress(90,'Saving results');return {'count':3}
            with patch.object(scanner,'scan_cves',side_effect=scan) as work:
                started=time.monotonic();scanjobs.start(path)
                self.assertLess(time.monotonic()-started,.3)
                self.assertTrue(entered.wait(1))
                self.assertEqual(scanjobs.start(path)['state'],'running')
                self.assertEqual(work.call_count,1)
                self.assertEqual(scanjobs.status(path)['percent'],25)
                release.set();result=self.wait_done(path)
                self.assertEqual(result['state'],'complete');self.assertEqual(result['percent'],100)
                self.assertEqual(result['result']['count'],3)

    def test_failure_never_claims_completion_or_leaks_error(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'db'
            with store.Store(path):pass
            with patch.object(scanner,'scan_cves',side_effect=RuntimeError('secret response body')):
                scanjobs.start(path);result=self.wait_done(path)
            self.assertEqual(result['state'],'failed');self.assertLess(result['percent'],100)
            self.assertNotIn('secret',str(result))

    def test_scanner_reports_real_phases_with_offline_fallback(self):
        with tempfile.TemporaryDirectory() as folder,store.Store(Path(folder)/'db') as db:
            phases=[]
            with patch.object(scanner,'os_info',return_value={'id':'ubuntu','codename':'noble','name':'Ubuntu'}),patch.object(scanner,'installed_packages',return_value={}),patch.object(scanner,'_get_json',return_value=None),patch.object(scanner,'pending_updates',return_value=[]):
                result=scanner.scan_cves(db,refresh=True,progress=lambda percent,message:phases.append((percent,message)))
            self.assertEqual([p[0] for p in phases],[5,15,25,80,95])
            self.assertIn('fallback',result['note'].lower())
            self.assertEqual(result['count'],0)

class ScanApiTests(unittest.TestCase):
    def test_authenticated_start_status_and_duplicate_scan(self):
        import json,secrets,urllib.request,urllib.error
        from nitro.webui import server
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'db';token=secrets.token_hex(32);csrf=secrets.token_hex(32)
            with store.Store(path) as db:
                db.db.execute('INSERT INTO users(username,pw_hash,is_admin,must_change,disabled) VALUES(?,?,1,0,0)',('review','unused'))
                db.db.execute('INSERT INTO sessions(token,username,csrf,created,expires,ip) VALUES(?,?,?,?,?,?)',(token,'review',csrf,time.time(),time.time()+120,'127.0.0.1'));db.db.commit()
            httpd=server.make_server('127.0.0.1',0,path);thread=threading.Thread(target=httpd.serve_forever,daemon=True);thread.start()
            entered=threading.Event();release=threading.Event()
            def scan(db,refresh=False,progress=None):progress(35,'Comparing notices');entered.set();release.wait(2);return {'count':0}
            def call(endpoint,method='GET',authenticated=True,valid_csrf=True):
                headers={}
                if authenticated:headers['Cookie']='sid='+token
                if valid_csrf:headers['X-CSRF-Token']=csrf
                req=urllib.request.Request('http://127.0.0.1:'+str(httpd.server_port)+endpoint,headers=headers,method=method,data=b'{}' if method=='POST' else None)
                try:
                    with urllib.request.urlopen(req) as response:return response.status,json.load(response)
                except urllib.error.HTTPError as exc:
                    with exc:return exc.code,json.load(exc)
            try:
                with patch.object(scanner,'scan_cves',side_effect=scan) as work:
                    self.assertEqual(call('/api/vuln/scan/status',authenticated=False)[0],401)
                    self.assertEqual(call('/api/vuln/scan/start','POST',valid_csrf=False)[0],403)
                    self.assertEqual(call('/api/vuln/scan/start','POST')[0],202)
                    self.assertTrue(entered.wait(1))
                    code,data=call('/api/vuln/scan/status');self.assertEqual(code,200);self.assertEqual(data['percent'],35)
                    self.assertEqual(call('/api/vuln/scan/start','POST')[0],202)
                    self.assertEqual(work.call_count,1);release.set()
                    deadline=time.monotonic()+2
                    while scanjobs.status(path)['state']=='running' and time.monotonic()<deadline:time.sleep(.01)
                    self.assertEqual(call('/api/vuln/scan/status')[1]['percent'],100)
            finally:
                release.set();httpd.shutdown();httpd.server_close();thread.join(2)

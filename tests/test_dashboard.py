import gzip
import ssl
import http.client
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch, Mock
from nitro.webui import dashboard, server, auth, jails
from nitro.webui.store import Store

class DashboardTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.path=Path(self.tmp.name)/'db'
        self.store=Store(self.path)
    def tearDown(self):
        self.store.close();self.tmp.cleanup()
    def test_consistent_counts_distinguish_enforcement_from_observation(self):
        now=time.time()
        for index,(source,severity,enforcement) in enumerate([('suricata','low',''),('nitroban','high','ban'),('modsecurity','critical','block'),('nginx','info','')]):
            self.store.add_event(dict(epoch=now-10,ip='8.8.8.8',attack_code='TEST-'+str(index),attack='Test',source=source,severity=severity,enforcement=enforcement,raw=str(index)))
        self.store.add_event(dict(epoch=now-90000,ip='9.9.9.9',attack_code='OLD',raw='old'))
        self.store.commit()
        with patch('nitro.webui.customips.enforcement_summary',return_value={'total':1}):
            result=dashboard.collect(self.path,24)
        self.assertEqual(result['summary']['total'],4)
        self.assertEqual(result['summary']['unique_ips'],1)
        self.assertEqual(result['summary']['blocked_logs'],2)
        self.assertEqual(result['chart']['total'],4)
        self.assertEqual(result['chart']['blocked'],2)
        self.assertEqual(result['current_enforcement']['total'],1)
        self.assertEqual(len(result['recent']),2)
    def test_slow_collector_never_blocks_request_or_duplicates_work(self):
        entered=threading.Event();release=threading.Event()
        def collect(*args):
            entered.set();release.wait(2);return {'at':time.time(),'summary':{'total':3}}
        with patch.object(dashboard,'collect',side_effect=collect) as worker:
            start=time.monotonic();self.assertTrue(dashboard.read(self.path)['snapshot']['pending'])
            self.assertLess(time.monotonic()-start,.2);self.assertTrue(entered.wait(1))
            for _ in range(10):dashboard.read(self.path)
            self.assertEqual(worker.call_count,1);release.set()
            limit=time.time()+2
            while (str(self.path.resolve()),24) in dashboard._RUNNING and time.time()<limit:time.sleep(.01)
            data=dashboard.read(self.path);data['summary']['total']=99
            self.assertEqual(dashboard.read(self.path)['summary']['total'],3)
    def test_bootstrap_password_is_unique_private_and_existing_users_preserved(self):
        self.assertTrue(auth.seed_admin(self.store))
        credentials=self.path.parent/'bootstrap-credentials.txt'
        text=credentials.read_text();password=text.split('Temporary password: ',1)[1].splitlines()[0]
        self.assertNotEqual(password,auth.DEFAULT_PASSWORD)
        self.assertEqual(credentials.stat().st_mode&0o777,0o600)
        self.assertTrue(auth.verify_password(password,auth.get_user(self.store,auth.DEFAULT_ADMIN)['pw_hash']))
        self.assertFalse(auth.seed_admin(self.store));self.assertEqual(credentials.read_text(),text)
    def test_crs_obeys_native_retry_policy_but_ack_never_bans(self):
        self.store.set_setting('dry_run','0');self.store.set_setting('agent_mode','auto');jails.initialize(self.store)
        def add(sid,raw):
            self.store.add_event(dict(epoch=time.time(),ip='8.8.4.4',source='suricata',attack_code='NET-OBSERVE-9901005' if sid==9901005 else 'NET-IDS-'+str(sid),severity='high',rule_ref='suricata:'+str(sid),raw=raw));self.store.commit();jails.cycle(self.store)
        with patch('nitro.webui.firewall.guard_reasons',return_value=[]),patch('nitro.webui.firewall.block',return_value={'ok':True,'applied':True}) as block:
            for i in range(12):add(9901005,'ack'+str(i))
            block.assert_not_called()
            for i in range(jails.DEFAULT_JAILS['nitro-crs']['maxretry']):
                if i: block.assert_not_called()
                add(9921001,'crs'+str(i))
            self.assertTrue(block.called)
            self.assertEqual(block.call_args.args[3],129600)

class TransportTests(unittest.TestCase):
    def test_cancelled_tls_read_does_not_attempt_an_error_response(self):
        handler=Mock()
        handler.path='/api/overview'
        with patch.dict(server.GET_ROUTES, {'/api/overview':Mock(side_effect=ssl.SSLEOFError('Client closed'))}), patch.object(server.traceback,'print_exc') as log:
            server.Handler.do_GET(handler)
        handler.send_json.assert_not_called()
        log.assert_not_called()

    def test_static_compression_revalidation_and_api_authentication(self):
        with tempfile.TemporaryDirectory() as d:
            httpd=server.make_server('127.0.0.1',0,Path(d)/'db')
            thread=threading.Thread(target=httpd.serve_forever,daemon=True);thread.start()
            c=http.client.HTTPConnection('127.0.0.1',httpd.server_port,timeout=5)
            try:
                c.request('GET','/static/app.js?v=110',headers={'Accept-Encoding':'gzip'})
                r=c.getresponse();compressed=r.read();etag=r.getheader('ETag')
                self.assertEqual(r.getheader('Content-Encoding'),'gzip')
                self.assertIn(b'function viewOverview',gzip.decompress(compressed))
                c.request('GET','/static/app.js?v=110',headers={'If-None-Match':etag});r=c.getresponse();r.read();self.assertEqual(r.status,304)
                c.request('GET','/static/app.js',headers={'Accept-Encoding':'gzip;q=0'});r=c.getresponse();r.read();self.assertIsNone(r.getheader('Content-Encoding'))
                for path in ['/api/overview','/api/event?id=1']:
                    c.request('GET',path);r=c.getresponse();r.read();self.assertEqual(r.status,401);self.assertEqual(r.getheader('Cache-Control'),'no-store')
            finally:c.close();httpd.shutdown();httpd.server_close();thread.join()

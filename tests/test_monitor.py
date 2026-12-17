"""Enforcement evidence, ingestion recovery and response policy regressions."""
import copy
import json
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from nitro.config import DEFAULTS
from nitro.engine import behavioral, correlate
from nitro.models import Detection, LogEntry
from nitro.risk import evidence_score
from nitro.webui import agent, events, firewall, monitor
from nitro.webui.store import Store

F2B = '2026-12-13T10:00:00Z fail2ban.actions [42]: NOTICE [sshd] Ban 8.8.8.8\n'
UFW = '2026-12-13T10:00:00Z host kernel: [UFW BLOCK] IN=eth0 SRC=2001:4860:4860::8888 DST=::1 PROTO=TCP DPT=22\n'
WAF = '2026/12/13 10:00:00 [error] 1#1: *2 [client 8.8.8.8] ModSecurity: Access denied with code 403 (phase 2). [id "942100"] [msg "SQL injection"] [uri "/?q=union+select"]\n'
NATIVE = '''--abc-A--
[13/Dec/2026:10:00:00 +0000] id 8.8.8.8 1234 1.1.1.1 443
--abc-H--
Message: ModSecurity: Access denied with code 403. [id "942100"] [uri "/?q=union+select"]
--abc-Z--
'''


class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.tmp.name) / 'test.db')

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_ban_and_unban_preserve_source_time(self):
        ban = events.parse_line(F2B)
        unban = events.parse_line(F2B.replace(' Ban ', ' Unban '))
        self.assertEqual(ban['enforcement'], 'ban')
        self.assertEqual(unban['enforcement'], 'unban')
        self.assertEqual(ban['target'], 'sshd')
        self.assertEqual(ban['epoch'], datetime(2026,12,13,10,tzinfo=timezone.utc).timestamp())
        self.assertEqual(ban['time_inferred'], 0)

    def test_packet_logs_support_ipv6_and_explicit_actions(self):
        event = events.parse_line(UFW)
        self.assertEqual(event['ip'], '2001:4860:4860::8888')
        self.assertEqual(event['target'], 'TCP:22')
        self.assertEqual(event['attack_code'], 'UFW-BLOCK')
        self.assertEqual(events.parse_line(UFW.replace('[UFW BLOCK]', 'NITRO-DROP'))['source'], 'iptables')
        self.assertIsNone(events.parse_line(UFW.replace('[UFW BLOCK]', '[UFW ALLOW]')))
        self.assertIsNone(events.parse_line(UFW.replace('2001:4860:4860::8888', 'invalid')))

    def test_waf_warning_is_not_a_block(self):
        block = events.parse_line(WAF)
        detect = events.parse_line(WAF.replace('Access denied with code 403 (phase 2).', 'Warning.'))
        self.assertEqual(block['enforcement'], 'block')
        self.assertEqual(block['rule_ref'], '942100')
        self.assertEqual(detect['enforcement'], 'detect')
        self.assertIsNone(detect['status'])

    def test_waf_native_and_json(self):
        self.assertEqual(events.parse_line(NATIVE)['rule_ref'], '942100')
        record = {'transaction': {'client_ip': '8.8.8.8', 'time_stamp': '2026-12-13T10:00:00Z',
            'request': {'uri': '/test'}, 'response': {'http_code':403},
            'messages': [{'message':'Rule matched', 'details':{'ruleId':'123'}}]}}
        event = events.parse_line(json.dumps(record))
        # An application 403 in an audit transaction alone proves no WAF intervention.
        self.assertEqual(event['enforcement'], 'detect')
        record['transaction']['is_interrupted'] = True
        self.assertEqual(events.parse_line(json.dumps(record))['enforcement'], 'block')
        self.assertIsNone(events.parse_line('{bad json}'))

    def test_attack_500_keeps_detection(self):
        line = '8.8.8.8 - - [13/Dec/2026:10:00:00 +0000] "GET /?q=union+select HTTP/1.1" 500 1 "-" "curl"'
        self.assertEqual(events.parse_line(line)['attack_code'], 'WEB-SQLI')

    def test_resume_rotation_and_partial_line(self):
        log = Path(self.tmp.name) / 'test.log'
        log.write_text(F2B.rstrip())
        self.assertEqual(events.ingest(self.store, [str(log)])['added'], 0)
        with log.open('a') as f: f.write('\n')
        self.assertEqual(events.ingest(self.store, [str(log)])['added'], 1)
        self.assertEqual(events.ingest(self.store, [str(log)])['added'], 0)
        log.rename(log.with_suffix('.old'))
        log.write_text(F2B.replace('8.8.8.8', '1.1.1.1') + 'unparsed longer line\n')
        self.assertEqual(events.ingest(self.store, [str(log)])['added'], 1)

    def test_native_partial_record_is_retried(self):
        log = Path(self.tmp.name) / 'audit.log'
        log.write_text(NATIVE.split('--abc-Z--')[0])
        self.assertEqual(events.ingest(self.store, [str(log)])['added'], 0)
        with log.open('a') as f: f.write('--abc-Z--\n')
        self.assertEqual(events.ingest(self.store, [str(log)])['added'], 1)
        self.assertEqual(events.ingest(self.store, [str(log)])['added'], 0)

    def test_summary_filters_and_context(self):
        event = events.parse_line(F2B)
        event['epoch'] = time.time()
        self.store.add_event(event)
        self.store.add_event({'epoch':event['epoch']-10,'ip':event['ip'], 'source':'auth',
            'attack_code':'AUTH-SSH-FAIL','severity':'high','raw':'earlier SSH indicator'})
        self.store.commit()
        result = monitor.snapshot(self.store)
        self.assertEqual(result['counts'][0]['count'], 1)
        self.assertEqual(result['events'][0]['related_attack_code'], 'AUTH-SSH-FAIL')
        self.assertEqual(monitor.snapshot(self.store, source='ufw')['events'], [])
        self.assertEqual(monitor.snapshot(self.store, search="' OR 1=1 --")['events'], [])
        self.assertEqual(monitor.snapshot(self.store, search='%')['events'], [])
        self.assertEqual(len(monitor.snapshot(self.store, search='F2B-BAN')['events']), 1)

    def test_nitro_manual_ban_is_shown_in_live_defense(self):
        self.store.add_ban('8.8.4.4', 'manual test block', 'manual', 60, applied=True)
        self.store.add_ban('1.1.1.1', 'agent duplicate', 'agent', 60, applied=True)
        data = monitor.snapshot(self.store, source='nitro')
        rows = [row for row in data['events'] if row['ip'] == '8.8.4.4']
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['attack_code'], 'NITRO-BAN')
        self.assertEqual(rows[0]['source'], 'nitro')
        self.assertEqual(rows[0]['enforcement'], 'ban')
        self.assertIn('manual test block', str(rows[0]['explanation']['fields']))
        self.assertFalse(any(row['ip'] == '1.1.1.1' for row in data['events']))
        self.assertEqual(monitor.snapshot(self.store, source='ufw')['events'], [])
        self.assertEqual(len(monitor.snapshot(self.store, search='manual test')['events']), 1)

    def test_chart_counts_match_stored_events(self):
        now = time.time()
        self.store.add_event({'epoch': now, 'ip': '8.8.8.8', 'source': 'nginx',
                              'attack_code': 'WEB-OTHER', 'severity': 'low',
                              'raw': 'chart one', 'enforcement': 'detect'})
        self.store.add_event({'epoch': now, 'ip': '8.8.8.8', 'source': 'nginx',
                              'attack_code': 'WEB-SQLI', 'severity': 'critical',
                              'raw': 'chart two', 'enforcement': 'block'})
        self.store.commit()
        chart = monitor.snapshot(self.store)['chart']
        self.assertEqual(chart['total'], 2)
        self.assertEqual(chart['high'], 1)
        self.assertEqual(chart['blocked'], 1)
        self.assertTrue(chart['points'])
        self.assertEqual(chart['peak']['n'], 2)

    def test_enforcement_and_normal_traffic_cannot_trigger_response(self):
        rows = [dict(events.parse_line(F2B), severity='critical') for _ in range(100)]
        rows += [{'source':'nginx','attack_code':'WEB-OTHER','severity':'low','epoch':time.time()} for _ in range(100)]
        self.assertEqual(agent.score_rows(rows, None, time.time())['score'], 0)

    def test_legacy_switch_does_not_override_off_or_detect(self):
        self.store.set_setting('auto_block', '1')
        self.store.set_setting('dry_run','0')
        for mode in ('off','detect'):
            self.store.set_setting('agent_mode',mode)
            with mock.patch.object(firewall, 'block') as block:
                self.assertEqual(firewall.auto_block(self.store), [])
                block.assert_not_called()

    def test_cli_and_live_share_evidence_weights(self):
        groups = [('WEB-SQLI','critical',2),('WEB-XSS','high',1)]
        rows = [{'attack_code':code,'severity':severity,'epoch':time.time(), 'source':'nginx'}
                for code,severity,count in groups for _ in range(count)]
        detections = [Detection(code,code,code,severity,'','','Exploitation',
                      '8.8.8.8',None,None,count=count) for code,severity,count in groups]
        score = evidence_score(groups)
        self.assertEqual(agent.score_rows(rows,None,time.time())['score'], score)
        self.assertEqual(correlate(detections,copy.deepcopy(DEFAULTS))[0].score,score)
        self.assertLessEqual(score,100)

    def test_behavior_time_window_prevents_slow_accumulation(self):
        entries = [LogEntry(ts=f'2026-12-13T{hour:02d}:00:00Z',source='auth',
            message='Failed password',raw='',ip='8.8.8.8') for hour in range(6)]
        self.assertEqual(behavioral(entries,copy.deepcopy(DEFAULTS)), [])
        for entry in entries: entry.ts = '2026-12-13T10:00:00Z'
        self.assertTrue(behavioral(entries,copy.deepcopy(DEFAULTS)))


class MonitorApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import threading
        from nitro.webui import auth, server
        cls.tmp = tempfile.TemporaryDirectory()
        cls.path = Path(cls.tmp.name) / 'api.db'
        with Store(cls.path) as store:
            auth.seed_admin(store)
            auth.set_password(store,auth.DEFAULT_ADMIN,'Monitor#Test2026!sky')
            cls.session, error = auth.login(store,auth.DEFAULT_ADMIN,'Monitor#Test2026!sky','127.0.0.1')
            assert not error
        cls.httpd = server.make_server('127.0.0.1',0,cls.path)
        cls.thread = threading.Thread(target=cls.httpd.serve_forever,daemon=True)
        cls.thread.start()
        cls.base = 'http://127.0.0.1:' + str(cls.httpd.server_port)

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown(); cls.httpd.server_close(); cls.thread.join()
        cls.tmp.cleanup()

    def request(self,path,body=None,authenticated=True,csrf=True):
        import urllib.request, urllib.error
        req=urllib.request.Request(self.base+path, data=json.dumps(body).encode() if body is not None else None)
        if authenticated: req.add_header('Cookie','sid='+self.session['token'])
        if csrf: req.add_header('X-CSRF-Token',self.session['csrf'])
        req.add_header('Content-Type','application/json')
        try:
            response=urllib.request.urlopen(req)
        except urllib.error.HTTPError as error:
            response=error
        with response:
            return response.status,response.read(),response.headers

    def test_authentication_and_bad_input(self):
        self.assertEqual(self.request('/api/monitor',authenticated=False)[0],401)
        self.assertEqual(self.request('/api/sources',authenticated=False)[0],401)
        self.assertEqual(self.request('/api/country-gate',{'target':'origin','enabled':True,'allowed':['MM']},authenticated=False)[0],401)
        self.assertEqual(self.request('/api/country-gate',{'target':'origin','enabled':True,'allowed':['MM']},csrf=False)[0],403)
        self.assertEqual(self.request('/api/country-gate',{'target':'invalid','enabled':True,'allowed':['MM']})[0],400)
        self.assertEqual(self.request('/api/events?page=bad')[0],400)
        self.assertEqual(self.request('/api/sources?period=month&date=2026-13')[0],400)
        status,source_body,_=self.request('/api/sources?page=1')
        self.assertEqual(status,200);self.assertEqual(json.loads(source_body)['pagination']['page_size'],20)
        self.assertEqual(self.request('/api/monitor?hours=broken')[0],400)
        for query in ('page=0','page=bad','period=month&date=2026-13','snapshot=1:2:nan'):
            self.assertEqual(self.request('/api/monitor?'+query)[0],400)
        status,body,_=self.request('/api/monitor?hours=24&source=ufw')
        self.assertEqual(status,200)
        self.assertIn('logs',json.loads(body))

    def test_custom_paths_require_csrf_and_log_directory(self):
        self.assertEqual(self.request('/api/settings',{'monitor_log_paths':'/etc/shadow'})[0],400)
        self.assertEqual(self.request('/api/settings',{'monitor_log_paths':'/var/log/test.log'},csrf=False)[0],403)
        status,body,_=self.request('/api/settings',{'monitor_log_paths':'/var/log/site-waf.log'})
        self.assertEqual(status,200)
        self.assertEqual(json.loads(body)['flags']['monitor_log_paths'],'/var/log/site-waf.log')
        self.assertEqual(self.request('/api/settings',{'monitor_log_paths':'/var/log/../../etc/shadow'})[0],400)

    def test_local_logo_served_with_svg_mime(self):
        status,body,headers=self.request('/static/mark.svg',authenticated=False)
        self.assertEqual(status,200)
        self.assertIn('image/svg+xml',headers['Content-Type'])
        self.assertIn(b'<svg',body)

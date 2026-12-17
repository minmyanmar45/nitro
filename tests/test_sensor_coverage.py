import json, tempfile, unittest, time
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch
import ipaddress
from nitro.webui import agent, evidence, rulecatalog
from nitro.webui.store import Store
from nitro.sensors import network, taxonomy
from nitro.dvwa import DVWA_MODULES
from nitro.juice import JUICE_MODULES
from nitro.bwapp import BWAPP_MODULES
from nitro.webgoat import WEBGOAT_MODULES

NOW = datetime.now(timezone.utc).isoformat()


class SensorCoverageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Store(Path(self.tmp.name) / 'db')
        self.db.set_setting('dry_run', '1')
        self.net = patch.object(network, 'host_networks', return_value=[ipaddress.ip_network('10.0.0.1/32')])
        self.net.start()

    def tearDown(self):
        self.net.stop(); self.db.close(); self.tmp.cleanup()

    def test_every_rule_and_lab_code_has_mitre_mapping(self):
        data = rulecatalog.catalog()
        self.assertTrue(all(r['mitre'] for r in data['rules']))
        codes = set()
        for mods in (DVWA_MODULES, JUICE_MODULES, BWAPP_MODULES, WEBGOAT_MODULES):
            for m in mods:
                codes.update(m.detection)
        self.assertTrue(all(taxonomy.mitre_text(c) for c in codes),
                        [c for c in codes if not taxonomy.mitre_text(c)])
        self.assertGreaterEqual(len(data['network_signatures']), 20)
        self.assertTrue(all(row[0] for row in data['network_signatures'].values()))

    def test_rule_summary_counts_actionable_and_observation_signatures(self):
        summary = network.rule_summary()
        self.assertEqual(summary['signatures'], len(taxonomy.NETWORK_SIDS))
        self.assertIn('9901202', [r['sid'] for r in summary['sids']])
        self.assertTrue(any(r['observation_only'] for r in summary['sids']))
        self.assertEqual(summary['actionable'] + summary['observation_only'], summary['signatures'])
        status = network.status(self.db)
        self.assertEqual(status['signatures'], summary['signatures'])
        self.assertTrue(status['coverage']['plaintext_http_classification'])

    def test_alert_stores_detail_and_mitre_metadata(self):
        eve = {'event_type': 'alert', 'timestamp': NOW, 'src_ip': '8.8.8.8',
               'dest_ip': '10.0.0.1', 'src_port': 40000, 'dest_port': 80, 'proto': 'TCP',
               'in_iface': 'eth0', 'flow_id': 123, 'app_proto': 'http',
               'http': {'http_method': 'GET', 'url': '/uploads/shell.php', 'hostname': 'site',
                        'http_user_agent': 'curl'},
               'alert': {'signature_id': 9901202, 'signature': 'NITRO web shell path probe',
                         'severity': 1, 'action': 'allowed'}}
        row = network.parse_eve(json.dumps(eve), self.db)
        self.assertEqual(row['attack_code'], 'NET-IDS-9901202')
        self.assertEqual(row['severity'], 'critical')
        self.assertEqual(row['path'], '/uploads/shell.php')
        detail = json.loads(row['raw'])
        self.assertIn('T1505.003', detail['nitro']['mitre'])
        self.assertEqual(detail['nitro']['signature_name'], 'Web shell path probe')

    def test_scan_alert_stays_observation_only(self):
        eve = {'event_type': 'alert', 'timestamp': NOW, 'src_ip': '8.8.8.8',
               'dest_ip': '10.0.0.1', 'dest_port': 3306, 'proto': 'TCP',
               'alert': {'signature_id': 9901201, 'signature': 'db probe', 'severity': 3}}
        row = network.parse_eve(json.dumps(eve), self.db)
        self.assertEqual(row['attack_code'], 'NET-OBSERVE-9901201')
        self.assertEqual(agent.score_rows([row] * 50, None, time.time())['score'], 0)

    def test_plaintext_http_attack_is_classified_and_benign_filtered(self):
        base = {'event_type': 'http', 'timestamp': NOW, 'src_ip': '8.8.8.8', 'dest_ip': '10.0.0.1',
                'src_port': 5555, 'dest_port': 80, 'proto': 'TCP', 'in_iface': 'eth0'}
        bad = {**base, 'http': {'hostname': 'site', 'url': "/item?id=1 union select 1",
                                'http_method': 'GET', 'http_user_agent': 'curl/8', 'status': 200}}
        row = network.parse_eve(json.dumps(bad), self.db)
        self.assertEqual(row['attack_code'], 'WEB-SQLI')
        self.assertEqual(row['source'], 'suricata')
        self.assertEqual(row['rule_ref'], 'suricata:http')
        detail = json.loads(row['raw'])
        self.assertIn('T1190', detail['nitro']['mitre'])
        ok = {**base, 'http': {'hostname': 'site', 'url': '/index.html', 'http_method': 'GET',
                               'http_user_agent': 'Mozilla/5.0', 'status': 200}}
        self.assertIsNone(network.parse_eve(json.dumps(ok), self.db))

    def test_evidence_shows_mitre_and_lab_coverage(self):
        eve = {'event_type': 'alert', 'timestamp': NOW, 'src_ip': '8.8.8.8', 'dest_ip': '10.0.0.1',
               'dest_port': 80, 'proto': 'TCP',
               'alert': {'signature_id': 9901101, 'signature': 'SQLi indicator', 'severity': 1}}
        row = network.parse_eve(json.dumps(eve), self.db)
        row['attack_code'] = 'WEB-SQLI'
        fields = dict(evidence.describe(row)['fields'])
        self.assertIn('MITRE ATT&CK', fields)
        self.assertIn('T1190', fields['MITRE ATT&CK'])
        self.assertIn('Lab coverage', fields)
        self.assertIn('DVWA', fields['Lab coverage'])

    def test_shared_code_uses_taxonomy_when_mapping_is_missing(self):
        for i in range(2):
            self.db.add_event({'ip': '8.8.4.4', 'epoch': time.time() - i, 'source': 'suricata',
                               'attack_code': 'WEB-CMDI', 'severity': 'critical'})
        self.db.commit()
        cand = [c for c in agent.evaluate(self.db) if c['ip'] == '8.8.4.4'][0]
        self.assertTrue(any('T1059' in m for m in cand['mitre']))

    def test_plaintext_http_sensor_row_is_deduplicated_against_web_log(self):
        now = time.time()
        web = {'ip': '8.8.8.8', 'epoch': now, 'source': 'nginx', 'attack_code': 'WEB-SQLI',
               'severity': 'critical', 'status': 200}
        sensor = {'ip': '8.8.8.8', 'epoch': now + 2, 'source': 'suricata',
                  'rule_ref': 'suricata:http', 'attack_code': 'WEB-SQLI', 'severity': 'critical'}
        single = agent.score_rows([web], None, now)['score']
        both = agent.score_rows([web, sensor], None, now)
        self.assertEqual(both['score'], single)
        self.assertEqual(both['count'], 1)
        # Same attack outside the short window is not paired and still scores.
        late = dict(sensor, epoch=now + agent.HTTP_SENSOR_DEDUP_SECONDS + 30)
        self.assertEqual(agent.score_rows([web, late], None, now)['count'], 2)
        self.assertGreater(agent.score_rows([web, late], None, now)['score'], single)
        # A different attack code or IP is never removed.
        other_code = dict(sensor, attack_code='WEB-XSS')
        self.assertEqual(agent.score_rows([web, other_code], None, now)['count'], 2)
        other_ip = dict(sensor, ip='9.9.9.9')
        self.assertEqual(agent.score_rows([web, other_ip], None, now)['count'], 2)
        # Real repeated web-log events are still counted twice.
        self.assertEqual(agent.score_rows([web, dict(web, epoch=now + 1)], None, now)['count'], 2)

    def test_evaluate_deduplicates_stored_sensor_and_web_log_events(self):
        now = time.time()
        self.db.add_event({'ip': '8.8.8.8', 'epoch': now, 'source': 'nginx', 'attack_code': 'WEB-SQLI',
                           'severity': 'critical', 'status': 200, 'raw': 'web'})
        self.db.add_event({'ip': '8.8.8.8', 'epoch': now + 1, 'source': 'suricata',
                           'rule_ref': 'suricata:http', 'attack_code': 'WEB-SQLI',
                           'severity': 'critical', 'raw': 'sensor'})
        self.db.commit()
        cand = [c for c in agent.evaluate(self.db) if c['ip'] == '8.8.8.8'][0]
        self.assertEqual(cand['count'], 1)
        self.assertEqual(cand['codes'], {'WEB-SQLI': 1})

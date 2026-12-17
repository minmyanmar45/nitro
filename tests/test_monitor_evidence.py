import json,tempfile,time,unittest
from pathlib import Path
from nitro.webui import agent,monitor
from nitro.webui.store import Store

class MonitorEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.store=Store(Path(self.tmp.name)/'db');agent.ensure_schema(self.store)
    def tearDown(self):self.store.close();self.tmp.cleanup()
    def decision(self,detail,dry=False,applied=True,ok=True):
        agent._record(self.store,{'ip':'8.8.8.8','score':70,'action':'act','mode':'auto','dry_run':dry,'applied':applied,'ok':ok,'reason':'test reason','detail':detail})
    def test_sensor_detection_and_agent_actual_block_are_separate(self):
        self.store.add_event({'epoch':time.time(),'ip':'8.8.8.8','source':'suricata','attack_code':'NET-IDS-9901101','raw':json.dumps({'src_port':1234,'dest_ip':'10.0.0.1','dest_port':80,'alert':{'signature':'union-select','action':'allowed'}})})
        event_id=self.store.db.execute('SELECT MAX(id) FROM events').fetchone()[0]
        self.decision({'result':{'firewall':{'ok':True,'applied':True}},'evidence_ids':[event_id]})
        data=monitor.snapshot(self.store)
        sensor=next(e for e in data['events'] if e['source']=='suricata');response=next(e for e in data['events'] if e['source']=='nitro')
        self.assertEqual(sensor['enforcement'],'detect');self.assertEqual(response['enforcement'],'block')
        self.assertEqual(response['linked_evidence'][0]['id'],event_id)
        self.assertIn(['Destination port','80'],sensor['explanation']['fields'])
        self.assertEqual(len(monitor.snapshot(self.store,source='agent')['events']),1)
    def test_dry_run_failed_and_non_block_change_never_count_as_blocks(self):
        self.decision({'result':{'firewall':{'applied':True}}},dry=True)
        self.decision({'result':{'firewall':{'ok':False}}},applied=False,ok=False)
        self.decision({'result':{'modsecurity':{'applied':True}}})
        rows=monitor.snapshot(self.store,source='nitro')['events']
        self.assertEqual({r['enforcement'] for r in rows},{'dry-run','failed','not-applied'})
    def test_cloudflare_action_ray_and_truthful_disconnected_state(self):
        self.store.add_event({'epoch':time.time(),'ip':'8.8.8.8','source':'cloudflare','enforcement':'challenge','attack_code':'WEB-SQLI','raw':'{"ray":"test-ray","action":"managed_challenge","source":"waf"}\n/login'})
        data=monitor.snapshot(self.store,source='cloudflare')
        self.assertFalse(data['integrations']['cloudflare']['enabled'])
        self.assertIn(['Cloudflare Ray ID','test-ray'],data['events'][0]['explanation']['fields'])
        self.assertEqual(data['events'][0]['enforcement'],'challenge')
    def test_evidence_cannot_cross_ip_and_malformed_detail_is_safe(self):
        self.store.add_event({'epoch':time.time(),'ip':'9.9.9.9','source':'nginx','raw':'unrelated'})
        event_id=self.store.db.execute('SELECT MAX(id) FROM events').fetchone()[0]
        self.decision({'result':{'firewall':{'applied':True}},'evidence_ids':[event_id]})
        self.assertEqual(monitor.snapshot(self.store,source='nitro')['events'][0]['linked_evidence'],[])
        self.store.db.execute("UPDATE agent_decisions SET detail='broken'");self.store.commit()
        self.assertEqual(monitor.snapshot(self.store,source='nitro')['events'][0]['enforcement'],'not-applied')
        self.assertEqual(monitor.snapshot(self.store,search="' OR 1=1 --")['events'],[])

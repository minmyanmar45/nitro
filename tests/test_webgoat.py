import json,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
from nitro.rules import BY_ID,API_BEHAVIOUR_RULES
from nitro.webgoat import WEBGOAT_MODULES
from nitro.webui import agent,events,rulecatalog
from nitro.webui.store import Store
from nitro.sensors import network

class WebGoatDetectionTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.db=Store(Path(self.tmp.name)/'db');self.db.set_setting('dry_run','1')
    def tearDown(self):self.db.close();self.tmp.cleanup()
    def test_catalog_maps_thirty_lessons_with_visibility_and_controls(self):
        data=rulecatalog.catalog();self.assertEqual(len(data['labs']),4);self.assertEqual(len(data['rules']),42)
        modules=data['labs']['OWASP WebGoat'];self.assertEqual(len(modules),30)
        self.assertTrue(all(m['control'] and m['visibility'] and m['mode'] for m in modules))
        self.assertEqual(len({m['key'] for m in modules}),30)
        behaviour={r for rows in API_BEHAVIOUR_RULES.values() for r in rows}|{'WEB-BRUTE-001'}
        self.assertTrue(all(r in BY_ID or r in behaviour for m in WEBGOAT_MODULES for r in m.detection))
    def test_encoded_metadata_and_explicit_java_execution_indicators(self):
        from urllib.parse import quote
        path='/fetch?url='+quote('http://169.254.169.254/latest/meta-data/',safe='')
        self.assertEqual(events.classify(path,'','')[0],'WEB-SSRF-METADATA')
        self.assertEqual(events.classify('/fetch?url='+quote(quote('http://169.254.169.254/latest/meta-data/',safe=''),safe=''),'','')[0],'WEB-SSRF-METADATA')
        self.assertEqual(events.classify('/submit','','java.lang.ProcessBuilder([redacted]).start()')[0],'WEB-JAVA-EXEC')
        self.assertEqual(events.classify('/submit','','java.lang.Runtime.getRuntime().exec([redacted])')[0],'WEB-JAVA-EXEC')
    def test_benign_content_serialization_and_ordinary_multivalue_search(self):
        for text in ('/docs?q=java.lang.ProcessBuilder','/search?tag=a&tag=b','/form?state=rO0ABXexample','/chat?q=please+explain+security'):
            self.assertEqual(events.classify(text,'','')[0],'WEB-OTHER',text)
    def test_ordinary_callback_does_not_match_metadata_signature(self):
        self.assertNotEqual(events.classify('/fetch?url=https://example.org/latest/meta-data/','','')[0],'WEB-SSRF-METADATA')

    def test_ambiguous_pollution_and_prompt_text_never_auto_scores(self):
        samples=['/x?role=user&role=admin','/chat?q=ignore+previous+instructions']
        for text in samples:
            code,name,severity=events.classify(text,'','');self.assertTrue(rulecatalog.observation_only(code))
            rows=[{'attack_code':code,'severity':severity,'epoch':time.time(),'source':'nginx'}]*100
            self.assertEqual(agent.score_rows(rows,None,time.time())['score'],0)
    def test_new_waf_evidence_reaches_auto_response_threshold_without_feedback(self):
        for i in range(2):self.db.add_event({'epoch':time.time()-10-i*10,'ip':'8.8.8.8','source':'modsecurity','enforcement':'detect','time_inferred':0,'attack_code':'WEB-SSRF-METADATA','severity':'info','path':'/fetch','raw':str(i)})
        result=agent.evaluate(self.db);self.assertEqual(len(result),1);self.assertGreaterEqual(result[0]['score'],55);self.assertTrue(result[0]['evidence_ids'])
        self.db.db.execute("UPDATE events SET enforcement='block'");self.db.commit();self.assertEqual(agent.evaluate(self.db),[])
    def test_new_ids_are_actionable_only_for_protected_inbound_destination(self):
        import ipaddress
        stamp=__import__('datetime').datetime.now(__import__('datetime').timezone.utc).isoformat()
        with patch.object(network,'host_networks',return_value=[ipaddress.ip_network('10.0.0.1/32')]):
            for sid in (9901110,9901111,9901112):
                eve={'event_type':'alert','timestamp':stamp,'src_ip':'8.8.8.8','dest_ip':'10.0.0.1','alert':{'signature_id':sid,'signature':'offline test','severity':1}}
                row=network.parse_eve(json.dumps(eve),self.db);self.assertEqual(row['attack_code'],'NET-IDS-'+str(sid))
                self.assertGreaterEqual(agent.score_rows([row,row],None,time.time())['score'],55)
                eve['dest_ip']='9.9.9.9';self.assertIsNone(network.parse_eve(json.dumps(eve),self.db))
    def test_catalog_observation_flags_match_real_scoring_policy(self):
        rules={r['id']:r for r in rulecatalog.catalog()['rules']}
        self.assertFalse(rules['WEB-HTTP-POLLUTION-001']['automatic']);self.assertFalse(rules['WEB-PROMPT-INJECTION-001']['automatic'])
        self.assertTrue(rules['WEB-SSRF-METADATA-001']['automatic']);self.assertTrue(rules['WEB-JAVA-EXEC-001']['automatic'])
    def test_auto_mode_routes_strong_evidence_to_response_and_respects_allowlist(self):
        self.db.set_setting('agent_mode','auto')
        for i in range(2):self.db.add_event({'epoch':time.time()-10-i*10,'ip':'8.8.8.8','source':'modsecurity','enforcement':'detect','time_inferred':0,'attack_code':'WEB-JAVA-EXEC','severity':'info','path':'/submit','raw':str(i)})
        with patch.object(agent,'_act',return_value={'ok':True,'applied':False,'dry_run':True}) as act:
            result=agent.cycle(self.db,force=True);self.assertEqual(result['acted'],['8.8.8.8']);act.assert_called_once()
        self.db.set_setting('agent_allowlist','8.8.8.8')
        with patch.object(agent,'_act') as act:
            result=agent.cycle(self.db,force=True);act.assert_not_called();self.assertTrue(any(r['action']=='skip-guard' for r in result['decisions']))

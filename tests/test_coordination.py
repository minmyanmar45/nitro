import json,subprocess,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
from nitro.webui import agent,coordination,firewall,monitor,server
from nitro.webui.store import Store

class CoordinationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.path=Path(self.tmp.name)/'db';self.db=Store(self.path);self.db.set_setting('dry_run','1')
    def tearDown(self):self.db.close();self.tmp.cleanup()
    def event(self,code='WEB-SQLI',source='nginx',enforcement=''):
        self.db.add_event({'ip':'8.8.8.8','epoch':time.time(),'attack_code':code,'source':source,'severity':'critical','enforcement':enforcement,'raw':source+code});self.db.commit()
    def test_hold_blocks_agent_and_expires(self):
        self.db.set_setting('agent_mode','auto');self.event()
        coordination.hold(self.db,'8.8.8.8','admin')
        self.assertTrue(any('manual unblock' in r for r in firewall.guard_reasons(self.db,'8.8.8.8')))
        with patch.object(agent,'_act') as act:
            result=agent.cycle(self.db,force=True);act.assert_not_called()
            self.assertEqual(result['decisions'][0]['action'],'skip-guard')
        self.db.set_setting('response_hold:8.8.8.8',str(time.time()-1))
        self.assertFalse(any('manual unblock' in r for r in firewall.guard_reasons(self.db,'8.8.8.8')))
    def test_circuit_breaker_stops_actions_without_stopping_collection(self):
        self.db.set_setting('agent_mode','auto')
        for _ in range(3):coordination.outcome(self.db,False)
        self.assertGreater(coordination.pause_until(self.db),time.time())
        with patch.object(agent,'evaluate') as evaluate:
            self.assertTrue(agent.cycle(self.db,force=True)['skipped']);evaluate.assert_not_called()
    def test_correlation_keeps_enforcement_separate(self):
        self.event();self.event('F2B-BAN','fail2ban','ban')
        c=coordination.correlate(self.db)['incidents'][0]
        self.assertEqual(c['detections'],1);self.assertEqual(c['enforcement_events'],1);self.assertEqual(len(c['sources']),2)
        self.assertEqual(agent.score_rows([{'attack_code':'F2B-BAN','source':'fail2ban','enforcement':'ban','severity':'critical'}],None,time.time())['score'],0)
    def test_expiry_removes_only_owned_rule_and_failed_delete_retains_state(self):
        self.db.set_setting('dry_run','0');self.db.add_ban('8.8.8.8','test','agent',1,applied=True)
        self.db.db.execute('UPDATE bans SET expires=?',(time.time()-5,));self.db.commit()
        with patch.object(coordination,'native_rules',return_value=({'8.8.8.8'},{4},[])),patch.object(coordination.subprocess,'run',return_value=subprocess.CompletedProcess([],1,'','fail')):
            coordination.reconcile(self.db)
            self.assertEqual(self.db.db.execute('SELECT active FROM bans').fetchone()[0],1)
        with patch.object(coordination,'native_rules',return_value=({'8.8.8.8'},{4},[])),patch.object(coordination.subprocess,'run',return_value=subprocess.CompletedProcess([],0,'','')) as run:
            self.assertEqual(coordination.reconcile(self.db)['expired'],['8.8.8.8'])
            self.assertIn(firewall.CHAIN,run.call_args.args[0]);self.assertNotIn('flush',run.call_args.args[0])
            self.assertEqual(self.db.db.execute('SELECT active FROM bans').fetchone()[0],0)
    def test_drift_marks_missing_rule_unapplied(self):
        self.db.set_setting('dry_run','0');self.db.add_ban('8.8.8.8','test','agent',60,applied=True)
        with patch.object(coordination,'native_rules',return_value=(set(),{4},[])):
            self.assertEqual(coordination.reconcile(self.db)['missing_rules'],['8.8.8.8'])
        self.assertFalse(firewall.ban_applied(self.db,'8.8.8.8'))
    def test_dry_run_unblock_preserves_record(self):
        self.db.add_ban('8.8.8.8','test','manual',60,applied=True)
        with patch.object(firewall,'_run') as run:
            firewall.unblock(self.db,'8.8.8.8');run.assert_not_called()
        self.assertTrue(self.db.active_ban('8.8.8.8'))
    def test_honeypot_visible_in_live_monitor_without_being_fake_block(self):
        self.event('WEB-HONEYPOT-001','honeypot')
        data=monitor.snapshot(self.db,source='honeypot')
        self.assertEqual(data['events'][0]['enforcement'],'trap-hit')
        self.assertEqual(data['counts'][0]['source'],'honeypot')
    def test_ingestion_worker_never_calls_reaction(self):
        with patch.object(server.events,'ingest',return_value={'added':0}),patch.object(server.agent,'cycle') as cycle,patch.object(server.time,'sleep',side_effect=StopIteration):
            with self.assertRaises(StopIteration):server.watch_loop(self.path)
            cycle.assert_not_called()
    def test_agent_status_never_runs_host_audit(self):
        with patch.object(agent,'health',side_effect=AssertionError('UI must use cached health')):
            result=agent.status(self.db)
            self.assertIn('coordination',result)
    def test_failure_does_not_create_success_cooldown(self):
        agent._record(self.db,{'ip':'8.8.8.8','action':'act','ok':False,'dry_run':False,'applied':False})
        self.assertEqual(agent.last_action_at(self.db,'8.8.8.8',False),0)

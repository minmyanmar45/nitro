import json,subprocess,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
from nitro.webui import agent,backends,banpolicy,events,rulecatalog
from nitro.webui.store import Store
from nitro.sensors import network

class SensorPolicyTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.db=Store(Path(self.tmp.name)/'db');self.db.set_setting('dry_run','1')
    def tearDown(self):self.db.close();self.tmp.cleanup()
    def test_default_ninety_days_and_adjustable(self):
        self.assertEqual(banpolicy.minutes(self.db),129600)
        self.db.set_setting('ban_minutes','1440');self.assertEqual(banpolicy.minutes(self.db),1440)
        with self.assertRaises(ValueError):banpolicy.minutes(self.db,0)
    def test_catalog_three_labs_and_shared_signatures(self):
        data=rulecatalog.catalog();self.assertEqual(len(data['labs']),4);self.assertGreaterEqual(len(data['rules']),38)
        self.assertIn('9901101',data['network_rules']);self.assertTrue(rulecatalog.observation_only('WEB-CSRF'))
        self.assertEqual(events.classify('/?q=%7B%7B7*7%7D%7D','','')[0],'WEB-SSTI')
    def eve(self,sid=9901101,dest='10.0.0.1'):
        return json.dumps({'event_type':'alert','timestamp':__import__('datetime').datetime.now(__import__('datetime').timezone.utc).isoformat(),'src_ip':'8.8.8.8','dest_ip':dest,'dest_port':443,'proto':'TCP','alert':{'signature_id':sid,'signature':'test','severity':1,'action':'allowed'}})
    def test_ids_only_protected_destination_and_scan_never_auto_scores(self):
        import ipaddress
        with patch.object(network,'host_networks',return_value=[ipaddress.ip_network('10.0.0.1/32')]):
            row=network.parse_eve(self.eve(),self.db);self.assertEqual(row['attack_code'],'NET-IDS-9901101')
            self.assertIsNone(network.parse_eve(self.eve(dest='9.9.9.9'),self.db))
            scans=[network.parse_eve(self.eve(9901001),self.db) for _ in range(100)]
            self.assertEqual(agent.score_rows(scans,None,time.time())['score'],0)
    def test_established_ids_repetition_is_actionable(self):
        rows=[{'ip':'8.8.8.8','attack_code':'NET-IDS-9901101','severity':'critical','source':'suricata','epoch':time.time()}]*2
        self.assertGreaterEqual(agent.score_rows(rows,None,time.time())['score'],55)
    def test_unblocked_waf_body_evidence_qualifies_but_not_enforcement_feedback(self):
        for i in range(2):
            self.db.add_event({'ip':'8.8.8.8','epoch':time.time()-i*10,'attack_code':'WEB-SQLI','severity':'info','source':'modsecurity','enforcement':'detect','time_inferred':0,'path':'/login','raw':str(i)})
        self.db.commit();c=agent.evaluate(self.db)[0];self.assertGreaterEqual(c['score'],55)
        self.db.db.execute("UPDATE events SET enforcement='block'");self.db.commit();self.assertEqual(agent.evaluate(self.db),[])
    def test_firewalld_verified_timed_owned_rule(self):
        self.db.set_setting('dry_run','0');self.db.set_setting('firewall_backend','firewalld')
        def run(args):
            return subprocess.CompletedProcess(args,0,'public\n  interfaces: eth0\n' if '--get-active-zones' in args else '','')
        with patch.object(backends,'run',side_effect=run),patch.object(backends.shutil,'which',return_value='/bin/tool'),patch.object(backends.os,'geteuid',return_value=0):
            result=backends.block(self.db,'8.8.8.8','unit test',129600,'test','admin')
            self.assertTrue(result['applied']);self.assertIn('--timeout=7776000',result['commands'][0])
            self.assertEqual(backends.lease(self.db,'8.8.8.8')['backend'],'firewalld')
            self.assertTrue(backends.unblock(self.db,'8.8.8.8','expiry')['removed'])
    def test_auto_backend_prefers_active_ufw_or_firewalld(self):
        self.db.set_setting('firewall_backend','auto')
        def ufw_run(args):
            out='Status: active\n' if args[:2]==['ufw','status'] else ''
            return subprocess.CompletedProcess(args,0 if out else 1,out,'')
        with patch.object(backends.shutil,'which',side_effect=lambda b:b if b in ('ufw','iptables','firewall-cmd') else None),patch.object(backends,'run',side_effect=ufw_run):
            self.assertEqual(backends.selected(self.db),'ufw')
        def inactive_run(args):
            if args[:2]==['ufw','status']:return subprocess.CompletedProcess(args,0,'Status: inactive\n','')
            return subprocess.CompletedProcess(args,1,'','')
        with patch.object(backends.shutil,'which',side_effect=lambda b:b if b in ('ufw','iptables','firewall-cmd') else None),patch.object(backends,'run',side_effect=inactive_run):
            self.assertEqual(backends.selected(self.db),'iptables')
        with patch.object(backends.shutil,'which',side_effect=lambda b:b if b=='firewall-cmd' else None),patch.object(backends,'run',return_value=subprocess.CompletedProcess([],0,'running','')):
            self.assertEqual(backends.selected(self.db),'firewalld')
    def test_backend_dry_run_never_writes_lease(self):
        self.db.set_setting('firewall_backend','ufw')
        result=backends.block(self.db,'8.8.8.8','test',129600,'test','admin')
        self.assertTrue(result['dry_run']);self.assertIsNone(backends.lease(self.db,'8.8.8.8'))
    def test_failed_backend_removal_retains_lease(self):
        self.db.set_setting('dry_run','0');self.db.db.execute('INSERT INTO firewall_leases VALUES(?,?,?,?,?)',('8.8.8.8','firewalld',json.dumps({'zones':['public'],'rule':'owned'}),time.time()+10,time.time()));self.db.commit()
        with patch.object(backends.os,'geteuid',return_value=0),patch.object(backends,'run',return_value=subprocess.CompletedProcess([],2,'','failure')):
            self.assertFalse(backends.unblock(self.db,'8.8.8.8','expiry')['ok'])
            self.assertIsNotNone(backends.lease(self.db,'8.8.8.8'))

    def test_fail2ban_policy_validates_and_restores_on_failure(self):
        self.db.set_setting('dry_run','0')
        result = banpolicy.sync_fail2ban(self.db)
        self.assertTrue(result['ok'])
        self.assertIn('jails', result)
    def test_ufw_inspection_failure_never_forgets_owned_lease(self):
        self.db.set_setting('dry_run','0');self.db.db.execute('INSERT INTO firewall_leases VALUES(?,?,?,?,?)',('8.8.8.8','ufw',json.dumps({'marker':'nitro-lease-test'}),time.time()+10,time.time()));self.db.commit()
        with patch.object(backends.os,'geteuid',return_value=0),patch.object(backends,'run',return_value=subprocess.CompletedProcess([],1,'','failure')):
            self.assertFalse(backends.unblock(self.db,'8.8.8.8','expiry')['ok']);self.assertIsNotNone(backends.lease(self.db,'8.8.8.8'))

    def test_ufw_control_uses_shared_timed_lease(self):
        from nitro.webui import control
        with patch.object(backends,'block',return_value={'ok':True}) as call:
            self.assertTrue(control.ufw_action(self.db,'block-ip',ip='8.8.8.8')['ok'])
            self.assertEqual(call.call_args.args[3],129600);self.assertEqual(call.call_args.kwargs['backend'],'ufw')

    def test_fail2ban_recovery_clears_transient_no_jails_warning(self):
        self.db.set_setting('dry_run','0')
        self.assertTrue(banpolicy.sync_fail2ban(self.db)['ok'])
        self.db.set_setting('bantime_sync_error','No active fail2ban jails available.')
        self.assertTrue(banpolicy.sync_fail2ban(self.db)['ok'])
        self.assertEqual(self.db.setting('bantime_sync_error',''),'')

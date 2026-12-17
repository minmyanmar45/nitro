import json,subprocess,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
from nitro.webui import countrygate as gate,events
from nitro.webui.store import Store

class CountryGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.db=Store(Path(self.tmp.name)/'db');self.db.set_setting('dry_run','0')
    def tearDown(self):self.db.close();self.tmp.cleanup()
    def test_myanmar_immutable_and_country_validation(self):
        self.assertEqual(gate.allowed(['SG','TH','SG']),['MM','SG','TH'])
        for values in (['XX'],['SG"}'],None,'SG'):
            with self.assertRaises(ValueError):gate.allowed(values)
    def test_installed_but_off_by_default_no_enforcement(self):
        state=gate.status(self.db);self.assertFalse(state['origin_enabled']);self.assertFalse(state['edge_enabled']);self.assertEqual(state['allowed'],['MM'])
        with patch.object(gate,'origin_apply') as apply:gate.reconcile(self.db);apply.assert_not_called()
    def test_dry_run_no_state_or_firewall_mutations(self):
        self.db.set_setting('dry_run','1')
        with patch.object(gate,'origin_apply') as origin,patch.object(gate,'edge_apply') as edge:
            result=gate.action(self.db,{'target':'origin','enabled':True,'allowed':['TH']},'admin','8.8.8.8')
            self.assertTrue(result['dry_run']);self.assertIn('MM',result['allowed']);origin.assert_not_called();edge.assert_not_called();self.assertFalse(gate.status(self.db)['origin_enabled'])
    def test_origin_dual_stack_preserves_admin_cloudflare_and_established(self):
        from nitro.sensors import network
        commands=[]
        def run(argv,input=None):commands.append((argv,input));return subprocess.CompletedProcess(argv,0,'','')
        with patch.object(gate.os,'geteuid',return_value=0),patch.object(gate.shutil,'which',return_value='/bin/tool'),patch.object(gate,'ranges',side_effect=lambda store,cc,v:['1.1.1.0/24'] if v==4 else ['2001:4860::/32']),patch.object(gate,'run',side_effect=run),patch.object(gate,'check',return_value=True),patch.object(network,'host_networks',return_value=[]):
            gate.origin_apply(self.db,['MM'],True,['8.8.8.8/32','2001:4860:1234::/48'])
        scripts='\n'.join(text or '' for _,text in commands)
        self.assertIn('add nitro_geo_allow4_stage 8.8.8.8/32',scripts);self.assertIn('173.245.48.0/20',scripts);self.assertIn('ESTABLISHED,RELATED -j RETURN',scripts)
        self.assertIn('ip6tables-restore',[args[0] for args,_ in commands]);self.assertIn('! --match-set nitro_geo_allow6 src -j DROP',scripts)
        self.assertNotIn('-F INPUT',scripts);self.assertNotIn('-j ACCEPT',scripts)
    def test_feed_failure_before_any_rule_change(self):
        with patch.object(gate.os,'geteuid',return_value=0),patch.object(gate.shutil,'which',return_value='/bin/tool'),patch.object(gate,'ranges',side_effect=ValueError('bad feed')),patch.object(gate,'run') as command:
            with self.assertRaises(ValueError):gate.origin_apply(self.db,['MM'],True,[])
            command.assert_not_called()
    def test_edge_rule_is_separate_and_country_expression_has_management_exception(self):
        from nitro.webui import cloudflare
        self.db.set_setting('cf_enabled','1');self.db.set_setting('cf_control_enabled','1');self.db.set_setting('cf_zone_id','a'*32)
        current={'id':'ruleset','rules':[{'id':'foreign','ref':'another-owner'},{'id':'our-ip-list','ref':cloudflare.REF}]}
        with patch.object(cloudflare,'ruleset',return_value=current),patch.object(cloudflare,'request',return_value={}) as request:
            gate.edge_apply(self.db,['MM','SG'],True,['8.8.8.8/32'])
            args=request.call_args.args;self.assertTrue(args[1].endswith('/rules'));self.assertEqual(args[2],'POST');self.assertEqual(args[3]['ref'],gate.REF)
            self.assertEqual(args[3]['expression'],'not (ip.src.country in {"MM" "SG"}) and not (ip.src in {8.8.8.8/32})')
    def test_disable_edge_removes_only_owned_rule(self):
        from nitro.webui import cloudflare
        self.db.set_setting('cf_enabled','1');self.db.set_setting('cf_control_enabled','1');self.db.set_setting('cf_zone_id','a'*32)
        with patch.object(cloudflare,'ruleset',return_value={'id':'set','rules':[{'id':'owned','ref':gate.REF},{'id':'foreign','ref':'other'}]}),patch.object(cloudflare,'request',return_value={}) as request:
            gate.edge_apply(self.db,['MM'],False,[]);self.assertTrue(request.call_args.args[1].endswith('/rules/owned'));self.assertEqual(request.call_args.args[2],'DELETE')
    def test_action_retains_old_policy_and_attempts_rollback_on_failure(self):
        with patch.object(gate,'origin_apply',side_effect=[RuntimeError('failed'),None]) as apply:
            with self.assertRaises(RuntimeError):gate.action(self.db,{'target':'origin','enabled':True,'allowed':['SG']},'admin','8.8.8.8')
            self.assertFalse(gate.status(self.db)['origin_enabled']);self.assertEqual(apply.call_count,2);self.assertFalse(apply.call_args.args[2])
    def test_shared_selection_cannot_silently_diverge(self):
        self.db.set_setting('geo_gate_edge','1')
        with self.assertRaises(ValueError):gate.action(self.db,{'target':'origin','enabled':True,'allowed':['SG']},'admin','8.8.8.8')
    def test_dataset_empty_malformed_or_entire_internet_rejected(self):
        for value in ('','0.0.0.0/0','2001:4860::/32','not a cidr','10.0.0.0/8'):
            with self.assertRaises(ValueError):gate.parse_feed(value,4)
    def test_geo_drop_log_appears_in_live_defense(self):
        line='Dec 14 12:00:00 host kernel: NITRO_GEO_DROP IN=eth0 SRC=8.8.8.8 DST=1.1.1.1 PROTO=TCP SPT=2222 DPT=443'
        row=events.parse_line(line);self.assertEqual(row['enforcement'],'block');self.assertEqual(row['source'],'iptables')

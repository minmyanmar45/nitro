import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from nitro.webui import firewall_workspace as ws, firewall_rules as rules, auth, server
from nitro.webui.store import Store


class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.store=Store(Path(self.tmp.name)/'db');ws.schema(self.store)
    def tearDown(self):self.store.close();self.tmp.cleanup()
    def add(self,**data):return rules.add_filter_rule(self.store,{'action':'allow','protocol':'tcp','dst_port':'443',**data},'admin')['id']
    def test_objects_are_validated_unique_and_never_implicitly_change_policies(self):
        rid=self.add(src_ip='192.0.2.20/32')
        result=ws.save_object(self.store,{'kind':'address','name':'Office admin','value':'192.0.2.20'},'admin')
        self.assertEqual(ws.objects(self.store)[0]['value'],'192.0.2.20/32')
        ws.save_object(self.store,{'id':result['id'],'kind':'address','name':'Office admin','value':'192.0.2.30'},'admin')
        self.assertEqual(rules.list_filter_rules(self.store)[0]['src_ip'],'192.0.2.20/32')
        with self.assertRaises(ValueError):ws.save_object(self.store,{'kind':'address','name':'office ADMIN','value':'192.0.2.10'},'admin')
        for bad in [{'kind':'address','name':'IPv6','value':'::1'},{'kind':'service','name':'No ports','value':'any','protocol':'tcp'},{'kind':'service','name':'Bad port','value':'443;touch /tmp/bad','protocol':'tcp'}]:
            with self.assertRaises(ValueError):ws.save_object(self.store,bad,'admin')
        ws.save_object(self.store,{'kind':'service','name':'Web','value':'80,443,8000:8010','protocol':'tcp'},'admin')
        self.assertEqual(len(ws.objects(self.store)),2)
    def test_edit_keeps_identity_created_state_and_uses_shared_validator(self):
        rid=self.add();row=rules.list_filter_rules(self.store)[0]
        ws.edit(self.store,'rule',rid,{'dst_port':'8443','enabled':False},'admin')
        updated=rules.list_filter_rules(self.store)[0]
        self.assertEqual(updated['id'],rid);self.assertEqual(updated['created'],row['created']);self.assertEqual(updated['dst_port'],'8443');self.assertFalse(updated['enabled'])
        with self.assertRaises(ValueError):ws.edit(self.store,'rule',rid,{'dst_port':'99999'},'admin')
        self.assertEqual(rules.list_filter_rules(self.store)[0]['dst_port'],'8443')
        self.assertFalse(rules.add_filter_rule(self.store,{'order':'invalid'},'admin')['ok'])
    def test_clone_is_off_append_order_is_stable_and_move_stays_in_direction(self):
        first=self.add(comment='first');second=self.add(comment='second');other=self.add(chain='forward')
        result=ws.clone(self.store,'rule',first,'admin');copy=ws._row(self.store,'rule',result['id']);self.assertFalse(copy['enabled'])
        self.assertGreater(copy['rule_order'],ws._row(self.store,'rule',second)['rule_order'])
        ws.move(self.store,'rule',second,'up','admin')
        rows=[r for r in rules.list_filter_rules(self.store) if r['chain']=='input'];self.assertEqual([r['id'] for r in rows],[second,first,copy['id']])
        self.assertEqual(ws._row(self.store,'rule',other)['chain'],'forward')
        self.assertFalse(ws.move(self.store,'rule',second,'up','admin')['changed'])
    def test_nat_edit_clone_and_order_share_validation(self):
        body={'nat_type':'dnat','protocol':'tcp','dst_ip':'203.0.113.10','dst_port':'8443','to_ip':'10.0.0.10','to_port':'443'}
        rid=rules.add_nat_rule(self.store,body,'admin')['id'];copy=ws.clone(self.store,'nat',rid,'admin')['id']
        ws.edit(self.store,'nat',rid,{'to_ip':'10.0.0.20'},'admin');self.assertEqual(ws._row(self.store,'nat',rid)['to_ip'],'10.0.0.20')
        with self.assertRaises(ValueError):ws.edit(self.store,'nat',rid,{'to_ip':'::1'},'admin')
        ws.move(self.store,'nat',copy,'up','admin');self.assertEqual(rules.list_nat_rules(self.store)[0]['id'],copy)
        self.assertFalse(ws._row(self.store,'nat',copy)['enabled'])
    def packet(self,**data):return {'chain':'input','protocol':'tcp','src_ip':'192.0.2.20','dst_ip':'203.0.113.10','src_port':53000,'dst_port':443,**data}
    def test_lookup_sequence_range_default_and_conditional_matches(self):
        first=self.add(action='drop',src_ip='192.0.2.0/24',dst_port='440:450')
        second=self.add(action='allow')
        result=ws.lookup(self.store,self.packet());self.assertEqual(result['matched_id'],first);self.assertEqual(result['outcome'],'drop')
        ws.move(self.store,'rule',second,'up','admin');result=ws.lookup(self.store,self.packet());self.assertEqual(result['matched_id'],second);self.assertIn('remaining',result['outcome'])
        ws.edit(self.store,'rule',second,{'time_days':'mon'},'admin');result=ws.lookup(self.store,self.packet());self.assertTrue(result['conditional']);self.assertIsNone(result['matched_id'])
        result=ws.lookup(self.store,self.packet(protocol='udp'));self.assertEqual(result['default'],'drop');self.assertEqual(result['possible_ids'],[])
    def test_missing_interface_and_advanced_context_do_not_produce_false_verdict(self):
        self.add(in_iface='ens3');result=ws.lookup(self.store,self.packet());self.assertTrue(result['conditional'])
        result=ws.lookup(self.store,self.packet(in_iface='ens3'));self.assertIsNotNone(result['matched_id'])
        result=ws.lookup(self.store,self.packet(in_iface='ens4'));self.assertEqual(result['possible_ids'],[])
        with self.assertRaises(ValueError):ws.lookup(self.store,self.packet(src_ip='192.0.2.0/24'))
        with self.assertRaises(ValueError):ws.lookup(self.store,self.packet(dst_port=99999))
    def test_toggle_clears_apply_marker_and_edit_retains_latest_state(self):
        rid=self.add();self.store.db.execute('UPDATE firewall_filter_rules SET applied=1');self.store.db.commit()
        rules.toggle_filter_rule(self.store,rid,False,'admin');ws.edit(self.store,'rule',rid,{'comment':'updated'},'admin')
        row=ws._row(self.store,'rule',rid);self.assertFalse(row['enabled']);self.assertFalse(row['applied'])
        nid=rules.add_nat_rule(self.store,{'nat_type':'redirect','protocol':'tcp','dst_port':'8081','to_port':'8080'},'admin')['id']
        self.store.db.execute('UPDATE firewall_nat_rules SET applied=1');self.store.db.commit()
        rules.toggle_nat_rule(self.store,nid,False,'admin');self.assertFalse(ws._row(self.store,'nat',nid)['applied'])

    def test_incompatible_matches_are_rejected_before_saving(self):
        invalid=[{'chain':'input','out_iface':'eth0'},{'chain':'output','in_iface':'eth0'},
                 {'protocol':'icmp','dst_port':'443'},{'protocol':'tcp','icmp_type':'echo-request'},{'time_days':','},{'time_days':'mondaygarbage'},{'rate_limit':'0/minute'}]
        for data in invalid:
            self.assertFalse(rules.add_filter_rule(self.store,data,'admin')['ok'],data)
        self.assertEqual(rules.list_filter_rules(self.store),[])

    def test_lookup_limit_never_claims_default_for_unchecked_rules(self):
        rows=[{'id':i,'enabled':1,'chain':'input','protocol':'udp','action':'drop'} for i in range(1001)]
        with patch.object(rules,'list_filter_rules',return_value=rows):
            result=ws.lookup(self.store,self.packet())
        self.assertTrue(result['truncated']);self.assertTrue(result['conditional']);self.assertIsNone(result['matched_id'])
        self.assertEqual(len(result['trace']),1000)

    def test_actions_diagnostics_and_lookup_never_execute_firewall_commands(self):
        with patch('nitro.webui.firewall_rules.subprocess.run') as execute:
            rid=self.add(protocol='any',dst_port='');self.add();ws.clone(self.store,'rule',rid,'admin')
            self.assertTrue(any('shadow' in c['title'] for c in ws.diagnostics(self.store)))
            ws.snapshot(self.store);ws.lookup(self.store,self.packet());execute.assert_not_called()
        with self.assertRaises(ValueError):ws.action(self.store,{'action':'edit','kind':'sqlite_master','id':1,'data':{}},'admin')


class WorkspaceApiTests(unittest.TestCase):
    def test_auth_csrf_and_draft_only_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            db=Path(tmp)/'db'
            with Store(db) as store:
                auth.seed_admin(store,password='Unique-workspace-test!1');store.db.execute('UPDATE users SET must_change=0');store.db.commit()
            service=server.make_server('127.0.0.1',0,db);thread=threading.Thread(target=service.serve_forever,daemon=True);thread.start();client=http.client.HTTPConnection('127.0.0.1',service.server_port,timeout=5)
            def call(method,path,body=None,headers=None):
                client.request(method,path,body=json.dumps(body) if body is not None and method=='POST' else None,headers={'Content-Type':'application/json',**(headers or {})});response=client.getresponse();raw=response.read();return response.status,json.loads(raw),response
            try:
                for method,path in [('GET','/api/firewall/workspace'),('POST','/api/firewall/workspace/action'),('POST','/api/firewall/lookup')]:self.assertEqual(call(method,path,{})[0],401)
                code,data,response=call('POST','/api/login',{'username':auth.DEFAULT_ADMIN,'password':'Unique-workspace-test!1'});cookie=response.getheader('Set-Cookie').split(';')[0]
                code,me,_=call('GET','/api/me',headers={'Cookie':cookie});headers={'Cookie':cookie,'X-CSRF-Token':me['csrf']}
                self.assertEqual(call('POST','/api/firewall/workspace/action',{'action':'object-save'},headers={'Cookie':cookie})[0],403)
                with patch('nitro.webui.firewall_rules.subprocess.run') as execute:
                    code,result,_=call('POST','/api/firewall/workspace/action',{'action':'object-save','data':{'kind':'service','name':'App','protocol':'tcp','value':'8443'}},headers);self.assertEqual(code,200)
                    self.assertEqual(call('GET','/api/firewall/workspace',headers=headers)[1]['objects'][0]['name'],'App');execute.assert_not_called()
                self.assertEqual(call('POST','/api/firewall/workspace/action',{'action':'edit','kind':'bad','id':1,'data':{}},headers)[0],400)
                self.assertEqual(call('POST','/api/firewall/lookup',{'src_ip':'wrong'},headers)[0],400)
                with Store(db) as store:store.db.execute('UPDATE users SET is_admin=0');store.db.commit()
                self.assertEqual(call('GET','/api/firewall/workspace',headers=headers)[0],403)
            finally:client.close();service.shutdown();service.server_close();thread.join()

class RateIsolationTests(unittest.TestCase):
    def test_logging_and_independent_rules_never_share_rate_buckets(self):
        first={'id':1,'chain':'input','protocol':'tcp','dst_port':'443','rate_limit':'10/minute'}
        second={**first,'id':2,'dst_port':'22','rate_limit':'30/minute'}
        def name(row,logging=False):
            args=rules._match_args(row,logging=logging)
            return args[args.index('--hashlimit-name')+1]
        names={name(first),name(first,True),name(second)}
        self.assertEqual(len(names),3);self.assertTrue(all(len(value)<16 for value in names))
        self.assertEqual(name(first),name(dict(first)))
        self.assertNotEqual(name(first),name({**first,'rate_limit':'20/minute'}))

import json
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from nitro.webui import quic, server, auth
from nitro.webui.store import Store
import threading
import http.client


class FakeFirewall:
    def __init__(self):
        self.rules={'iptables': [], 'ip6tables': []};self.calls=[];self.fail_v6=False
    def __call__(self,args):
        self.calls.append(args)
        tool=args[0];action=args[3];rules=self.rules[tool]
        if action=='-C':return subprocess.CompletedProcess(args,0 if quic.RULE in rules else 1,'','')
        if action=='-S':
            output='-P INPUT ACCEPT\n'+'\n'.join(shlex.join(['-A','INPUT']+rule) for rule in rules)
            return subprocess.CompletedProcess(args,0,output,'')
        if action=='-I':
            if tool=='ip6tables' and self.fail_v6:return subprocess.CompletedProcess(args,4,'','failed')
            rules.insert(0,args[6:])
        elif action=='-D':rules.remove(args[5:])
        else:raise AssertionError(args)
        return subprocess.CompletedProcess(args,0,'','')


class QuicTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.store=Store(Path(self.temp.name)/'db')
        self.store.set_setting('dry_run','0');self.fw=FakeFirewall()
        self.patches=[patch.object(quic,'run',side_effect=self.fw),patch.object(quic.shutil,'which',return_value='/sbin/tool'),patch.object(quic,'ipv6_enabled',return_value=True),patch.object(quic.os,'geteuid',return_value=0)]
        for p in self.patches:p.start()
    def tearDown(self):
        for p in reversed(self.patches):p.stop()
        self.store.close();self.temp.cleanup()
    def test_new_deployment_never_enables_or_mutates_policy(self):
        quic.reconcile(self.store);self.assertEqual(self.fw.calls,[])
        result=quic.status(self.store);self.assertFalse(result['configured']);self.assertFalse(result['blocked'])
    def test_both_families_are_verified_and_other_rules_survive_toggle(self):
        tcp=['-p','tcp','--dport','443','-j','ACCEPT']
        for rules in self.fw.rules.values():rules.append(tcp)
        result=quic.change(self.store,True,'admin');self.assertTrue(result['blocked']);self.assertTrue(result['applied'])
        for rules in self.fw.rules.values():self.assertEqual(rules,[quic.RULE,tcp])
        result=quic.change(self.store,False,'admin');self.assertFalse(result['blocked'])
        for rules in self.fw.rules.values():self.assertEqual(rules,[tcp])
        self.assertEqual(self.store.setting('quic_block_enabled'),'0')
    def test_second_family_failure_rolls_back_first_and_keeps_policy(self):
        self.fw.fail_v6=True
        with self.assertRaises(ValueError):quic.change(self.store,True,'admin')
        self.assertFalse(self.fw.rules['iptables']);self.assertIsNone(self.store.setting('quic_block_enabled'))
    def test_failed_reposition_does_not_duplicate_existing_owned_rule(self):
        self.fw.rules['iptables']=[['-j','ACCEPT'],quic.RULE]
        self.fw.fail_v6=True
        with self.assertRaises(ValueError):quic.change(self.store,True,'admin')
        self.assertEqual(self.fw.rules['iptables'].count(quic.RULE),1)
    def test_preview_never_writes_rules_or_policy(self):
        self.store.set_setting('dry_run','1');result=quic.change(self.store,True,'admin')
        self.assertTrue(result['dry_run']);self.assertFalse(result['applied']);self.assertIsNone(self.store.setting('quic_block_enabled'))
        self.assertFalse(any(c[3] in ['-I','-D'] for c in self.fw.calls))
    def test_invalid_values_and_missing_ipv6_backend_cannot_partially_apply(self):
        for value in [None,1,'true',[],{}]:
            with self.assertRaises(ValueError):quic.change(self.store,value,'admin')
        with patch.object(quic.shutil,'which',side_effect=lambda name:None if name=='ip6tables' else '/sbin/iptables'):
            with self.assertRaises(ValueError):quic.change(self.store,True,'admin')
        self.assertFalse(self.fw.rules['iptables'])
    def test_reconcile_restores_after_reload_and_is_idempotent(self):
        quic.change(self.store,True,'admin');quic.reconcile(self.store)
        self.assertEqual(len(self.fw.rules['iptables']),1)
        self.fw.rules['iptables'].clear();quic.reconcile(self.store)
        self.assertTrue(quic.status(self.store)['blocked'])
        self.store.set_setting('dry_run','1');self.fw.rules['iptables'].clear();quic.reconcile(self.store)
        self.assertFalse(self.fw.rules['iptables'])
    def test_preceding_accept_is_not_reported_as_effective_and_reconcile_repairs_order(self):
        quic.change(self.store,True,'admin');self.fw.rules['iptables'].insert(0,['-j','ACCEPT'])
        self.assertFalse(quic.status(self.store)['blocked'])
        quic.reconcile(self.store);self.assertTrue(quic.status(self.store)['blocked'])
        self.assertEqual(self.fw.rules['iptables'][1],['-j','ACCEPT'])
    def test_kernel_without_ipv6_requires_only_ipv4(self):
        with patch.object(quic,'ipv6_enabled',return_value=False):
            result=quic.change(self.store,True,'admin')
        self.assertTrue(result['blocked']);self.assertEqual(len(result['families']),1)


class QuicApiTests(unittest.TestCase):
    def test_admin_and_csrf_required_and_read_never_changes_rules(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/'db'
            with Store(db) as s:
                auth.seed_admin(s,password='Unshared-test-password!1')
                s.db.execute('UPDATE users SET must_change=0');s.db.commit()
            httpd=server.make_server('127.0.0.1',0,db);thread=threading.Thread(target=httpd.serve_forever,daemon=True);thread.start()
            c=http.client.HTTPConnection('127.0.0.1',httpd.server_port,timeout=5)
            try:
                for method in ['GET','POST']:
                    c.request(method,'/api/settings/quic',body='{}' if method=='POST' else None)
                    r=c.getresponse();r.read();self.assertEqual(r.status,401)
                for path,method in [('/api/settings/http3','GET'),('/api/settings/http3','POST'),('/api/cloudflare/http3','GET')]:
                    c.request(method,path,body='{}' if method=='POST' else None)
                    r=c.getresponse();r.read();self.assertEqual(r.status,401)
                c.request('POST','/api/login',body=json.dumps({'username':auth.DEFAULT_ADMIN,'password':'Unshared-test-password!1'}),headers={'Content-Type':'application/json'})
                r=c.getresponse();cookie=r.getheader('Set-Cookie').split(';')[0];r.read();self.assertEqual(r.status,200)
                with patch.object(quic,'status',return_value={'ok':True,'blocked':False}),patch.object(quic,'change') as change:
                    c.request('GET','/api/settings/quic',headers={'Cookie':cookie});r=c.getresponse();r.read();self.assertEqual(r.status,200)
                    c.request('POST','/api/settings/quic',body='{"blocked":true}',headers={'Cookie':cookie,'Content-Type':'application/json'});r=c.getresponse();r.read();self.assertEqual(r.status,403)
                    change.assert_not_called()
                c.request('GET','/api/me',headers={'Cookie':cookie});r=c.getresponse();csrf=json.loads(r.read())['csrf']
                with patch.object(quic,'change',return_value={'ok':True,'applied':True}) as change:
                    c.request('POST','/api/settings/quic',body='{"blocked":true}',headers={'Cookie':cookie,'Content-Type':'application/json','X-CSRF-Token':csrf});r=c.getresponse();r.read();self.assertEqual(r.status,410)
                    change.assert_not_called()
                with patch('nitro.webui.http3.change',return_value={'ok':True,'value':'off'}) as origin, patch('nitro.webui.cloudflare.change_http3',return_value={'ok':True,'value':'off'}) as edge:
                    for path,body in [('/api/settings/http3',{'value':'off'}),('/api/cloudflare/action',{'action':'http3','value':'off'})]:
                        c.request('POST',path,body=json.dumps(body),headers={'Cookie':cookie,'Content-Type':'application/json'});r=c.getresponse();r.read();self.assertEqual(r.status,403)
                        c.request('POST',path,body=json.dumps(body),headers={'Cookie':cookie,'Content-Type':'application/json','X-CSRF-Token':csrf});r=c.getresponse();r.read();self.assertEqual(r.status,200)
                    self.assertEqual(origin.call_args.args[1:],('off',auth.DEFAULT_ADMIN));self.assertEqual(edge.call_args.args[1:],('off',auth.DEFAULT_ADMIN))
                with Store(db) as s:s.db.execute('UPDATE users SET is_admin=0');s.db.commit()
                c.request('GET','/api/settings/quic',headers={'Cookie':cookie});r=c.getresponse();r.read();self.assertEqual(r.status,403)
            finally:c.close();httpd.shutdown();httpd.server_close();thread.join()

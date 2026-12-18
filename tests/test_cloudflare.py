import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock
from nitro.webui import cloudflare as cf, firewall, agent
from nitro.webui.store import Store

ZONE='a'*32


class CloudflareTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.store=Store(Path(self.tmp.name)/'test.db')
        self.store.set_setting('cf_zone_id',ZONE)
        self.store.set_setting('cf_enabled','1')
        self.store.set_setting('cf_control_enabled','1')
        self.store.set_setting('dry_run','1')

    def tearDown(self):
        self.store.close();self.tmp.cleanup()

    def test_connect_keeps_token_private_and_scopes_zone(self):
        with mock.patch.object(cf,'request',side_effect=[{'result':{'status':'active'}},{'result':{'id':ZONE,'name':'example.com'}}]):
            result=cf.connect(self.store,{'zone_id':ZONE,'api_token':'test-secret','control_enabled':True},'admin')
        self.assertTrue(result['token_saved']);self.assertNotIn('test-secret',json.dumps(result))
        self.assertEqual(os.stat(cf.token_path(self.store)).st_mode & 0o777,0o600)
        self.assertEqual(cf.token(self.store),'test-secret')
        audit=self.store.audit_rows() if hasattr(self.store,'audit_rows') else []
        self.assertNotIn('test-secret',json.dumps(audit))

    def test_failed_connect_preserves_existing_connection(self):
        cf.token_path(self.store).write_text('old-token')
        with mock.patch.object(cf,'request',side_effect=cf.CloudflareError('denied')):
            with self.assertRaises(cf.CloudflareError):cf.connect(self.store,{'zone_id':ZONE,'api_token':'new-token'},'admin')
        self.assertEqual(cf.token(self.store),'old-token')

    def test_invalid_zone_never_makes_network_request(self):
        with mock.patch.object(cf,'request') as request:
            with self.assertRaises(cf.CloudflareError):cf.connect(self.store,{'zone_id':'../../foo','api_token':'x'},'admin')
            request.assert_not_called()

    def test_dry_run_makes_no_provider_mutation(self):
        with mock.patch.object(cf,'ruleset',return_value={'id':'rs','rules':[]}),mock.patch.object(cf,'request') as request:
            result=cf.change_ip(self.store,'8.8.8.8',False,'admin')
        self.assertTrue(result['dry_run']);self.assertFalse(result['applied']);request.assert_not_called()

    def test_append_preserves_other_customer_rules(self):
        self.store.set_setting('dry_run','0')
        current={'id':'rs','rules':[{'id':'customer','expression':'true','action':'skip'},
            {'id':'owned','ref':cf.REF,'action':'block','expression':'ip.src in {9.9.9.9}'}]}
        with mock.patch.object(cf,'ruleset',return_value=current),mock.patch.object(cf,'request',return_value={'success':True}) as request:
            cf.change_ip(self.store,'8.8.8.8',False,'admin')
        args=request.call_args.args
        self.assertEqual(args[2],'PATCH');self.assertTrue(args[1].endswith('/rs/rules/owned'))
        self.assertEqual(args[3]['expression'],'ip.src in {8.8.8.8 9.9.9.9}')
        self.assertNotIn('customer',json.dumps(args[3]))

    def test_removing_final_ip_deletes_owned_rule_only(self):
        self.store.set_setting('dry_run','0')
        current={'id':'rs','rules':[{'id':'owned','ref':cf.REF,'action':'block','expression':'ip.src in {8.8.8.8}'}]}
        with mock.patch.object(cf,'ruleset',return_value=current),mock.patch.object(cf,'request',return_value={}) as request:
            cf.change_ip(self.store,'8.8.8.8',True,'admin')
        self.assertEqual(request.call_args.args[2],'DELETE')

    def test_external_modification_is_not_overwritten(self):
        current={'id':'rs','rules':[{'id':'owned','ref':cf.REF,'action':'block','expression':'ip.src.country eq "US"'}]}
        with mock.patch.object(cf,'ruleset',return_value=current),mock.patch.object(cf,'request') as request:
            with self.assertRaises(cf.CloudflareError):cf.change_ip(self.store,'8.8.8.8',False,'admin')
            request.assert_not_called()

    def test_cloudflare_proxy_is_protected_even_when_disconnected(self):
        self.store.set_setting('cf_enabled','0')
        self.assertTrue(cf.is_proxy_ip(self.store,'173.245.48.1'))
        self.assertIn('Cloudflare proxy network',firewall.guard_reasons(self.store,'173.245.48.1'))
        self.assertFalse(firewall.block(self.store,'173.245.48.1','test')['ok'])
        with self.assertRaises(cf.CloudflareError):cf.change_ip(self.store,'173.245.48.1',False,'admin')

    def test_private_and_allowlisted_ips_cannot_be_edge_banned(self):
        self.store.set_setting('agent_allowlist','8.8.8.8')
        for ip in ('127.0.0.1','192.168.1.1','8.8.8.8'):
            with self.assertRaises(cf.CloudflareError):cf.change_ip(self.store,ip,False,'admin')

    def test_disconnect_leaves_existing_remote_rules(self):
        cf.token_path(self.store).write_text('test')
        with mock.patch.object(cf,'request') as request:cf.disconnect(self.store,'admin');request.assert_not_called()
        self.assertFalse(cf.settings(self.store)['enabled']);self.assertFalse(cf.token_path(self.store).exists())

    def test_cloudflare_block_events_keep_action_rule_and_code(self):
        row={'clientIP':'8.8.8.8','datetime':'2026-12-13T09:00:00Z','action':'block',
             'clientRequestPath':'/search','clientRequestQuery':'q=union+select',
             'userAgent':'curl','ruleId':'123','rayName':'ray','source':'waf'}
        response={'data':{'viewer':{'zones':[{'firewallEventsAdaptive':[row]}]}}}
        with mock.patch.object(cf,'request',return_value=response):
            first=cf.sync_events(self.store);second=cf.sync_events(self.store)
        self.assertEqual(first['added'],1);self.assertEqual(second['added'],0)
        stored=self.store.query_events()[0]
        self.assertEqual(stored['source'],'cloudflare');self.assertEqual(stored['enforcement'],'block')
        self.assertEqual(stored['attack_code'],'WEB-SQLI');self.assertEqual(stored['rule_ref'],'123')

    def test_origin_firewall_still_blocks_direct_attacks_with_cloudflare_on(self):
        candidate={'web_attempt':True,'ssh_failures':0,'ip':'8.8.8.8','score':80,
                   'band':'act','count':4,'codes':{'WEB-SQLI':4}}
        detected={'iptables':True,'ip6tables':True}
        blocked={'ok':True,'applied':False,'dry_run':True}
        with mock.patch.object(firewall,'detect',return_value=detected), \
             mock.patch.object(firewall,'block',return_value=blocked) as block, \
             mock.patch.object(cf,'change_ip') as edge:
            result=agent._act(self.store,candidate,'agent')
        block.assert_called_once();edge.assert_not_called();self.assertTrue(result['ok'])
        self.store.set_setting('cf_auto_edge','1')
        with mock.patch.object(firewall,'detect',return_value=detected), \
             mock.patch.object(firewall,'block',return_value=blocked) as block, \
             mock.patch.object(cf,'change_ip',return_value={'ok':True,'applied':False,'dry_run':True}) as edge:
            agent._act(self.store,candidate,'agent')
        block.assert_called_once();edge.assert_called_once()

    def test_cloudflare_proxy_source_is_never_dropped_locally(self):
        candidate={'web_attempt':True,'ssh_failures':0,'ip':'173.245.48.1','score':80,
                   'band':'act','count':4,'codes':{'WEB-SQLI':4}}
        with mock.patch.object(firewall,'detect',return_value={'iptables':True,'ip6tables':True}), \
             mock.patch.object(firewall,'block') as block:
            result=agent._act(self.store,candidate,'agent')
        block.assert_not_called();self.assertFalse(result['applied'])

    def test_missing_dataset_is_reported_not_empty_success(self):
        with mock.patch.object(cf,'request',return_value={'data':{'viewer':{'zones':[]}}}):
            with self.assertRaises(cf.CloudflareError):cf.sync_events(self.store)

    def test_realip_dry_run_does_not_modify_host(self):
        with mock.patch.object(cf,'refresh_ranges',return_value=[__import__('ipaddress').ip_network('173.245.48.0/20')]):
            result=cf.install_realip(self.store,'admin')
        self.assertTrue(result['dry_run']);self.assertIn('real_ip_header CF-Connecting-IP;',result['snippet'])
        self.assertNotIn('0.0.0.0/0',result['snippet'])

    def test_ban_expiry_is_recorded_only_after_live_provider_change(self):
        with mock.patch.object(cf,'ruleset',return_value=None):cf.change_ip(self.store,'8.8.8.8',False,'admin',10)
        self.assertIsNone(self.store.db.execute("SELECT name FROM sqlite_master WHERE name='cloudflare_bans'").fetchone())
        self.store.set_setting('dry_run','0')
        with mock.patch.object(cf,'ruleset',return_value=None),mock.patch.object(cf,'request',return_value={}):
            cf.change_ip(self.store,'8.8.8.8',False,'admin',10)
        row=self.store.db.execute('SELECT * FROM cloudflare_bans').fetchone()
        self.assertGreater(row['expires'],time.time()+590)

    def test_expiry_pauses_with_dry_run_and_disconnect(self):
        cf.remember_expiry(self.store,'8.8.8.8',False,1)
        self.store.db.execute('UPDATE cloudflare_bans SET expires=0');self.store.commit()
        with mock.patch.object(cf,'change_ip') as change:
            self.assertEqual(cf.expire_blocks(self.store),0);change.assert_not_called()
            self.store.set_setting('dry_run','0')
            self.assertEqual(cf.expire_blocks(self.store),1)
            change.assert_called_once_with(self.store,'8.8.8.8',True,'cloudflare-expiry')

    def test_invalid_duration_is_rejected_before_network(self):
        with mock.patch.object(cf,'request') as request:
            with self.assertRaises(cf.CloudflareError):cf.change_ip(self.store,'8.8.8.8',False,'admin',0)
            request.assert_not_called()

    def test_reverse_proxy_headers_are_only_trusted_from_loopback(self):
        from nitro.webui.server import Handler
        handler=object.__new__(Handler)
        handler.headers={'X-Real-IP':'8.8.8.8','X-Forwarded-Proto':'https','X-Forwarded-Prefix':'/nitro'}
        handler.connection=object()
        handler.client_address=('127.0.0.1',1234)
        self.assertEqual(handler.client_ip,'8.8.8.8');self.assertTrue(handler.secure_request)
        self.assertEqual(handler.cookie_path,'/nitro/')
        handler.client_address=('9.9.9.9',1234)
        self.assertEqual(handler.client_ip,'9.9.9.9');self.assertFalse(handler.secure_request)
        self.assertEqual(handler.cookie_path,'/')


class TlsConcurrencyTests(unittest.TestCase):
    def test_stalled_tls_client_does_not_block_other_visitors(self):
        import shutil,subprocess,socket,ssl,threading,http.client
        from nitro.webui import server
        if not shutil.which('openssl'):self.skipTest('openssl needed for an ephemeral test certificate')
        with tempfile.TemporaryDirectory() as folder:
            cert=Path(folder)/'cert.pem';key=Path(folder)/'key.pem'
            subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(key),'-out',str(cert),'-days','1','-subj','/CN=localhost'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            httpd=server.make_server('127.0.0.1',0,Path(folder)/'tls.db',str(cert),str(key))
            thread=threading.Thread(target=httpd.serve_forever,daemon=True);thread.start()
            stalled=socket.create_connection(('127.0.0.1',httpd.server_port),timeout=2)
            try:
                client=http.client.HTTPSConnection('127.0.0.1',httpd.server_port,context=ssl._create_unverified_context(),timeout=3)
                client.request('HEAD','/')
                response=client.getresponse()
                self.assertEqual(response.status,200);self.assertEqual(response.read(),b'')
                client.close()
            finally:
                stalled.close();httpd.shutdown();httpd.server_close();thread.join()

class CloudflareHttp3Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.store=Store(Path(self.tmp.name)/'db')
        for key in ['cf_enabled','cf_control_enabled']:self.store.set_setting(key,'1')
        self.store.set_setting('cf_zone_id',ZONE);self.store.set_setting('dry_run','0')
        cf.token_path(self.store).write_text('test-private-token')
    def tearDown(self):self.store.close();self.tmp.cleanup()
    def response(self,value='on',editable=True):return {'result':{'id':'http3','value':value,'editable':editable}}
    def test_remote_patch_is_scoped_and_verified(self):
        with mock.patch.object(cf,'request',side_effect=[self.response(),self.response('off'),self.response('off')]) as request:
            result=cf.change_http3(self.store,'off','admin')
        self.assertEqual(result['value'],'off');self.assertTrue(result['applied'])
        self.assertEqual(request.call_args_list[1].args[1:],('/zones/'+ZONE+'/settings/http3','PATCH',{'value':'off'}))
        self.assertNotIn('test-private-token',json.dumps(result))
    def test_dry_run_and_noop_never_patch(self):
        self.store.set_setting('dry_run','1')
        with mock.patch.object(cf,'request',return_value=self.response()) as request:
            self.assertFalse(cf.change_http3(self.store,'off','admin')['applied']);self.assertEqual(request.call_count,1)
        with mock.patch.object(cf,'request',return_value=self.response()) as request:
            self.assertFalse(cf.change_http3(self.store,'on','admin')['applied']);self.assertEqual(request.call_count,1)
    def test_disabled_control_and_readonly_prevent_mutations(self):
        self.store.set_setting('cf_control_enabled','0')
        with mock.patch.object(cf,'request',return_value=self.response()) as request:
            with self.assertRaises(cf.CloudflareError):cf.change_http3(self.store,'off','admin')
            self.assertEqual(request.call_count,1)
        self.store.set_setting('cf_control_enabled','1')
        with mock.patch.object(cf,'request',return_value=self.response(editable=False)) as request:
            with self.assertRaises(cf.CloudflareError):cf.change_http3(self.store,'off','admin')
            self.assertEqual(request.call_count,1)
    def test_invalid_and_disconnected_do_not_send_requests(self):
        with mock.patch.object(cf,'request') as request:
            for value in [None,True,1,'wrong']:
                with self.assertRaises(cf.CloudflareError):cf.change_http3(self.store,value,'admin')
            self.store.set_setting('cf_enabled','0');self.assertFalse(cf.http3_status(self.store)['connected']);request.assert_not_called()
    def test_unverified_provider_state_never_returns_success(self):
        for final in [self.response(),cf.CloudflareError('denied')]:
            with mock.patch.object(cf,'request',side_effect=[self.response(),self.response('off'),final]):
                with self.assertRaises(cf.CloudflareError):cf.change_http3(self.store,'off','admin')
        with mock.patch.object(cf,'request',return_value={'result':{'id':'http3','value':None}}):
            with self.assertRaises(cf.CloudflareError):cf.http3_status(self.store)

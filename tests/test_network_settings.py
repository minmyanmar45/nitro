import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, MagicMock
from nitro.webui import network_settings as net
from nitro.webui.store import Store


class NetworkSettingsTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        self.config=self.root/'netplan';self.config.mkdir()
        self.patches=[patch.object(net,'NETPLAN',self.config),patch.object(net,'ROOT',self.root/'changes'),patch.object(net,'network_interfaces',return_value={'items':[{'name':'eth0','state':'up','addresses':['192.0.2.10/24']}]}),patch.object(net.shutil,'which',side_effect=lambda name:'/usr/bin/'+name if name in ('netplan','systemd-run') else None)]
        for p in self.patches:p.start()
        self.document={'network':{'version':2,'ethernets':{'eth0':{'addresses':['192.0.2.10/24','2001:db8::10/64'],'routes':[{'to':'default','via':'192.0.2.1'},{'to':'2001:db8::/48','via':'2001:db8::1'}],'nameservers':{'addresses':['1.1.1.1','8.8.8.8'],'search':['example.test']},'mtu':1500}}}}
        self.file=self.config/'50-cloud.yaml';self.file.write_text(net.yaml_module().safe_dump(self.document))
        self.data={'interface':'eth0','mode':'static','ip':'192.0.2.20','prefix':'24','gateway':'192.0.2.1','dns1':'9.9.9.9','dns2':'2001:4860:4860::8888','mtu':'1500','revision':net.read_profile('eth0')['revision']}

    def tearDown(self):
        for p in reversed(self.patches):p.stop()
        self.tmp.cleanup()

    def test_read_existing_properties(self):
        result=net.read_profile('eth0')
        self.assertEqual(result['backend'],'Netplan');self.assertEqual(result['addresses'],['192.0.2.10/24']);self.assertEqual(result['gateway'],'192.0.2.1');self.assertEqual(result['dns'],['1.1.1.1','8.8.8.8'])

    def test_validation_rejects_invalid_values_and_offlink_gateway(self):
        for update in [{'interface':'eth0;reboot'},{'ip':'300.1.1.1'},{'prefix':'33'},{'gateway':'198.51.100.1'},{'dns1':'abc'},{'mtu':'60'},{'ip':'127.0.0.1'},{'mode':'dhcp'},{'additional':'::1/128'}]:
            with self.subTest(update=update),self.assertRaises(ValueError):net.validate(self.data|update)

    def test_render_preserves_ipv6_search_domains_and_unrelated_routes(self):
        original=copy.deepcopy(self.document);result=net.render_netplan(self.document,'eth0',net.validate(self.data));value=result['network']['ethernets']['eth0']
        self.assertEqual(self.document,original);self.assertEqual(value['addresses'],['2001:db8::10/64','192.0.2.20/24']);self.assertEqual(value['nameservers']['search'],['example.test']);self.assertIn({'to':'2001:db8::/48','via':'2001:db8::1'},value['routes'])

    def test_stale_revision_and_complex_topologies_blocked(self):
        with self.assertRaisesRegex(ValueError,'changed'):net.plan(self.data|{'revision':'old'})
        self.document['network']['bridges']={'br0':{'interfaces':['eth0']}};self.file.write_text(net.yaml_module().safe_dump(self.document))
        with self.assertRaisesRegex(ValueError,'Bridge'):net.read_profile('eth0')

    def test_merged_definition_blocked(self):
        (self.config/'99-other.yaml').write_text('network:\n  ethernets:\n    eth0:\n      mtu: 1400\n')
        with self.assertRaisesRegex(ValueError,'single unambiguous'):net.read_profile('eth0')

    def test_preview_and_dry_run_never_write_network(self):
        before=self.file.read_text()
        with Store(self.root/'db') as store,patch.object(net,'run') as run:
            store.set_setting('dry_run','1');result=net.apply(self.data,store,'admin')
        self.assertTrue(result['dry_run']);run.assert_not_called();self.assertEqual(before,self.file.read_text());self.assertFalse(net.ROOT.exists())

    def test_worker_timeout_restores_original(self):
        token='a'*32;p=net.ROOT/token;p.mkdir(parents=True);request=net.plan(self.data);before=self.file.read_text()
        net.atomic(p/'request.json',json.dumps(request));net.atomic(p/'state.json',json.dumps(dict(id=token,interface='eth0',state='queued',deadline=0,message='')))
        with patch.object(net,'run',return_value=''),patch.object(net,'TIMEOUT',0):net.worker(token)
        self.assertEqual(self.file.read_text(),before);self.assertEqual(net.public_status(token)['state'],'reverted')

    def test_confirm_retains_new_configuration(self):
        token='b'*32;p=net.ROOT/token;p.mkdir(parents=True);request=net.plan(self.data)
        net.atomic(p/'request.json',json.dumps(request));net.atomic(p/'state.json',json.dumps(dict(id=token,interface='eth0',state='queued',deadline=0,message='')));net.atomic(p/'confirm','yes')
        with patch.object(net,'run',return_value=''):net.worker(token)
        self.assertEqual(net.public_status(token)['state'],'confirmed');self.assertIn('192.0.2.20/24',self.file.read_text())
        with patch.object(net,'run') as run:net.recover(token)
        run.assert_not_called()

    def test_validation_failure_and_crash_recovery_restore(self):
        token='c'*32;p=net.ROOT/token;p.mkdir(parents=True);request=net.plan(self.data);before=self.file.read_text()
        net.atomic(p/'request.json',json.dumps(request));net.atomic(p/'state.json',json.dumps(dict(id=token,interface='eth0',state='queued',deadline=0,message='')))
        with patch.object(net,'run',side_effect=[ValueError('invalid config'),'']):net.worker(token)
        self.assertEqual(before,self.file.read_text());self.assertEqual(net.public_status(token)['state'],'failed')
        net.atomic(p/'recovery.json',json.dumps({'backend':'Netplan','path':str(self.file)}))
        self.file.write_text('broken')
        with patch.object(net,'run',return_value=''):net.recover(token)
        self.assertEqual(before,self.file.read_text());self.assertEqual(net.public_status(token)['state'],'reverted')

    def test_transaction_ids_cannot_escape_directory(self):
        for value in ['../etc','a;reboot','',None]:
            with self.assertRaises(ValueError):net.transaction_path(value)

    def test_networkmanager_worker_uses_recovery_clone(self):
        token='d'*32;p=net.ROOT/token;p.mkdir(parents=True)
        current={'backend':'NetworkManager','profile':'11111111-1111-1111-1111-111111111111','revision':'revision'}
        request={'desired':net.validate(self.data),'current':current,'revision':'revision'}
        net.atomic(p/'request.json',json.dumps(request));net.atomic(p/'state.json',json.dumps(dict(id=token,interface='eth0',state='queued',deadline=0,message='')))
        calls=[]
        def command(args,**kwargs):
            calls.append(args)
            return '22222222-2222-2222-2222-222222222222' if '-g' in args else ''
        with patch.object(net,'read_profile',return_value=current),patch.object(net,'run',side_effect=command),patch.object(net,'TIMEOUT',0):net.worker(token)
        self.assertEqual(net.public_status(token)['state'],'reverted')
        self.assertTrue(any('clone' in c for c in calls));self.assertTrue(any('delete' in c for c in calls))
        modifications=[c for c in calls if 'modify' in c]
        self.assertEqual(len(modifications),2);self.assertIn('22222222-2222-2222-2222-222222222222',modifications[0]);self.assertIn('connection.autoconnect',modifications[1])
        self.assertFalse(any('ipv6.method' in c for c in calls))

    def test_live_job_has_independent_recovery_and_single_transaction(self):
        with Store(self.root/'db') as store:
            store.set_setting('dry_run','0')
            with patch.object(net.os,'geteuid',return_value=0),patch.object(net.subprocess,'run',return_value=MagicMock(returncode=0)),patch.object(net,'run',return_value='') as run:
                result=net.apply(self.data,store,'admin')
                self.assertIn('change',result)
                command=run.call_args.args[0];self.assertTrue(any('ExecStopPost=' in arg for arg in command));self.assertTrue(any('PYTHONPATH=' in arg for arg in command))
                with self.assertRaisesRegex(ValueError,'pending'):net.apply(self.data,store,'admin')

    def test_expired_confirmation_rejected(self):
        token='e'*32;p=net.ROOT/token;p.mkdir(parents=True)
        net.atomic(p/'state.json',json.dumps(dict(id=token,interface='eth0',state='awaiting_confirmation',deadline=0,message='')))
        with Store(self.root/'db') as store,self.assertRaisesRegex(ValueError,'not awaiting'):net.signal_change(token,'confirm',store,'admin')


class NetworkAPIAccessTests(unittest.TestCase):
    def test_admin_and_csrf_are_required(self):
        from nitro.webui import server
        handler=MagicMock();handler.require.return_value=None
        with patch.object(net,'apply') as apply:
            server.api_network_update(handler);apply.assert_not_called()
        handler.require.assert_called_with(admin=True)
        handler.require.return_value={'username':'admin'};handler.check_csrf.return_value=False
        with patch.object(net,'apply') as apply:
            server.api_network_update(handler);apply.assert_not_called()
        handler.body_json.assert_not_called()

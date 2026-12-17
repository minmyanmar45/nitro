import tempfile, time, unittest
from pathlib import Path
from unittest.mock import patch, MagicMock, mock_open
from nitro.webui import firewall_rules, store, firewall as fw_mod


class FirewallRulesTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = store.Store(Path(self.tmp.name) / "db")
        self.db.__enter__()
        firewall_rules.ensure_schema(self.db)

    def tearDown(self):
        self.db.__exit__(None, None, None)
        self.tmp.cleanup()

    def test_validation_rejects_bad_action(self):
        r = firewall_rules.add_filter_rule(self.db, {"action": "bogus"}, "admin")
        self.assertFalse(r["ok"])

    def test_validation_rejects_bad_protocol(self):
        r = firewall_rules.add_filter_rule(self.db, {"action": "deny", "protocol": "sctp"}, "admin")
        self.assertFalse(r["ok"])

    def test_validation_rejects_bad_ip(self):
        r = firewall_rules.add_filter_rule(self.db, {"action": "deny", "src_ip": "999.999.999.999"}, "admin")
        self.assertFalse(r["ok"])

    def test_validation_rejects_bad_port(self):
        r = firewall_rules.add_filter_rule(self.db, {"action": "deny", "dst_port": "70000"}, "admin")
        self.assertFalse(r["ok"])

    def test_validation_rejects_bad_nat_type(self):
        r = firewall_rules.add_nat_rule(self.db, {"nat_type": "bogus"}, "admin")
        self.assertFalse(r["ok"])

    def test_validation_rejects_dnat_without_destination(self):
        r = firewall_rules.add_nat_rule(self.db, {"nat_type": "dnat"}, "admin")
        self.assertFalse(r["ok"])

    def test_add_and_list_and_delete(self):
        r = firewall_rules.add_filter_rule(self.db, {"action": "deny", "dst_port": "80"}, "admin")
        self.assertTrue(r["ok"])
        rows = firewall_rules.list_filter_rules(self.db)
        self.assertEqual(len(rows), 1)
        rid = rows[0]["id"]
        firewall_rules.delete_filter_rule(self.db, rid, "admin")
        self.assertEqual(len(firewall_rules.list_filter_rules(self.db)), 0)

    def test_toggle(self):
        firewall_rules.add_filter_rule(self.db, {"action": "deny", "dst_port": "80"}, "admin")
        rid = firewall_rules.list_filter_rules(self.db)[0]["id"]
        firewall_rules.toggle_filter_rule(self.db, rid, False, "admin")
        self.assertFalse(firewall_rules.list_filter_rules(self.db)[0]["enabled"])

    def test_dry_run_apply(self):
        firewall_rules.add_filter_rule(self.db, {"action": "deny", "dst_port": "80"}, "admin")
        res = firewall_rules.apply_rules(self.db, True, "admin")
        self.assertTrue(res["dry_run"])
        self.assertFalse(res["applied"])
        self.assertTrue(res["ok"])
        self.assertGreater(len(res["commands"]), 0)

    def test_live_apply_failure_reported(self):
        firewall_rules.add_filter_rule(self.db, {"action": "deny", "dst_port": "80"}, "admin")
        with patch("nitro.webui.backends.selected", return_value="iptables"), \
             patch("nitro.webui.firewall_rules.fw_mod.detect", return_value={"engine": "iptables"}), \
             patch("nitro.webui.firewall_rules.os.geteuid", return_value=0), \
             patch("nitro.webui.firewall_rules.shutil.which", return_value="/sbin/iptables"), \
             patch("nitro.webui.firewall_rules.subprocess.run", return_value=MagicMock(returncode=1, stderr="boom", stdout="")):
            res = firewall_rules.apply_rules(self.db, False, "admin")
        self.assertFalse(res["ok"])
        self.assertFalse(res["applied"])
        self.assertIn("boom", res["error"])


class FirewallFieldsAndPersistenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = store.Store(Path(self.tmp.name) / "db")
        self.db.__enter__()
        firewall_rules.ensure_schema(self.db)

    def tearDown(self):
        self.db.__exit__(None, None, None)
        self.tmp.cleanup()

    def test_new_fields_accepted_and_listed(self):
        r = firewall_rules.add_filter_rule(self.db, {
            "action": "deny", "dst_port": "80",
            "in_iface": "eth0", "out_iface": "eth1", "zone": "public",
            "rate_limit": "10/minute", "log": True}, "admin")
        self.assertTrue(r["ok"])
        row = firewall_rules.list_filter_rules(self.db)[0]
        self.assertEqual(row["in_iface"], "eth0")
        self.assertEqual(row["out_iface"], "eth1")
        self.assertEqual(row["zone"], "public")
        self.assertEqual(row["rate_limit"], "10/minute")
        self.assertEqual(row["log"], 1)

    def test_validation_rejects_bad_iface(self):
        r = firewall_rules.add_filter_rule(self.db, {"action": "deny", "in_iface": "bad iface"}, "admin")
        self.assertFalse(r["ok"])

    def test_validation_rejects_bad_rate(self):
        r = firewall_rules.add_filter_rule(self.db, {"action": "deny", "rate_limit": "10/sec"}, "admin")
        self.assertFalse(r["ok"])

    def test_dry_run_apply_includes_new_fields(self):
        firewall_rules.add_filter_rule(self.db, {
            "action": "deny", "dst_port": "80", "in_iface": "eth0",
            "rate_limit": "5/minute", "log": True}, "admin")
        with patch("nitro.webui.backends.selected", return_value="iptables"), \
             patch("nitro.webui.firewall_rules.fw_mod.detect", return_value={"engine": "iptables"}), \
             patch("nitro.webui.firewall_rules.shutil.which", return_value="/sbin/iptables"):
            res = firewall_rules.apply_rules(self.db, True, "admin")
        joined = " ".join(res["commands"])
        self.assertIn("-i eth0", joined)
        self.assertIn("hashlimit", joined)
        self.assertIn("LOG", joined)

    def test_persist_rules_success(self):
        with patch("nitro.webui.firewall_rules.os.makedirs"), \
             patch("nitro.webui.firewall_rules.shutil.which", return_value="/sbin/iptables-save"), \
             patch("nitro.webui.firewall_rules.subprocess.run", return_value=None) as run, \
             patch("builtins.open", mock_open()):
            res = firewall_rules.persist_rules(self.db)
        self.assertTrue(res["ok"])
        self.assertEqual(res["saved"], ["/etc/iptables/rules.v4", "/var/lib/nitro/firewall.rules"])
        self.assertEqual(res["errors"], [])
        self.assertEqual(run.call_count, 2)

    def test_persist_rules_failure_reported(self):
        import subprocess as sp
        with patch("nitro.webui.firewall_rules.os.makedirs"), \
             patch("nitro.webui.firewall_rules.shutil.which", return_value="/sbin/iptables-save"), \
             patch("nitro.webui.firewall_rules.subprocess.run", side_effect=sp.CalledProcessError(1, "iptables-save", stderr="boom")), \
             patch("builtins.open", mock_open()):
            res = firewall_rules.persist_rules(self.db)
        self.assertFalse(res["ok"])
        self.assertTrue(res["errors"])
        self.assertIn("boom", " ".join(res["errors"]))

    def test_persist_rules_closes_appended_handle(self):
        handles = []

        def fake_open(path, mode="r", *a, **k):
            m = MagicMock()
            m.__enter__.return_value = m
            m.__exit__.return_value = False
            handles.append(m)
            return m

        with patch("nitro.webui.firewall_rules.os.makedirs"), \
             patch("nitro.webui.firewall_rules.shutil.which", return_value="/sbin/iptables-save"), \
             patch("nitro.webui.firewall_rules.subprocess.run", return_value=None), \
             patch("builtins.open", side_effect=fake_open):
            firewall_rules.persist_rules(self.db)
        self.assertTrue(handles)
        for h in handles:
            h.__exit__.assert_called()


if __name__ == "__main__":
    unittest.main()

class NATPolicyRegressionTests(FirewallRulesTests):
    def test_scoped_translation_all_types(self):
        for kind in ('dnat', 'portforward', 'snat', 'masquerade', 'redirect'):
            with self.subTest(kind=kind):
                data = dict(nat_type=kind, protocol='tcp', src_ip='192.0.2.0/24', dst_ip='198.51.100.10', src_port='1024:65535', dst_port='443', to_ip='10.0.0.10', to_port='8443')
                if kind == 'masquerade':
                    data.update(to_ip='', to_port='', out_iface='eth0')
                if kind == 'redirect':
                    data['to_ip']=''
                self.assertTrue(firewall_rules.add_nat_rule(self.db, data, 'qa')['ok'])
                rule=firewall_rules.list_nat_rules(self.db)[-1]
                command=firewall_rules._nat_cmds(rule)[0]
                self.assertIn('192.0.2.0/24', command)
                self.assertIn('198.51.100.10', command)
                self.assertIn('443', command)
                self.assertIn('1024:65535', command)
                self.assertNotIn('PREROUTING', command)
                self.assertNotIn('FORWARD', command)

    def test_invalid_translation_fails_before_save(self):
        cases=[dict(to_ip='::1'),dict(to_ip='10.0.0.0/24'),dict(src_ip='::/0'),dict(src_port='900:10'),dict(dst_port='99999'),dict(protocol='any',dst_port='80'),dict(to_port='80,443'),dict(nat_type='snat',to_ip=''),dict(nat_type='redirect',to_ip='',to_port=''),dict(nat_type='masquerade',to_ip='',to_port='')]
        for change in cases:
            with self.subTest(change=change):
                data=dict(nat_type='dnat',to_ip='10.0.0.2');data.update(change)
                self.assertFalse(firewall_rules.add_nat_rule(self.db,data,'qa')['ok'])
        self.assertEqual(firewall_rules.list_nat_rules(self.db),[])

    def test_interfaces_migrate_and_scope_nat(self):
        self.assertTrue(firewall_rules.add_nat_rule(self.db,dict(nat_type='snat',src_ip='10.0.0.0/24',to_ip='198.51.100.2',out_iface='eth0'),'qa')['ok'])
        command=firewall_rules._nat_cmds(firewall_rules.list_nat_rules(self.db)[0])[0]
        self.assertIn('-o', command);self.assertIn('eth0', command)
        self.assertFalse(firewall_rules.add_nat_rule(self.db,dict(nat_type='dnat',to_ip='10.0.0.2',out_iface='eth0'),'qa')['ok'])

    def test_nat_replacement_uses_owned_chains_and_no_global_flush(self):
        firewall_rules.add_nat_rule(self.db,dict(nat_type='dnat',to_ip='10.0.0.2',dst_port='443'),'qa')
        with patch('nitro.webui.backends.selected',return_value='firewalld'):
            result=firewall_rules.apply_rules(self.db,True,'qa')
        self.assertTrue(result['ok'])
        commands=result['commands']
        self.assertIn('iptables -t nat -F NITRO-PRE', commands)
        self.assertFalse(any(c in ('iptables -F','iptables -t nat -F') for c in commands))
        self.assertFalse(any('--add-masquerade' in c for c in commands))
        self.assertFalse(any('ip_forward=1' in c for c in commands))

    def test_failure_restores_snapshot_and_stops_commands(self):
        from types import SimpleNamespace
        calls=[]
        def run(command,**kwargs):
            calls.append(command)
            if command[0]=='iptables-save':return SimpleNamespace(returncode=0,stdout='*filter\nCOMMIT\n',stderr='')
            if command[0]=='iptables-restore':return SimpleNamespace(returncode=0,stdout='',stderr='')
            return SimpleNamespace(returncode=2,stdout='',stderr='injected failure')
        with patch('nitro.webui.backends.selected',return_value='iptables'),patch('nitro.webui.firewall_rules.os.geteuid',return_value=0),patch('nitro.webui.firewall_rules.shutil.which',return_value='/sbin/iptables'),patch('nitro.webui.firewall_rules.subprocess.run',side_effect=run):
            result=firewall_rules.apply_rules(self.db,False,'qa')
        self.assertFalse(result['ok']);self.assertFalse(result['applied'])
        self.assertEqual([c[0] for c in calls if c[0].startswith('iptables')],['iptables-save','iptables','iptables-restore'])
        self.assertIn('restored',result['error'])

class InterfaceDiscoveryTests(unittest.TestCase):
    def test_inventory_includes_addresses_default_route_and_down_links(self):
        import json
        from types import SimpleNamespace
        rows=[{'ifname':'eth0','operstate':'UP','flags':['UP'],'mtu':1500,'addr_info':[{'local':'192.0.2.10','prefixlen':24},{'local':'2001:db8::10','prefixlen':64}]},{'ifname':'eth1','operstate':'DOWN','addr_info':[]},{'ifname':'removed','operstate':'UP'}]
        outputs=[rows,[{'dev':'eth0'}],[]]
        with patch.object(firewall_rules.socket,'if_nameindex',return_value=[(1,'lo'),(2,'eth0'),(3,'eth1')]),patch.object(firewall_rules.subprocess,'run',side_effect=[SimpleNamespace(returncode=0,stdout=json.dumps(r)) for r in outputs]):
            result=firewall_rules.network_interfaces()
        self.assertFalse(result['partial']);self.assertEqual(result['items'][0]['name'],'eth0')
        self.assertTrue(result['items'][0]['default_route'])
        self.assertEqual(result['items'][0]['addresses'],['192.0.2.10/24','2001:db8::10/64'])
        self.assertEqual(next(r for r in result['items'] if r['name']=='eth1')['state'],'down')
        self.assertNotIn('removed',[r['name'] for r in result['items']])

    def test_missing_ip_command_preserves_kernel_names(self):
        with patch.object(firewall_rules.socket,'if_nameindex',return_value=[(2,'test0')]),patch.object(firewall_rules.subprocess,'run',side_effect=FileNotFoundError):
            result=firewall_rules.network_interfaces()
        self.assertTrue(result['partial']);self.assertEqual(result['items'][0]['name'],'test0')
        self.assertEqual(result['items'][0]['addresses'],[])

    def test_missing_interface_blocks_live_apply_without_mutation(self):
        with tempfile.TemporaryDirectory() as root,store.Store(Path(root)/'db') as db:
            firewall_rules.add_nat_rule(db,dict(nat_type='snat',src_ip='10.0.0.0/24',to_ip='192.0.2.2',out_iface='missing0'),'qa')
            with patch.object(firewall_rules,'network_interfaces',return_value={'items':[{'name':'eth0'}]}),patch.object(firewall_rules.fw_mod,'detect',return_value={'engine':'iptables'}),patch('nitro.webui.backends.selected',return_value='iptables'),patch.object(firewall_rules.os,'geteuid',return_value=0),patch.object(firewall_rules,'_iptables_available',return_value=True),patch.object(firewall_rules.subprocess,'run') as run:
                result=firewall_rules.apply_rules(db,False,'qa')
            self.assertFalse(result['ok']);self.assertIn('missing0',result['error']);run.assert_not_called()

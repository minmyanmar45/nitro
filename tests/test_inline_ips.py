import importlib.util, io, re, tarfile, unittest
from pathlib import Path
from nitro.sensors import network, taxonomy

ROOT = Path(__file__).resolve().parents[1]


def load_script(name):
    path = ROOT / 'deploy' / name
    spec = importlib.util.spec_from_file_location(name.replace('-', '_').removesuffix('.py'), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class InlineIpsTests(unittest.TestCase):
    def test_ips_rules_are_valid_shape_and_mapped(self):
        text = (ROOT / 'config/sensors/nitro-ips.rules').read_text()
        rules = [line for line in text.splitlines() if line.startswith(('drop ', 'alert '))]
        self.assertGreaterEqual(len(rules), 25)
        self.assertTrue(all(line.startswith('drop ') for line in rules))
        sids = []
        for line in rules:
            self.assertIn('msg:"', line)
            self.assertIn('sid:', line)
            self.assertIn('rev:', line)
            self.assertTrue(re.search(r'flow:[^;]*(?:to_server|established)', line), line)
            sids.append(re.search(r'sid:(\d+);', line).group(1))
        self.assertEqual(len(sids), len(set(sids)))
        self.assertTrue(set(sids).isdisjoint(set(taxonomy.NETWORK_SIDS) - set(sids)))
        for sid in sids:
            self.assertIn(sid, taxonomy.NETWORK_SIDS)
            self.assertTrue(taxonomy.mitre_text('NET-IDS-' + sid))
        summary = network.rule_summary()
        self.assertEqual(summary['drop_signatures'], len(sids))
        self.assertEqual(summary['signatures'], len(taxonomy.NETWORK_SIDS))

    def test_installer_inline_config_and_ports(self):
        installer = load_script('install-passive-sensor.py')
        self.assertEqual(installer.parse_ports('443, 80,80,8080'), [80, 443, 8080])
        with self.assertRaises(ValueError):
            installer.parse_ports('80,0')
        with self.assertRaises(ValueError):
            installer.parse_ports('80;rm')
        passive = installer.build_config('[203.0.113.10]', 'eth0', False, ['nitro.rules', 'nitro-ips.rules'])
        inline = installer.build_config('[203.0.113.10]', 'eth0', True, ['nitro.rules', 'nitro-ips.rules', 'community.rules'])
        self.assertIn('af-packet:', passive)
        self.assertNotIn('nfq:', passive)
        for var in ('HTTP_SERVERS:', 'HTTP_PORTS:', 'SQL_SERVERS:', 'DNS_SERVERS:', 'FTP_PORTS:'):
            self.assertIn(var, passive)
        self.assertIn('nfq:', inline)
        self.assertNotIn('af-packet:', inline)
        self.assertIn('mode: accept', inline)
        self.assertIn('community.rules', inline)
        unit = installer.build_unit('eth0', True)
        self.assertIn('-q 0', unit)
        self.assertNotIn(' -i ', unit)
        self.assertIn(' -i eth0 ', installer.build_unit('eth0', False))
        fw = installer.inline_fw_script([80, 443])
        self.assertIn('--queue-bypass', fw)
        self.assertIn('--dports', fw)
        self.assertIn('iptables -D', fw)
        self.assertIn('ip6tables -D', fw)

    def test_community_rules_extract_is_alert_only(self):
        fetcher = load_script('fetch-community-rules.py')
        source = "# comment\nalert tcp any any -> any any (msg:\"keep\"; sid:1; rev:1;)\ndrop tcp any any -> any any (msg:\"demote\"; sid:2; rev:1;)\n"
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode='w:gz') as tar:
            data = source.encode()
            info = tarfile.TarInfo('rules/emerging-web_server.rules')
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        text, counts = fetcher.extract_rules(buffer.getvalue(), ('emerging-web_server.rules', 'missing.rules'))
        self.assertEqual(counts, {'emerging-web_server.rules': 2})
        self.assertIn('alert tcp any any -> any any (msg:"keep"', text)
        self.assertIn('alert tcp any any -> any any (msg:"demote"', text)
        self.assertNotIn('drop tcp', text)
        self.assertIn('emergingthreats.net', fetcher.ET_BASE)
        self.assertIn('coreruleset', (ROOT / 'nitro/webui/rulecatalog.py').read_text())


if __name__ == '__main__':
    unittest.main()

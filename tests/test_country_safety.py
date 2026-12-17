import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from nitro.webui import firewall
from nitro.webui.store import Store

class CountrySafetyTests(unittest.TestCase):
    def test_catalog_all_countries(self):
        rows=json.loads(Path('nitro/webui/countries.json').read_text())
        self.assertEqual(len(rows),249)
        self.assertEqual(len({r['cc'] for r in rows}),249)

    def test_dry_run_small_feed_and_invalid_network(self):
        with tempfile.TemporaryDirectory() as d, Store(Path(d)/'db') as s:
            s.set_setting('dry_run','1')
            result=firewall.block_country(s,'MM',['1.2.3.0/24'])
            self.assertTrue(result['ok']); self.assertFalse(result['applied'])
            self.assertEqual(result['ranges'],1)
            self.assertFalse(firewall.block_country(s,'MM',['bad;command'])['ok'])

    def test_protected_ranges_excluded_and_no_500_limit(self):
        with tempfile.TemporaryDirectory() as d, Store(Path(d)/'db') as s:
            s.set_setting('dry_run','1'); s.set_setting('agent_allowlist','1.2.3.0/24')
            nets=['1.2.3.0/24']+[f'11.{i//256}.{i%256}.0/24' for i in range(601)]
            result=firewall.block_country(s,'MM',nets)
            self.assertTrue(result['ok']);self.assertEqual(result['ranges'],601)
            self.assertFalse(firewall.block_country(s,'MM',['173.245.48.0/20'])['ok'])

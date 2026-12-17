import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from nitro.webui import countryview
from nitro.webui.store import Store

class CountryViewTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.db=Store(Path(self.tmp.name)/'db');self.db.set_setting('dry_run','1')
    def tearDown(self):self.db.close();self.tmp.cleanup()
    def event(self,ip,cc,code='WEB-SQLI',n=1):
        for i in range(n):self.db.add_event({'ip':ip,'cc':cc,'epoch':time.time(),'attack_code':code,'severity':'high','raw':f'{ip}-{cc}-{code}-{i}'})
        self.db.commit()
    def test_rank_attack_countries_and_exclude_ordinary(self):
        self.event('8.8.8.8','US',n=3);self.event('9.9.9.9','MM');self.event('1.1.1.1','CN','WEB-OTHER',5)
        data=countryview.overview(self.db,24)
        self.assertEqual(len(data['countries']),249)
        self.assertEqual([(c['cc'],c['n']) for c in data['countries'][:2]],[('US',3),('MM',1)])
        self.assertEqual(next(c['n'] for c in data['countries'] if c['cc']=='CN'),0)
    def test_unknown_null_empty_invalid_and_private_protected(self):
        self.event('8.8.8.8',None);self.event('9.9.9.9','');self.event('10.0.0.1','ZZ')
        d=countryview.overview(self.db,24)['unknown'];self.assertEqual(d['ips'],3)
        self.assertTrue(next(r for r in d['rows'] if r['ip']=='10.0.0.1')['protected'])
        self.assertEqual(len(countryview.overview(self.db,24,'8.8.8.8')['unknown']['rows']),1)
    def test_block_revalidates_evidence_and_guards(self):
        self.event('8.8.8.8','US');self.event('9.9.9.9','');self.db.set_setting('agent_allowlist','9.9.9.9')
        with patch.object(countryview.firewall,'block') as block:
            result=countryview.block_unknown(self.db,['8.8.8.8','9.9.9.9'],24,60,'admin','1.2.3.4')
            self.assertTrue(all(not r['ok'] for r in result['results']));block.assert_not_called()
    def test_block_explicit_unknown_only_and_dry_run(self):
        self.event('8.8.8.8',None)
        result=countryview.block_unknown(self.db,['8.8.8.8'],24,60,'admin','1.2.3.4')
        self.assertTrue(result['dry_run']);self.assertFalse(result['results'][0]['applied'])
        self.assertTrue(countryview.overview(self.db,24)['unknown']['rows'][0]['planned'])

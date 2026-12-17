import tempfile,time,unittest
from pathlib import Path
from unittest.mock import Mock,patch
from nitro import wafconfig
from nitro.webui import native_controls as controls

class NativeControlsTests(unittest.TestCase):
 def store(self,dry=False):
  s=Mock();s.get_bool.return_value=dry;return s
 def apply(self,*args,**kwargs):
  with patch('os.geteuid',return_value=0):return controls.nitrowaf_set(*args,**kwargs)
 def test_dry_run_changes_nothing(self):
  with tempfile.TemporaryDirectory() as d:
   result=self.apply(self.store(True),'Off',root=d)
   self.assertTrue(result['dry_run']);self.assertEqual(list(Path(d).iterdir()),[])
 def test_modes_apply_to_both_roots_and_persist_through_refresh(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d)/'waf';crs=Path(d)/'crs';(crs/'rules').mkdir(parents=True);(crs/'crs-setup.conf').write_text('')
   with patch('os.geteuid',return_value=1):wafconfig.prepare(root,crs)
   run=Mock(return_value={'returncode':0})
   result=self.apply(self.store(),'DetectionOnly',root=root,run=run)
   self.assertTrue(result['ok']);self.assertEqual(controls.nitrowaf_status(root)['engine'],'DetectionOnly')
   with patch('os.geteuid',return_value=1):wafconfig.prepare(root,crs)
   self.assertEqual(controls.nitrowaf_status(root)['engine'],'DetectionOnly')
 def test_reload_failure_restores_all_policy_files(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d)
   for name in ('root.conf','nitro-crs.conf'):(root/name).write_text('SecRuleEngine On\n# Preserve site tuning\n')
   before={p.name:p.read_bytes() for p in root.iterdir()}
   run=Mock(side_effect=[{'returncode':0},{'returncode':1},{'returncode':0},{'returncode':0}])
   result=self.apply(self.store(),'Off',root=root,run=run)
   self.assertFalse(result['ok']);self.assertTrue(result['rolled_back']);self.assertFalse((root/'.engine-mode').exists())
   for name,data in before.items():self.assertEqual((root/name).read_bytes(),data)
 def test_native_worker_status_is_not_an_external_daemon_claim(self):
  for stamp,expected in [(time.time(),True),(time.time()-120,False)]:
   with patch.object(controls.jails,'jail_status',return_value={'worker_at':str(stamp),'worker_error':'','mode':'auto'}):
    result=controls.nitroban_status(self.store());self.assertEqual(result['active'],expected);self.assertEqual(result['implementation'],'native')

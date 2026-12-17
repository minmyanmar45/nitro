import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from nitro.webui import server, store

class PerformanceTests(unittest.TestCase):
    def test_cold_audit_returns_without_waiting_and_single_worker(self):
        with tempfile.TemporaryDirectory() as d, store.Store(Path(d)/'db') as db:
            server.clear_posture_cache()
            entered=threading.Event();release=threading.Event()
            def slow(background):
                entered.set();release.wait(3)
                self.assertIsNot(background,db)
                return {'os':{'name':'test'}}
            with patch.object(server.scanner,'posture',side_effect=slow) as scan:
                start=time.monotonic();self.assertEqual(server.cached_posture(db),{})
                self.assertLess(time.monotonic()-start,.5)
                self.assertTrue(entered.wait(1))
                for _ in range(10):self.assertEqual(server.cached_posture(db),{})
                self.assertEqual(scan.call_count,1)
                release.set()
                deadline=time.monotonic()+2
                while str(db.path.resolve()) in server.POSTURE_RUNNING and time.monotonic()<deadline:time.sleep(.01)
                self.assertEqual(server.cached_posture(db)['os']['name'],'test')

    def test_summary_cache_is_bounded_short_lived_and_not_mutable(self):
        with tempfile.TemporaryDirectory() as d, store.Store(Path(d)/'db') as db:
            with patch.object(db,'_summary',wraps=db._summary) as aggregate:
                since=time.time()-86400
                first=db.summary(since);first['total']=999
                self.assertEqual(db.summary(since)['total'],0)
                self.assertEqual(aggregate.call_count,1)
                with patch.object(store.time,'monotonic',return_value=time.monotonic()+6):db.summary(since)
                self.assertEqual(aggregate.call_count,2)

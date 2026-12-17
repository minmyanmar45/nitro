import tempfile,time,unittest
from pathlib import Path
from datetime import datetime,timezone
from nitro.webui import agent,monitor
from nitro.webui.store import Store

class MonitorPaginationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.db=Store(Path(self.tmp.name)/'db');agent.ensure_schema(self.db)
    def tearDown(self):self.db.close();self.tmp.cleanup()
    def event(self,epoch,number):
        self.db.add_event({'epoch':epoch,'ip':'8.8.8.8','source':'ufw','enforcement':'block','attack_code':'UFW-BLOCK','raw':str(number)})
    def test_combined_twenty_item_pages_stable_with_new_and_backfilled_events(self):
        now=time.time()-100
        for i in range(47):
            if i%2:self.event(now-i,i)
            else:
                agent._record(self.db,{'ip':'8.8.8.8','action':'act','applied':True,'detail':{'result':{'firewall':{'applied':True}}}})
                self.db.db.execute('UPDATE agent_decisions SET ts=? WHERE id=(SELECT MAX(id) FROM agent_decisions)',(now-i,));self.db.commit()
        first=monitor.snapshot(self.db);self.assertEqual(len(first['events']),20)
        self.assertEqual(first['pagination']['total'],47);self.assertEqual(first['pagination']['pages'],3)
        key=first['pagination']['snapshot'];self.event(time.time()-1,1000);self.event(now-25,1001)
        second=monitor.snapshot(self.db,page=2,snapshot_key=key);third=monitor.snapshot(self.db,page=3,snapshot_key=key)
        self.assertEqual([len(first['events']),len(second['events']),len(third['events'])],[20,20,7])
        ids=[r['event_key'] for data in (first,second,third) for r in data['events']]
        self.assertEqual(len(set(ids)),47);self.assertEqual(second['pagination']['total'],47)
        self.assertFalse(third['pagination']['has_next']);self.assertEqual(monitor.snapshot(self.db)['pagination']['total'],49)
    def test_yangon_midnight_month_and_leap_year_boundaries(self):
        start,end=monitor.calendar_bounds('day','2024-02-29')
        self.assertEqual(datetime.fromtimestamp(start,timezone.utc).isoformat(),'2024-02-28T17:30:00+00:00')
        for i,stamp in enumerate([start-1,start,end-1,end]):self.event(stamp,i)
        rows=monitor.snapshot(self.db,period='day',date='2024-02-29')['events'];self.assertEqual(len(rows),2)
        self.assertEqual(monitor.snapshot(self.db,period='month',date='2024-02')['pagination']['total'],3)
        self.assertEqual(monitor.snapshot(self.db,period='year',date='2024')['pagination']['total'],4)
        for period,value in [('day','2025-02-29'),('month','2024-13'),('year','9999'),('wrong','2024')]:
            with self.assertRaises(ValueError):monitor.snapshot(self.db,period=period,date=value)
    def test_empty_page_clamping_and_literal_search(self):
        data=monitor.snapshot(self.db,page=999);self.assertEqual(data['pagination']['page'],1);self.assertEqual(data['pagination']['total'],0)
        self.event(time.time()-1,1)
        self.assertEqual(monitor.snapshot(self.db,search='%')['pagination']['total'],0)
        with self.assertRaises(ValueError):monitor.snapshot(self.db,page=0)
        with self.assertRaises(ValueError):monitor.snapshot(self.db,snapshot_key='1:2:nan')
    def test_equal_timestamps_have_deterministic_numeric_order(self):
        stamp=time.time()-1
        for i in range(45):self.event(stamp,i)
        first=monitor.snapshot(self.db);second=monitor.snapshot(self.db,page=2,snapshot_key=first['pagination']['snapshot'])
        self.assertEqual([r['id'] for r in first['events']],list(range(45,25,-1)))
        self.assertEqual([r['id'] for r in second['events']],list(range(25,5,-1)))

import tempfile
import time
import unittest
from pathlib import Path
from nitro.webui import activity,monitor
from nitro.webui.store import Store


class ActivityHistoryTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.db=Store(Path(self.tmp.name)/'db')
 def tearDown(self):self.db.close();self.tmp.cleanup()
 def event(self,number,ip='',epoch=None,code='WEB-SQLI',enforcement='',severity='high'):
  self.db.add_event({'ip':ip or '8.8.8.'+str(number+1),'epoch':epoch or time.time()-100,'raw':str(number),'attack_code':code,'source':'nginx','severity':severity,'enforcement':enforcement,'country':'Testland'})
 def test_sources_twenty_unique_ips_snapshot_and_ranking(self):
  for i in range(45):self.event(i)
  first=activity.sources_page(self.db,{})
  self.assertEqual(len(first['sources']),20);self.assertEqual(first['pagination']['total'],45)
  self.event(100,ip=first['sources'][0]['ip']);self.event(101,ip='9.9.9.9')
  second=activity.sources_page(self.db,{'page':'2','snapshot':first['pagination']['snapshot']})
  third=activity.sources_page(self.db,{'page':'3','snapshot':first['pagination']['snapshot']})
  self.assertEqual([len(x['sources']) for x in (first,second,third)],[20,20,5])
  self.assertEqual(len({r['ip'] for x in (first,second,third) for r in x['sources']}),45)
  fresh=activity.sources_page(self.db,{})
  self.assertEqual(fresh['sources'][0]['n'],2);self.assertEqual(fresh['pagination']['total'],46)
 def test_calendar_counts_detection_vs_block_and_current_state(self):
  start,end=monitor.calendar_bounds('day','2024-02-29')
  self.event(0,ip='8.8.8.8',epoch=start-1)
  self.event(1,ip='8.8.8.8',epoch=start,code='WEB-OTHER',severity='low')
  self.event(2,ip='8.8.8.8',epoch=end-1,enforcement='block',severity='info')
  self.event(3,ip='8.8.8.8',epoch=end)
  self.db.add_ban('8.8.8.8','current ban','manual',60,True)
  data=activity.sources_page(self.db,{'period':'day','date':'2024-02-29'});row=data['sources'][0]
  self.assertEqual(row['n'],2);self.assertEqual(row['detections'],0);self.assertEqual(row['block_events'],1);self.assertEqual(row['severity'],'low');self.assertIsNotNone(row['block_record'])
  events=activity.events_page(self.db,{'period':'day','date':'2024-02-29','kind':'security'})
  self.assertEqual(events['count'],1);self.assertEqual(events['events'][0]['enforcement'],'block')
  self.assertEqual(activity.sources_page(self.db,{'period':'month','date':'2024-02'})['sources'][0]['n'],3)
  self.assertEqual(activity.sources_page(self.db,{'period':'year','date':'2024'})['sources'][0]['n'],4)
 def test_attack_pages_stable_filters_and_explanations(self):
  for i in range(43):self.event(i,ip='8.8.8.8')
  first=activity.events_page(self.db,{'page':'1','ip':'8.8.8.8'});self.assertEqual(len(first['events']),20)
  second=activity.events_page(self.db,{'page':'2','ip':'8.8.8.8','snapshot':first['pagination']['snapshot']})
  self.assertFalse({r['id'] for r in first['events']}&{r['id'] for r in second['events']})
  self.assertIn('explanation',first['events'][0]);self.assertEqual(activity.events_page(self.db,{'limit':'8'})['count'],8)
  self.assertEqual(activity.events_page(self.db,{'page':'100'})['pagination']['page'],3)
 def test_literal_ip_search_invalid_parameters_and_normal_records(self):
  self.event(0,code='WEB-OTHER');self.event(1)
  self.assertEqual(activity.events_page(self.db,{'page':'1','kind':'security'})['count'],1)
  for value in ("' OR 1=1 --",'%', '_'):self.assertEqual(activity.sources_page(self.db,{'ip':value})['sources'],[])
  for query in ({'page':'0'},{'period':'day','date':'2025-02-29'},{'snapshot':'1:nan'},{'severity':'invalid'}):
   with self.assertRaises(ValueError):activity.events_page(self.db,query)

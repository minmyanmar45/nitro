import json,tempfile,unittest,subprocess
from pathlib import Path
from unittest.mock import patch
from nitro.webui import feedguard,intel
from nitro.webui.store import Store

class FeedGuardTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.db=Store(Path(self.tmp.name)/'db')
        self.db.save_feed('sample','https://example.test',1)
        self.db.add_feed_range('sample',16909056,16909311,'1.2.3.0/24');self.db.commit()
    def tearDown(self):self.db.close();self.tmp.cleanup()
    def test_enabled_default_and_exact_search(self):
        self.assertTrue(feedguard.status(self.db)['enabled'])
        self.assertEqual(len(feedguard.status(self.db,'1.2.3.4')['rows']),1)
        self.assertEqual(feedguard.status(self.db,'8.8.8.8')['rows'],[])
    def test_dry_run_no_commands_or_exception_mutation(self):
        self.db.set_setting('dry_run','1')
        with patch.object(feedguard.subprocess,'run') as run:
            self.assertTrue(feedguard.action(self.db,{'action':'except','ip':'1.2.3.4'},'admin')['dry_run'])
            run.assert_not_called()
        self.assertEqual(feedguard.exceptions(self.db),[])
    def test_exception_persists_and_reblock_removes_it(self):
        self.db.set_setting('dry_run','0')
        with patch.object(feedguard,'apply',return_value={'ok':True}):
            feedguard.action(self.db,{'action':'except','ip':'1.2.3.4'},'admin')
            self.assertEqual(feedguard.exceptions(self.db),['1.2.3.4'])
            feedguard.action(self.db,{'action':'reblock','ip':'1.2.3.4'},'admin')
            self.assertEqual(feedguard.exceptions(self.db),[])
    def test_staged_sets_exclude_admin_and_proxy_and_never_accept_globally(self):
        self.db.set_setting('dry_run','0');self.db.set_setting('agent_allowlist','8.8.8.8')
        calls=[]
        def run(args,**kw):
            calls.append((args,kw))
            output=json.dumps([{'addr_info':[{'family':'inet','local':'9.9.9.9'}]}]) if args[0]=='ip' else ''
            present=any(('-I' in prior if 'INPUT' in args else '-A' in prior) for prior,_ in calls)
            return subprocess.CompletedProcess(args,1 if '-C' in args and not present else 0,output,'')
        with patch.object(feedguard.subprocess,'run',side_effect=run),patch.object(feedguard.shutil,'which',return_value='/bin/tool'):
            self.assertTrue(feedguard.apply(self.db)['applied'])
        scripts=''.join(kw.get('input','') for _,kw in calls)
        self.assertIn('8.8.8.8/32',scripts);self.assertIn('9.9.9.9/32',scripts);self.assertIn('173.245.48.0/20',scripts)
        rules=[args for args,_ in calls if '-A' in args]
        self.assertEqual(len(rules),1);self.assertNotIn('ACCEPT',rules[0]);self.assertEqual(rules[0][-1],'DROP')
        self.assertEqual(rules[0].count('!'),2)
    def test_failed_refresh_keeps_old_data(self):
        for body in (b'',b'0.0.0.0/0\n'):
            with patch.object(intel,'FEEDS',[{'name':'sample','url':'https://example.test'}]),patch.object(intel,'_get',return_value=body):
                result=intel.sync_feeds(self.db)
                self.assertTrue(result[0]['error']);self.assertEqual(self.db.feed_total(),1)
    def test_bulk_block_covers_all_ranges_and_clears_exceptions(self):
        self.db.set_setting('dry_run','0');self.db.set_setting('feed_exceptions','["1.2.3.4"]');self.db.set_setting('feed_block_enabled','0')
        for i in range(150):self.db.add_feed_range('sample',int(__import__('ipaddress').IPv4Address('8.8.0.0'))+i,int(__import__('ipaddress').IPv4Address('8.8.0.0'))+i,'8.8.0.'+str(i)+'/32')
        self.db.db.execute('UPDATE feeds SET enabled=0');self.db.commit()
        seen=[]
        def apply(store):
            seen.extend(store.db.execute('SELECT DISTINCT ip FROM feed_ips JOIN feeds ON feeds.name=feed_ips.feed WHERE feeds.enabled=1').fetchall());return {'ok':True,'applied':True}
        with patch.object(feedguard,'apply',side_effect=apply):result=feedguard.action(self.db,{'action':'block-all'},'admin')
        self.assertTrue(result['ok']);self.assertEqual(len(seen),151);self.assertEqual(feedguard.exceptions(self.db),[]);self.assertTrue(feedguard.status(self.db)['enabled'])
        self.assertEqual(feedguard.status(self.db)['rows'],[])
    def test_bulk_unblock_preserves_lists_and_other_bans(self):
        self.db.set_setting('dry_run','0');self.db.add_ban('8.8.8.8','independent','manual',60,True)
        with patch.object(feedguard,'apply',return_value={'ok':True}):feedguard.action(self.db,{'action':'unblock-all'},'admin')
        self.assertFalse(feedguard.status(self.db)['enabled']);self.assertEqual(self.db.feed_total(),1);self.assertTrue(self.db.active_ban('8.8.8.8'))
    def test_failed_bulk_change_restores_previous_policy(self):
        self.db.set_setting('dry_run','0');self.db.set_setting('feed_exceptions','["1.2.3.4"]');self.db.set_setting('feed_block_enabled','0');self.db.db.execute('UPDATE feeds SET enabled=0');self.db.commit()
        with patch.object(feedguard,'apply',side_effect=[{'ok':False,'error':'kernel failure'},{'ok':True}]) as apply:
            result=feedguard.action(self.db,{'action':'block-all'},'admin');self.assertFalse(result['ok']);self.assertEqual(apply.call_count,2)
        self.assertEqual(feedguard.exceptions(self.db),['1.2.3.4']);self.assertFalse(feedguard.status(self.db)['enabled']);self.assertEqual(self.db.list_feeds()[0]['enabled'],0)
    def test_bulk_dry_run_never_changes_settings_or_feeds(self):
        self.db.set_setting('dry_run','1');self.db.set_setting('feed_exceptions','["1.2.3.4"]')
        with patch.object(feedguard.subprocess,'run') as run:
            for action in ('block-all','unblock-all'):self.assertTrue(feedguard.action(self.db,{'action':action},'admin')['dry_run'])
            run.assert_not_called()
        self.assertTrue(feedguard.status(self.db)['enabled']);self.assertEqual(feedguard.exceptions(self.db),['1.2.3.4'])

    def test_inspection_error_is_not_reported_as_successful_unblock(self):
        self.db.set_setting('dry_run','0');self.db.set_setting('feed_block_enabled','0')
        with patch.object(feedguard.shutil,'which',return_value='/bin/tool'),patch.object(feedguard.subprocess,'run',return_value=subprocess.CompletedProcess([],2,'','permission failure')):
            self.assertFalse(feedguard.apply(self.db)['ok'])

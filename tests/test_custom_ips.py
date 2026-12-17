import tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
from nitro.webui import customips,sourceblocks,store

class CustomIpTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.db=store.Store(Path(self.tmp.name)/'db');self.db.__enter__()
    def tearDown(self):self.db.__exit__(None,None,None);self.tmp.cleanup()
    def snap(self,rows):return {'data':{'rows':rows,'errors':[]},'collected_at':time.time()}
    def rule(self,ip,source='iptables'):
        return {'ip':ip,'source':source,'state':'Active rule','reason':'native rule','action':'remove','id':'fixture'}
    def test_calendar_filters_manual_records_and_unknown_dates(self):
        from nitro.webui.monitor import calendar_bounds
        customips.table(self.db)
        start,end=calendar_bounds('day','2026-12-15')
        self.db.db.execute('INSERT INTO custom_ips VALUES(?,?,?)',('8.8.4.4','dated',start))
        self.db.db.execute('INSERT INTO custom_ips VALUES(?,?,?)',('1.1.1.1','outside',end))
        self.db.db.commit()
        snap=self.snap([self.rule('9.9.9.9')])
        for period,date in [('day','2026-12-15'),('month','2026-12'),('year','2026')]:
            rows=customips.page(self.db,{'period':period,'date':date},snap)['rows']
            self.assertIn('8.8.4.4',[r['ip'] for r in rows])
            self.assertNotIn('9.9.9.9',[r['ip'] for r in rows])
        rows=customips.page(self.db,{'period':'day','date':'2026-12-15'},snap)['rows']
        self.assertEqual([r['ip'] for r in rows],['8.8.4.4'])
        self.assertEqual(customips.page(self.db,{},snap)['pagination']['total'],3)
        with self.assertRaises(ValueError):customips.page(self.db,{'period':'day','date':'bad'},snap)
    def test_enforcement_summary_deduplicates_and_excludes_pending(self):
        self.db.add_ban('8.8.4.4','matched','custom',90,applied=True)
        self.db.add_ban('1.1.1.1','missing','custom',90,applied=True)
        self.db.add_ban('9.9.9.9','preview','custom',90,applied=False)
        snap=self.snap([self.rule('8.8.4.4'),self.rule('8.8.4.4/32','ufw'),self.rule('8.8.4.4','fail2ban'),self.rule('9.9.0.0/16'),self.rule('7.7.7.7','modsecurity'),self.rule('1.1.1.1','nitro')])
        result=customips.enforcement_summary(self.db,snap)
        self.assertEqual(result['total'],1)
        self.assertEqual(result['layers']['nitro'],1)
        self.assertEqual(result['layers']['fail2ban'],1)
        self.assertEqual(result['layers']['ufw'],1)
        self.assertEqual(result['shared_ranges'],1)
        self.assertEqual(result['nitro_unverified'],1)
    def test_enforcement_summary_pending_is_explicit(self):
        result=customips.enforcement_summary(self.db,{'pending':True,'data':{}})
        self.assertTrue(result['pending']);self.assertEqual(result['total'],0)
    def test_enforcement_summary_reports_nitrowaf_blocks_and_bans(self):
        from nitro.webui import jails
        now=time.time()
        for i,(ip,enf,age) in enumerate([('8.8.4.4','block',60),('9.9.9.9','deny',120),('7.7.7.7','detect',30),('1.1.1.1','block',2*86400),('127.0.0.1','block',5)]):
            self.db.add_event({'ip':ip,'epoch':now-age,'source':'modsecurity','enforcement':enf,'raw':'waf-'+str(i),'attack_code':'WEB-SQLI'})
        self.db.commit()
        jails._ensure_tables(self.db)
        self.db.add_ban('8.8.4.4','NitroWAF: blocked attack source','nitro-jail',129600,applied=True)
        self.db.add_ban('127.0.0.1','NitroWAF: blocked attack source','nitro-jail',129600,applied=True)
        self.db.db.execute('INSERT INTO jail_bans(ip,jail,created,expires,times_banned,applied) VALUES(?,?,?,?,?,1)',('8.8.4.4','nitro-waf',now,now+86400,1))
        self.db.db.execute('INSERT INTO jail_bans(ip,jail,created,expires,times_banned,applied) VALUES(?,?,?,?,?,1)',('127.0.0.1','nitro-waf',now,now+86400,1));self.db.commit()
        result=customips.enforcement_summary(self.db,self.snap([]),hours=24)
        self.assertEqual(set(result['nitrowaf']['request_ips']),{'8.8.4.4','9.9.9.9'})
        self.assertEqual(result['nitrowaf']['request_total'],2)
        self.assertEqual(result['nitrowaf']['ban_ips'],['8.8.4.4'])
        self.assertEqual(result['layers']['nitrowaf'],2)
    def test_native_block_rejects_unattached_chain(self):
        from nitro.webui import firewall,backends,cloudflare
        from types import SimpleNamespace
        def run(command):
            missing=command[1:]==['-C','INPUT','-j',firewall.CHAIN]
            return SimpleNamespace(returncode=1 if missing else 0,stderr='')
        with patch.object(cloudflare,'is_proxy_ip',return_value=False),patch.object(backends,'selected',return_value='iptables'),patch.object(firewall,'is_dry_run',return_value=False),patch.object(firewall.os,'geteuid',return_value=0),patch.object(firewall.shutil,'which',return_value='/usr/sbin/iptables'),patch.object(firewall,'_ensure_chain'),patch.object(firewall,'_run',side_effect=run):
            result=firewall.block(self.db,'8.8.4.4','verification test',90)
        self.assertFalse(result['ok']);self.assertFalse(result['applied'])
        self.assertIn('INPUT',result['error'])
    def test_historical_sources_match_chart_without_creating_active_bans(self):
        from nitro.webui import monitor
        start,end=monitor.calendar_bounds('day','2026-12-15')
        for i,(ip,source,enforcement) in enumerate([('8.8.4.4','ufw','block'),('8.8.4.4','fail2ban','ban'),('1.1.1.1','nitro','ban'),('9.9.9.9','cloudflare','challenge'),('invalid','iptables','block')]):
            self.db.add_event({'ip':ip,'epoch':start+10,'source':source,'enforcement':enforcement,'attack':'test','attack_code':'TEST','raw':'unique-'+str(i)})
        self.db.add_event({'ip':'7.7.7.7','epoch':end,'source':'ufw','enforcement':'block','raw':'outside'})
        result=customips.page(self.db,{'period':'day','date':'2026-12-15'},self.snap([]))
        summary=result['history_summary']
        chart=monitor.chart(self.db,start,end,999)
        self.assertEqual(summary['logs'],chart['blocked']);self.assertEqual(summary['logs'],4)
        self.assertEqual(summary['unique_ips'],2);self.assertEqual(summary['unassigned_logs'],1)
        self.assertEqual(result['pagination']['total'],2)
        row=next(r for r in result['rows'] if r['ip']=='8.8.4.4')
        self.assertEqual(row['history']['count'],2);self.assertFalse(row['active'])
        self.assertEqual(set(row['history']['sources']),{'ufw','fail2ban'})
        self.assertEqual(row['latest_evidence']['source'],'fail2ban')
    def test_exact_fifty_and_all_rows_reachable(self):
        rows=[self.rule('8.8.'+str(i//256)+'.'+str(i%256)) for i in range(121)]
        first=customips.page(self.db,{'page':'1'},self.snap(rows));third=customips.page(self.db,{'page':'3'},self.snap(rows))
        self.assertEqual(len(first['rows']),50);self.assertEqual(len(third['rows']),21)
        self.assertEqual(first['pagination']['pages'],3);self.assertEqual(first['pagination']['total'],121)
        self.assertTrue(first['pagination']['has_next']);self.assertFalse(third['pagination']['has_next'])
        self.assertTrue(third['pagination']['has_previous'])
    def test_layers_grouped_and_waf_history_not_active(self):
        rows=[self.rule('8.8.4.4/32'),self.rule('8.8.4.4','fail2ban'),self.rule('1.1.1.1','modsecurity')]
        result=customips.page(self.db,{},self.snap(rows));self.assertEqual(result['pagination']['total'],2)
        group=next(r for r in result['rows'] if r['ip']=='8.8.4.4');self.assertEqual(len(group['layers']),2)
        waf=next(r for r in result['rows'] if r['ip']=='1.1.1.1');self.assertFalse(waf['active']);self.assertIn('Historical',waf['state'])
    def test_shared_range_read_only_and_bad_page(self):
        result=customips.page(self.db,{},self.snap([self.rule('8.8.0.0/16')]))
        self.assertTrue(result['rows'][0]['shared'])
        for page in ('-1','bad','0'):
            with self.assertRaises(ValueError):customips.page(self.db,{'page':page},self.snap([]))
    def test_dry_run_block_remains_visible_but_not_active(self):
        with patch.object(customips.firewall,'guard_reasons',return_value=[]),patch.object(customips.firewall,'block',return_value={'ok':True,'dry_run':True,'applied':False}):
            result=customips.action(self.db,{'action':'block','ip':'8.8.4.4','reason':'Manual review'},'admin')
        self.assertTrue(result['dry_run'])
        rows=customips.page(self.db,{},self.snap([]))['rows'];self.assertEqual(rows[0]['reason'],'Manual review');self.assertFalse(rows[0]['active'])
    def test_protected_ip_and_missing_reason_rejected(self):
        with self.assertRaises(ValueError):customips.action(self.db,{'action':'block','ip':'8.8.4.4'},'admin')
        with patch.object(customips.firewall,'guard_reasons',return_value=['live console session']),patch.object(customips.firewall,'block') as block:
            result=customips.action(self.db,{'action':'block','ip':'8.8.4.4','reason':'test'},'admin')
            self.assertFalse(result['ok']);block.assert_not_called()
    def test_historical_waf_is_never_auto_bypassed(self):
        row=self.rule('8.8.4.4','modsecurity');row['action']='waf-exception'
        with patch.object(sourceblocks,'inventory',return_value={'rows':[row]}),patch.object(sourceblocks,'unblock') as remove:
            result=customips.action(self.db,{'action':'unblock','ip':'8.8.4.4','id':'fixture'},'admin')
            self.assertFalse(result['ok']);remove.assert_not_called()
    def test_unblock_revalidates_rule_and_failure_preserves_history(self):
        with patch.object(sourceblocks,'inventory',return_value={'rows':[]}):
            self.assertFalse(customips.action(self.db,{'action':'unblock','ip':'8.8.4.4','id':'stale'},'admin')['ok'])
        with patch.object(sourceblocks,'inventory',return_value={'rows':[self.rule('8.8.4.4')]}),patch.object(sourceblocks,'unblock',return_value={'ok':False,'error':'failed'}):
            self.assertFalse(customips.action(self.db,{'action':'unblock','ip':'8.8.4.4','id':'fixture'},'admin')['ok'])
        self.assertEqual(self.db.db.execute('SELECT COUNT(*) FROM custom_ips').fetchone()[0],0)
    def test_expired_and_unapplied_record_not_current_block(self):
        self.db.add_ban('8.8.4.4','Preview','custom',90,applied=False)
        r=customips.page(self.db,{},self.snap([self.rule('8.8.4.4','nitro')]))['rows'][0]
        self.assertFalse(r['active']);self.assertEqual(r['state'],'Dry run / pending')
        self.db.db.execute('UPDATE bans SET applied=1,expires=?',(time.time()-1,));self.db.db.commit()
        r=customips.page(self.db,{},self.snap([self.rule('8.8.4.4','nitro')]))['rows'][0];self.assertFalse(r['active'])

class CustomApiTests(unittest.TestCase):
    def test_custom_routes_require_admin_and_csrf(self):
        from nitro.webui import server
        class Handler:
            def require(self,admin=False):self.admin_required=admin;return {'username':'review'}
            def check_csrf(self,_):return False
        h=Handler()
        with patch.object(customips,'action') as action:
            server.api_custom_action(h);self.assertTrue(h.admin_required);action.assert_not_called()
    def test_unbounded_inventory_does_not_silently_drop_after_500(self):
        with tempfile.TemporaryDirectory() as folder,store.Store(Path(folder)/'db') as db:
            for i in range(510):db.add_ban('8.8.'+str(i//256)+'.'+str(i%256),'test','custom',90)
            with patch.object(sourceblocks.control,'ufw_blocked',return_value=[]),patch.object(sourceblocks.control,'fail2ban_blocked',return_value=[]),patch.object(sourceblocks.control,'firewalld_status',return_value={}),patch.object(sourceblocks.shutil,'which',return_value=None):
                full=sourceblocks.inventory(db,limit=None);legacy=sourceblocks.inventory(db)
            self.assertEqual(len(full['rows']),510);self.assertFalse(full['truncated'])
            self.assertEqual(len(legacy['rows']),500);self.assertTrue(legacy['truncated'])

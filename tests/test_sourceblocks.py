import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from nitro.webui import sourceblocks, store

class SourceBlockTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.db=store.Store(Path(self.tmp.name)/'db');self.db.set_setting('dry_run','1')
    def tearDown(self):self.db.close();self.tmp.cleanup()
    def test_severity_uses_risk_order(self):
        for level in ['critical','high','medium','low']:
            self.db.add_event({'epoch':time.time(),'ip':'1.2.3.4','severity':level,'raw':level})
        self.db.commit()
        self.assertEqual(self.db.summary(time.time()-3600)['top_ips'][0]['sev'],'critical')
    def fixtures(self):
        return (patch.object(sourceblocks.control,'ufw_blocked',return_value=[]),patch.object(sourceblocks.control,'fail2ban_blocked',return_value=[]),patch.object(sourceblocks.shutil,'which',side_effect=lambda b:b if b=='iptables-save' else None),patch.object(sourceblocks.control,'_run',return_value={'returncode':0,'output':'*filter\n-A INPUT -s 1.2.3.4/32 -p tcp --dport 443 -j DROP\n-A INPUT -s 1.2.0.0/16 -j DROP\n-A f2b-sshd -s 1.2.3.4/32 -j REJECT\n'}))
    def test_matching_subnet_is_read_only_and_full_rule_delete(self):
        a,b,c,d=self.fixtures()
        with a,b,c,d:
            rows=sourceblocks.inventory(self.db,'1.2.3.4')['rows'];self.assertEqual(len(rows),2)
            exact=next(r for r in rows if r['ip'].endswith('/32'));broad=next(r for r in rows if r['ip'].endswith('/16'))
            self.assertEqual(broad['action'],'')
            self.assertFalse(sourceblocks.unblock(self.db,'1.2.3.4',broad['id'],'admin')['ok'])
            result=sourceblocks.unblock(self.db,'1.2.3.4',exact['id'],'admin')
            self.assertTrue(result['dry_run']);self.assertEqual(result['commands'][0],['iptables','-t','filter','-D','INPUT','-s','1.2.3.4/32','-p','tcp','--dport','443','-j','DROP'])
    def test_reject_bad_ip(self):
        with self.assertRaises(ValueError):sourceblocks.inventory(self.db,'1.2.3.4;reboot')
    def test_ufw_source_not_destination(self):
        a,b,c,d=self.fixtures()
        with a,b,c,d,patch.object(sourceblocks.control,'ufw_blocked',return_value=[{'rule':'1.2.3.4 443/tcp DENY IN 8.8.8.8','number':3}]):
            self.assertFalse(any(r['source']=='ufw' for r in sourceblocks.inventory(self.db,'1.2.3.4')['rows']))
            self.assertTrue(any(r['source']=='ufw' for r in sourceblocks.inventory(self.db,'8.8.8.8')['rows']))
    def test_ufw_lease_rule_uses_owned_unblock(self):
        marker='nitro-lease-test'
        self.db.db.execute('INSERT INTO firewall_leases VALUES(?,?,?,?,?)',('8.8.8.8','ufw',json.dumps({'marker':marker}),time.time()+60,time.time()));self.db.db.commit()
        row={'id':'fixture','source':'ufw','ip':'8.8.8.8','reason':'Anywhere DENY IN 8.8.8.8 # '+marker,'number':3,'action':'remove'}
        with patch.object(sourceblocks,'inventory',return_value={'rows':[row]}),patch.object(sourceblocks.backends,'unblock',return_value={'ok':True,'removed':True}) as owned,patch.object(sourceblocks.control,'ufw_action') as raw:
            self.assertTrue(sourceblocks.unblock(self.db,'8.8.8.8','fixture','admin')['ok'])
            owned.assert_called_once();raw.assert_not_called()

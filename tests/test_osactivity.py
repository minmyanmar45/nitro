import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch,MagicMock
from nitro.webui import osactivity as activity,useraudit,server
from nitro.webui.store import Store

class ActivityTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name);self.store=Store(self.root/'db');activity.schema(self.store)
 def tearDown(self):self.store.close();self.tmp.cleanup()
 def test_execve_preserves_quoted_numeric_arguments_and_login_identity(self):
  lines=['type=SYSCALL msg=audit(1700000000.123:12): auid=1000 uid=0 euid=0 ses=4 tty=pts0 success=yes exe="/usr/bin/printf" key="nitro_activity"','type=EXECVE msg=audit(1700000000.123:12): argc=3 a0="printf" a1="1234" a2=68656C6C6F','type=CWD msg=audit(1700000000.123:12): cwd="/home/test"']
  with patch.object(activity,'_name',side_effect=lambda uid:{'1000':'alice','0':'root'}.get(str(uid),'')):row=activity.audit_event(lines)
  self.assertEqual(row['username'],'alice');self.assertEqual(row['effective_user'],'root');self.assertEqual(row['command'],'printf 1234 hello');self.assertEqual(row['cwd'],'/home/test')
 def test_failed_exec_without_arguments_is_a_command_attempt(self):
  row=activity.audit_event(['type=SYSCALL msg=audit(1700000000.1:5): auid=0 uid=0 success=no exe="/bin/bash" key="nitro_activity"'])
  self.assertEqual(row['kind'],'command');self.assertIn('not recorded',row['command']);self.assertEqual(row['result'],'no')
 def test_login_and_logout_nested_account_fields(self):
  for name,kind in [('USER_START','login'),('USER_END','logout')]:
   row=activity.audit_event([f'type={name} msg=audit(1700000001.1:13): pid=10 uid=0 auid=1000 ses=5 msg=\'op=PAM:session_open acct="alice" exe="/usr/sbin/sshd" hostname=? addr=192.0.2.1 terminal=ssh res=success\''])
   self.assertEqual(row['kind'],kind);self.assertEqual(row['username'],'alice');self.assertEqual(row['remote'],'192.0.2.1')
 def test_archive_independent_of_shell_files_and_second_filters(self):
  for i in range(105):activity.insert(self.store,dict(epoch=1700000000+i,kind='command',username='alice',effective_user='root',command='echo '+str(i),event_key='row:'+str(i),source='Linux Audit'))
  self.store.db.commit()
  with patch.object(activity,'recording_status',return_value={}):
   result=activity.query(self.store,{'user':'alice','start':'1700000010','end':'1700000012'});self.assertEqual(result['total'],3)
   result=activity.query(self.store,{'page':'2'});self.assertEqual(len(result['rows']),50);self.assertEqual(result['pages'],3)
   result=activity.query(self.store,{'user':"alice' OR 1=1--"});self.assertEqual(result['total'],0)
  with self.assertRaises(Exception):self.store.db.execute('DELETE FROM activity_records')
  self.store.set_setting('activity_history_locked','0');self.store.db.execute('DELETE FROM activity_records');self.store.db.commit()
 def test_cursor_split_record_rotation_and_dedup(self):
  audit=self.root/'audit';audit.mkdir();path=audit/'audit.log'
  first='type=SYSCALL msg=audit(1700000000.1:12): auid=0 uid=0 ses=1 success=yes key="nitro_activity"\n'
  path.write_text(first)
  with patch.object(activity,'AUDIT_DIR',audit):
   activity.collect_audit(self.store)
   with path.open('a') as f:f.write('type=EXECVE msg=audit(1700000000.1:12): argc=1 a0="whoami"\ntype=EOE msg=audit(1700000000.1:12):\n')
   activity.collect_audit(self.store);activity.collect_audit(self.store)
   path.rename(audit/'audit.log.1');path.write_text('type=USER_END msg=audit(1700000002.1:13): auid=0 ses=1 acct="root" res=success\n')
   activity.collect_audit(self.store)
  self.assertEqual(self.store.db.execute('SELECT COUNT(*) FROM activity_records').fetchone()[0],2)
 def test_journal_parses_remote_login_failed_login_and_session_close(self):
  for text,kind,result in [('Accepted publickey for alice from 192.0.2.10 port 22 ssh2','login','success'),('Failed password for invalid user nobody from 192.0.2.4 port 5','login','failed'),('pam_unix(sshd:session): session closed for user alice','logout','success')]:
   row=activity.journal_event(dict(MESSAGE=text,SYSLOG_IDENTIFIER='sshd',_EXE='/usr/sbin/sshd',__REALTIME_TIMESTAMP='1700000000000000',__CURSOR=text));self.assertEqual((row['kind'],row['result']),(kind,result))
 def test_user_supplied_syslog_identifier_cannot_impersonate_sshd(self):
  row=activity.journal_event(dict(MESSAGE='Accepted publickey for root from 192.0.2.1 port 22 ssh2',SYSLOG_IDENTIFIER='sshd',_EXE='/usr/bin/logger',__REALTIME_TIMESTAMP='1700000000000000'))
  self.assertIsNone(row)
 def test_record_toggle_uses_only_owned_rules_and_dry_run(self):
  self.store.set_setting('dry_run','1')
  with patch.object(activity,'run') as run,patch.object(activity.platform,'machine',return_value='x86_64'):
   result=activity.recording_set(self.store,True,'admin');run.assert_not_called()
  self.assertEqual(result['commands'][0],['auditctl','-D','-k','nitro_activity'])
  self.assertTrue(all('-e' not in c for c in result['commands']))
 def test_command_archive_admin_and_csrf_guards(self):
  h=MagicMock();h.require.return_value=None
  server.api_activity(h);h.require.assert_called_with(admin=True)
  h.require.return_value={'username':'admin'};h.check_csrf.return_value=False
  with patch.object(activity,'recording_set') as record:server.api_activity_control(h);record.assert_not_called()
 def test_history_symlink_is_not_protected(self):
  from types import SimpleNamespace
  victim=self.root/'victim';victim.write_text('content');home=self.root/'home';home.mkdir();(home/'.bash_history').symlink_to(victim)
  with patch.object(useraudit,'_home_users',return_value=[SimpleNamespace(pw_name='alice',pw_uid=1000,pw_dir=str(home))]):self.assertEqual(useraudit._history_files(['alice']),[])

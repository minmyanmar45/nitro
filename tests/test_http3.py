import tempfile
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch
from nitro.webui import http3
from nitro.webui.store import Store


class OriginHttp3Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        self.store=Store(self.root/'db');self.store.set_setting('dry_run','0')
        self.policy=self.root/'policy.conf';self.supports=True;self.listener=True;self.extra='';self.fail_validate=False;self.fail_reload=False
        self.commands=[]
        self.patches=[patch.object(http3,'POLICY',self.policy),patch.object(http3.shutil,'which',return_value='/usr/sbin/nginx'),patch.object(http3.os,'geteuid',return_value=0),patch.object(http3,'run',side_effect=self.fake_run),patch('nitro.webui.quic.change',return_value={'applied':True})]
        for p in self.patches:p.start()
        self.legacy=self.patches[-1].target.change
    def tearDown(self):
        for p in reversed(self.patches):p.stop()
        self.store.close();self.tmp.cleanup()
    def fake_run(self,args):
        self.commands.append(args)
        if args==['nginx','-V']:return subprocess.CompletedProcess(args,0,'','nginx/1.28 '+('--with-http_v3_module' if self.supports else ''))
        dump='# configuration file /etc/nginx/nginx.conf:\nhttp { include /etc/nginx/conf.d/*.conf; }\n# configuration file /etc/nginx/sites-enabled/example:\nserver {listen 443 ssl; '+('listen 443 quic reuseport;' if self.listener else '')+self.extra+'}\n'
        if self.policy.exists():dump+='# configuration file '+str(self.policy)+':\n'+self.policy.read_text()
        code=1 if (args==['nginx','-t'] and self.fail_validate) or (args==['nginx','-s','reload'] and self.fail_reload) else 0
        return subprocess.CompletedProcess(args,code,dump if args==['nginx','-T'] else '','')
    def test_protocol_switch_and_legacy_rule_migration(self):
        off=http3.change(self.store,'off','admin');self.assertEqual(off['value'],'off');self.assertIn('http3 off;',self.policy.read_text())
        self.legacy.assert_called_once_with(self.store,False,'admin')
        on=http3.change(self.store,'on','admin');self.assertEqual(on['value'],'on');self.assertIn('http3 on;',self.policy.read_text())
        self.assertEqual(self.store.setting('origin_http3_value'),'on')
    def test_unsupported_nginx_can_confirm_off_but_never_claim_on(self):
        self.supports=False;self.listener=False
        data=http3.change(self.store,'off','admin');self.assertEqual(data['value'],'off');self.assertNotIn('http3 off;',self.policy.read_text())
        with self.assertRaises(ValueError):http3.change(self.store,'on','admin')
    def test_missing_listener_prevents_enable(self):
        self.listener=False
        with self.assertRaises(ValueError):http3.change(self.store,'on','admin')
        self.assertFalse(self.policy.exists());self.legacy.assert_not_called()
    def test_read_only_and_dry_run_never_change_config_or_legacy_rules(self):
        http3.status(self.store);self.assertFalse(self.policy.exists());self.legacy.assert_not_called()
        self.store.set_setting('dry_run','1');result=http3.change(self.store,'off','admin')
        self.assertFalse(result['applied']);self.assertFalse(self.policy.exists());self.legacy.assert_not_called()
    def test_syntax_reload_and_migration_failure_restore_previous_file(self):
        original=http3.MARKER+'\nhttp3 on;\n';self.policy.write_text(original)
        for failure in ['validate','reload','legacy']:
            self.fail_validate=failure=='validate';self.fail_reload=failure=='reload'
            self.legacy.return_value={'applied':failure!='legacy'}
            with self.assertRaises(ValueError):http3.change(self.store,'off','admin')
            self.assertEqual(self.policy.read_text(),original)
            self.assertIsNone(self.store.setting('origin_http3_value'))
    def test_site_overrides_headers_and_foreign_file_are_preserved(self):
        for extra in ['http3 on;', 'http3 off;', 'add_header Alt-Svc \'h3=":443"\';']:
            self.extra=extra
            with self.assertRaises(ValueError):http3.change(self.store,'off','admin')
            self.assertFalse(self.policy.exists())
        self.extra='';self.policy.write_text('# customer policy\n')
        with self.assertRaises(ValueError):http3.change(self.store,'off','admin')
        self.assertEqual(self.policy.read_text(),'# customer policy\n')

import importlib.util
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

spec=importlib.util.spec_from_file_location('install_health',Path(__file__).resolve().parents[1]/'deploy/install-health.py')
health=importlib.util.module_from_spec(spec);spec.loader.exec_module(health)


class ReadinessTests(unittest.TestCase):
    def test_preserved_service_listener_is_read_from_running_process(self):
        for args,expected in [('python|-m|nitro|web|--host|0.0.0.0|--port|9443|--cert|/site.pem|'.replace('|','\0').encode(),'https://127.0.0.1:9443'),(b'python\0-m\0nitro\0web\0--host\0::\0','http://[::1]:9090')]:
            with patch.object(health.Path,'read_bytes',return_value=args):self.assertEqual(health.listener(12),expected)
        with patch.object(health.Path,'read_bytes',return_value=b'python\0unrelated.py\0'):
            with self.assertRaises(ValueError):health.listener(12)

    def test_live_http_probe_rejects_wrong_application_and_accepts_login_api(self):
        class Handler(BaseHTTPRequestHandler):
            wrong=False
            def log_message(self,*_):pass
            def do_GET(self):
                data=b'<title>Nitro Defense In Depth</title>' if self.path=='/' else json.dumps({'authenticated':False}).encode()
                if self.wrong:data=b'Unrelated server'
                self.send_response(200 if self.path=='/' else 401);self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data)
        server=ThreadingHTTPServer(('127.0.0.1',0),Handler);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            url='http://127.0.0.1:'+str(server.server_port);health.check(url)
            Handler.wrong=True
            with self.assertRaises(ValueError):health.check(url)
        finally:server.shutdown();server.server_close();thread.join(2)

    def test_startup_failure_is_bounded(self):
        with patch.object(health,'listener',side_effect=ValueError('not ready')),patch.object(health.time,'sleep'):
            with self.assertRaisesRegex(RuntimeError,'not ready'):health.wait(0,.01)

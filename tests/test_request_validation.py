"""Malformed requests are rejected without dispatch or broken keep-alive framing."""
import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from nitro.webui import server


class RequestValidationTests(unittest.TestCase):
    def test_non_object_json_never_dispatches_and_next_request_is_valid(self):
        with tempfile.TemporaryDirectory() as folder:
            service=server.make_server('127.0.0.1',0,Path(folder)/'db')
            thread=threading.Thread(target=service.serve_forever,daemon=True);thread.start()
            connection=http.client.HTTPConnection('127.0.0.1',service.server_port,timeout=5)
            dispatched=[]
            try:
                with patch.dict(server.POST_ROUTES,{'/api/test-shape':lambda handler:dispatched.append(True)}):
                    for value in [[],None,True,'unexpected']:
                        connection.request('POST','/api/test-shape',body=json.dumps(value),headers={'Content-Type':'application/json'})
                        response=connection.getresponse();body=json.loads(response.read());self.assertEqual(response.status,400);self.assertIn('JSON object',body['error'])
                        connection.request('GET','/api/me');response=connection.getresponse();response.read();self.assertEqual(response.status,401)
                self.assertEqual(dispatched,[])
            finally:connection.close();service.shutdown();service.server_close();thread.join(2)

    def test_invalid_hours_returns_client_error_before_database_work(self):
        class Handler:
            def require(self):return {'username':'qa'}
            def query(self):return {'hours':'not-a-number'}
            @property
            def store(self):raise AssertionError('Invalid query reached database')
            def send_json(self,data,code=200):self.result=(data,code)
        for endpoint in [server.api_summary,server.api_countries,server.api_export]:
            handler=Handler();endpoint(handler);self.assertEqual(handler.result[1],400)

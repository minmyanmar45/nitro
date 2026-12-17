"""Web log discovery, live parsing and plain-language web records."""
import tempfile
import time
import unittest
from pathlib import Path

from nitro.webui import webservers

COMBINED = ('203.0.113.9 - - [14/Dec/2026:10:00:00 +0000] '
            '"GET /index.php?page=../../../../etc/passwd HTTP/1.1" 403 287 '
            '"-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0"')
APACHE_VHOST = ('www.example.com:443 198.51.100.7 - - [14/Dec/2026:10:01:00 +0000] '
                '"GET /uploads/shell.php HTTP/1.1" 200 12 "-" "sqlmap/1.7"')
TMP_LINE = ('198.51.100.8 - - [14/Dec/2026:10:02:00 +0000] '
            '"GET /run.php?f=/tmp/x.sh HTTP/1.1" 200 5 "-" "curl/8.4.0"')
NGINX_ERROR = ('2026/12/14 10:03:00 [error] 42#42: *7 open() "/tmp/x.sh" failed '
               '(2: No such file or directory), client: 203.0.113.9, server: x, '
               'request: "GET /run.php HTTP/1.1", host: "x"')
APACHE_ERROR = ('[Sun Dec 14 10:04:00.123456 2026] [core:error] [pid 9] '
                '[client 198.51.100.7:5555] File does not exist: /var/www/.env')


class ParseTests(unittest.TestCase):
    def test_combined_line_has_plain_fields(self):
        record = webservers.parse_access_line(COMBINED)
        self.assertEqual(record['ip'], '203.0.113.9')
        self.assertEqual(record['status'], 403)
        self.assertEqual(record['status_text'], 'Forbidden / rejected')
        self.assertEqual(record['browser'], 'Chrome')
        self.assertEqual(record['os'], 'Windows 10/11')
        self.assertEqual(record['threat']['code'], 'WEB-TRAVERSAL-READ')
        self.assertIn('203.0.113.9', record['plain'])
        self.assertEqual(record['target'], '/index.php')

    def test_apache_vhost_prefix_and_scanner(self):
        record = webservers.parse_access_line(APACHE_VHOST)
        self.assertEqual(record['ip'], '198.51.100.7')
        self.assertEqual(record['tool'], 'sqlmap')
        self.assertEqual(record['threat']['code'], 'WEB-SHELL')

    def test_tmp_write_and_run_is_flagged(self):
        record = webservers.parse_access_line(TMP_LINE)
        self.assertEqual(record['threat']['code'], 'WEB-TMP-EXEC')
        self.assertEqual(record['threat']['severity'], 'critical')

    def test_normal_request_has_no_threat(self):
        line = ('203.0.113.9 - - [14/Dec/2026:10:00:00 +0000] '
                '"GET /news/12 HTTP/1.1" 200 400 "-" "Mozilla/5.0 (X11; Linux x86_64) Firefox/121.0"')
        record = webservers.parse_access_line(line)
        self.assertIsNone(record['threat'])
        self.assertEqual(record['browser'], 'Firefox')

    def test_nginx_and_apache_error_lines(self):
        nginx = webservers.parse_error_line(NGINX_ERROR)
        self.assertEqual(nginx['ip'], '203.0.113.9')
        self.assertEqual(nginx['level'], 'error')
        self.assertEqual(nginx['request'], 'GET /run.php HTTP/1.1')
        apache = webservers.parse_error_line(APACHE_ERROR)
        self.assertEqual(apache['ip'], '198.51.100.7')
        self.assertEqual(apache['level_text'], 'Server error')

    def test_bad_lines_are_ignored(self):
        self.assertIsNone(webservers.parse_access_line('not a log line'))
        self.assertIsNone(webservers.parse_error_line('not a log line'))

    def test_status_plain_words(self):
        self.assertEqual(webservers.status_text(200), 'Successful response')
        self.assertEqual(webservers.status_text(302), 'Redirect')
        self.assertEqual(webservers.status_text(404), 'Not found')
        self.assertEqual(webservers.status_text(500), 'Server error')


class LiveTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.access = self.dir / 'access.log'
        self.error = self.dir / 'error.log'
        self.access.write_text('\n'.join([COMBINED, APACHE_VHOST, TMP_LINE]) + '\n')
        self.error.write_text(NGINX_ERROR + '\n' + APACHE_ERROR + '\n')

    def tearDown(self):
        self.tmp.cleanup()

    def section(self):
        return [{
            'server': 'nginx', 'label': 'nginx', 'config': '/etc/nginx/sites-enabled/site.conf',
            'access': [{'path': str(self.access), 'exists': True, 'readable': True, 'modified': time.time()}],
            'error': [{'path': str(self.error), 'exists': True, 'readable': True, 'modified': time.time()}],
        }]

    def test_live_groups_access_and_errors(self):
        result = webservers.live(limit=20, sections=self.section())
        section = result['sections'][0]
        self.assertEqual(len(section['access']), 3)
        self.assertEqual(len(section['errors']), 2)
        self.assertEqual(result['totals']['suspicious'], 3)
        self.assertEqual(result['totals']['blocked_ready'], 3)
        self.assertTrue(all(row['plain'] for row in section['access']))

    def test_unreadable_file_is_reported_not_crashing(self):
        section = self.section()
        section[0]['access'] = [{'path': '/nonexistent/x.log', 'exists': False,
                                 'readable': False, 'modified': None}]
        result = webservers.live(limit=20, sections=section)
        self.assertEqual(result['sections'][0]['access'], [])
        self.assertEqual(result['sections'][0]['missing'], ['/nonexistent/x.log'])

    def test_tail_read_is_bounded(self):
        big = self.dir / 'big.log'
        with big.open('w') as handle:
            for i in range(4000):
                handle.write(COMBINED.replace('/index.php', f'/p{i}.php') + '\n')
        lines = webservers.tail_lines(str(big), max_bytes=8192)
        self.assertLessEqual(len(lines), webservers.MAX_LINES)
        self.assertTrue(any('/p3999.php' in line for line in lines))

    def test_detect_returns_sections(self):
        inventory = webservers.detect(force=True)
        self.assertIn('sections', inventory)
        self.assertIn('servers', inventory)
        self.assertIsInstance(inventory['notes'], list)


if __name__ == '__main__':
    unittest.main()

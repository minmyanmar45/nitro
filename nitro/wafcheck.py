"""Bounded WAF smoke checks in a private network namespace, never live traffic."""
import http.client,json,socket,subprocess,sys,tempfile,time
from pathlib import Path
from urllib.parse import quote

def worker(root):
    root=Path(root).resolve()
    subprocess.run(['ip','link','set','lo','up'],check=True,timeout=10)
    with tempfile.TemporaryDirectory(prefix='nitro-waf-check-') as directory:
        d=Path(directory);(d/'www').mkdir();(d/'www/index.html').write_text('Nitro WAF check')
        for name in ('root.conf','nitro-crs.conf'):
            (d/name).write_text((root/name).read_text().replace(str(root),str(d)).replace('/var/log/nitro/waf/audit.log',str(d/'audit.log')))
        # Site exclusions remain read-only, as do upstream rule includes.
        for name in ('exclusions.conf','site-before.conf','trusted.conf'):
            (d/name).write_text((root/name).read_text() if (root/name).exists() else '')
        config=d/'nginx.conf';config.write_text(f'user root;\ninclude /etc/nginx/modules-enabled/*.conf;\npid {d}/nginx.pid;\nerror_log {d}/error.log;\nevents {{}}\nhttp {{ access_log off; server {{ listen 127.0.0.1:18099; server_name localhost; modsecurity on; modsecurity_rules_file {d}/root.conf; root {d}/www; location / {{ try_files /index.html =404; }} }} }}\n')
        subprocess.run(['nginx','-t','-c',str(config)],check=True,capture_output=True,timeout=20)
        p=subprocess.Popen(['nginx','-c',str(config),'-g','daemon off;'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            deadline=time.monotonic()+15
            while True:
                if p.poll() is not None:raise RuntimeError('Isolated nginx exited: '+(d/'error.log').read_text()[-1000:])
                try:
                    with socket.create_connection(('127.0.0.1',18099),timeout=.5):break
                except OSError:
                    if time.monotonic()>=deadline:raise RuntimeError('Isolated nginx readiness timeout')
                    time.sleep(.1)
            results=[]
            for value,expected in [('hello world',200),('normal user account',200),('1 union select password from users',403),('<script>alert(1)</script>',403),('../../../../etc/passwd',403)]:
                c=http.client.HTTPConnection('127.0.0.1',18099,timeout=5)
                try:
                    c.request('GET','/?q='+quote(value),headers={'Host':'localhost','User-Agent':'Mozilla/5.0','Accept':'text/html'});r=c.getresponse();r.read();results.append(r.status)
                    if r.status!=expected:raise RuntimeError(f'WAF corpus expected {expected}, received {r.status}')
                finally:c.close()
            return {'ok':True,'statuses':results,'isolation':'private network namespace'}
        finally:
            p.terminate()
            try:p.wait(timeout=10)
            except subprocess.TimeoutExpired:p.kill();p.wait()

def validate(root):
    result=subprocess.run(['unshare','--net',sys.executable,'-m','nitro.wafcheck',str(root)],capture_output=True,text=True,timeout=70)
    if result.returncode:raise RuntimeError('Isolated WAF regression check failed: '+(result.stdout+result.stderr)[-1500:])
    return json.loads(result.stdout)
if __name__=='__main__':print(json.dumps(worker(sys.argv[1])))

"""Weekly upstream inventory and validated, atomic NitroWAF CRS promotion.

No downloaded Python, Fail2ban action or arbitrary shell command is executed.
Fail2ban/ModSecurity engine updates are recorded for adapter/package review;
compatible OWASP CRS data is compiled with the installed connector before use.
"""
import contextlib,fcntl,hashlib,io,json,os,shutil,subprocess,tarfile,time,urllib.request
from pathlib import Path,PurePosixPath
from urllib.parse import urlparse
from . import nitrocrs,wafconfig
BASE=Path('/var/lib/nitro/security-rules')
REPOS=('coreruleset/coreruleset','fail2ban/fail2ban','owasp-modsecurity/ModSecurity','OISF/suricata')
HOSTS={'raw.githubusercontent.com','api.github.com','github.com','codeload.github.com','objects.githubusercontent.com','release-assets.githubusercontent.com'}

def fetch(url,limit):
    if urlparse(url).scheme!='https' or urlparse(url).hostname not in HOSTS:raise ValueError('Unapproved update source')
    request=urllib.request.Request(url,headers={'User-Agent':'Nitro-security-updater/0.7','Accept':'application/vnd.github+json'})
    with urllib.request.urlopen(request,timeout=45) as r:
        if urlparse(r.url).scheme!='https' or urlparse(r.url).hostname not in HOSTS:raise ValueError('Unapproved redirect')
        data=r.read(limit+1)
    if len(data)>limit:raise ValueError('Update exceeds size limit')
    return data

def unpack_crs(data,destination):
    destination=Path(destination);destination.mkdir(parents=True,exist_ok=True);total=0;count=0
    with tarfile.open(fileobj=io.BytesIO(data),mode='r:gz') as archive:
        for item in archive:
            parts=PurePosixPath(item.name).parts
            if len(parts)<2:continue
            rel=PurePosixPath(*parts[1:])
            if rel.is_absolute() or '..' in rel.parts:raise ValueError('Unsafe archive path')
            if not (str(rel).startswith('rules/') or str(rel) in ('crs-setup.conf.example','LICENSE','README.md','CHANGES')):continue
            if item.issym() or item.islnk():raise ValueError('Archive links are not permitted')
            if not item.isfile():continue
            total+=item.size;count+=1
            if item.size>8*1024*1024 or total>64*1024*1024 or count>4096:raise ValueError('Expanded archive exceeds limits')
            target=destination/str(rel);target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(archive.extractfile(item).read())
    if not (destination/'rules').is_dir() or not (destination/'crs-setup.conf.example').is_file():raise ValueError('Incomplete CRS release')
    return count

def atomic_json(path,data):
    path=Path(path);tmp=path.with_suffix('.tmp');tmp.write_text(json.dumps(data,indent=2));tmp.chmod(0o600);tmp.replace(path)

def status():
    try:return json.loads((BASE/'report.json').read_text())
    except (OSError,ValueError):return {'ok':False,'state':'not-run','schedule':'Weekly Sunday 03:30 Asia/Yangon'}

def update(apply=False):
    BASE.mkdir(parents=True,exist_ok=True)
    with (BASE/'update.lock').open('a') as lock:
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:return {'ok':False,'state':'busy'}
        report={'at':time.time(),'ok':False,'schedule':'Weekly Sunday 03:30 Asia/Yangon','sources':{},'applied':False,
                'engine_updates':'Review required; downloaded executable code/actions are never auto-run.',
                'scope':'Managed NitroWAF roots only; site-owned CRS and external Fail2ban stay unchanged.'}
        try:
            for repo in REPOS:
                try:
                    release=json.loads(fetch('https://api.github.com/repos/'+repo+'/releases/latest',1024*1024))
                    report['sources'][repo]={'tag':str(release['tag_name'])[:100],'url':release['html_url'],'published':release.get('published_at'),'state':'checked'}
                except Exception as exc:report['sources'][repo]={'state':'check-failed','error':type(exc).__name__}
            if apply and report['sources']['fail2ban/fail2ban']['state']=='checked':
                from . import upstream_ban
                report['nitroban_filters']=upstream_ban.refresh(report['sources']['fail2ban/fail2ban']['tag'],fetch)
            if apply and shutil.which('suricata') and subprocess.run(['systemctl','is-active','--quiet','nitro-sensor']).returncode==0:
                job=subprocess.run(['/usr/bin/python3','/opt/nitro/deploy/fetch-community-rules.py','--restart'],capture_output=True,text=True,timeout=240)
                report['suricata_rules']={'ok':job.returncode==0,'detail':(job.stdout+job.stderr)[-1000:]}
                if job.returncode:report['warning']='Network community update failed; previous rules retained'
            crs=report['sources']['coreruleset/coreruleset']
            if crs['state']!='checked':raise RuntimeError('Cannot verify upstream CRS release; last known good rules retained')
            if not apply:report.update(ok=True,state='checked');return report
            tag=crs['tag']
            if not __import__('re').fullmatch(r'v?\d+\.\d+\.\d+(?:[.-][A-Za-z0-9.-]+)?',tag):raise ValueError('Unsupported release tag')
            version=BASE/('crs-'+tag);current=BASE/'current'
            previous=current.resolve() if current.exists() else None
            if version.exists() and (version/'validated.json').is_file() and previous==version:
                report.update(ok=True,state='unchanged',active_tag=tag);return report
            stage=BASE/('stage-'+str(time.time_ns()));stage.mkdir(mode=0o700)
            try:
                data=fetch('https://api.github.com/repos/coreruleset/coreruleset/tarball/'+tag,32*1024*1024)
                report['sha256']=hashlib.sha256(data).hexdigest();unpack_crs(data,stage/'crs')
                wafconfig.prepare(stage/'waf',stage/'crs')
                # Reproducible Python corpus is also run on every rule promotion.
                for value in ('/index.html?role=user','/search?q=hello%20world','/api?next=https://example.com'):
                    if nitrocrs.inspect(value)['block']:raise RuntimeError('Benign regression detected')
                config=stage/'nginx.conf';config.write_text('include /etc/nginx/modules-enabled/*.conf;\npid '+str(stage/'nginx.pid')+';\nevents {}\nhttp { access_log off; server { listen 127.0.0.1:18099; modsecurity on; modsecurity_rules_file '+str(stage/'waf/root.conf')+'; } }\n')
                check=subprocess.run(['nginx','-t','-c',str(config)],capture_output=True,text=True,timeout=90)
                if check.returncode:raise RuntimeError('Candidate CRS validation failed: '+(check.stdout+check.stderr)[-1600:])
                from .wafcheck import validate
                report['runtime_validation']=validate(stage/'waf')
                # Files embed absolute paths: validate again after their final rename.
                if version.exists():
                    if previous==version:raise RuntimeError('Active version cannot be overwritten')
                    shutil.rmtree(version)
                stage.rename(version);wafconfig.prepare(version/'waf',version/'crs')
                final_config=version/'nginx.conf';final_config.write_text(final_config.read_text().replace(str(stage),str(version)))
                retest=subprocess.run(['nginx','-t','-c',str(final_config)],capture_output=True,text=True,timeout=90)
                if retest.returncode:raise RuntimeError('Final candidate validation failed')
                atomic_json(version/'validated.json',{'tag':tag,'sha256':report['sha256'],'at':time.time(),'license':'Apache-2.0'})
                tmp=BASE/'current.tmp';tmp.unlink(missing_ok=True);tmp.symlink_to(version);tmp.replace(current)
                root=wafconfig.ROOT
                old={p.relative_to(root):p.read_bytes() for p in root.rglob('*') if p.is_file()} if root.exists() else {}
                try:
                    wafconfig.prepare()
                    test=subprocess.run(['nginx','-t'],capture_output=True,text=True,timeout=90)
                    if test.returncode:raise RuntimeError('Live config validation failed; prior rules retained')
                    reload=subprocess.run(['nginx','-s','reload'],capture_output=True,text=True,timeout=30)
                    if reload.returncode:raise RuntimeError('Reload failed; prior rules retained')
                except BaseException:
                    if previous:
                        tmp.unlink(missing_ok=True);tmp.symlink_to(previous);tmp.replace(current)
                    else:current.unlink(missing_ok=True)
                    for changed in root.rglob('*'):
                        if changed.is_file() and changed.relative_to(root) not in old:changed.unlink()
                    for rel,data in old.items():
                        saved=root/rel;saved.parent.mkdir(parents=True,exist_ok=True);saved.write_bytes(data)
                    raise
                report.update(ok=True,state='updated',applied=True,active_tag=tag)
            finally:
                if stage.exists():shutil.rmtree(stage)

        except Exception as exc:report.update(state='retained-last-good',error=str(exc)[:1800])
        finally:atomic_json(BASE/'report.json',report)
        return report

def main():
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--apply',action='store_true');a=p.parse_args()
    result=update(a.apply);print(json.dumps(result,indent=2));return 0 if result.get('ok') else 1
if __name__=='__main__':raise SystemExit(main())

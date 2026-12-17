"""Optional Fail2ban-filter compatibility reader for NitroBan.

Only the separately installed fail2ban-regex parser is used, never its daemon
or ban actions. Upstream data and its GPL license stay in a versioned directory.
Enforcement and all allowlist/dry-run/lease decisions remain native NitroBan.
"""
import ipaddress,subprocess,tempfile,time
from pathlib import Path
from .timestamps import log_epoch
BASE=Path('/var/lib/nitro/security-rules')

def parse_ips(output):
    ips=[]
    for line in output.splitlines():
        try:ips.append(str(ipaddress.ip_address(line.strip())))
        except ValueError:continue
    return ips

def match(lines,filter_path,with_lines=False):
    if not lines:return []
    with tempfile.TemporaryDirectory(prefix='nitroban-') as d:
        log=Path(d)/'auth.log';log.write_text('\n'.join(line.strip()[:4096] for line in lines[:200])+'\n')
        fmt='<ip>\t<msg>' if with_lines else 'ip'
        p=subprocess.run(['fail2ban-regex','--usedns=no','--out='+fmt,str(log),str(filter_path)],capture_output=True,text=True,timeout=8)
        if p.returncode:raise RuntimeError('Upstream SSH filter is incompatible with the installed parser')
        if not with_lines:return parse_ips(p.stdout)
        records=[]
        for row in p.stdout.splitlines():
            ip,sep,line=row.partition('\t')
            try:ip=str(ipaddress.ip_address(ip.strip()))
            except ValueError:continue
            if sep:records.append((ip,line.strip()))
        return records

def missed_events(lines):
    import shutil
    if not shutil.which('fail2ban-regex'):return {}
    profile=BASE/'nitroban-current/filter.d/sshd.conf'
    if not profile.is_file():return {}
    now=time.time();fresh=[]
    for line in lines[-200:]:
        if 'sshd' not in line:continue
        epoch,inferred=log_epoch(line)
        if inferred or not now-600<=epoch<=now+5:continue
        fresh.append((line,epoch))
    try:records=match([v[0] for v in fresh],profile,with_lines=True)
    except (OSError,RuntimeError,subprocess.SubprocessError):return {}
    out={};eligible={line.strip():epoch for line,epoch in fresh}
    for ip,line in records:
        if line not in eligible:continue
        epoch=eligible[line]
        out[line]={'ip':ip,'epoch':epoch,'ts':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime(epoch)),
            'source':'auth','method':'SSH','path':'sshd','status':401,'target':'sshd','severity':'high',
            'attack':'NitroBan: upstream SSH failure classifier','attack_code':'AUTH-SSH-FAIL','rule_ref':'nitroban/upstream-sshd','raw':line[:4000]}
    return out

def refresh(tag,fetch):
    import shutil,json
    if not shutil.which('fail2ban-regex'):return {'ok':True,'state':'native-classifiers','note':'NitroBan native classifiers are active. Upstream SSH filter releases are reviewed without the optional Fail2ban parser.'}
    import re
    if not re.fullmatch(r'v?\d+\.\d+(?:\.\d+)?',tag):return {'ok':False,'state':'unsupported-tag'}
    stage=BASE/('ban-stage-'+str(time.time_ns()));(stage/'filter.d').mkdir(parents=True)
    try:
        hashes={}
        import hashlib
        for name in ('common.conf','sshd.conf'):
            data=fetch(f'https://raw.githubusercontent.com/fail2ban/fail2ban/{tag}/config/filter.d/{name}',256*1024)
            (stage/'filter.d'/name).write_bytes(data);hashes[name]=hashlib.sha256(data).hexdigest()
        license=fetch(f'https://raw.githubusercontent.com/fail2ban/fail2ban/{tag}/COPYING',128*1024);(stage/'COPYING').write_bytes(license)
        stamp=time.strftime('%b %d %H:%M:%S')
        fixture=[f'{stamp} host sshd[1]: Failed password for invalid user bad from 8.8.4.4 port 200 ssh2',
                 f'{stamp} host sshd[2]: maximum authentication attempts exceeded for bad from 9.9.9.9 port 201 ssh2 [preauth]',
                 f'{stamp} host sshd[3]: Accepted password for good from 11.11.11.11 port 202 ssh2']
        if set(match(fixture,stage/'filter.d/sshd.conf'))!={'8.8.4.4','9.9.9.9'}:raise RuntimeError('SSH classifier regression failed')
        (stage/'provenance.json').write_text(json.dumps({'repository':'https://github.com/fail2ban/fail2ban','tag':tag,'sha256':hashes,'license':'GPL-2.0-or-later','parser':'fail2ban-regex (separate executable)','validated_at':time.time()}))
        version=BASE/('nitroban-'+tag+'-'+str(time.time_ns()));stage.rename(version)
        temp=BASE/'nitroban-current.tmp';temp.unlink(missing_ok=True);temp.symlink_to(version);temp.replace(BASE/'nitroban-current')
        return {'ok':True,'state':'updated','tag':tag,'hashes':hashes,'scope':'Validated SSH filter data only; daemon/actions remain disabled.'}
    except Exception as exc:return {'ok':False,'state':'retained-last-good','error':str(exc)[:300]}
    finally:
        if stage.exists():shutil.rmtree(stage)

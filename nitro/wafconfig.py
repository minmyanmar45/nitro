"""Compile Nitro policy into native nginx/Apache connector configuration.

nginx/Apache do not understand `nitroengine = on` directly. That setting belongs
in /etc/nitro/nitrowaf.conf; `nitro engine --apply` renders and validates includes.
Upstream ModSecurity is the execution engine; Nitro owns policy and extra CRS.
"""
from pathlib import Path
import hashlib,json,os,re,shutil,subprocess
from . import nginx,nitrocrs
ROOT=Path('/etc/nitro/waf')

def policy_mode(path=Path('/etc/nitro/nitrowaf.conf')):
    text=Path(path).read_text()
    values=re.findall(r'^\s*nitroengine\s*=\s*(on|off)\s*(?:#.*)?$',text,re.M|re.I)
    if len(values)!=1:raise ValueError('Policy needs exactly one nitroengine = on or off line.')
    return values[0].lower()

def prepare(root=ROOT,crs=None):
    root=Path(root);root.mkdir(parents=True,exist_ok=True)
    if os.geteuid()==0:
        log=Path('/var/log/nitro/waf');log.mkdir(parents=True,exist_ok=True);log.chmod(0o750)
        import pwd
        for user in ('www-data','apache','nginx'):
            try:entry=pwd.getpwnam(user);os.chown(log,entry.pw_uid,entry.pw_gid);break
            except KeyError:continue
    trusted=root/'trusted.conf'
    if not trusted.exists():trusted.write_text('# No permanent trusted IPs configured.\n')
    exclusions=root/'exclusions.conf'
    if not exclusions.exists():exclusions.write_text('# Root-owned site-specific SecRuleRemoveById exclusions go here.\n')
    mode=(root/'.engine-mode').read_text().strip() if (root/'.engine-mode').exists() else 'On'
    if mode not in ('On','Off','DetectionOnly'):raise ValueError('Invalid persistent NitroWAF mode.')
    (root/'nitro-crs.conf').write_text(nitrocrs.modsecurity_rules().replace('SecRuleEngine On','SecRuleEngine '+mode)+f'Include {exclusions.resolve()}\n')
    # Existing connectors can include extras without loading a second CRS.
    if crs is None:
        managed=Path('/var/lib/nitro/security-rules/current/crs')
        crs=managed if managed.is_dir() else next((p for p in (Path('/usr/share/modsecurity-crs'),Path('/usr/share/mod_security_crs'),Path('/usr/share/owasp-modsecurity-crs')) if (p/'rules').is_dir()),Path('/usr/share/modsecurity-crs'))
    crs=Path(crs)
    setups=[crs/'crs-setup.conf',crs/'crs-setup.conf.example',Path('/etc/modsecurity/crs/crs-setup.conf')]
    setup=next((p for p in setups if p.is_file()),None)
    if not setup or not (crs/'rules').is_dir():raise ValueError('Install modsecurity-crs before enabling a new WAF root.')
    performance=root/'performance.conf'
    if not performance.exists():
        performance.write_text('# Nitro managed CRS performance policy. Set tx.early_blocking=0 to inspect every phase.\n'
            '# Phase 1 denials may omit phase 2/body evidence; the block threshold is unchanged.\n'
            'SecAction "id:9920001,phase:1,pass,nolog,setvar:tx.early_blocking=1"\n')
    text=('SecRuleEngine On\nSecRequestBodyAccess On\nSecRequestBodyLimit 13107200\n'
          'SecAuditEngine RelevantOnly\nSecAuditLogParts AHZ\nSecAuditLogType Serial\n'
          'SecAuditLog /var/log/nitro/waf/audit.log\n'
          f'Include {trusted.resolve()}\nInclude {root.resolve()}/site-before.conf\nInclude {setup.resolve()}\nInclude {performance.resolve()}\nInclude {crs.resolve()}/rules/*.conf\nInclude {(root/"nitro-crs.conf").resolve()}\n')
    if not (root/'site-before.conf').exists():(root/'site-before.conf').write_text('# Site runtime exclusions before upstream CRS.\n')
    (root/'root.conf').write_text(text.replace('SecRuleEngine On','SecRuleEngine '+mode))
    (root/'nginx').mkdir(exist_ok=True);(root/'apache').mkdir(exist_ok=True)
    for kind in ('nginx','apache'):
        for on in (True,False):
            if kind=='nginx':
                fragment='modsecurity '+('on' if on else 'off')+';\n'
                if on:fragment+=f'modsecurity_rules_file {root.resolve()}/root.conf;\n'
            else:
                fragment='SecRuleEngine '+('On' if on else 'Off')+'\n'
                if on:fragment+=f'Include {root.resolve()}/nitro-crs.conf\n'
            (root/kind/('on.conf' if on else 'off.conf')).write_text(fragment)
    return {'root':str(root),'crs':str(crs),'rules':len(nitrocrs.RULES)}

def apply_nginx(path,index,on,root=ROOT,validate=True,reload=True,managed_crs=False):
    root=Path(root);real=Path(path).resolve();text=real.read_text();servers=nginx._servers(text,str(real))
    if not 0<=index<len(servers):raise ValueError('Server index not found.')
    body=servers[index].body
    # Nested connector overrides need an explicit per-location policy.
    for location in re.findall(r'location\b[^{}]*\{([^{}]*)\}',body,re.S):
        if re.search(r'\bmodsecurity(?:_rules_file)?\s',location):raise ValueError('Configure nested location WAF overrides explicitly before applying a server-wide switch.')
    # Only owned fragments and the connector flag are replaced; existing CRS
    # roots, exclusions, TLS and routes are preserved.
    marker='# NitroWAF managed switch'
    clean=re.sub(r'(?m)^\s*# NitroWAF managed switch[^\n]*\n\s*include [^;\n]+;\n?', '\n',body)
    clean=re.sub(r'(?m)^\s*modsecurity\s+(?:on|off)\s*;[^\n]*\n?', '\n',clean)
    if managed_crs:
        clean=re.sub(r'(?m)^\s*modsecurity_rules_file\s+[^;]+;[^\n]*\n?', '\n',clean)
    existing=bool(re.search(r'\bmodsecurity_rules_file\s+',clean))
    identity=hashlib.sha256((str(real)+':'+str(index)).encode()).hexdigest()[:12]
    fragment=root/'nginx'/('site-'+identity+('.on.conf' if on else '.off.conf'))
    root.mkdir(parents=True,exist_ok=True);(root/'nginx').mkdir(exist_ok=True)
    snapshots={fragment:fragment.read_bytes() if fragment.exists() else None}
    content='modsecurity '+('on' if on else 'off')+';\n'
    if on:
        rules=root/('nitro-crs.conf' if existing else 'root.conf')
        if existing:content+=f'modsecurity_rules_file {root.resolve()}/trusted.conf;\n'
        content+=f'modsecurity_rules_file {rules.resolve()};\n'
        if root==ROOT and Path('/etc/nginx/conf.d').is_dir():
            zone=Path('/etc/nginx/conf.d/00-nitrowaf-rate.conf')
            snapshots[zone]=zone.read_bytes() if zone.exists() else None
            if not zone.exists():zone.write_text(rate_config([]))
            content+='limit_req zone=nitrowaf_per_ip burst=60 nodelay;\nlimit_req_status 429;\nlimit_conn nitrowaf_trusted_connections 40;\n'
            # A shared reverse-proxy address needs trusted real-IP configuration.
            # Operators validate this before enabling per-site policies.
    fragment.write_text(content)
    insert=clean.find('{')+1
    new=clean[:insert]+'\n'+marker+'\n    include '+str(fragment.resolve())+';\n'+clean[insert:]
    updated=text.replace(body,new,1)
    # Preserve the immediate config for rollback, never an old stale backup.
    backup=real.with_name(real.name+'.nitrowaf.bak');shutil.copy2(real,backup)
    real.write_text(updated)
    try:
        if validate:
            p=subprocess.run(['nginx','-t'],capture_output=True,text=True,timeout=60)
            if p.returncode:raise RuntimeError((p.stdout+p.stderr)[-3000:])
        if reload:
            p=subprocess.run(['nginx','-s','reload'],capture_output=True,text=True,timeout=60)
            if p.returncode:raise RuntimeError((p.stdout+p.stderr)[-3000:])
    except BaseException:
        real.write_text(text)
        for saved,data in snapshots.items():
            if data is None:saved.unlink(missing_ok=True)
            else:saved.write_bytes(data)
        raise
    return {'ok':True,'changed':True,'on':on,'file':str(real),'fragment':str(fragment),'existing_crs_preserved':existing}

def main(argv=None):
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--policy',default='/etc/nitro/nitrowaf.conf');p.add_argument('--mode',choices=['on','off']);p.add_argument('--server',choices=['nginx','apache'],default='nginx');p.add_argument('--site');p.add_argument('--index',type=int,default=0);p.add_argument('--apply',action='store_true')
    p.add_argument('--managed-crs',action='store_true',help='Explicitly migrate this server from its site-owned rules root to the validated Nitro-managed CRS root')
    a=p.parse_args(argv);mode=a.mode or policy_mode(a.policy)
    if not a.apply:print(json.dumps({'dry_run':True,'nitroengine':mode,'server':a.server,'site':a.site,'index':a.index}));return 0
    if os.geteuid()!=0:raise ValueError('Root is required.')
    prepare()
    log=Path('/var/log/nitro/waf');log.mkdir(parents=True,exist_ok=True);log.chmod(0o750)
    # nginx workers must be able to write their dedicated audit file.
    import pwd
    for user in ('www-data','apache','nginx'):
        try:entry=pwd.getpwnam(user);os.chown(log,entry.pw_uid,entry.pw_gid);break
        except KeyError:continue
    if a.server=='nginx':
        if not a.site:raise ValueError('--site is required for nginx.')
        print(json.dumps(apply_nginx(a.site,a.index,mode=='on',managed_crs=a.managed_crs)))
    else:
        if not a.site:raise ValueError('--site is required for an Apache virtual-host include file.')
        print(json.dumps(apply_apache(a.site,a.index,mode=='on')))

    return 0


def apply_apache(path,index,on,root=ROOT,validate=True,reload=True):
    root=Path(root);target=Path(path).resolve();text=target.read_text()
    blocks=list(re.finditer(r'<VirtualHost\b[^>]*>.*?</VirtualHost\s*>',text,re.S|re.I))
    if not 0<=index<len(blocks):raise ValueError('Apache virtual-host index not found.')
    block=blocks[index];body=block.group()
    for nested in re.findall(r'<(?:Location|Directory)\b[^>]*>(.*?)</(?:Location|Directory)>',body,re.S|re.I):
        if re.search(r'\bSecRuleEngine\s',nested):raise ValueError('Resolve nested Apache WAF overrides before applying a virtual-host switch.')
    binary=shutil.which('apachectl') or shutil.which('apache2ctl') or shutil.which('httpd')
    if validate and not binary:raise ValueError('Apache is not installed.')
    clean=re.sub(r'(?m)^\s*# NitroWAF managed switch[^\n]*\n\s*Include [^\n]+\n?', '\n',body)
    clean=re.sub(r'(?mi)^\s*SecRuleEngine\s+(?:On|Off|DetectionOnly)\s*$', '',clean)
    fragment=root/'apache'/('on.conf' if on else 'off.conf')
    if on and validate:
        includes=subprocess.run([binary,'-t','-D','DUMP_INCLUDES'],capture_output=True,text=True,timeout=30)
        loaded=includes.stdout+includes.stderr
        if not any(v in loaded.lower() for v in ('crs-setup','modsecurity-crs','mod_security_crs','owasp-crs')):
            fragment=root/'apache'/'full.on.conf';fragment.write_text('SecRuleEngine On\nInclude '+str((root/'root.conf').resolve())+'\n')
    at=clean.find('>')+1
    updated=text[:block.start()]+clean[:at]+'\n# NitroWAF managed switch\nInclude '+str(fragment.resolve())+'\n'+clean[at:]+text[block.end():]
    shutil.copy2(target,target.with_name(target.name+'.nitrowaf.bak'));target.write_text(updated)
    try:
        if validate:
            check=subprocess.run([binary,'-t'],capture_output=True,text=True,timeout=60)
            if check.returncode:raise RuntimeError((check.stdout+check.stderr)[-3000:])
        if reload:subprocess.run([binary,'-k','graceful'],check=True,timeout=60)
    except BaseException:target.write_text(text);raise
    return {'ok':True,'server':'apache','on':on,'file':str(target),'fragment':str(fragment)}


def rate_config(ips):
    return ('# Nitro-owned trusted-peer and dynamic request limits.\n'
        'geo $nitro_trusted_peer { default 0; '+''.join(ip+' 1; ' for ip in ips)+'}\n'
        'map $nitro_trusted_peer $nitrowaf_trusted_rate_key { default $binary_remote_addr; 1 ""; }\n'
        'map $request_uri $nitrowaf_rate_key { default $nitrowaf_trusted_rate_key; ~*\\.(css|js|png|jpg|jpeg|gif|svg|ico|woff2?|ttf)(\\?|$) ""; }\n'
        'limit_req_zone $nitrowaf_rate_key zone=nitrowaf_per_ip:10m rate=20r/s;\n'
        'limit_conn_zone $binary_remote_addr zone=nitrowaf_connections:10m;\n'
        'limit_conn_zone $nitrowaf_trusted_rate_key zone=nitrowaf_trusted_connections:10m;\n')

"""Native NitroBan and managed NitroWAF controls, independent of legacy daemons."""
import os,re,shutil,threading,time
from pathlib import Path
from .. import wafconfig
from . import jails
_LOCK=threading.RLock()

def nitroban_status(store):
    result=jails.jail_status(store)
    try:fresh=time.time()-float(result.get('worker_at') or 0)<60
    except (ValueError,TypeError):fresh=False
    result.update(name='NitroBan',implementation='native',active=fresh and not result.get('worker_error') and result['mode']!='off',worker_current=fresh)
    return result

def nitrowaf_status(root=None):
    root=Path(root or wafconfig.ROOT);modes=[]
    for name in ('root.conf','nitro-crs.conf'):
        try:text=(root/name).read_text()
        except OSError:continue
        modes+=re.findall(r'^\s*SecRuleEngine\s+(On|Off|DetectionOnly)\s*$',text,re.M)
    mode=modes[0] if modes and len(set(modes))==1 else 'mixed' if modes else 'not configured'
    return {'ok':bool(modes),'name':'NitroWAF','engine':mode,'path':str(root),'implementation':'Nitro policy and CRS with ModSecurity runtime','scope':'Nitro-managed rule roots. Per-site connector switches are on Host.'}

def nitrowaf_set(store,mode,actor='system',root=None,run=None):
    from . import control
    root=Path(root or wafconfig.ROOT);run=run or control._run
    if mode not in ('On','Off','DetectionOnly'):return {'ok':False,'error':'Use On, Off or DetectionOnly.'}
    dry=store.get_bool('dry_run',False)
    if dry:return {'ok':True,'dry_run':True,'changed':False,'engine':mode,'message':'Preview only; NitroWAF policy was not changed.'}
    if os.geteuid()!=0:return {'ok':False,'error':'Root privileges are required.'}
    with _LOCK:
        paths=[root/'root.conf',root/'nitro-crs.conf',root/'.engine-mode']
        before={p:p.read_bytes() if p.exists() else None for p in paths}
        if any(before[p] is None for p in paths[:2]):return {'ok':False,'error':'Configure NitroWAF on Host before changing its engine mode.'}
        try:
            for p in paths[:2]:
                shutil.copy2(p,p.with_name(p.name+'.mode.bak'))
                p.write_text(re.sub(r'(?m)^\s*SecRuleEngine\s+(?:On|Off|DetectionOnly)\s*$', 'SecRuleEngine '+mode,p.read_text()))
            paths[2].write_text(mode+'\n')
            tested=run(['nginx','-t'],timeout=60)
            if tested['returncode']:raise RuntimeError('nginx validation failed; previous policy restored.')
            loaded=run(['systemctl','reload','nginx'],timeout=60)
            if loaded['returncode']:raise RuntimeError('nginx reload failed; previous policy restored.')
        except (OSError,RuntimeError) as exc:
            for p,data in before.items():
                if data is None:p.unlink(missing_ok=True)
                else:p.write_bytes(data)
            # A reload can report failure after a signal; restore the old worker policy too.
            restored=run(['nginx','-t'],timeout=60)
            if restored['returncode']==0:run(['systemctl','reload','nginx'],timeout=60)
            store.audit(actor,'nitrowaf.engine',f'{mode} failed; rolled back')
            return {'ok':False,'error':str(exc),'rolled_back':True}
        store.audit(actor,'nitrowaf.engine',f'{mode} applied to managed rule roots')
        return {'ok':True,'dry_run':False,'changed':True,'engine':mode,'status':nitrowaf_status(root),'test':tested,'reload':loaded}


def nitrowaf_blocks(store,limit=10):
    rows=store.db.execute("SELECT ip,rule_ref,attack,path,epoch FROM events WHERE source='modsecurity' AND enforcement IN ('block','deny') ORDER BY id DESC LIMIT ?",(max(1,min(int(limit),50)),)).fetchall()
    return [{'ip':r['ip'],'rule_id':r['rule_ref'],'message':r['attack'],'uri':r['path'],'epoch':r['epoch']} for r in rows]

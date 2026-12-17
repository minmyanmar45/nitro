"""Inspect enforcement by owner; never remove shared/subnet firewall rules."""
import hashlib
import ipaddress
import json
import shlex
import shutil
import time
import re
from . import control, firewall, backends


def identity(row):
    return hashlib.sha256(json.dumps(row,sort_keys=True).encode()).hexdigest()[:24]


def inventory(store, query='', limit=500):
    target = ipaddress.ip_address(query) if query else None
    rows=[];errors=[]
    def add(row):
        try: network=ipaddress.ip_network(row['ip'],strict=False)
        except ValueError:return
        if target and target not in network:return
        row['id']=identity(row);rows.append(row)
    try:
        for r in control.ufw_blocked():
            # Source follows DENY/REJECT IN; do not confuse destination IPs.
            import re
            m=re.search(r'\b(?:DENY|REJECT)\s+IN\s+(\S+)',r['rule'])
            if m:add({'source':'ufw','ip':m[1],'reason':r['rule'],'number':r['number'],'state':'Active rule','action':'remove'})
    except Exception as e:errors.append('UFW inspection failed: '+str(e))
    try:
        for r in control.fail2ban_blocked():
            add({'source':'fail2ban','ip':r['ip'],'jail':r['jail'],'reason':r['reason'],'state':'Active ban','action':'remove'})
    except Exception as e:errors.append('Fail2ban inspection failed: '+str(e))
    try:
        status=control.firewalld_status()
        for zone in status.get('zones') or [status]:
            for rule in zone.get('rich_rules') or []:
                if not re.search(r'\b(drop|reject)\b',rule):continue
                match=re.search(r'source address="([^"]+)"',rule)
                if not match:continue
                add({'source':'firewalld','ip':match.group(1),'zone':zone.get('zone',''),
                     'reason':rule,'state':'Active rich rule','action':'remove',
                     'note':'Exact runtime rule; a matching permanent rule will also be removed after confirmation.'})
    except Exception as e:errors.append('Firewalld inspection failed: '+str(e))
    for binary in ('iptables-save','ip6tables-save'):
        if not shutil.which(binary):continue
        result=control._run([binary],timeout=15,max_output=None)
        if result['returncode']:
            errors.append(binary+': '+result['output'][:200]);continue
        table='filter'
        for line in result['output'].splitlines():
            if line.startswith('*'):table=line[1:]
            if not line.startswith('-A '):continue
            try:
                args=shlex.split(line);chain=args[1]
                if '-j' not in args or args[args.index('-j')+1] not in ('DROP','REJECT') or '-s' not in args:continue
                if chain.startswith(('ufw-','f2b-')):continue
                ip=args[args.index('-s')+1]
                add({'source':'iptables','ip':ip,'reason':line,'state':'Active rule','action':'remove',
                     'binary':'ip6tables' if binary.startswith('ip6') else 'iptables','table':table,'args':args})
            except (ValueError,IndexError):continue
    for r in store.db.execute('SELECT * FROM bans WHERE active=1 AND (expires IS NULL OR expires>?) ORDER BY created DESC',(time.time(),)):
        add({'source':'nitro','ip':r['ip'],'reason':r['reason'],'state':'Recorded / applied' if r['applied'] else 'Dry run / pending','action':'remove'})
    sql="SELECT ip, MAX(epoch) last, COUNT(*) hits FROM events WHERE source='modsecurity' AND ip IS NOT NULL"
    params=[]
    if target:sql+=' AND ip=?';params.append(str(target))
    sql+=' GROUP BY ip ORDER BY last DESC'
    if limit is not None: sql+=' LIMIT 500'
    for r in store.db.execute(sql,params):
        add({'source':'modsecurity','ip':r['ip'],'reason':f"{r['hits']} recorded WAF events; last epoch {r['last']}",
             'state':'Historical WAF evidence (not an active IP ban)','action':'waf-exception'})
    for row in rows:
        network=ipaddress.ip_network(row['ip'],strict=False)
        if network.prefixlen!=network.max_prefixlen:
            row['action']='';row['note']='Shared/subnet rule: inspect in Control; not removed by this IP action.'
    return {'rows':rows if limit is None else rows[:limit],'total':len(rows),'truncated':limit is not None and len(rows)>limit,'errors':errors,
            'note':'Direct source rules are listed. Default policies, ipset/country membership and indirect rules can still block an IP. ModSecurity entries are historical request denials. Search an exact IP to include matching subnet rules.'}


def _unblock(store, query, row_id, actor):
    ip=str(ipaddress.ip_address(query))
    match=next((r for r in inventory(store,ip)['rows'] if r['id']==row_id),None)
    if not match or not match.get('action'):return {'ok':False,'error':'Rule changed, missing, or shared. Search again.'}
    source=match['source']
    if source=='firewalld':
        if backends.lease(store,ip):return backends.unblock(store,ip,actor)
        zone=match.get('zone','')
        if not re.fullmatch(r'[A-Za-z0-9_-]+',zone):return {'ok':False,'error':'Invalid zone.'}
        rule=match['reason'];commands=[['firewall-cmd','--zone='+zone,'--remove-rich-rule='+rule]]
        permanent=control._run(['firewall-cmd','--permanent','--zone='+zone,'--query-rich-rule='+rule],timeout=10)
        if permanent['returncode'] not in (0,1):return {'ok':False,'error':'Cannot inspect permanent firewalld rule.'}
        if permanent['returncode']==0:commands.append(['firewall-cmd','--permanent','--zone='+zone,'--remove-rich-rule='+rule])
        return control._run_commands(store,actor,'sources.firewalld.unblock',commands,'ip='+ip+' zone='+zone)
    if source=='ufw':
        lease=backends.lease(store,ip)
        if lease and lease['backend']=='ufw':
            try:marker=json.loads(lease['config']).get('marker','')
            except (ValueError,TypeError):marker=''
            if marker and marker in str(match.get('reason','')):
                return backends.unblock(store,ip,actor)
        return control.ufw_action(store,'delete-rule',actor=actor,rule_number=match['number'])
    if source=='fail2ban':return control.fail2ban_unban(store,match['jail'],ip,actor)
    if source=='nitro':
        if firewall.is_dry_run(store):
            return {'ok':True,'dry_run':True,'removed':False}
        return firewall.unblock(store,ip,actor)
    if source=='modsecurity':return control.modsecurity_unblock(store,ip,actor)
    command=[match['binary'],'-t',match['table'],'-D']+match['args'][1:]
    return control._run_commands(store,actor,'sources.unblock',[command],f'ip={ip} rule={row_id}')


def unblock(store,query,row_id,actor):
    result=_unblock(store,query,row_id,actor)
    if result.get('ok') and not result.get('dry_run'):
        from . import coordination
        result['agent_hold_until']=coordination.hold(store,query,actor)
    return result

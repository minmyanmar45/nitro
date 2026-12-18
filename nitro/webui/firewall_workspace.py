"""Draft-only policy workspace: objects, editing, ordering and bounded lookup.

This module never executes a firewall command. Existing explicit preview/apply
is the only path from draft configuration to native enforcement.
"""
import ipaddress
import re
import sqlite3
import time
from . import firewall_rules as rules

MAX_OBJECTS = 200
TABLES = {'rule': 'firewall_filter_rules', 'nat': 'firewall_nat_rules'}
ADVANCED = ('time_days', 'time_start', 'time_end', 'rate_limit', 'conn_limit', 'mac_src')


def schema(store):
    rules.ensure_schema(store)
    store.db.execute('''CREATE TABLE IF NOT EXISTS firewall_objects (
        id INTEGER PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL COLLATE NOCASE,
        value TEXT NOT NULL, protocol TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
        UNIQUE(kind,name))''')
    store.db.commit()


def objects(store):
    schema(store)
    return [dict(row) for row in store.db.execute('SELECT * FROM firewall_objects ORDER BY kind,name')]


def save_object(store, data, actor):
    schema(store);kind=data.get('kind');name=str(data.get('name','')).strip()
    if kind not in ('address','service'):raise ValueError('Object type must be address or service.')
    if not re.fullmatch(r'[A-Za-z][A-Za-z0-9_. -]{0,63}',name):raise ValueError('Use a name starting with a letter, followed by up to 63 letters, numbers, spaces, dot, dash or underscore.')
    value=str(data.get('value','')).strip();protocol=str(data.get('protocol','')).lower()
    if kind=='address':
        try: network=ipaddress.ip_network(value,strict=False)
        except ValueError:raise ValueError('Enter one IPv4 address or CIDR, for example 192.0.2.10/32.') from None
        if network.version!=4:raise ValueError('This policy compiler supports IPv4 objects only.')
        value=str(network);protocol=''
    elif protocol not in ('tcp','udp') or not value or value=='any' or not rules._valid_port(value):
        raise ValueError('Service objects require TCP/UDP and ports such as 443 or 80,443 or 8000:8010.')
    rid=data.get('id')
    if rid is not None:
        try: rid=int(rid)
        except (TypeError,ValueError):raise ValueError('Invalid object ID.') from None
        row=store.db.execute('SELECT kind FROM firewall_objects WHERE id=?',(rid,)).fetchone()
        if not row or row['kind']!=kind:raise ValueError('Object not found or type changed.')
    elif store.db.execute('SELECT COUNT(*) FROM firewall_objects').fetchone()[0]>=MAX_OBJECTS:
        raise ValueError('The workspace supports up to 200 objects.')
    description=str(data.get('description','')).strip()[:240]
    try:
        if rid is None:
            cursor=store.db.execute('INSERT INTO firewall_objects(kind,name,value,protocol,description) VALUES(?,?,?,?,?)',(kind,name,value,protocol,description));rid=cursor.lastrowid
        else:store.db.execute('UPDATE firewall_objects SET name=?,value=?,protocol=?,description=? WHERE id=?',(name,value,protocol,description,rid))
        store.db.commit()
    except sqlite3.IntegrityError:
        store.db.rollback();raise ValueError('An object with this type and name already exists.') from None
    store.audit(actor,'firewall.object.save','id='+str(rid)+' kind='+kind)
    return {'ok':True,'id':rid}


def _row(store,kind,rid):
    if kind not in TABLES:raise ValueError('Unknown policy type.')
    try:rid=int(rid)
    except (TypeError,ValueError):raise ValueError('Invalid policy ID.') from None
    row=store.db.execute('SELECT * FROM '+TABLES[kind]+' WHERE id=?',(rid,)).fetchone()
    if not row:raise ValueError('Draft policy not found.')
    return dict(row)


def edit(store,kind,rid,data,actor):
    schema(store);existing=_row(store,kind,rid)
    merged={**existing,'order':existing.get('rule_order',0),**data}
    result=rules.normalize_filter(merged) if kind=='rule' else rules.normalize_nat(merged)
    if not result['ok']:raise ValueError(result['error'])
    values=result['rule']
    store.db.execute('UPDATE '+TABLES[kind]+' SET '+','.join(key+'=?' for key in values)+',applied=0 WHERE id=?',list(values.values())+[existing['id']])
    store.db.commit();store.audit(actor,'firewall.draft.edit','type='+kind+' id='+str(existing['id']))
    return {'ok':True,'id':existing['id'],'note':'Draft updated. Preview and explicitly apply to change native rules.'}


def clone(store,kind,rid,actor):
    schema(store);row=_row(store,kind,rid)
    row.pop('order',None);row['enabled']=False;row['comment']=(row.get('comment','')+' (copy)')[:255]
    result=rules.add_filter_rule(store,row,actor) if kind=='rule' else rules.add_nat_rule(store,row,actor)
    return {**result,'note':'An OFF copy was saved. Review it, enable the draft, then preview and apply.'}


def move(store,kind,rid,direction,actor):
    schema(store);row=_row(store,kind,rid)
    if direction not in ('up','down'):raise ValueError('Move direction must be up or down.')
    items=rules.list_filter_rules(store) if kind=='rule' else rules.list_nat_rules(store)
    if kind=='rule':items=[item for item in items if item['chain']==row['chain']]
    ids=[item['id'] for item in items];index=ids.index(row['id']);other=index+(-1 if direction=='up' else 1)
    if not 0<=other<len(ids):return {'ok':True,'changed':False,'note':'Already at the edge of this policy sequence.'}
    ids[index],ids[other]=ids[other],ids[index]
    with store.db:
        for position,value in enumerate(ids,1):store.db.execute('UPDATE '+TABLES[kind]+' SET rule_order=?,applied=0 WHERE id=?',(position*10,value))
    store.audit(actor,'firewall.draft.move','type='+kind+' id='+str(row['id'])+' '+direction)
    return {'ok':True,'changed':True,'note':'Draft order updated. Preview and apply to activate the new order.'}


def action(store,data,actor):
    schema(store);operation=data.get('action')
    if operation=='object-save':return save_object(store,data.get('data',{}),actor)
    if operation=='object-delete':
        try:rid=int(data.get('id'))
        except (TypeError,ValueError):raise ValueError('Invalid object ID.') from None
        store.db.execute('DELETE FROM firewall_objects WHERE id=?',(rid,));store.db.commit();store.audit(actor,'firewall.object.delete','id='+str(rid));return {'ok':True}
    kind=data.get('kind');rid=data.get('id')
    if operation=='edit':return edit(store,kind,rid,data.get('data',{}),actor)
    if operation=='clone':return clone(store,kind,rid,actor)
    if operation=='move':return move(store,kind,rid,data.get('direction'),actor)
    raise ValueError('Unknown workspace action.')


def _address_matches(value,packet):
    if not value or value=='any':return True
    try:return ipaddress.ip_address(packet) in ipaddress.ip_network(value,strict=False)
    except ValueError:return False


def _port_matches(value,port):
    if not value or value=='any':return True
    return any((int(part.split(':')[0])<=port<=int(part.split(':')[-1])) for part in value.split(','))


def lookup(store,data):
    schema(store);chain=data.get('chain','input');protocol=data.get('protocol','tcp')
    if chain not in rules.VALID_CHAINS or protocol not in ('tcp','udp','icmp'):raise ValueError('Choose input/forward/output and TCP/UDP/ICMP.')
    for key in ('src_ip','dst_ip'):
        try:value=ipaddress.ip_address(str(data.get(key,'')))
        except ValueError:raise ValueError('Lookup needs an exact source and destination IPv4 address.') from None
        if value.version!=4:raise ValueError('Draft lookup currently supports IPv4 only.')
    ports={}
    for key in ('src_port','dst_port'):
        try:ports[key]=int(data.get(key,0))
        except (TypeError,ValueError):raise ValueError('Ports must be integers.') from None
        if protocol!='icmp' and not 1<=ports[key]<=65535:raise ValueError('TCP/UDP ports must be from 1 to 65535.')
    trace=[];possible=[];matched=None;truncated=False
    for row in rules.list_filter_rules(store):
        if not row['enabled'] or row['chain']!=chain:continue
        proto=row['protocol']
        if proto=='any' and any(row.get(key) not in ('','any',None) for key in ('src_port','dst_port')):proto='tcp'
        reasons=[]
        if proto not in ('any',protocol):reasons.append('Protocol differs')
        for key in ('src_ip','dst_ip'):
            if not _address_matches(row.get(key),data[key]):reasons.append(key.replace('_',' ')+' differs')
        for key in ('src_port','dst_port'):
            if not _port_matches(row.get(key),ports[key]):reasons.append(key.replace('_',' ')+' differs')
        conditional=[key for key in ADVANCED if row.get(key)]
        if protocol=='icmp' and row.get('icmp_type') not in ('','any',None):conditional.append('icmp_type')
        for key in ('in_iface','out_iface'):
            value=row.get(key)
            if value and value.lower() not in ('any','all'):
                if not data.get(key):conditional.append(key+' not supplied')
                elif data[key]!=value:reasons.append(key.replace('_',' ')+' differs')
        result='not-matched' if reasons else 'conditional' if conditional else 'matched'
        trace.append({'id':row['id'],'action':row['action'],'result':result,'reasons':reasons,'conditions':conditional})
        if not reasons:
            possible.append(row['id'])
            if not conditional:matched=row;break
        if len(trace)>=1000:
            truncated=True;break
    default=rules.get_policy(store)['default_'+chain]
    uncertain=truncated or len(possible)>1 or bool(possible and matched is None)
    outcome='Conditional: live packet/session context is required.' if uncertain else ('Pass to remaining host firewall' if matched and matched['action']=='allow' else matched['action'] if matched else default)
    return {'ok':True,'scope':'Saved IPv4 drafts for a NEW packet only; not a live firewall verdict.',
            'outcome':outcome,'matched_id':matched['id'] if matched and not uncertain else None,
            'truncated':truncated,'possible_ids':possible,'trace':trace,'default':default,'conditional':uncertain,
            'note':'Established/related sessions, allowlists, native rules, IP bans, country/feed controls, routing and NAT are outside this lookup. For forwarded DNAT traffic, supply the translated destination. Allow in this overlay returns to the remaining host firewall; it does not override another block.'}


def diagnostics(store):
    items=[];rows=[r for r in rules.list_filter_rules(store) if r['enabled']];nat=[r for r in rules.list_nat_rules(store) if r['enabled']]
    broad={}
    for row in rows:
        prior=broad.get(row['chain'])
        if prior:
            items.append({'level':'warning','title':'Broad earlier draft may shadow another rule','detail':f"Rule #{prior['id']} precedes #{row['id']} in {row['chain']}. Review the order; this is a draft-only finding."})
        if row['chain'] not in broad and row['protocol']=='any' and not any(row.get(key) for key in ADVANCED+('icmp_type','in_iface','out_iface')) and all(row.get(key) in ('','any',None) for key in ('src_ip','dst_ip','src_port','dst_port')):
            broad[row['chain']]=row
        if row.get('rate_limit'):items.append({'level':'info','title':f"Rate match on rule #{row['id']}",'detail':'The kernel rate matcher counts packets per source, not HTTP requests. An allow rule matches under its rate; a deny rule also matches under its rate with the current compiler. Review preview commands and the following/default rule.'})
        if any(':' in str(row.get(key,'')) for key in ('src_ip','dst_ip')):items.append({'level':'warning','title':'IPv6 draft cannot be applied by this compiler','detail':f"Rule #{row['id']}: use the independent native IPv6 policy."})
    if nat:items.append({'level':'warning','title':'NAT is not a forwarding permission','detail':'For DNAT/port forwarding, add a matching forward rule for the translated address/port, enable kernel forwarding and verify the return route. SNAT/masquerade does not create a route or enable forwarding.'})
    policy=rules.get_policy(store)
    if policy['default_output']!='accept':items.append({'level':'warning','title':'Review outbound access before applying','detail':'A restrictive outgoing default can interrupt DNS, updates, Cloudflare telemetry and application connections. Add the required outgoing rules before apply.'})
    items.append({'level':'info','title':'Management access and rule activation','detail':'Keep SSH and console access covered by the permanent allowlist/native policy. Draft edits and examples do not change kernel rules until explicit apply. IPv4 policy preview is not an IPv6 audit.'})
    return items[:100]


def snapshot(store):
    schema(store)
    return {'ok':True,'objects':objects(store),'rules':rules.list_filter_rules(store),'nat':rules.list_nat_rules(store),
            'checks':diagnostics(store),'at':time.time(),'scope':'Draft configuration only; native rules are unchanged.'}

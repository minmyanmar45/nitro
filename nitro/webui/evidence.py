"""Bounded, factual explanations of recorded evidence; never infer exploit success."""
import json
import re


def describe(row):
    source=row.get('source','');action=row.get('enforcement','detect')
    outcome={
        'block':'A block was recorded in the log or action result at this time.',
        'ban':'An IP ban was recorded at this time.',
        'unban':'The IP ban was removed at this time.',
        'challenge':'Cloudflare issued a challenge. This is not counted as a block.',
        'detect':'A suspicious indicator was observed. This log alone does not confirm a block.',
        'trap-hit':'A decoy/honeypot interaction was recorded. This does not prove a successful exploit.',
        'dry-run':'Simulation only. No blocking rule was written.',
        'failed':'The response failed. Inspect the layer result below.',
        'not-applied':'A response decision exists, but enforcement was not verified.'
    }.get(action,'Recorded action: '+str(action))
    fields=[['Severity',row.get('severity')],['Log source',source],['Recorded time',row.get('ts')],['Record ID',str(row.get('event_key',row.get('id','')))],
            ['Source IP',row.get('ip')],['Path / target',row.get('path') or row.get('target')],
            ['Method / protocol',row.get('method')],['HTTP response code',row.get('status')],
            ['Attack code',row.get('attack_code')],['Rule / signature ID',row.get('rule_ref')],
            ['Country',row.get('country') or row.get('cc')],['User-Agent',row.get('user_agent')]]
    if row.get('attack_code') in ('WEB-OTHER','AUTH-SSH-OK') and action=='detect':outcome='This may be a normal request or login. This record alone does not establish an attack.'
    if row.get('attack_code')=='WEB-ERROR' and action=='detect':outcome='A server error was recorded. An error alone does not prove an attack.'
    status=row.get('status')
    if isinstance(status,int):
        meaning='The server returned a response. This does not prove code execution or exploit success.' if 200<=status<400 else 'A request rejection or client error. Consult the source evidence to determine whether a security rule caused it.' if 400<=status<500 else 'A server-side error. This does not prove exploit success.' if 500<=status<600 else 'The HTTP response code from the original log.'
        fields.append(['HTTP response meaning',meaning])
    why=row.get('attack') or 'The log does not specify an attack category.'
    from ..sensors import taxonomy
    meta=taxonomy.describe(str(row.get('attack_code','')))
    if meta.get('mitre'):fields.append(['MITRE ATT&CK',meta['mitre']])
    if meta.get('owasp'):fields.append(['OWASP / CWE',meta['owasp']])
    if meta.get('labs'):fields.append(['Lab coverage',', '.join(str(x) for x in meta['labs'][:6])])
    # Add MITRE technique link and summary when available (cached, best-effort).
    try:
        from . import mitre as _mitre
        _detail = _mitre.technique_for_code(str(row.get('attack_code','')))
        if _detail.get('available'):
            fields.append(['MITRE technique', _detail.get('name','')])
            if _detail.get('url'):fields.append(['MITRE reference', _detail.get('url','')])
            if _detail.get('mitigations'):
                fields.append(['MITRE mitigations', ', '.join(m.get('name','') for m in _detail['mitigations'][:6])])
    except Exception:
        pass
    caveat='This is historical evidence. Inspect current rules separately. It does not prove exploit success.'
    raw=str(row.get('raw') or '')
    try:data=json.loads(raw)
    except (ValueError,TypeError):
        try:data=json.loads(raw.split('\n',1)[0])
        except (ValueError,TypeError):data={}
    if not isinstance(data,dict):data={}
    meanings={'SSRF':'Suspected request to an internal or cloud metadata endpoint','JAVA':'Java process execution text in an untrusted request','POLLUTION':'Duplicate sensitive query parameters; application context is required','PROMPT':'Untrusted instruction override; observation only without application context','SQLI':'Suspected SQL query manipulation','NOSQLI':'Suspected NoSQL query manipulation','XSS':'Suspected script injection into browser-rendered content','CMDI':'Suspected server command injection','RCE':'Suspected server-side code or command execution','XXE':'Suspected external resource or file access through an XML parser','SSTI':'Suspected server template expression injection','LFI':'Suspected unauthorized server file access','TRAVERSAL':'Suspected access outside an allowed directory','BRUTE':'Repeated login/password attempts','DESERIAL':'Suspected code execution through serialized data'}
    for code,meaning in meanings.items():
        if re.search(r'(?:^|-)'+code+r'(?:-|$)',str(row.get('attack_code',''))):
            why=meaning+'. '+why;break
    if source=='nitro':
        if row.get('attack_code')=='NITRO-BAN':
            why='A Nitro firewall block record was created by the Nitro console or policy. This describes the recorded decision and layer result; it does not prove attack traffic was seen.'
            fields.extend([['Nitro block source',data.get('source')],['Rule applied','yes' if data.get('applied') else 'no'],['Record state',data.get('current_state')],['Recorded reason',row.get('attack')]])
        else:
            detail=data.get('detail') or {}
            if not isinstance(detail,dict):detail={}
            why='Evidence is scored using category, severity, repetition, diversity and allowlist guards. The score is not a percentage probability of exploit success.'
            fields.extend([['Risk score',data.get('score')],['Agent mode',data.get('mode')],['Decision',data.get('action')],['Recorded reason',row.get('attack')]])
            codes=detail.get('codes') or {}
            if isinstance(codes,dict):fields.append(['Observed attack indicators',', '.join(str(k)+' × '+str(v) for k,v in list(codes.items())[:20])])
    if source=='suricata':
        alert=data.get('alert') or {}
        if not isinstance(alert,dict):alert={}
        fields.extend([['Source port',data.get('src_port')],['Destination IP',data.get('dest_ip')],['Destination port',data.get('dest_port')],['Protocol',data.get('proto')],['Sensor action',alert.get('action')],['Flow ID',data.get('flow_id')],['Signature',alert.get('signature')]])
        http=data.get('http') or {}
        if isinstance(http,dict):fields.extend([['HTTP method',http.get('http_method')],['HTTP host',http.get('hostname')],['HTTP URL',str(http.get('url',''))[:500]],['HTTP status',http.get('status')]])
        tls=data.get('tls') or {}
        if isinstance(tls,dict) and tls.get('sni'):fields.append(['TLS SNI',tls.get('sni')])
        nitro=data.get('nitro') or {}
        if isinstance(nitro,dict) and nitro.get('signature_name'):fields.append(['Signature meaning',nitro.get('signature_name')])
        caveat+=' A sensor action of blocked reports an inline packet/request drop; an allowed alert is observation only. A separate NitroBan/agent result is needed to confirm a longer firewall ban. Encrypted HTTPS payloads require decrypted web/WAF logs.'
        if 'ACK' in str(alert.get('signature','')):
            caveat+=' ACK traffic also occurs in normal connections. This signature alone does not prove an attack and cannot authorize an automatic ban; older rule revisions could match normal established traffic.'
    elif source=='cloudflare':
        fields.extend([['Cloudflare Ray ID',data.get('ray')],['Cloudflare action',data.get('action')],['Cloudflare product/source',data.get('source')]])
        caveat+=' Cloudflare telemetry can be sampled or delayed and depends on API permissions. It may not include every request.'
    elif source=='fail2ban':
        why='A Fail2ban jail recorded an IP ban/removal. Without the original login/request evidence, the precise attack method cannot be confirmed.'
        match=re.search(r'\[([A-Za-z0-9_-]+)\]\s+(?:Ban|Unban)\b',raw)
        if match:fields.append(['Fail2ban jail',match.group(1)])
    elif source in ('ufw','iptables','firewalld'):
        fields.extend([[label,re.search(r'\b'+key+r'=([^\s]+)',raw).group(1)] for key,label in [('DST','Destination IP'),('SPT','Source port'),('DPT','Destination port'),('PROTO','Protocol'),('IN','Inbound interface')] if re.search(r'\b'+key+r'=([^\s]+)',raw)])
        why='A firewall packet denial was recorded. Packet logs may not contain a web payload or application root cause.'
    if row.get('related_attack_code'):
        caveat+=' Related '+row['related_attack_code']+' is context from the same IP in the preceding 10 minutes. It is not a confirmed cause of this block.'
    if row.get('time_inferred'):caveat+=' The original timestamp was unavailable; collection time is shown.'
    return {'summary':outcome,'reason':why,'fields':[[a,str(b)] for a,b in fields if b is not None and b!=''], 'limits':caveat,
            'raw_note':'Raw evidence is the stored log excerpt. Missing payloads are not invented.'}

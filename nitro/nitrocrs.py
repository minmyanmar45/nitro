"""Nitro-authored declarative CRS; upstream engines remain separately licensed.

Signatures describe suspicious syntax, never proof of a business-logic exploit.
Authorization, CSRF and application-specific validation remain app responsibilities.
"""
import html,json,re
from urllib.parse import unquote

# Nitro-owned IDs do not overlap OWASP CRS or the legacy lab rule bundles.
RULES = [
 (9921001,'SQLI','SQL injection',r"(?:union\s+(?:all\s+)?select\b|\bor\s+['\"]?1['\"]?\s*=\s*['\"]?1|\b(?:sleep|benchmark)\s*\()",'CWE-89'),
 (9921002,'XSS','Executable HTML injection',r'(?:<script\b|javascript\s*:|\bon(?:error|load)\s*=)','CWE-79'),
 (9921003,'TRAVERSAL','Parent-path traversal',r'(?:\.\.[/\\]){2,}','CWE-22'),
 (9921004,'LFI','Sensitive local file inclusion',r'(?:/etc/(?:passwd|shadow)\b|/proc/self/environ\b|(?:php|expect)://)','CWE-98'),
 (9921005,'CMDI','Shell command injection',r'(?:[;|&]\s*(?:curl|wget|bash|sh|nc|cat)\b|\$\(\s*(?:id|whoami|curl|wget)\b|/bin/(?:ba)?sh\b)','CWE-78'),
 (9921006,'XXE','External XML entity',r'<!entity\s+[^>]*(?:system|public)\s+','CWE-611'),
 (9921007,'JNDI','JNDI lookup injection',r'\$\{\s*jndi\s*:\s*(?:ldap|ldaps|rmi|dns|iiop|https?)\s*:','CWE-917'),
 (9921008,'SSTI','Template evaluation syntax',r'(?:\{\{\s*\d+\s*\*\s*\d+\s*\}\}|\b(?:__globals__|__subclasses__|__import__)\b)','CWE-1336'),
 (9921009,'NOSQL','NoSQL query operator injection',r'(?:["\']?\$(?:ne|where|regex|nin)["\']?\s*[:=])','CWE-943'),
 (9921010,'SSRF','Cloud metadata request',r'https?://(?:169\.254\.169\.254|metadata\.google\.internal)(?:[:/]|$)','CWE-918'),
 (9921011,'DESERIAL','Java execution gadget probe',r'(?:java\.lang\.runtime[^\r\n]{0,80}(?:getruntime|exec)\s*\(|java\.lang\.processbuilder\s*\(|org\.apache\.commons\.collections\..*transformer)','CWE-502'),
 (9921012,'SHELLSHOCK','Shell function injection',r'\(\)\s*\{[^}]*;\s*\}\s*;','CWE-78'),
 (9921013,'RECON','Secret repository probe',r'/(?:\.git/(?:config|head)|\.env(?:[.?/]|$)|\.aws/credentials)','CWE-200'),
]
LABS=('DVWA','OWASP Juice Shop','OWASP WebGoat','bWAPP')

def inspect(value):
    text=str(value)[:65536]
    for _ in range(2):text=unquote(text)
    text=html.unescape(text).replace('\x00','')
    matches=[{'id':rid,'code':'NITRO-'+code,'name':name,'score':5,'cwe':cwe,'labs':list(LABS)}
             for rid,code,name,pattern,cwe in RULES if re.search(pattern,text,re.I)]
    return {'score':sum(r['score'] for r in matches),'block':bool(matches),'rules':matches}

def modsecurity_rules():
    lines=['# Nitro-authored CRS. MIT. Engine: OWASP ModSecurity. No upstream code copied.',
           'SecRuleEngine On','SecRequestBodyAccess On','SecAuditEngine RelevantOnly','SecAuditLogParts AHZ','SecAuditLogType Serial','SecAuditLog /var/log/nitro/waf/audit.log',
           'SecAction "id:9921000,phase:1,pass,nolog,setvar:tx.nitro_score=0"']
    for rid,code,name,pattern,cwe in RULES:
        # SecLang double-quoted string requires escaping embedded double quotes.
        pattern=pattern.replace(r'\"',r'\x22').replace('"',r'\x22')
        lines += [f'SecRule REQUEST_URI|ARGS|REQUEST_HEADERS|REQUEST_BODY "@rx (?i){pattern}" \\\n  "id:{rid},phase:2,pass,log,t:none,t:urlDecodeUni,t:htmlEntityDecode,t:removeNulls,msg:\'NitroWAF: {name}\',tag:\'nitro/{code.lower()}\',tag:\'{cwe}\',setvar:tx.nitro_score=+5"']
    lines+=['SecRule TX:NITRO_SCORE "@ge 5" "id:9921999,phase:2,deny,status:403,log,msg:\'NitroWAF: anomaly threshold exceeded\',tag:\'nitro/blocked\'"']
    return '\n'.join(lines)+'\n'

def suricata_rules():
    lines=['# Nitro-authored HTTP URI/body signatures. MIT. Needs plaintext HTTP visibility.']
    for i,(rid,code,name,pattern,cwe) in enumerate(RULES):
        # Suricata config string quoting and PCRE delimiter are distinct layers.
        p=pattern.replace(';',r'\x3b').replace('/',r'\/').replace('"',r'\"')
        for offset,buffer in ((0,'http.uri'),(100,'http.request_body')):
            lines.append(f'alert http any any -> $HOME_NET any (msg:"Nitro CRS {name}"; flow:established,to_server; {buffer}; pcre:"/{p}/i"; classtype:web-application-attack; sid:{rid+offset}; rev:1;)')
    return '\n'.join(lines)+'\n'

def coverage():
    return {'rules':[{'id':r[0],'code':r[1],'name':r[2],'cwe':r[4]} for r in RULES],
            'labs':list(LABS),'limits':['App authorization/IDOR, CSRF and session semantics need application context.',
            'HTTPS payloads need inspection at the TLS terminator; network IDS cannot see encrypted bodies.',
            'Host rate limiting cannot stop upstream-link saturation. Use Cloudflare/provider DDoS protection.']}

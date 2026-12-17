"""Admin-only OS session and external-command audit archive.

Kernel exec records are independent of shell history. Root can still tamper
with this host: use an external, separately administered log collector for
stronger retention. Shell builtins are not execve events.
"""
from __future__ import annotations
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import platform
import pwd
import re
import shlex
import shutil
import subprocess
import time

AUDIT_DIR=Path('/var/log/audit')
RULE_FILE=Path('/etc/audit/rules.d/70-nitro-activity.rules')
KEY='nitro_activity'


def run(args,timeout=15):
    p=subprocess.run(args,capture_output=True,text=True,timeout=timeout)
    if p.returncode:raise ValueError((p.stderr or p.stdout or 'Command failed').strip()[-2000:])
    return p.stdout


def schema(store):
    store.db.executescript('''CREATE TABLE IF NOT EXISTS activity_records (
      id INTEGER PRIMARY KEY, epoch REAL NOT NULL, kind TEXT NOT NULL,
      username TEXT, effective_user TEXT, session TEXT, tty TEXT, remote TEXT,
      command TEXT, executable TEXT, cwd TEXT, result TEXT, source TEXT,
      event_key TEXT UNIQUE, evidence TEXT);
      CREATE INDEX IF NOT EXISTS activity_time ON activity_records(epoch DESC,id DESC);
      CREATE INDEX IF NOT EXISTS activity_user ON activity_records(username,epoch DESC);
      CREATE TRIGGER IF NOT EXISTS activity_no_delete BEFORE DELETE ON activity_records
      WHEN COALESCE((SELECT value FROM settings WHERE key='activity_history_locked'),'1')='1'
      BEGIN SELECT RAISE(ABORT,'Activity archive protection is enabled'); END;
      CREATE TRIGGER IF NOT EXISTS activity_no_update BEFORE UPDATE ON activity_records
      WHEN COALESCE((SELECT value FROM settings WHERE key='activity_history_locked'),'1')='1'
      BEGIN SELECT RAISE(ABORT,'Activity archive protection is enabled'); END;''')
    store.db.commit()


def _name(uid):
    if str(uid) in ('','-1','4294967295','unset','None'):return ''
    try:return pwd.getpwuid(int(uid)).pw_name
    except (ValueError,KeyError):return str(uid)


def fields(text):
    result={}
    for key,value in re.findall(r'(\w+)=((?:"(?:[^"\\]|\\.)*")|(?:\x27[^\x27]*\x27)|[^\s]+)',text):
        if len(value)>1 and value[0] in ('"',"'") and value[-1]==value[0]:value=value[1:-1]
        result[key]=value
    return result


def decode(value):
    if value and re.fullmatch(r'(?:[a-fA-F0-9]{2})+',value):
        try:return bytes.fromhex(value).decode('utf-8','replace')
        except ValueError:pass
    return value


def audit_event(lines):
    combined={};args={};types=[];epoch=None;serial='';argc=0;account_quoted=False
    for line in lines:
        match=re.search(r'msg=audit\((\d+(?:\.\d+)?):(\d+)\)',line)
        if not match:continue
        epoch=float(match[1]);serial=match[2]
        values=fields(line);kind=values.pop('type','');types.append(kind)
        if kind=='EXECVE':
            try:argc=max(argc,int(values.get('argc','0')))
            except ValueError:pass
            for key,value in values.items():
                if re.fullmatch('a[0-9]+',key):
                    # Numeric-only literal arguments are quoted by auditd; do not hex-decode those.
                    quoted=re.search(r'\b'+key+r'="',line)
                    args[int(key[1:])]=value if quoted else decode(value)
        if kind!='EXECVE':combined.update(values)
        nested=values.get('msg','')
        if 'acct=' in nested:
            combined.update(fields(nested));account_quoted=bool(re.search(r'acct=[\"\']',nested))
        elif 'acct' in values:account_quoted=bool(re.search(r'acct=[\"\']',line))
    if epoch is None:return None
    user=(combined.get('acct','') if account_quoted else decode(combined.get('acct',''))) or _name(combined.get('auid')) or _name(combined.get('uid'))
    kind=''
    if 'SYSCALL' in types and (args or KEY in combined.get('key','')):kind='command'
    elif any(t in types for t in ('USER_LOGIN','USER_START')):kind='login'
    elif any(t in types for t in ('USER_END','USER_LOGOUT')):kind='logout'
    elif KEY in combined.get('key','') and any(t in types for t in ('PATH','SYSCALL')):kind='protection'
    if not kind:return None
    command=shlex.join([args[k] for k in sorted(args)]) if args else ''
    if kind=='command' and not args:command='[Executable launch attempt; arguments were not recorded. Inspect original evidence.]'
    if args and argc>len(args):command+=' [arguments incomplete; inspect original evidence]' 
    return dict(epoch=epoch,kind=kind,username=user,effective_user=_name(combined.get('euid')) or _name(combined.get('uid')),session=combined.get('ses',''),tty=combined.get('tty',combined.get('terminal','')),remote=combined.get('addr',combined.get('hostname','')),command=command[:32768],executable=decode(combined.get('exe','')),cwd=decode(combined.get('cwd','')),result=combined.get('res',combined.get('success','unknown')),source='Linux Audit',event_key='audit:'+str(epoch)+':'+serial,evidence='\n'.join(lines)[:65536])


def insert(store,row):
    if not row:return
    names=['epoch','kind','username','effective_user','session','tty','remote','command','executable','cwd','result','source','event_key','evidence']
    store.db.execute('INSERT OR IGNORE INTO activity_records('+','.join(names)+') VALUES('+','.join('?' for _ in names)+')',[row.get(n,'') for n in names])


def collect_audit(store):
    state=json.loads(store.setting('activity_audit_cursor','{}') or '{}')
    pending=state.get('pending',{});files=state.get('files',{});budget=2*1024*1024
    paths=sorted([p for p in AUDIT_DIR.glob('audit.log*') if re.fullmatch(r'audit\.log(?:\.\d+)?',p.name)],key=lambda p:p.stat().st_mtime)
    for path in paths:
        if budget<=0:break
        if path.is_symlink() or not path.is_file():continue
        stat=path.stat();key=f'{stat.st_dev}:{stat.st_ino}';offset=int(files.get(key,0))
        if offset>stat.st_size:offset=0
        with path.open('rb') as stream:
            stream.seek(offset);data=stream.read(budget)
        cut=data.rfind(b'\n')+1
        if not cut:continue
        data=data[:cut];budget-=len(data);files[key]=offset+len(data)
        for line in data.decode('utf-8','replace').splitlines():
            match=re.search(r'msg=audit\((\d+(?:\.\d+)?):(\d+)\)',line)
            if not match:continue
            key=match[1]+':'+match[2];item=pending.setdefault(key,{'lines':[],'seen':time.time()})
            if len(item['lines'])<100:item['lines'].append(line[:32768])
            if line.startswith(('type=EOE ','type=USER_LOGIN ','type=USER_START ','type=USER_END ','type=USER_LOGOUT ')):
                insert(store,audit_event(item['lines']));pending.pop(key,None)
    for key,item in list(pending.items()):
        if time.time()-item['seen']>3 or len(pending)>512:
            insert(store,audit_event(item['lines']));pending.pop(key,None)
    # Keep cursor information only for available rotated inodes.
    known={f'{p.stat().st_dev}:{p.stat().st_ino}' for p in paths if p.exists()}
    files={k:v for k,v in files.items() if k in known}
    store.db.commit();store.set_setting('activity_audit_cursor',json.dumps({'files':files,'pending':pending}))
    return bool(paths)


def journal_event(row):
    text=str(row.get('MESSAGE',''));match=re.search(r'(?:sshd|sudo|login|su)',str(row.get('SYSLOG_IDENTIFIER','')))
    if not match:return None
    # SYSLOG_IDENTIFIER is user-controlled; only trust kernel-provided executable identity.
    if Path(str(row.get('_EXE',''))).name not in ('sshd','sshd-session','sudo','login','su'):return None
    kind='';username='';remote='';result='success'
    login=re.search(r'Accepted (?:password|publickey|keyboard-interactive(?:/pam)?) for (\S+) from (\S+)',text)
    session=re.search(r'session (opened|closed) for user ([\w.-]+)',text)
    failed=re.search(r'Failed \S+ for (?:invalid user )?(\S+) from (\S+)',text)
    if login:kind='login';username,remote=login.groups()
    elif session:kind='login' if session[1]=='opened' else 'logout';username=session[2]
    elif failed:kind='login';username,remote=failed.groups();result='failed'
    else:return None
    epoch=int(row.get('__REALTIME_TIMESTAMP','0'))/1000000
    return dict(epoch=epoch,kind=kind,username=username,effective_user='',session='',tty='',remote=remote,command='',executable=row.get('_EXE',''),cwd='',result=result,source='System journal · '+str(row.get('SYSLOG_IDENTIFIER','')),event_key='journal:'+str(row.get('__CURSOR') or hashlib.sha256(json.dumps(row,sort_keys=True).encode()).hexdigest()),evidence=text[:8192])


def collect_journal(store):
    if not shutil.which('journalctl'):return
    cursor=store.setting('activity_journal_cursor','')
    command=['journalctl','--no-pager','-o','json','--no-tail','SYSLOG_IDENTIFIER=sshd','SYSLOG_IDENTIFIER=sshd-session','SYSLOG_IDENTIFIER=login','SYSLOG_IDENTIFIER=sudo','SYSLOG_IDENTIFIER=su']
    command+=['--after-cursor',cursor] if cursor else ['--since','24 hours ago']
    import threading
    proc=subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    timer=threading.Timer(8,proc.kill);timer.start();last=''
    try:
        for _ in range(1000):
            line=proc.stdout.readline()
            if not line:break
            row=json.loads(line);insert(store,journal_event(row));last=row.get('__CURSOR','')
        if proc.poll() is None:proc.terminate()
        proc.wait(timeout=2)
        error=proc.stderr.read()
        if not last and proc.returncode not in (0,-15):
            if cursor:store.set_setting('activity_journal_cursor','');store.set_setting('activity_collection_warning','Journal cursor expired or collection failed; some records may be missing.')
            raise ValueError(error or 'Journal collection timed out')
    finally:
        timer.cancel()
        if proc.poll() is None:proc.kill();proc.wait()
        proc.stdout.close();proc.stderr.close()
    store.db.commit()
    if last:store.set_setting('activity_journal_cursor',last)


def _collect(store):
    schema(store);errors=[]
    for name,callback in [('audit',collect_audit),('journal',collect_journal)]:
        try:callback(store)
        except (OSError,ValueError,subprocess.SubprocessError) as exc:errors.append(name+': '+str(exc)[:300])
    store.set_setting('activity_last_collection',str(time.time()))
    store.set_setting('activity_collection_error','; '.join(errors))


def collect(store):
    import fcntl
    database=store.db.execute('PRAGMA database_list').fetchone()[2]
    with open(database+'.activity.lock','a') as lock:
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:return
        _collect(store)


def recording_status(store):
    status='unavailable';rules='';kernel={}
    if shutil.which('auditctl'):
        try:
            output=run(['auditctl','-s']);kernel=dict(re.findall(r'^(\w+)\s+(\S+)',output,re.M))
            rules=run(['auditctl','-l']);status='active' if KEY in rules and kernel.get('enabled') in ('1','2') else 'not enabled'
            if '-a never,task' in rules:status='blocked by an existing never,task audit rule'
            if status=='active' and subprocess.run(['systemctl','is-active','--quiet','auditd'],capture_output=True).returncode:status='audit daemon not active'
        except (ValueError,OSError,subprocess.SubprocessError) as exc:status=str(exc)[:200]
    return dict(state=status,immutable=kernel.get('enabled')=='2',lost=kernel.get('lost','unknown'),backlog=kernel.get('backlog','unknown'),rules_installed=RULE_FILE.exists(),archive_locked=store.get_bool('activity_history_locked',True),last_collection=float(store.setting('activity_last_collection','0') or 0),error=store.setting('activity_collection_error',''),warning=store.setting('activity_collection_warning',''))


def audit_rules():
    machine=platform.machine().lower()
    if machine not in ('x86_64','amd64','aarch64'):raise ValueError('This CPU architecture requires a reviewed audit rule configuration.')
    arches=['b64','b32'] if machine in ('x86_64','amd64') else ['b64']
    # Login attribution includes root (auid=0), and excludes daemon sessions with unset loginuid.
    return ['-a always,exit -F arch='+arch+' -S execve,execveat -F auid!=unset -k '+KEY for arch in arches]


def recording_set(store,enabled,actor):
    commands=[['auditctl','-D','-k',KEY]]
    rules=audit_rules()
    if enabled:commands += [['auditctl']+shlex.split(line) for line in rules]
    if store.get_bool('dry_run',True):return {'ok':True,'dry_run':True,'commands':commands}
    if not shutil.which('auditctl'):raise ValueError('Install auditd first. Nitro does not install packages through this toggle.')
    if recording_status(store)['immutable']:raise ValueError('Kernel audit configuration is immutable. Changes require a reboot and console administration.')
    if enabled and '-a never,task' in run(['auditctl','-l']):raise ValueError('Existing never,task rules prevent command auditing. Review them from the console first.')
    previous=RULE_FILE.read_text() if RULE_FILE.exists() else None
    RULE_FILE.parent.mkdir(parents=True,exist_ok=True)
    from .network_settings import atomic
    try:
        run(commands[0])
        if enabled:
            for command in commands[1:]:run(command)
            atomic(RULE_FILE,'# Nitro owned command execution rules\n'+'\n'.join(rules)+'\n')
        else:RULE_FILE.unlink(missing_ok=True)
    except Exception:
        # Restore only Nitro-owned rules. Never clear other audit policy.
        run(['auditctl','-D','-k',KEY])
        if previous:
            atomic(RULE_FILE,previous)
            for line in previous.splitlines():
                if line and not line.startswith('#'):run(['auditctl']+shlex.split(line))
        else:RULE_FILE.unlink(missing_ok=True)
        raise
    store.set_setting('activity_recording','1' if enabled else '0')
    store.audit(actor,'activity.recording','enabled' if enabled else 'disabled')
    return {'ok':True,'status':recording_status(store)}


def query(store,params):
    schema(store);where=[];values=[]
    for key,operator in [('start','>='),('end','<=')]:
        if params.get(key):
            epoch=float(params[key])
            if not 0<=epoch<=4133980800:raise ValueError('Invalid date/time filter.')
            where.append('epoch '+operator+' ?');values.append(epoch)
    if params.get('start') and params.get('end') and float(params['start'])>float(params['end']):raise ValueError('Start time must be before end time.')
    if params.get('user'):
        where.append('(username=? OR effective_user=?)');values += [str(params['user'])[:128]]*2
    if params.get('kind'):
        if params['kind'] not in ('login','logout','command','protection'):raise ValueError('Unknown event type.')
        where.append('kind=?');values.append(params['kind'])
    if params.get('search'):
        where.append('(instr(command,?)>0 OR instr(remote,?)>0 OR instr(executable,?)>0 OR instr(session,?)>0)');values += [str(params['search'])[:256]]*4
    clause=' WHERE '+' AND '.join(where) if where else ''
    page=max(1,min(100000,int(params.get('page','1'))));total=store.db.execute('SELECT COUNT(*) FROM activity_records'+clause,values).fetchone()[0]
    page=min(page,max(1,(total+49)//50))
    rows=[dict(r) for r in store.db.execute('SELECT id,epoch,kind,username,effective_user,session,tty,remote,command,executable,cwd,result,source FROM activity_records'+clause+' ORDER BY epoch DESC,id DESC LIMIT 50 OFFSET ?',values+[(page-1)*50])]
    # Link each command to its latest earlier audit session event, without claiming a match for journal-only records.
    try:boot_epoch=time.time()-float(Path('/proc/uptime').read_text().split()[0])
    except (OSError,ValueError):boot_epoch=time.time()
    for row in rows:
        if row['epoch']>=boot_epoch and row['kind']=='command' and row['session'] not in ('','4294967295'):
            source=store.db.execute("SELECT remote FROM activity_records WHERE kind='login' AND session=? AND username=? AND epoch<=? AND epoch>=? AND remote NOT IN ('','?','unknown') ORDER BY epoch DESC LIMIT 1",(row['session'],row['username'],row['epoch'],boot_epoch)).fetchone()
            if source:row['remote']=source[0]
    first=store.db.execute('SELECT MIN(epoch) FROM activity_records').fetchone()[0]
    return {'rows':rows,'total':total,'page':page,'pages':max(1,(total+49)//50),'page_size':50,'first_record':first,'status':recording_status(store)}

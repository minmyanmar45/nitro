"""Read-only, bounded enforcement timeline. A log entry is historical evidence,
not a claim that the IP is still banned or that an exploit succeeded.
"""
from __future__ import annotations

import json
import math
import re
from datetime import datetime
from zoneinfo import ZoneInfo
import os
import time
from pathlib import Path
from typing import Any, Dict
from . import events
from .store import Store

SOURCES = ("fail2ban", "ufw", "iptables", "modsecurity", "cloudflare", "honeypot", "suricata", "firewalld", "apache", "nitro", "nitroban")
CHART_SIZES = (60, 300, 900, 1800, 3600, 10800, 21600, 43200, 86400, 604800, 2592000)


def chart(store: Store, since: float, until: float, event_max: int,
          source: str = "", search: str = "") -> Dict[str, Any]:
    """Event counts per time bucket for the explainable traffic graph.

    The graph counts every stored event in the chosen window, so it shows
    traffic as well as enforcement. It is not the timeline evidence filter.
    """
    where = "epoch>=? AND epoch<? AND id<=?"
    args: list = [since, until, event_max]
    if source in SOURCES:
        if source == "honeypot":
            where += " AND (source='honeypot' OR attack_code LIKE 'WEB-HONEYPOT%')"
        else:
            where += " AND source=?"
            args.append(source)
    if search:
        term = '%' + search[:100].replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%'
        where += (" AND (ip LIKE ? ESCAPE '\\' OR attack_code LIKE ? ESCAPE '\\' "
                  "OR target LIKE ? ESCAPE '\\' OR rule_ref LIKE ? ESCAPE '\\')")
        args.extend([term] * 4)
    span = max(60.0, until - since)
    size = next((b for b in CHART_SIZES if span / b <= 30), CHART_SIZES[-1])
    count = max(1, min(60, int(span // size) + 1))
    points = [{"t": int(since + i * size), "n": 0, "h": 0, "k": 0, "c": 0,
               "m": 0, "l": 0, "i": 0} for i in range(count)]
    rows = store.db.execute(
        "SELECT CAST((epoch-?)/" + str(int(size)) + " AS INTEGER) b, COUNT(*) n, "
        "SUM(CASE WHEN severity IN ('high','critical') THEN 1 ELSE 0 END) h, "
        "SUM(CASE WHEN severity='critical' THEN 1 ELSE 0 END) c, "
        "SUM(CASE WHEN severity='medium' THEN 1 ELSE 0 END) m, "
        "SUM(CASE WHEN severity='low' THEN 1 ELSE 0 END) l, "
        "SUM(CASE WHEN severity='info' THEN 1 ELSE 0 END) i, "
        "SUM(CASE WHEN COALESCE(enforcement,'') IN ('block','ban') THEN 1 ELSE 0 END) k "
        "FROM events WHERE " + where + " GROUP BY b", [int(since), *args]).fetchall()
    for row in rows:
        index = int(row["b"] or 0)
        if 0 <= index < count:
            points[index]["n"] += int(row["n"] or 0)
            points[index]["h"] += int(row["h"] or 0)
            points[index]["c"] += int(row["c"] or 0)
            points[index]["m"] += int(row["m"] or 0)
            points[index]["l"] += int(row["l"] or 0)
            points[index]["i"] += int(row["i"] or 0)
            points[index]["k"] += int(row["k"] or 0)
    total = sum(p["n"] for p in points)
    high = sum(p["h"] for p in points)
    critical = sum(p["c"] for p in points)
    medium = sum(p["m"] for p in points)
    low = sum(p["l"] for p in points)
    info = sum(p["i"] for p in points)
    blocked = sum(p["k"] for p in points)
    peak = max(points, key=lambda p: p["n"]) if total else None
    return {"bucket": int(size), "start": since, "end": until, "points": points,
            "total": total, "high": high, "critical": critical,
            "medium": medium, "low": low, "info": info, "blocked": blocked,
            "peak": {"t": peak["t"], "n": peak["n"], "h": peak["h"], "c": peak["c"],
                     "m": peak["m"], "l": peak["l"], "i": peak["i"], "k": peak["k"]} if peak else None,
            "timezone": "Asia/Yangon",
            "note": "Counts stored events only. A separate line shows recorded block/ban actions."}


def calendar_bounds(period, value):
    """Calendar periods use Yangon time and an exclusive next-period boundary."""
    zone=ZoneInfo('Asia/Yangon')
    try:
        if period=='day' and re.fullmatch(r'\d{4}-\d{2}-\d{2}',value):
            from datetime import timedelta
            start=datetime.strptime(value,'%Y-%m-%d').replace(tzinfo=zone);end=start+timedelta(days=1)
        elif period=='month' and re.fullmatch(r'\d{4}-\d{2}',value):
            start=datetime.strptime(value,'%Y-%m').replace(tzinfo=zone)
            end=start.replace(year=start.year+1,month=1) if start.month==12 else start.replace(month=start.month+1)
        elif period=='year' and re.fullmatch(r'\d{4}',value):
            start=datetime(int(value),1,1,tzinfo=zone);end=start.replace(year=start.year+1)
        else:raise ValueError()
        if not 1970<=start.year<=9998:raise ValueError()
        return start.timestamp(),end.timestamp()
    except (ValueError,OverflowError):raise ValueError('Choose a valid date, month or year (1970–9998).') from None


def snapshot(store: Store, hours: int = 24, source: str = "", search: str = "",
             limit: int = 20, page: int = 1, period: str = 'recent', date: str = '', snapshot_key: str = '') -> Dict[str, Any]:
    if source=='agent':source='nitro'
    if page<1:raise ValueError('Page must be positive.')
    limit=max(1,min(20,int(limit)))
    now=time.time()
    has_agent=bool(store.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='agent_decisions'").fetchone())
    if snapshot_key:
        try:
            event_max,decision_max,anchor=snapshot_key.split(':')
            event_max=int(event_max);decision_max=int(decision_max);anchor=float(anchor)
            if event_max<0 or decision_max<0 or event_max>9223372036854775807 or decision_max>9223372036854775807 or not math.isfinite(anchor) or anchor<0 or anchor>now+60:raise ValueError()
        except (ValueError,TypeError):raise ValueError('Invalid timeline snapshot.') from None
    else:
        anchor=now
        event_max=store.db.execute('SELECT COALESCE(MAX(id),0) FROM events').fetchone()[0]
        decision_max=store.db.execute('SELECT COALESCE(MAX(id),0) FROM agent_decisions').fetchone()[0] if has_agent else 0
    snapshot_key=f'{event_max}:{decision_max}:{anchor}'
    if period=='recent':since=anchor-max(1,min(720,hours))*3600;until=anchor
    else:since,until=calendar_bounds(period,date);until=min(until,anchor)
    where="epoch>=? AND epoch<? AND id<=? AND (enforcement<>'' OR source IN ('honeypot','suricata') OR attack_code LIKE 'WEB-HONEYPOT%')"
    args=[since,until,event_max]
    if source in SOURCES:
        if source=='honeypot':where+=" AND (source='honeypot' OR attack_code LIKE 'WEB-HONEYPOT%')"
        else:where+=' AND source=?';args.append(source)
    if search:
        where+=" AND (ip LIKE ? ESCAPE '\\' OR attack_code LIKE ? ESCAPE '\\' OR target LIKE ? ESCAPE '\\' OR rule_ref LIKE ? ESCAPE '\\')"
        term='%'+search[:100].replace('\\','\\\\').replace('%','\\%').replace('_','\\_')+'%';args.extend([term]*4)
    decision_where,decision_args=decision_filter(since,search,until,decision_max)
    ban_where,ban_args=ban_filter(since,search,until)
    union='SELECT id,epoch,0 kind FROM events WHERE '+where;union_args=list(args)
    if source in ('','nitro') and has_agent:
        union+=' UNION ALL SELECT id,ts epoch,1 kind FROM agent_decisions WHERE '+decision_where
        union_args.extend(decision_args)
    if source in ('','nitro'):
        union+=' UNION ALL SELECT rowid id,created epoch,2 kind FROM bans WHERE '+ban_where
        union_args.extend(ban_args)
    total=store.db.execute('SELECT COUNT(*) FROM ('+union+')',union_args).fetchone()[0]
    pages=max(1,(total+limit-1)//limit);page=min(page,pages)
    keys=store.db.execute('SELECT * FROM ('+union+') ORDER BY epoch DESC,kind DESC,id DESC LIMIT ? OFFSET ?',(*union_args,limit,(page-1)*limit)).fetchall()
    event_ids=[r['id'] for r in keys if r['kind']==0];decision_ids=[r['id'] for r in keys if r['kind']==1];ban_ids=[r['id'] for r in keys if r['kind']==2]
    rows=[dict(r) for r in store.db.execute('SELECT * FROM events WHERE id IN ('+','.join('?' for _ in event_ids)+')',event_ids)] if event_ids else []
    counts = [dict(row) for row in store.db.execute(
        "SELECT CASE WHEN attack_code LIKE 'WEB-HONEYPOT%' OR source='honeypot' THEN 'honeypot' ELSE source END source, "
        "CASE WHEN attack_code LIKE 'WEB-HONEYPOT%' OR source='honeypot' THEN 'trap-hit' WHEN source='suricata' AND enforcement='' THEN 'detect' ELSE enforcement END enforcement,COUNT(*) count FROM events WHERE " + where +
        " GROUP BY 1,2", args)]
    # Correlate only nearby earlier indicators. An IP match is context, never proof.
    for row in rows:
        if row["source"]=="suricata" and not row.get("enforcement"):row["enforcement"]="detect"
        if row["source"]=="honeypot" or str(row.get("attack_code","")).startswith("WEB-HONEYPOT"):
            row["origin_source"]=row["source"];row["source"]="honeypot";row["enforcement"]="trap-hit"
            row["attack_context"]="direct decoy interaction; no exploit success implied"
            continue
        if row["source"] in ("modsecurity", "cloudflare"):
            row["attack_context"] = "direct rule evidence"
            continue
        related = store.db.execute(
            "SELECT attack_code FROM events WHERE ip=? AND epoch BETWEEN ? AND ? "
            "AND COALESCE(enforcement,'')='' AND severity IN ('critical','high','medium') "
            "ORDER BY epoch DESC LIMIT 1", (row["ip"], row["epoch"] - 600, row["epoch"])).fetchone()
        row["related_attack_code"] = related["attack_code"] if related else ""
        row["attack_context"] = "same IP within preceding 10m" if related else "cause not in log"
    for row in rows:
        row['event_key']='event:'+str(row['id'])
    if source in ('','nitro'):
        decisions,decision_counts=agent_entries(store,since,search,limit,until,decision_max,decision_ids)
        rows.extend(decisions);counts.extend(decision_counts)
        rows.extend(ban_entries(store,ban_ids))
        counts.extend(dict(r) for r in store.db.execute(
            "SELECT 'nitro' source, CASE WHEN applied=1 THEN 'ban' ELSE 'not-applied' END enforcement, COUNT(*) count "
            "FROM bans WHERE "+ban_where+" GROUP BY 2",ban_args))
    order={monitor_key(r):i for i,r in enumerate(keys)}
    rows.sort(key=lambda r:order[r['event_key']])
    from .evidence import describe
    for row in rows:
        row['explanation']=describe(row)
    logs = []
    for name in events.source_paths(store):
        if "access.log" in name or "auth.log" in name:
            continue
        path = Path(name)
        try:
            exists = path.is_file()
            readable = exists and os.access(path, os.R_OK)
            modified = path.stat().st_mtime if exists else None
        except OSError:
            exists = readable = False
            modified = None
        logs.append({"path": name, "exists": exists, "readable": readable,
                     "modified": modified})
    from ..sensors import network
    integrations={'cloudflare':{'enabled':store.get_bool('cf_enabled',False),'last_sync':store.setting('cf_last_sync',''),'error':store.setting('cf_last_error','')},
                  'sensor':network.status(store)}
    return {"pagination":{"page":page,"pages":pages,"page_size":limit,"total":total,"has_previous":page>1,"has_next":page<pages,"snapshot":snapshot_key,"anchor":anchor},"calendar":{"period":period,"date":date,"timezone":"Asia/Yangon","start":since,"end_exclusive":until},"chart":chart(store,since,until,event_max,source,search),    "layer_names":{"fail2ban":"NitroBan · legacy jail log","ufw":"UFW","iptables":"iptables","modsecurity":"NitroWAF","cloudflare":"Cloudflare","honeypot":"Honeypot","suricata":"Nitro sensor","firewalld":"firewalld","apache":"Apache / httpd","nitro":"Nitro","nitroban":"NitroBan"},"agent_source":"nitro","integrations":integrations,"events": rows, "counts": counts, "logs": logs, "at": now,
            "last_ingest": store.setting("monitor_last_ingest", ""),
            "poll_seconds": 3, "ingest_seconds": 3, "response_cycle_seconds": 15, "verification_seconds":60,
            "note": "Historical enforcement evidence; current ban state is available in Control."}


def monitor_key(row):
    return ('event:' if row['kind']==0 else 'decision:' if row['kind']==1 else 'ban:')+str(row['id'])


def ban_filter(since,search,until):
    where="created>=? AND created<? AND COALESCE(source,'')<>'agent'";args=[since,until]
    if search:
        term='%'+search[:100].replace('\\','\\\\').replace('%','\\%').replace('_','\\_')+'%'
        where+=" AND (ip LIKE ? ESCAPE '\\' OR reason LIKE ? ESCAPE '\\' OR 'NITRO-BAN' LIKE ? ESCAPE '\\')";args.extend([term]*3)
    return where,args


def ban_entries(store,ids):
    """Show Nitro-created block records (manual, custom and policy) in the timeline."""
    if not ids:return []
    result=[];now=time.time()
    for saved in store.db.execute('SELECT rowid AS id,* FROM bans WHERE rowid IN ('+','.join('?' for _ in ids)+') ORDER BY created DESC,rowid DESC',ids):
        saved=dict(saved)
        expires=saved.get('expires');applied=bool(saved.get('applied'))
        active_now=bool(saved.get('active') and (expires is None or expires>now))
        state='Active' if active_now else ('Expired' if expires and expires<=now else 'Removed')
        outcome='ban' if applied else 'not-applied'
        reason=str(saved.get('reason') or 'Nitro firewall block')
        result.append({'id':saved['id'],'event_key':'ban:'+str(saved['id']),'epoch':saved['created'],'source':'nitro','ip':saved['ip'],
            'attack_code':'NITRO-BAN','attack':reason,'enforcement':outcome,'rule_ref':'Nitro '+str(saved.get('source') or 'manual')+' block',
            'raw':json.dumps({'record':'bans','source':saved.get('source'),'reason':reason,'applied':applied,'active':bool(saved.get('active')),'current_state':state,'created':saved.get('created'),'expires':expires},ensure_ascii=False,indent=2),
            'attack_context':'Nitro firewall block record; this describes the recorded decision, not observed attack traffic','response_layers':[{'layer':'nitro','applied':applied,'ok':None,'dry_run':False,'error':'' if active_now else state}],'linked_evidence':[]})
    return result


def decision_filter(since,search,until,maximum):
    where="ts>=? AND ts<? AND id<=? AND action IN ('act','act-fail2ban','recommend-act')";args=[since,until,maximum]
    if search:
        term='%'+search[:100].replace('\\','\\\\').replace('%','\\%').replace('_','\\_')+'%'
        where+=" AND (ip LIKE ? ESCAPE '\\' OR reason LIKE ? ESCAPE '\\' OR 'NITRO-RESPONSE' LIKE ? ESCAPE '\\')";args.extend([term]*3)
    return where,args


def agent_entries(store,since,search,limit,until=None,maximum=9223372036854775807,ids=None):
    """Surface only paged existing decisions, never fabricate a sensor block."""
    if not store.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='agent_decisions'").fetchone():return [],[]
    where,args=decision_filter(since,search,until if until is not None else time.time(),maximum)
    expression="CASE WHEN dry_run=1 THEN 'dry-run' WHEN applied=1 AND CASE WHEN json_valid(detail) THEN (json_extract(detail,'$.result.firewall.applied')=1 OR json_extract(detail,'$.result.fail2ban.applied')=1 OR json_extract(detail,'$.result.cloudflare.applied')=1 OR (action='act-fail2ban' AND json_extract(detail,'$.result.applied')=1)) ELSE 0 END THEN 'block' WHEN ok=0 THEN 'failed' ELSE 'not-applied' END"
    counts=[dict(r) for r in store.db.execute("SELECT 'nitro' source,"+expression+" enforcement,COUNT(*) count FROM agent_decisions WHERE "+where+" GROUP BY 2",args)]
    result=[]
    row_where=where;row_args=list(args)
    if ids is not None:
        row_where+=' AND id IN ('+(','.join('?' for _ in ids) or 'NULL')+')';row_args.extend(ids)
    for saved in store.db.execute('SELECT *, '+expression+' monitor_outcome FROM agent_decisions WHERE '+row_where+' ORDER BY ts DESC,id DESC LIMIT ?',(*row_args,limit)):
        saved=dict(saved)
        try:detail=json.loads(saved['detail'] or '{}')
        except (ValueError,TypeError):detail={}
        if not isinstance(detail,dict):detail={}
        outcome=saved['monitor_outcome']
        row={'id':saved['id'],'event_key':'decision:'+str(saved['id']),'epoch':saved['ts'],'source':'nitro','ip':saved['ip'],
             'attack_code':'NITRO-RESPONSE','attack':saved['reason'],'enforcement':outcome,'rule_ref':'risk score '+str(saved['score']),
             'raw':json.dumps({'decision':saved['id'],'score':saved['score'],'action':saved['action'],'mode':saved['mode'],'dry_run':bool(saved['dry_run']),'applied':bool(saved['applied']),'ok':bool(saved['ok']),'detail':detail},ensure_ascii=False,indent=2),
             'attack_context':'Nitro agent decision; layer results distinguish actual enforcement from a plan','response_layers':[], 'linked_evidence':[]}
        layers=detail.get('result') or {}
        if saved['action']=='act-fail2ban':layers={'fail2ban':layers}
        if isinstance(layers,dict):
            for name,record in layers.items():
                if isinstance(record,dict):row['response_layers'].append({'layer':name,'applied':bool(record.get('applied')),'ok':record.get('ok'),'dry_run':bool(record.get('dry_run')),'error':str(record.get('error') or record.get('skipped') or record.get('verified') or '')[:1000]})
        ids=detail.get('evidence_ids') or []
        if isinstance(ids,list):
            ids=[i for i in ids[:8] if isinstance(i,int) and not isinstance(i,bool)]
            if ids:
                for ev in store.db.execute('SELECT id,epoch,source,attack_code,path,raw FROM events WHERE ip=? AND id IN ('+','.join('?' for _ in ids)+') ORDER BY epoch DESC',(saved['ip'],*ids)):
                    row['linked_evidence'].append(dict(ev))
        result.append(row)
    return result,counts

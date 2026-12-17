"""Calendar-filtered, snapshot-stable event and source histories."""
import math
import time
from .monitor import calendar_bounds
from .evidence import describe

NORMAL_CODES = ('WEB-OTHER', 'WEB-ERROR', 'AUTH-SSH-OK')


def scope(store, query):
    now = time.time()
    token = query.get('snapshot', '')
    try:
        if token:
            maximum, anchor = token.split(':')
            maximum, anchor = int(maximum), float(anchor)
            if not 0 <= maximum <= 9223372036854775807 or not math.isfinite(anchor) or not 0 <= anchor <= now + 60:
                raise ValueError()
        else:
            maximum = store.db.execute('SELECT COALESCE(MAX(id),0) FROM events').fetchone()[0]
            anchor = now
        hours = max(1, min(720, int(query.get('hours', '24') or 24)))
        page = int(query.get('page', '1'))
        if page < 1:
            raise ValueError()
    except (TypeError, ValueError):
        raise ValueError('Invalid page, hours or history snapshot.') from None
    period, value = query.get('period', 'recent'), query.get('date', '')
    if period == 'recent':
        start, end = anchor - hours * 3600, anchor
    else:
        start, end = calendar_bounds(period, value)
        end = min(end, anchor)
    return {'where': 'epoch>=? AND epoch<? AND id<=?', 'args': [start, end, maximum],
            'page': page, 'snapshot': f'{maximum}:{anchor}',
            'calendar': {'period': period, 'date': value, 'timezone': 'Asia/Yangon'}, 'anchor': anchor}


def pagination(context, total, size=20):
    pages = max(1, (total + size - 1) // size)
    page = min(context['page'], pages)
    return {'page': page, 'pages': pages, 'total': total, 'page_size': size,
            'has_previous': page > 1, 'has_next': page < pages,
            'snapshot': context['snapshot'], 'anchor': context['anchor']}


def events_page(store, query):
    context = scope(store, query)
    where, args = context['where'], list(context['args'])
    for key, column in (('attack', 'attack_code'), ('cc', 'cc'), ('ip', 'ip')):
        if query.get(key):
            where += f' AND {column}=?'
            args.append(query[key][:200])
    severity = query.get('severity', '')
    if severity:
        ranks = ['info', 'low', 'medium', 'high', 'critical']
        if severity not in ranks:
            raise ValueError('Unknown severity.')
        allowed = ranks[ranks.index(severity):]
        where += ' AND severity IN (' + ','.join('?' for _ in allowed) + ')'
        args.extend(allowed)
    if query.get('kind') == 'security':
        where += " AND (COALESCE(enforcement,'')<>'' OR COALESCE(attack_code,'') NOT IN ('WEB-OTHER','WEB-ERROR','AUTH-SSH-OK',''))"
    total = store.db.execute('SELECT COUNT(*) FROM events WHERE ' + where, args).fetchone()[0]
    # Legacy dashboard consumers can still request small bounded event lists.
    paged = 'page' in query or 'period' in query
    size = 20 if paged else max(1, min(500, int(query.get('limit', '100') or 100)))
    meta = pagination(context, total, size)
    offset = (meta['page'] - 1) * size if paged else max(0, int(query.get('offset', '0') or 0))
    rows = [dict(r) for r in store.db.execute('SELECT * FROM events WHERE ' + where + ' ORDER BY epoch DESC,id DESC LIMIT ? OFFSET ?', (*args, size, offset))]
    now = time.time()
    ips = list({r['ip'] for r in rows if r.get('ip')})
    bans = {}
    if ips:
        bans = {r['ip']: dict(r) for r in store.db.execute('SELECT * FROM bans WHERE active=1 AND (expires IS NULL OR expires=0 OR expires>?) AND ip IN (' + ','.join('?' for _ in ips) + ')', (now, *ips))}
    for row in rows:
        row['block_context'] = bans.get(row.get('ip'))
        row['event_key'] = 'event:' + str(row['id'])
        row['enforcement'] = row.get('enforcement') or 'detect'
        row['explanation'] = describe(row)
    # Keep legacy response fields, without a second unrelated wall of ban cards.
    return {'layer_names': {'fail2ban':'Fail2ban','ufw':'UFW','iptables':'iptables','modsecurity':'ModSecurity','cloudflare':'Cloudflare','suricata':'Nitro sensor','honeypot':'Honeypot','firewalld':'firewalld'}, 'events': rows, 'pagination': meta, 'calendar': context['calendar'],
            'blocked': list(bans.values()), 'count': len(rows), 'offset': offset}


def sources_page(store, query):
    context = scope(store, query)
    where, args = context['where'] + " AND COALESCE(ip,'')<>''", list(context['args'])
    if query.get('ip'):
        term = '%' + query['ip'][:100].replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%'
        where += " AND ip LIKE ? ESCAPE '\\'"
        args.append(term)
    grouped = ('SELECT ip,COUNT(*) n,MIN(epoch) first_seen,MAX(epoch) last_seen, '
               "SUM(CASE WHEN COALESCE(enforcement,'') IN ('','detect') AND COALESCE(attack_code,'') NOT IN ('WEB-OTHER','WEB-ERROR','AUTH-SSH-OK','') THEN 1 ELSE 0 END) detections, "
               "SUM(CASE WHEN enforcement IN ('ban','block') THEN 1 ELSE 0 END) block_events, "
               "MAX(CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) severity_rank "
               'FROM events WHERE ' + where + ' GROUP BY ip')
    total = store.db.execute('SELECT COUNT(*) FROM (' + grouped + ')', args).fetchone()[0]
    meta = pagination(context, total)
    rows = [dict(r) for r in store.db.execute(grouped + ' ORDER BY n DESC,last_seen DESC,ip ASC LIMIT 20 OFFSET ?', (*args, (meta['page'] - 1) * 20))]
    for row in rows:
        latest = store.db.execute('SELECT cc,country,city,isp FROM events WHERE ip=? AND ' + where + ' ORDER BY epoch DESC,id DESC LIMIT 1', (row['ip'], *args)).fetchone()
        if latest:
            row.update(dict(latest))
        row['severity'] = ['info', 'low', 'medium', 'high', 'critical'][row.pop('severity_rank')]
        ban = store.db.execute('SELECT source,reason,applied,expires FROM bans WHERE ip=? AND active=1 AND (expires IS NULL OR expires=0 OR expires>?)', (row['ip'], time.time())).fetchone()
        row['block_record'] = dict(ban) if ban else None
    return {'sources': rows, 'pagination': meta, 'calendar': context['calendar']}

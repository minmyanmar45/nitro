'use strict';

const BASE = (function () {
  const p = location.pathname || '/';
  const i = p.indexOf('/static/');
  if (i >= 0) return p.slice(0, i);
  let path = p.replace(/\/+$/, '');
  if (!path) return '';
  const last = path.split('/').pop() || '';
  if (last.indexOf('.') >= 0) path = path.slice(0, path.length - last.length - 1);
  return path;
})();
const $ = (sel) => document.querySelector(sel);
const state = {
  user: null, csrf: '', flags: {}, hours: 24, tab: 'overview',
  summary: null, host: null, busy: false, events: [], offset: 0,
  webOnlyRisky: false, webFilter: 'all', webAt: 0, webData: null, webSig: null,
  attacks: [], chat: [], agent: null, ctrlAt: 0, agentAt: 0,
};

/* ---------- helpers ---------- */

function esc(value) {
  return String(value === null || value === undefined ? '' : value)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
function flag(cc) {
  if (!cc) return '❔';
  if (cc === 'LAN') return '🏠';
  if (!/^[A-Z]{2}$/.test(cc)) return '❔';
  return String.fromCodePoint(...[...cc].map((c) => 0x1F1E6 + c.charCodeAt(0) - 65));
}
function when(epoch) {
  if (!epoch) return '—';
  return new Date(epoch * 1000).toLocaleString();
}
function sev(value) { return `<span class="badge ${esc(value)}">${esc(value)}</span>`; }
function sevRank(value) {
  return { critical: 0, high: 1, medium: 2, low: 3, info: 4 }[String(value || '').toLowerCase()] ?? 5;
}
function pct(value, max) { return max ? Math.max(2, Math.round((value / max) * 100)) : 0; }

function toast(message, bad) {
  const box = $('#toast');
  box.textContent = message;
  box.className = 'toast' + (bad ? ' bad' : '');
  clearTimeout(box._timer);
  box._timer = setTimeout(() => { box.className = 'toast hidden'; }, 4200);
}

// Read caching is memory-only, short lived and cleared by every mutation.
const readCache=new Map(), pendingReads=new Map(), routeReads=new Set();
let routeEpoch=0;
function cancelPageReads(){routeEpoch++;for(const controller of routeReads)controller.abort();routeReads.clear();}
async function api(path, options = {}) {
  const method = options.method || 'GET', read=method==='GET';
  const epoch=routeEpoch, key=epoch+':'+path;
  const cacheable=read && /^\/api\/(control$|agent\/status$|firewall\/status$|summary\?|countries|overview\?)/.test(path);
  const ttl=path.startsWith('/api/overview')?1000:5000;
  const cached=readCache.get(path);
  if(cacheable && cached && Date.now()-cached.at<ttl)return structuredClone(cached.data);
  if(read&&pendingReads.has(key))return pendingReads.get(key);
  const controller=new AbortController();if(read)routeReads.add(controller);
  const task=(async()=>{
    const init={method,credentials:'same-origin',headers:{},...(read?{signal:controller.signal}:{})};
    if(options.body!==undefined){init.headers['Content-Type']='application/json';init.body=JSON.stringify(options.body);}
    if(method==='POST'){init.headers['X-CSRF-Token']=state.csrf;readCache.clear();}
    let timedOut=false;
    const timeout=read?setTimeout(()=>{timedOut=true;controller.abort();},20000):null;
    try{
      const res=await fetch(BASE+path,init);
      let data={};try{data=await res.json();}catch(err){if(err.name==='AbortError')throw err;}
      if(read&&epoch!==routeEpoch)throw new DOMException('Page changed','AbortError');
      if(res.status===401){showLogin();throw new Error(data.error||'Login required');}
      if(res.status===403&&data.must_change){showLogin(true);throw new Error(data.error||'Change the password first.');}
      if(data.ok===false)throw new Error(data.error||'The operation was not applied. Inspect its result before retrying.');
      if(!res.ok)throw new Error(data.error||('HTTP '+res.status));
      if(cacheable){if(readCache.size>=32)readCache.delete(readCache.keys().next().value);readCache.set(path,{at:Date.now(),data:structuredClone(data)});}
      return data;
    }catch(err){if(timedOut && epoch===routeEpoch)throw new Error('This request took too long. Please refresh to retry.');throw err;}finally{clearTimeout(timeout);routeReads.delete(controller);pendingReads.delete(key);if(!read)readCache.clear();}
  })();
  if(read)pendingReads.set(key,task);
  return task;
}

function openModal(html,options={}) {
  const body=$('#modal-body');body.innerHTML=html;
  const first=body.firstElementChild;
  $('#modal-title').textContent=options.title||(first?.tagName==='H2'?first.textContent:'Details');
  if(first?.tagName==='H2')first.remove();
  const modal=$('#modal');modal.classList.toggle('evidence-modal',!!options.evidence);
  if(!modal.open)modal.showModal();body.scrollTop=0;
}

function closeModal() { const m = $('#modal'); if (m.open) m.close(); }

/* ---------- mobile sidebar ---------- */
function openSidebar() {
  const app = $('#app'); if (!app) return;
  app.classList.add('sidebar-open');
  const bd = $('#backdrop'); if (bd) bd.classList.remove('hidden');
  const btn = $('#menu-toggle'); if (btn) btn.setAttribute('aria-expanded', 'true');
}
function closeSidebar() {
  const app = $('#app'); if (!app) return;
  app.classList.remove('sidebar-open');
  const bd = $('#backdrop'); if (bd) bd.classList.add('hidden');
  const btn = $('#menu-toggle'); if (btn) btn.setAttribute('aria-expanded', 'false');
}
function toggleSidebar() {
  const app = $('#app');
  if (app && app.classList.contains('sidebar-open')) closeSidebar(); else openSidebar();
}

/* ---------- auth screens ---------- */
const LOGIN_FORM_HTML = $('#login-form').innerHTML;
function showLogin(forceChange) {
  cancelPageReads();readCache.clear();clearInterval(state.timer);
  clearTimeout(state.vulnScanTimer);
  $('#app').classList.add('hidden');
  $('#login').classList.remove('hidden');
  const form = $('#login-form');
  if (forceChange) {
    form.innerHTML = `
      <h1><span class="dot"></span> Set a new password</h1>
      <p class="muted">The default password cannot be used. New password rules: 14+ characters,
      upper case, lower case, digit and symbol.</p>
      <label>Current password <input id="pc-current" type="password" autocomplete="current-password"></label>
      <label>New password <input id="pc-new" type="password" autocomplete="new-password"></label>
      <label>Repeat new password <input id="pc-repeat" type="password" autocomplete="new-password"></label>
      <button class="btn primary" type="submit">Save password</button>
      <p id="login-error" class="error hidden"></p>`;
    form.onsubmit = async (ev) => {
      ev.preventDefault();
      const current = $('#pc-current').value;
      const next = $('#pc-new').value;
      if (next !== $('#pc-repeat').value) { loginError('The two new passwords differ.'); return; }
      try {
        if (!state.csrf) {
          const me = await api('/api/me');
          state.csrf = me.csrf;
        }
        await api('/api/password', { method: 'POST', body: { current, new: next } });
        toast('Password changed. Sign in with the new password.');
        setTimeout(() => location.reload(), 800);
      } catch (err) { if(err.name==='AbortError')return; loginError(err.message); }
    };
    return;
  }
  form.innerHTML = LOGIN_FORM_HTML;
  $('#login').classList.remove('hidden');
  $('#login-form').onsubmit = async (ev) => {
    ev.preventDefault();
    try {
      const data = await api('/api/login', { method: 'POST', body: {
        username: $('#login-user').value, password: $('#login-pass').value } });
      if (data.must_change) { showLogin(true); return; }
      location.reload();
    } catch (err) { if(err.name==='AbortError')return; loginError(err.message); }
  };
}
function loginError(message) {
  const box = $('#login-error');
  box.textContent = message;
  box.classList.remove('hidden');
}

/* ---------- boot ---------- */
async function boot() {
  let me;
  try { me = await api('/api/me'); } catch (err) { if(err.name==='AbortError')return; return; }
  if (!me.authenticated) { showLogin(); return; }
  state.user = me.user;
  state.csrf = me.csrf;
  state.flags = me.flags;
  if (me.must_change) { state.user = me.user; showLogin(true); return; }
  $('#login').classList.add('hidden');
  $('#app').classList.remove('hidden');
  $('#user-chip').textContent = me.user.username + (me.user.admin ? ' (admin)' : '');
  $('#user-chip').title = $('#user-chip').textContent;
  paintMode();
  if (!me.user.admin) {
    document.querySelector('[data-tab="users"]')?.classList.add('hidden');
    document.querySelector('[data-tab="cloudflare"]').classList.add('hidden');
    document.querySelector('[data-tab="custom"]').classList.add('hidden');
    document.querySelector('[data-tab="activity"]').classList.add('hidden');
  }
  const initialTab = location.hash.replace('#', '') || 'overview';
  state.summary={summary:{},flags:state.flags};
  setTab(initialTab);
  clearInterval(state.timer);
  state.timer = setInterval(tick, 3000);
  window.addEventListener('hashchange', () => { setTab(location.hash.replace('#', '') || 'overview'); });
}

function paintMode() {
  const dot = $('#mode-chip');
  if (!dot) return;
  const dry = !!state.flags.dry_run;
  const label = (dry ? 'Dry run' : 'Live blocks') + ' · agent ' + (state.flags.agent_mode || 'off');
  dot.className = 'brand-state ' + (dry ? 'is-dry' : 'is-live');
  dot.title = label;
  dot.setAttribute('aria-label', label);
}

async function tick() {
  if (state.busy || document.hidden) return;
  /* Do not redraw a tab while the user is typing/selecting in it: the
     agent and control redraws rebuild every input, so an unsaved value
     (agent numbers, SSH port, confirm tick) would vanish mid-edit. */
  const ae = document.activeElement;
  const viewEl = document.getElementById('view');
  if (state.tab !== 'monitor' && ae && viewEl && viewEl.contains(ae) && /^(INPUT|SELECT|TEXTAREA)$/.test(ae.tagName)) return;
  state.busy = true;
  try {
    if (state.tab === 'cloudflare') await loadCloudflareEvents();
    else if (state.tab === 'monitor') await loadMonitor();
    else if (state.tab === 'attacks') await loadEvents();
    else if (state.tab === 'host') await loadHost();
    else if (state.tab === 'control') {
      if (Date.now() - (state.ctrlAt || 0) >= 15000) await loadControl();
    } else if (state.tab === 'agent') {
      if (Date.now() - (state.agentAt || 0) >= 15000) await loadAgent();
    }
    else if (state.tab === 'overview') { await loadOverviewLive(); }
    else if(Date.now()-(state.meAt||0)>60000){
      const me=await api('/api/me');state.meAt=Date.now();state.flags=me.flags||state.flags;paintMode();
    }
  } catch (err) { if(err.name==='AbortError')return;
    if (state.tab === 'monitor' && $('#monitor-status')) {
      $('#monitor-status').textContent = 'Connection interrupted · retrying';
      $('#monitor-status').classList.add('error');
    }
  }
  finally { state.busy = false; }
}

async function refresh(redraw = true) {
  if(state.tab==='overview'){readCache.clear();return loadOverviewLive(true);}
  const epoch=routeEpoch;
  try {
    const data = await api('/api/summary?hours=' + state.hours);
    state.summary = data;
    state.flags = data.flags || state.flags;
    paintMode();
    if (redraw && epoch===routeEpoch) render();
  } catch (err) { if(err.name==='AbortError')return; if (!/Login/.test(err.message)) toast(err.message, true); }
}

function setTab(tab) {
  cancelPageReads();clearTimeout(state.controlRetry);clearTimeout(state.vulnScanTimer);clearTimeout(state.networkChangeTimer);
  state.busy=false;state.overviewLoading=false;
  const allowed = ['overview', 'cloudflare', 'monitor', 'attacks', 'countries', 'blacklists', 'custom', 'firewall', 'allowlist', 'vuln',
    'host', 'control', 'assistant', 'agent', 'users', 'audit', 'activity', 'settings'];
  state.tab = allowed.includes(tab) ? tab : 'overview';
  document.querySelectorAll('#nav a').forEach((a) => {
    a.classList.toggle('active', a.dataset.tab === state.tab);
  });
  $('#page-title').textContent = {
    cloudflare: 'Cloudflare edge', monitor: 'Live defense', control: 'Defense control', overview: 'Overview', attacks: 'Attacks', sources: 'Sources', countries: 'Countries',
    blacklists: 'Blacklists', custom: 'Custom IP control', firewall: 'Firewall (server)', allowlist: 'Permanent allowlist', vuln: 'Patching', host: 'Host',
    assistant: 'AI adviser', agent: 'AI agent', users: 'Admins', audit: 'OS audit', activity: 'User activity', settings: 'Settings',
  }[state.tab];
  paintPageGuide();
  render();
  closeSidebar();
}

/* ---------- render ---------- */
function render() {
  if (!state.summary) return;
  exitChartFocus();
  const views = {
    cloudflare: viewCloudflare, monitor: viewMonitor, overview: viewOverview, attacks: viewAttacks,
    countries: viewCountries, blacklists: viewBlacklists, custom: viewCustom, firewall: viewFirewall, allowlist: viewAllowlist, vuln: viewVuln,
    host: viewHost, control: viewControl, assistant: viewAssistant, agent: viewAgent, users: viewUsers,
    audit: viewAudit, activity: viewActivity, settings: viewSettings,
  };
  $('#view').innerHTML='<div class="card page-loading" role="status"><span class="loading-line"></span>Loading workspace…</div>';
  if(['attacks','blacklists'].includes(state.tab)){
    const epoch=routeEpoch;
    refresh(false).then(()=>{if(epoch===routeEpoch)(views[state.tab]||viewOverview)();});
  }else (views[state.tab] || viewOverview)();
  $('#export-csv').href = BASE + '/api/export?format=csv&hours=' + state.hours;
}

/* Plain-language guidance is kept outside the live data container. */
const PAGE_GUIDES={
  custom:{name:'Custom IP control',purpose:'Block a specific IP, identify its enforcement layers and inspect the reason and log evidence.',steps:['Enter an exact public IP and a reason to create a Nitro block.','Search the inventory and open Details to inspect each layer and its evidence.','Remove only the intended layer rule. Use Previous/Next for 50 entries per page.'],meaning:'Historical WAF denials are not permanent IP bans. Other layers and shared network policies can still block an IP after one rule is removed. Missing attack evidence is not invented.',next:'monitor',nextLabel:'Open Live defense'},
 firewall:{name:'Server firewall',purpose:'Control network traffic to and from this server using rules and port forwarding.',steps:['Check the status to see which firewall engine is running.','Add rules to allow or block traffic by IP, port or protocol.','Preview changes first, then apply them live when ready.','Save a kernel rule snapshot and check the reported boot-restore status.'],meaning:'Rules affect real network connections. A blocked rule stops traffic. Port forwarding sends traffic to another computer. Preview mode does not change anything. Only administrators can manage the firewall.',next:'host',nextLabel:'Review server health'},
 overview:{name:'Overview',purpose:'See what Nitro has observed and which items need your attention.',steps:['Choose a time range at the top.','Read the activity counts and open suspicious records.','Use Live defense to see what was blocked.'],meaning:'Events are log records, not necessarily separate attacks. A blocked record describes a past action; current rules can be different.',next:'monitor',nextLabel:'Open Live defense'},
 monitor:{name:'Live defense',purpose:'Watch security activity and read the evidence behind each response.',steps:['Pick a security layer or search for an IP address.','Use Date, Month or Year and select Apply to review history.','Open Evidence to read what happened and why.'],meaning:'Detect means something was noticed. Block means a denial was recorded. Challenge means an extra visitor check. Evidence stays open until you close it.',next:'custom',nextLabel:'Inspect a visitor IP'},
 attacks:{name:'Attack records',purpose:'Review suspicious requests and understand the original evidence.',steps:['Choose a date period and optional filters.','Open Evidence for a record that needs attention.','Inspect the IP before deciding to block it.'],meaning:'An attack indicator is a warning sign. It does not by itself prove that an attacker gained access.',next:'custom',nextLabel:'Inspect current IP rules'},
 sources:{name:'Visitor IP activity',purpose:'Group activity by internet address and inspect the rules affecting an address.',steps:['Search for a full or partial IP and choose a date period.','Select Events to read that IP’s recorded activity.','Select Inspect rules to review current blocks by layer.'],meaning:'One IP can represent many users. Removing a Nitro rule does not remove independent Cloudflare, firewall or WAF rules.',next:'attacks',nextLabel:'Read attack evidence'},
 countries:{name:'Country access',purpose:'Review where suspicious traffic appears to come from and manage country access.',steps:['Review countries with recorded detections first.','Use an individual country action for a specific restriction.','Use the allow-only policy only when you intend to restrict every other country.'],meaning:'Location is an estimate and VPNs can change it. Origin rules protect this server; edge rules protect Cloudflare visitors. Broad restrictions can exclude legitimate visitors.',next:'monitor',nextLabel:'Review recent activity'},
 blacklists:{name:'Threat lists',purpose:'Use shared lists of risky IP ranges as an extra layer of protection.',steps:['Update the lists using Sync all feeds.','Search an exact IP to see whether a stored list contains it.','Use the feed controls to block lists or create a specific exception.'],meaning:'A list entry is reputation data, not proof of an attack. Unblock all affects this list layer only. Other security rules can still apply.',next:'custom',nextLabel:'Inspect an IP across layers'},
 allowlist:{name:'Permanent allowlist',purpose:'Keep trusted IP addresses, networks or ranges exempt from Nitro bans, WAF checks and firewall or sensor denies.',steps:['Add an IP, comma-separated entries, CIDR block or start-end range.','Review the apply and validation status for every layer after saving.','Remove an entry to restore normal policy.'],meaning:'The allowlist is stored in the database and applied to NitroBan guards, NitroWAF bypass and rate limits, UFW/iptables/firewalld permit rules and Suricata PASS rules. Only administrators can change it. Authentication, Cloudflare and provider policies stay independent. Saving an entry also removes Nitro-owned firewall bans for that address. Bans owned by other tools or policies remain.',next:'monitor',nextLabel:'Review protection activity'},
 vuln:{name:'Patching',purpose:'Check installed software for known security issues, then install available fixes.',steps:['Select Scan now. The green bar shows actual scan stages.','Read the saved findings and available security updates.','Install fixes only when you are ready for possible service changes.'],meaning:'Scanning does not install anything. A CVE is a published software issue. No findings does not guarantee safety; scan coverage depends on your operating system and available notices.',next:'host',nextLabel:'Review server health'},
 host:{name:'Server health',purpose:'Review the server’s configuration, exposed services and suggested improvements.',steps:['Read items marked as needing attention.','Open details to understand what was checked.','Review any proposed change before applying it.'],meaning:'A configuration warning is a recommendation to review, not proof of an intrusion. Web-server and certificate changes can affect your website.',next:'control',nextLabel:'Open security controls'},
 control:{name:'Security controls',purpose:'Inspect installed protection tools and manage their settings.',steps:['Read each tool’s current status and snapshot time.','Open details only for the tool you need.','Use a change button only after reading its confirmation.'],meaning:'Restart briefly interrupts a tool. Disable stops its protection. These controls do not automatically enable tools you intentionally stopped.',next:'monitor',nextLabel:'Check defense results'},
 agent:{name:'Automatic protection',purpose:'Choose whether Nitro only watches activity or also applies protective actions.',steps:['Use Detect only to observe without automatic blocks.','Review evidence, protected addresses and the block duration.','Enable Active response only when the policy fits your server.'],meaning:'Off stops agent responses. Detect only records candidates. Active response can block qualifying IPs when global preview mode is off. Independent security tools keep their own settings.',next:'monitor',nextLabel:'Watch response results'},
 cloudflare:{name:'Cloudflare protection',purpose:'Connect Cloudflare and review the security actions it reports.',steps:['Connect the correct zone with a scoped API token.','Test the connection and sync events.','Use edge controls only when you intend to change Cloudflare rules.'],meaning:'Only traffic that passes through Cloudflare can produce its security events. DNS-only traffic bypasses it. Empty security events do not mean there were no attacks.',next:'monitor',nextLabel:'Open combined activity'},
 assistant:{name:'Security adviser',purpose:'Get explanations and suggested next steps for your server’s security findings.',steps:['Start with a specific question or saved finding.','Read the suggested action and its impact.','Review confirmations before installing updates or changing settings.'],meaning:'Advice can be incomplete. Review evidence yourself. Updating software or applying settings is separate from simply reading advice.',next:'vuln',nextLabel:'Check software safety'},
 users:{name:'Console access',purpose:'Manage who can sign in to this Nitro console.',steps:['Review existing users and their roles.','Create a user only for someone who needs access.','Give administrator rights only to people allowed to change protection.'],meaning:'These are Nitro accounts, not Linux server accounts. Disabling a console user removes that person’s console access.',next:'audit',nextLabel:'Review server accounts'},
 audit:{name:'Server account review',purpose:'Review Linux accounts and account-related security information.',steps:['Read whether an account is a system account or a person’s account.','Review login and privilege information.','Investigate unfamiliar accounts before making changes.'],meaning:'System accounts often belong to installed services. Their presence alone does not mean the server was compromised.',next:'users',nextLabel:'Review Nitro access'},
 settings:{name:'Settings',purpose:'Configure how Nitro observes activity and which actions it may take.',steps:['Read the explanation beside the setting you want to change.','Keep trusted management addresses protected.','Save one change at a time and check its effect in Live defense.'],meaning:'Preview/dry-run mode prepares supported actions without applying them. Turning it off allows confirmed live actions. Optional external services have their own credentials and limits.',next:'monitor',nextLabel:'Review protection activity'}
};
function paintPageGuide(){
 const box=$('#page-guide'),g=PAGE_GUIDES[state.tab];if(!box||!g)return;
 box.innerHTML=`<div class="guide-heading"><div><span class="eyebrow">YOUR GUIDE · ${esc(g.name)}</span><p>${esc(g.purpose)}</p></div><a class="btn small" href="#${g.next}">${esc(g.nextLabel)} →</a></div><details><summary>New here? See how to use this page</summary><ol class="guide-steps">${g.steps.map(step=>`<li>${esc(step)}</li>`).join('')}</ol><p class="guide-meaning"><strong>What the results mean:</strong> ${esc(g.meaning)}</p></details><details class="guide-glossary"><summary>Security words in plain English</summary><dl><dt>IP address</dt><dd>An internet address used by a device, network or service. It may be shared by many people.</dd><dt>Evidence</dt><dd>The recorded log or action result used to explain a finding.</dd><dt>Origin / edge</dt><dd>Origin is your server. Edge is Cloudflare’s network in front of a proxied website.</dd><dt>Preview / dry run</dt><dd>Shows what a supported action would do without applying the change.</dd><dt>Block / unblock</dt><dd>Deny an address or remove a specific denial rule. Other layers may still deny it.</dd><dt>WAF / firewall</dt><dd>A WAF checks web requests. A firewall controls network traffic.</dd><dt>Threat feed / allowlist</dt><dd>A threat feed lists risky addresses. An allowlist identifies addresses a policy should protect or permit.</dd><dt>Severity / risk score</dt><dd>Priority indicators for review, not proof of exploit success or a probability percentage.</dd></dl></details>`;
}
const ACTION_HELP={
 'scan-cves':'Read installed software versions and compare security notices. No software is installed.',
 'patch-all':'Install security updates offered by the operating system after confirmation. Running services may be affected.',
 'ban':'Deny this IP using Nitro’s selected firewall policy. Review evidence first.',
 'unban':'Remove the Nitro-owned ban for this IP. Other layers may still block it.',
 'source-inspect':'Show current rules affecting this IP across available protection layers.',
 'agent-run':'Evaluate current evidence once using the selected agent mode and preview/live setting.',
 'agent-mode':'Choose whether the agent is off, observes only, or can apply automatic responses.',
 'browse-detection-rules':'Read supported detection patterns and their coverage limits.',
 'ctl-refresh':'Collect a new host status snapshot in the background.',
 'defense-pause':'Pause automatic Nitro responses for one hour. Independent tools and existing rules remain.',
 'defense-resume':'Allow automatic Nitro responses to follow the selected policy again.',
 'sync-feeds':'Download the latest configured IP reputation lists.',
 'check-feeds':'Compare recorded source IPs against downloaded reputation lists.',
 'event':'Read the original evidence and its plain-language explanation.',
 'source-events':'Open this IP’s recorded activity for the selected period.',
 'f2b':'Manage Nitro native jails. Blocking uses the selected host firewall and a timed lease.',
 'ufw':'Change the selected firewall setting. Review the confirmation before continuing.',
 'modsec-engine':'Change whether the web application firewall observes, blocks, or is off.'
};
const TOOL_PURPOSES={
 'fail2ban':'NitroBan watches repeated failed attempts and applies timed IP bans through the selected host firewall.',
 'ufw':'A firewall manager that allows or denies network connections to this server. Disabling it changes network protection.',
 'firewalld':'A firewall manager that applies rules to active network zones. Nitro lists all active zones and manages its own timed IP rules.',
 'iptables':'The server’s packet-filter rules. A direct IP rule can block access to every service on the server.',
 'ipset':'Collections of IP addresses or ranges used by country and threat-list policies. Destroying a set may affect protection that uses it.',
 'modsecurity':'A web request filter that looks for suspicious content. Detection only records warnings; On can reject requests.',
 'ssh':'Remote command-line access to the server. Changing ports or login settings can prevent administrators from connecting.',
 'apparmor':'Restricts what selected server applications are allowed to do. Disabling a profile removes that restriction.',
 'unattended upgrades':'Installs security updates automatically using the operating system’s update service. Some updates may affect services.',
 'services':'Start, stop or restart installed tools. A stopped security tool cannot provide its normal protection.',
 'auto patch':'Install security updates offered by the operating system after confirmation. This may affect running services.',
 'update one service':'Update one supported software package. Choose the package deliberately and review the result.'
};
function explainActionButtons(root){
 if(!root)return;
 root.querySelectorAll('table').forEach(table=>{
  if(table.parentElement.matches('.scroll,.table-wrap'))return;
  const wrapper=document.createElement('div');wrapper.className='table-wrap accessible-table';
  wrapper.tabIndex=0;wrapper.setAttribute('role','region');wrapper.setAttribute('aria-label','Scrollable data table');
  table.before(wrapper);wrapper.append(table);
 });
 root.querySelectorAll('.ctl-card').forEach(card=>{
  if(card.querySelector('.tool-purpose'))return;
  const heading=card.querySelector('h3');if(!heading)return;
  const key=Object.keys(TOOL_PURPOSES).find(k=>heading.textContent.trim().toLowerCase().startsWith(k));
  if(key){const note=document.createElement('p');note.className='tool-purpose muted small';note.textContent=TOOL_PURPOSES[key];const body=card.querySelector('.control-card-body');if(body)body.prepend(note);else heading.after(note);}
 });
 root.querySelectorAll('button[data-action]').forEach(button=>{const help=ACTION_HELP[button.dataset.action];if(help&&!button.title){button.title=help;button.setAttribute('aria-description',help);}});
}

/* ---------- Cloudflare connection, controlled response and telemetry ---------- */
async function viewCloudflare() {
  $('#view').innerHTML = '<div class="card muted">Loading Cloudflare connection…</div>';
  try {
    const data = await api('/api/cloudflare');
    if (state.tab !== 'cloudflare') return;
    const c = data.settings;
    $('#view').innerHTML = `
      <div class="defense-hero"><div><div class="eyebrow">EDGE DEFENSE</div>
        <h1>${glyph('cloud')} Cloudflare command center</h1>
        <p class="muted">Connect a zone. Review edge evidence. Control your blocklist.</p></div>
        <span class="chip">${c.enabled ? 'Connected · ' + esc(c.zone_name) : 'Not connected'}</span></div>
      <div class="grid two"><form id="cf-connect-form" class="card cf-form">
        <h3>Connection settings</h3>
        <label>Cloudflare Zone ID <input id="cf-zone" required pattern="[a-fA-F0-9]{32}" maxlength="32" value="${esc(c.zone_id)}" placeholder="32-character Zone ID"></label>
        <label>API Token <input id="cf-token" type="password" autocomplete="new-password" maxlength="512" placeholder="${c.token_saved ? 'Saved securely · leave blank to keep' : 'Paste a zone-scoped API token'}"></label>
        <p class="muted small">Permissions: Zone → Zone → Read; Zone → Analytics → Read; add Zone → WAF → Edit for edge control. Scope the token to this zone. No Global API Key or account password needed.</p>
        <label><input id="cf-control" type="checkbox" ${c.control_enabled ? 'checked' : ''}> Allow manual Cloudflare block/unblock</label>
        <label><input id="cf-auto" type="checkbox" ${c.auto_edge ? 'checked' : ''}> Route automatic web bans to Cloudflare</label>
        <p class="muted small">Automatic response also requires agent Auto mode. Global dry run prevents edge changes. Cloudflare proxy ranges, admin sessions and your allowlist stay protected.</p>
        <div class="row"><button class="btn primary" type="submit">Connect & verify</button>
          <button class="btn" type="button" id="cf-disconnect">Disconnect</button></div>
        <p class="muted small">Token is stored server-side in a file with mode 0600 and never returned to the browser. Use this page over HTTPS or an SSH tunnel. Disconnect keeps existing remote WAF rules and stops their scheduled expiry. Unblock them first if needed.</p>
        <a href="https://dash.cloudflare.com/profile/api-tokens" target="_blank" rel="noopener noreferrer">Create an API token ↗</a>
      </form>
      <div class="card"><h3>Connection health</h3>
        <p id="cf-health">${c.enabled ? 'Connected to ' + esc(c.zone_name) : 'Add a token and Zone ID to begin.'}</p>
        <p class="muted">Response mode: <strong>${c.dry_run ? 'Dry run · no remote rules changed' : 'Live · enabled controls can change edge rules'}</strong></p>
        <p id="cf-error" class="error">${esc(c.last_error)}</p>
        <p class="muted small">Cloudflare sampled security events sync every 60s when the watcher is running; data availability and delay depend on your plan. This is not a complete request log.</p>
        <p id="cf-synced" class="muted small">Last sync: ${esc(when(Number(c.last_sync)))}</p>
        <div class="row"><button class="btn" data-cf-action="test">Test connection</button>
          <button class="btn" data-cf-action="sync">Sync events now</button></div>
        <h3 class="cf-subhead">Trusted visitor IPs</h3>
        <p class="muted small">Cloudflare proxy IPs are protected from bans. To make nginx log actual visitors, install a snippet that trusts only official Cloudflare networks. Nginx is tested before reload; failures restore the previous file.</p>
        <button class="btn" data-cf-action="realip">${c.realip_installed ? 'Refresh' : 'Configure'} trusted proxy IPs</button>
      </div></div>
      <div class="card"><div class="section-heading"><h3>Edge IP control</h3><button class="btn" data-cf-action="blocks">Refresh managed blocklist</button></div>
        <p class="muted small">Only this console's own WAF rule is edited. Other Cloudflare rules stay intact. Rule capacity and API permissions depend on your plan. Removing the last IP deletes that rule.</p>
        <div class="row edge-control-row"><label class="monitor-search">Public visitor IP <input id="cf-ip" maxlength="45" placeholder="IPv4 or IPv6"></label>
          <label>Ban duration (minutes)<input id="cf-minutes" type="number" min="1" max="5256000" value="${esc(state.flags.ban_minutes||129600)}"></label>
          <button class="btn" data-cf-action="block">Block at edge</button><button class="btn" data-cf-action="unblock">Unblock at edge</button></div>
        <p id="cf-action-result" class="muted small" role="status"></p><div id="cf-blocks" class="cf-blocks"></div></div>
      <div class="section-heading"><h3>Recent Cloudflare security events</h3><a href="#monitor">Open combined live defense ↗</a></div>
      <div id="cf-events" class="defense-feed"></div>`;
    paintCloudflareEvents(data);
    const secure = location.protocol === 'https:' || ['localhost','127.0.0.1','[::1]'].includes(location.hostname);
    if (!secure) {
      $('#cf-token').disabled = true;
      $('#cf-connect-form button[type="submit"]').disabled = true;
      $('#cf-health').textContent = 'Open this console over HTTPS or an SSH tunnel before entering an API token.';
    }
    $('#cf-connect-form').onsubmit = async ev => {
      ev.preventDefault();
      const button = ev.submitter; button.disabled = true;
      try {
        await cfAction('connect',{zone_id:$('#cf-zone').value,api_token:$('#cf-token').value,
          control_enabled:$('#cf-control').checked,auto_edge:$('#cf-auto').checked});
        $('#cf-token').value = '';
        await viewCloudflare();
      } catch (err) { if(err.name==='AbortError')return; /* shown by cfAction */ }
      finally { if (button.isConnected) button.disabled = false; }
    };
    $('#cf-disconnect').onclick = async () => {
      if (!confirm('Disconnect the zone? Existing Cloudflare block rules will remain until you remove them.')) return;
      await cfAction('disconnect'); await viewCloudflare();
    };
  } catch (err) { if(err.name==='AbortError')return; if (state.tab === 'cloudflare') $('#view').innerHTML = `<div class="card error">${esc(err.message)}</div>`; }
}

function paintCloudflareEvents(data) {
  const box=$('#cf-events'); if (!box) return;
  box.innerHTML = data.events.length ? data.events.map(e => `<article class="card defense-event ${esc(e.enforcement)}">
    <div class="event-head"><span class="layer-label">${glyph('cloud')} Cloudflare</span>
      <span class="badge info">${esc(e.enforcement)}</span><time class="muted small">${esc(when(e.epoch))}</time></div>
    <div class="event-identity"><strong class="mono">${esc(e.ip)}</strong><code>${esc(e.attack_code)}</code></div>
    <p>${esc(e.attack)}</p><p class="mono muted event-target">${esc(e.target)}</p>
    <p class="muted small">Rule: ${esc(e.rule_ref || 'not supplied')}</p>
    <details><summary>Edge evidence</summary><pre>${esc(e.raw)}</pre></details></article>`).join('') :
    `<div class="card empty-state"><h3>${data.settings?.enabled?'Cloudflare is connected; no security events have been imported':'Connect Cloudflare to see its security events'}</h3><p class="muted">${data.settings?.enabled?'Use Sync events now to check again. Only traffic passing through the Cloudflare proxy can appear here. Ordinary website visits may not create security events.':'Connect the correct zone, test the connection, then sync events.'} An empty list does not prove the absence of attacks.</p></div>`;
  $('#cf-synced').textContent = 'Last sync: ' + when(Number(data.settings.last_sync));
  $('#cf-error').textContent = data.settings.last_error || '';
}

async function loadCloudflareEvents() {
  if (!$('#cf-events')) return;
  const data=await api('/api/cloudflare');
  if (state.tab === 'cloudflare') paintCloudflareEvents(data);
}

async function cfAction(action,body={}) {
  try {
    const data=await api('/api/cloudflare/action',{method:'POST',body:{action,...body}});
    toast(data.note || (data.dry_run ? 'Dry run: no remote changes.' : 'Cloudflare action completed.'));
    if ($('#cf-action-result')) $('#cf-action-result').textContent=data.note || 'Completed.';
    if (data.ips && $('#cf-blocks')) $('#cf-blocks').innerHTML = data.ips.length ? data.ips.map(ip=>`<code class="chip">${esc(ip)}</code>`).join(' ') : '<p class="muted">The managed blocklist is empty.</p>';
    if (data.snippet) openModal(`<h3>Dry-run nginx snippet</h3><pre class="out">${esc(data.snippet)}</pre>`);
    if (action==='sync') await loadCloudflareEvents();
    return data;
  } catch (err) { if(err.name==='AbortError')return; toast(err.message,true); if ($('#cf-error')) $('#cf-error').textContent=err.message; throw err; }
}


document.addEventListener('click',async ev=>{
  const mitreBtn=ev.target.closest('[data-action="mitre-detail"]'); if(mitreBtn){
    const code=mitreBtn.dataset.code;
    try{
      const data=await api('/api/mitre?code='+encodeURIComponent(code));
      const lines=[];
      if(data.available){
        lines.push(`<h3>${esc(data.name||'')}</h3>`);
        lines.push(`<p class="muted small">Technique: <code>${esc(data.technique_id||'')}</code> · ${esc((data.tactics||[]).join(', '))}</p>`);
        if(data.description) lines.push(`<p>${esc(data.description)}</p>`);
        if(data.platforms && data.platforms.length) lines.push(`<p><strong>Platforms:</strong> ${esc(data.platforms.join(', '))}</p>`);
        if(data.mitigations && data.mitigations.length) lines.push(`<p><strong>Mitigations:</strong> ${esc(data.mitigations.map(m=>m.name).join(', '))}</p>`);
        if(data.groups && data.groups.length) lines.push(`<p><strong>Groups:</strong> ${esc(data.groups.map(g=>g.name).join(', '))}</p>`);
        if(data.url) lines.push(`<p><a href="${esc(data.url)}" target="_blank" rel="noopener">Open on MITRE ATT&CK</a></p>`);
      } else {
        lines.push(`<p class="muted">${esc(data.error||'No MITRE details available.')}</p>`);
      }
      openModal(`<h2>MITRE ATT&CK details · ${esc(code)}</h2>`+lines.join(''));
    }catch (err) { if(err.name==='AbortError')return;toast(err.message,true);}
    return;
  }
  const button=ev.target.closest('[data-cf-action]'); if(!button)return;
  const action=button.dataset.cfAction;
  if(['block','unblock','realip'].includes(action) && !confirm('Apply '+action+' using the current dry-run/live mode?'))return;
  button.disabled=true;
  try {await cfAction(action,{ip:$('#cf-ip') ? $('#cf-ip').value.trim() : '',minutes:$('#cf-minutes') ? Number($('#cf-minutes').value) : (state.flags.ban_minutes||129600)});}
  catch (err) { if(err.name==='AbortError')return; /* cfAction presents a sanitized error */ }
  finally {if(button.isConnected)button.disabled=false;}
});

/* ---------- live enforcement workspace ---------- */
function glyph(kind, cls = '') {
  const paths = {
    activity: '<rect x="3" y="3" width="18" height="18" rx="4"/><path d="m6 9 3 3-3 3m6 1h5M7 6h.1M10 6h.1"/>',
    firewall: '<path d="M3 5h18v14H3zM3 12h18M9 5v7m6 0v7M6 19v-7m12-7v7"/>',
    allowlist: '<path d="M5 3h14v18H5zM8 7h8m-8 4h4m-4 5 2 2 5-5"/>',
    custom: '<path d="m12 3 9 5v8l-9 5-9-5V8Z"/><path d="M8 12h8m-4-4v8"/>',
    overview: '<rect x="3" y="3" width="18" height="18" rx="4"/><path d="M3 10h18M10 10v11m-3-15h.01M7 15h.01m8-1h3m-3 3h3"/>',
    attacks: '<path d="m12 2 9 5-2 10-7 5-7-5L3 7Z"/><path d="m7 13 3-4 3 6 4-5"/>',
    fleet: '<rect x="8" y="2" width="8" height="6" rx="1"/><path d="M12 8v6M4 14h16M4 14v3m16-3v3"/><rect x="1" y="17" width="6" height="5" rx="1"/><rect x="17" y="17" width="6" height="5" rx="1"/>',
    lock: '<rect x="5" y="10" width="14" height="12" rx="2"/><path d="M8 10V6a4 4 0 0 1 8 0v4M12 15v3"/>',
    sources: '<circle cx="12" cy="5" r="3"/><circle cx="5" cy="19" r="3"/><circle cx="19" cy="19" r="3"/><path d="m10 8-4 8m8-8 4 8M8 19h8"/>',
    countries: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c-5 5-5 13 0 18m0-18c5 5 5 13 0 18M5 7h14M5 17h14"/>',
    blacklists: '<rect x="3" y="4" width="13" height="16" rx="3"/><path d="M7 8h5m-5 4h4m-4 4h3"/><circle cx="18" cy="16" r="4"/><path d="m15 13 6 6"/>',
    vuln: '<path d="M12 3v4m0 10v4M3 12h4m10 0h4"/><path d="m8 7 4-2 4 2 2 5-2 5-4 2-4-2-2-5Z"/><path d="m9 12 2 2 4-5"/>',
    control: '<path d="M4 7h16M4 17h16"/><rect x="7" y="4" width="4" height="6" rx="2"/><rect x="14" y="14" width="4" height="6" rx="2"/>',
    assistant: '<path d="M4 4h16v12H9l-5 4Z"/><path d="m12 7 1 3 3 1-3 1-1 3-1-3-3-1 3-1Z"/>',
    agent: '<path d="m12 2 8 5v10l-8 5-8-5V7Z"/><path d="M8 9h8v6H8ZM12 6v3m0 6v3M5 12h3m8 0h3"/>',
    users: '<circle cx="9" cy="8" r="3"/><path d="M3 21v-3a6 6 0 0 1 12 0v3m2-16a3 3 0 0 1 0 6m1 4a5 5 0 0 1 3 5"/>',
    audit: '<path d="M5 3h10l4 4v6M5 3v18h6m4-18v5h4"/><circle cx="16" cy="17" r="4"/><path d="m19 20 3 2M8 12h4m-4-4h3"/>',
    settings: '<path d="m12 3 8 4v10l-8 4-8-4V7Z"/><circle cx="12" cy="12" r="4"/><path d="M12 3v5m0 8v5M4 7l5 3m6 4 5 3M4 17l5-3m6-4 5-3"/>',
    cloud: '<path d="M7 18a5 5 0 1 1 0-10 6 6 0 0 1 11-1 5.5 5.5 0 0 1 0 11"/><path d="m9 15 3-2 3 2v4l-3 2-3-2Z"/>',
    radar: '<circle cx="12" cy="12" r="9"/><path d="M7 18a7 7 0 0 1 0-12m10 0a7 7 0 0 1 2 8M12 12l7-7"/><circle cx="12" cy="12" r="2"/><path d="M12 3v2M3 12h2m7 7v2m7-9h2"/>',
    shield: '<path d="m12 2 9 4v7c0 4-5 7-9 9-4-2-9-5-9-9V6Z"/><path d="m7 10 5-3 5 3-5 3Zm0 5 5 3 5-3"/>',
    terminal: '<rect x="3" y="4" width="18" height="16" rx="3"/><path d="m7 9 3 3-3 3m6 0h4"/>',
    server: '<path d="m12 2 9 5v10l-9 5-9-5V7Z"/><path d="m3 7 9 5 9-5M12 12v10M7 9v6l2 1m6 0 2-1"/>',
    layers: '<path d="m12 3 10 5-10 5L2 8Zm-9 9 9 5 9-5M3 16l9 5 9-5"/>',
    pulse: '<path d="M2 12h4l3-8 5 16 3-8h5"/>',
    expand: '<path d="M9 4H4v5m11-5h5v5M9 20H4v-5m11 5h5v-5"/>',
    collapse: '<path d="M4 9h5V4m11 5h-5V4M4 15h5v5m11-5h-5v5"/>',
  };
  return `<svg class="cyber-icon ${cls}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${paths[kind] || paths.shield}</svg>`;
}

function viewMonitor() {
  $('#view').innerHTML = `
    <div class="defense-hero"><div><div class="eyebrow">DEFENSE OPERATIONS</div>
      <h1>${glyph('radar')} Every layer. One live view.</h1>
      <p class="muted">Firewall packets, jail decisions and WAF evidence in one timeline.</p></div>
      <div class="live-indicator" id="monitor-status" role="status">Connecting…</div></div>
    <div class="card integration-status" id="monitor-integrations" role="status"></div>
    <div class="card monitor-tools"><div class="row monitor-filter-row">
      <label>Layer <select id="monitor-source"><option value="">All layers</option>
        <option value="nitroban">NitroBan</option><option value="fail2ban">NitroBan · legacy jail evidence</option><option value="ufw">UFW</option>
        <option value="iptables">iptables</option><option value="modsecurity">NitroWAF</option><option value="cloudflare">Cloudflare</option><option value="honeypot">Honeypot</option><option value="apache">Apache / httpd</option><option value="suricata">Network sensor · detection</option><option value="agent">Nitro · blocks / response</option><option value="firewalld">firewalld</option></select></label>
      <label class="monitor-search">Find evidence <input id="monitor-search" type="search" maxlength="100" placeholder="IP, attack code, port or rule ID"></label>
      <button class="btn" id="monitor-pause" type="button">Pause</button></div>
      <form id="monitor-calendar" class="row calendar-toolbar">
        <label>Filter by date<select id="monitor-period"><option value="recent">Recent</option><option value="day">Date</option><option value="month">Month</option><option value="year">Year</option></select></label>
        <label id="monitor-day-field" hidden>Date<input id="monitor-date" type="date" min="1970-01-01" max="9998-12-31"></label>
        <label id="monitor-month-field" hidden>Month and year<input id="monitor-month" type="month" min="1970-01" max="9998-12"></label>
        <label id="monitor-year-field" hidden>Year<input id="monitor-year" type="number" min="1970" max="9998" step="1"></label>
        <button class="btn" type="submit">Apply</button><button class="btn" id="monitor-latest" type="button">Latest</button>
      </form><p class="muted small">Calendar filters use Asia/Yangon. Recent uses the time range above. 20 records per page.</p>
      <p class="muted small">Historical log evidence · refresh every 3s · collection every 5s. A packet block does not prove an exploit. See Control for current bans.</p></div>
    <div class="monitor-layout"><div><div class="section-heading"><h3>Enforcement timeline</h3><span id="monitor-updated" class="muted small"></span></div>
      <nav class="monitor-pagination" aria-label="Timeline pages"></nav><p id="monitor-reading" class="reading-notice" role="status" hidden></p><div id="monitor-feed" class="defense-feed"><div class="card muted">Loading evidence…</div></div><nav class="monitor-pagination" aria-label="Timeline pages bottom"></nav></div>
      <aside class="card telemetry-card"><h3>${glyph('terminal')} Telemetry health</h3><div id="monitor-logs"></div>
      <p class="muted small">Missing logs mean no visibility. Enable firewall logging and configure readable paths on the host. This view never enables logging or changes rules.</p></aside></div>`;
  state.monitorPaused=false;state.monitorPage=1;state.monitorSnapshot='';state.monitorLastSnapshot='';state.monitorPeriod='recent';state.monitorDate='';state.monitorHeld=false;
  const calendarParts=Object.fromEntries(new Intl.DateTimeFormat('en-CA',{timeZone:'Asia/Yangon',year:'numeric',month:'2-digit',day:'2-digit'}).formatToParts(new Date()).map(p=>[p.type,p.value]));
  const today=`${calendarParts.year}-${calendarParts.month}-${calendarParts.day}`;
  $('#monitor-date').value=today;$('#monitor-month').value=today.slice(0,7);$('#monitor-year').value=calendarParts.year;
  $('#monitor-period').onchange=()=>{
    const period=$('#monitor-period').value;
    for(const [kind,input] of [['day','date'],['month','month'],['year','year']]){
      $('#monitor-'+kind+'-field').hidden=period!==kind;
      $('#monitor-'+input).required=period===kind;$('#monitor-'+input).disabled=period!==kind;
    }
  };
  $('#monitor-period').onchange();
  $('#monitor-calendar').onsubmit=event=>{
    event.preventDefault();state.monitorPeriod=$('#monitor-period').value;
    state.monitorDate=state.monitorPeriod==='recent'?'':$('#monitor-'+({day:'date',month:'month',year:'year'}[state.monitorPeriod])).value;
    monitorReset();
  };
  $('#monitor-latest').onclick=()=>{
    state.monitorPeriod='recent';state.monitorDate='';$('#monitor-period').value='recent';$('#monitor-period').onchange();monitorReset();
  };

  $('#monitor-feed').addEventListener('toggle', () => {
    if (!$('#monitor-feed details[data-evidence][open]') && state.monitorHeld) {
      state.monitorHeld=false;loadMonitor();
    }
  }, true);
  $('#monitor-source').onchange = () => monitorReset();
  $('#monitor-search').oninput = () => {
    clearTimeout(state.monitorSearchTimer);
    state.monitorSearchTimer = setTimeout(() => monitorReset(), 350);
  };
  $('#monitor-pause').onclick = () => {
    state.monitorPaused = !state.monitorPaused;
    $('#monitor-pause').textContent = state.monitorPaused ? 'Resume' : 'Pause';
    $('#monitor-status').textContent = state.monitorPaused ? 'Paused' : 'Connecting…';
    if (!state.monitorPaused) loadMonitor();
  };
  loadMonitor();
}

function monitorReset(){
  state.monitorPage=1;state.monitorSnapshot='';state.monitorLastSnapshot='';state.monitorHeld=false;state.monitorFeedSig='';
  document.querySelectorAll('#monitor-feed details[data-evidence][open]').forEach(el=>el.open=false);
  loadMonitor(true);
}

function monitorPagination(pagination,reading){
  if(!pagination)return;
  const p=pagination;
  document.querySelectorAll('.monitor-pagination').forEach(nav=>{
    nav.innerHTML=`<button class="btn" type="button" data-monitor-page="previous" ${reading||!p.has_previous?'disabled':''}>Previous</button><span>Page <strong>${esc(p.page)}</strong> / ${esc(p.pages)} · ${esc(p.total)} records</span><button class="btn" type="button" data-monitor-page="next" ${reading||!p.has_next?'disabled':''}>Next</button>`;
    nav.querySelectorAll('[data-monitor-page]').forEach(button=>button.onclick=()=>{
      if($('#monitor-feed details[data-evidence][open]')){toast('Close the open evidence before changing pages.');return;}
      state.monitorSnapshot=state.monitorSnapshot||state.monitorLastSnapshot;
      state.monitorPage=p.page+(button.dataset.monitorPage==='next'?1:-1);loadMonitor(true);
    });
  });
}

async function loadMonitor(force=false) {
  if ((!force && state.monitorPaused) || !$('#monitor-feed')) return;
  const generation = state.monitorGeneration = (state.monitorGeneration || 0) + 1;
  const q = new URLSearchParams({hours: state.hours, source: $('#monitor-source').value,
    search: $('#monitor-search').value,page:state.monitorPage||1,period:state.monitorPeriod||'recent',date:state.monitorDate||'',snapshot:state.monitorSnapshot||''});
  try {
    const data = await api('/api/monitor?' + q);
    if (state.tab !== 'monitor' || generation !== state.monitorGeneration || (!force && state.monitorPaused)) return;
    const fresh = data.last_ingest && (data.at - Number(data.last_ingest)) < 30;
    $('#monitor-status').textContent = state.monitorPaused?'Paused':state.monitorSnapshot?'Browsing snapshot · select Latest to return to live':fresh?'Live · collecting':'Collector idle · showing history';
    $('#monitor-status').classList.toggle('error', !fresh);
    $('#monitor-updated').textContent = 'Updated ' + when(data.at);
    const names = data.layer_names || {fail2ban: 'NitroBan', ufw: 'UFW', iptables: 'iptables', modsecurity: 'NitroWAF', cloudflare: 'Cloudflare', honeypot:'Honeypot',suricata:'Network sensor',firewalld:'firewalld'};
    $('#monitor-source option[value=suricata]').textContent=(names.suricata||'Network sensor')+' · detection';
    $('#monitor-source option[value=agent]').textContent=(names[data.agent_source]||'Nitro')+' · blocks / response';
    const integrations=data.integrations||{}, cf=integrations.cloudflare||{}, sensor=integrations.sensor||{};
    const sensorLive=Number(sensor.heartbeat)>0 && data.at-Number(sensor.heartbeat)<60;
    $('#monitor-integrations').innerHTML=`<p>${glyph('cloud')} <strong>Cloudflare:</strong> ${cf.enabled ? 'Connected · last event poll '+esc(when(Number(cf.last_sync))) : 'Not connected — configure Cloudflare on its page.'}${cf.error ? ' · '+esc(cf.error) : ''}</p><p>${glyph('radar')} <strong>${esc(names.suricata||'Network sensor')}:</strong> ${sensorLive ? 'Live · passive detection' : 'Heartbeat stale / unavailable'} · <strong>${esc(names[data.agent_source]||'Agent')}:</strong> Response results appear separately. A sensor alert does not mean the request was blocked.</p>`;
    const reading=!!$('#monitor-feed details[data-evidence][open]');
    state.monitorHeld=reading;
    if(!reading){state.monitorPage=data.pagination.page;state.monitorLastSnapshot=data.pagination.snapshot;state.monitorPaging=data.pagination;}
    monitorPagination(state.monitorPaging,reading);
    $('#monitor-reading').hidden=!reading;
    $('#monitor-reading').textContent='Timeline position is held while evidence is open. Live health continues updating. Close the evidence to resume the latest timeline.';
    /* Stability: skip full feed rebuild when events have not changed */
    const feedSig = JSON.stringify((data.events||[]).map(e=>e.id||e.epoch||e.time));
    if (!reading && feedSig !== state.monitorFeedSig) {
      state.monitorFeedSig = feedSig;
      $('#monitor-feed').innerHTML = data.events.length ? data.events.map(e => monitorEventHtml(e,names)).join('') :
        `<div class="card empty-state">${glyph('radar')}<h3>No matching defense evidence</h3><p class="muted">Check the time range, layer filter and integration status. No events does not establish that the host is protected.</p></div>`;
    }
    $('#monitor-logs').innerHTML = data.logs.map(log => `<div class="telemetry-item">
      <span class="health-dot ${log.readable ? 'ok' : 'missing'}"></span><div><code>${esc(log.path)}</code>
      <p class="muted small">${log.readable ? 'Readable · modified ' + esc(when(log.modified)) : log.exists ? 'Permission needed' : 'Not found'}</p></div></div>`).join('') +
      `<p class="muted small">Last collection: ${esc(when(Number(data.last_ingest)))}</p>`;
    if(!reading) renderMonitorChart(data.chart);
    maybeLoadWebLive();
  } catch (err) { if(err.name==='AbortError')return;
    if (state.tab === 'monitor' && $('#monitor-status')) {
      $('#monitor-status').textContent = 'Connection interrupted · retrying';
      $('#monitor-status').classList.add('error');
    }
  }
}

function chartStamp(t,bucket){
  const d=new Date(t*1000);
  if(bucket>=86400) return d.toLocaleDateString('en-GB',{timeZone:'Asia/Yangon',day:'2-digit',month:'short'});
  return d.toLocaleTimeString('en-GB',{timeZone:'Asia/Yangon',hour:'2-digit',minute:'2-digit'});
}
function chartWhen(t){
  return new Date(t*1000).toLocaleString('en-GB',{timeZone:'Asia/Yangon'});
}
function chartRangeStamp(t){
  return new Date(t*1000).toLocaleString('en-GB',{timeZone:'Asia/Yangon',day:'2-digit',month:'short',hour:'2-digit',minute:'2-digit'});
}

function setChartFocus(on){
  const card=$('#overview-chart-card'); if(!card) return;
  card.classList.toggle('chart-focus',on);
  document.body.classList.toggle('chart-focus-open',on);
  const btn=$('#overview-chart-fullscreen');
  if(btn){
    btn.setAttribute('aria-expanded',on?'true':'false');
    btn.innerHTML=`${glyph(on?'collapse':'expand')}<span>${on?'Exit full screen':'Full screen'}</span>`;
  }
  if(state.overviewChart){
    const box=$('#monitor-chart'); if(box) delete box.dataset.sig;
    renderMonitorChart(state.overviewChart);
  }
  if(on){const closeBtn=$('#overview-chart-fullscreen'); if(closeBtn) closeBtn.focus();}
  else if(btn) btn.focus();
}
function exitChartFocus(){
  document.body.classList.remove('chart-focus-open');
  const card=$('#overview-chart-card'); if(card) card.classList.remove('chart-focus');
}

function renderMonitorChart(chart){
  const box=$('#monitor-chart'); if(!box) return;
  state.overviewChart=chart||null;
  if(!chart||!chart.points||!chart.points.length){
    box.innerHTML='<p class="muted small">No chart data for this period.</p>';
    return;
  }
  const pts=chart.points;
  const focus=document.body.classList.contains('chart-focus-open');
  const W=focus?Math.max(320,Math.round(box.clientWidth||window.innerWidth||840)):840;
  const H=focus?Math.max(280,Math.min(680,Math.round((window.innerHeight||700)-400))):280;
  const sig=chart.start+'|'+chart.end+'|'+chart.bucket+'|'+pts.map(p=>p.n+':'+p.h+':'+(p.c||0)+':'+(p.m||0)+':'+(p.l||0)+':'+(p.i||0)+':'+p.k).join(',')+'|'+chart.total+'|'+W+'x'+H;
  if(box.dataset.sig===sig) return;
  box.dataset.sig=sig;
  const padL=54,padR=18,padT=40,padB=46;
  const plotW=W-padL-padR,plotH=H-padT-padB;
  const maxN=Math.max(1,...pts.map(p=>p.n));
  const top=Math.max(5,Math.ceil(maxN/5)*5);
  const x=i=>padL+(pts.length<=1?plotW/2:(i/(pts.length-1))*plotW);
  const y=v=>padT+plotH-(Math.min(v,top)/top)*plotH;
  const totalPath=pts.map((p,i)=>`${i?'L':'M'}${x(i).toFixed(1)} ${y(p.n).toFixed(1)}`).join(' ');
  const areaPath=`M${x(0).toFixed(1)} ${y(0).toFixed(1)} `+pts.map((p,i)=>`L${x(i).toFixed(1)} ${y(p.n).toFixed(1)}`).join(' ')+` L${x(pts.length-1).toFixed(1)} ${y(0).toFixed(1)} Z`;
  const critOf=p=>p.c||0, highOf=p=>Math.max(0,(p.h||0)-(p.c||0));
  const linePath=key=>pts.map((p,i)=>`${i?'L':'M'}${x(i).toFixed(1)} ${y(p[key]||0).toFixed(1)}`).join(' ');
  const critPath=linePath('c'), highPath=pts.map((p,i)=>`${i?'L':'M'}${x(i).toFixed(1)} ${y(highOf(p)).toFixed(1)}`).join(' ');
  const medPath=linePath('m'), lowPath=linePath('l'), infoPath=linePath('i');
  const blockPath=linePath('k');
  let grid='';
  for(let i=0;i<=4;i++){
    const v=Math.round(top*i/4),gy=y(v);
    grid+=`<line x1="${padL}" y1="${gy.toFixed(1)}" x2="${W-padR}" y2="${gy.toFixed(1)}" class="chart-grid"/>`+
      `<text x="${padL-10}" y="${(gy+4).toFixed(1)}" class="chart-axis" text-anchor="end">${v}</text>`;
  }
  const ticks=[0,Math.round((pts.length-1)/4),Math.round((pts.length-1)/2),Math.round((pts.length-1)*3/4),pts.length-1];
  let xaxis='';
  [...new Set(ticks)].forEach(i=>{
    xaxis+=`<text x="${x(i).toFixed(1)}" y="${H-padB+22}" class="chart-axis" text-anchor="middle">${esc(chartStamp(pts[i].t,chart.bucket))}</text>`;
  });
  let peak='';
  if(chart.peak&&chart.total){
    const idx=pts.findIndex(p=>p.t===chart.peak.t);
    if(idx>=0){
      const px=x(idx),py=y(pts[idx].n);
      const lw=310,lh=38;
      const lx=Math.min(Math.max(px-lw/2,padL),W-padR-lw);
      const above=py-padT>lh+18;
      const ly=above?py-lh-18:py+16;
      peak+=`<line x1="${px.toFixed(1)}" y1="${above?py-8:py+8}" x2="${(lx+lw/2).toFixed(1)}" y2="${above?ly+lh:ly}" class="chart-callout-line"/>`+
        `<circle cx="${px.toFixed(1)}" cy="${py.toFixed(1)}" r="5" class="chart-peak-dot"/>`+
        `<g class="chart-callout"><rect x="${lx.toFixed(1)}" y="${ly.toFixed(1)}" width="${lw}" height="${lh}" rx="9"/>`+
        `<text x="${(lx+lw/2).toFixed(1)}" y="${(ly+16).toFixed(1)}" text-anchor="middle" class="chart-callout-title">Peak · ${esc(chartStamp(chart.peak.t,chart.bucket))}</text>`+
        `<text x="${(lx+lw/2).toFixed(1)}" y="${(ly+30).toFixed(1)}" text-anchor="middle" class="chart-callout-sub">event ${esc(chart.peak.n)} · crit ${esc(chart.peak.c||0)} · high ${esc(Math.max(0,(chart.peak.h||0)-(chart.peak.c||0)))} · med ${esc(chart.peak.m||0)} · low ${esc(chart.peak.l||0)} · info ${esc(chart.peak.i||0)} · block ${esc(chart.peak.k)}</text></g>`;
    }
  }
  let hover='';
  const step=pts.length>1?plotW/(pts.length-1):plotW;
  pts.forEach((p,i)=>{
    const hx=Math.max(padL, x(i)-step/2), hw=Math.min(step, W-padR-hx);
    hover+=`<rect x="${hx.toFixed(1)}" y="${padT}" width="${Math.max(1,hw).toFixed(1)}" height="${plotH}" class="chart-hover">`+
      `<title>${esc(chartWhen(p.t))} · event ${p.n} · critical ${critOf(p)} · high ${highOf(p)} · medium ${p.m||0} · low ${p.l||0} · info ${p.i||0} · block ${p.k}</title></rect>`;
  });
  box.innerHTML=`<svg viewBox="0 0 ${W} ${H}" class="monitor-chart-svg" xmlns="http://www.w3.org/2000/svg" preserveAspectRatio="xMidYMid meet" role="img" aria-label="Event count per ${esc(chart.bucket)} seconds">`+
    '<defs><linearGradient id="chartFill" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#0f172a" stop-opacity=".18"/><stop offset="1" stop-color="#0f172a" stop-opacity="0"/></linearGradient></defs>'+
    grid+
    `<text x="${padL}" y="16" class="chart-axis">Event count</text>`+
    `<text x="${W-padR}" y="16" class="chart-axis" text-anchor="end">Time · Asia/Yangon</text>`+
    `<path d="${areaPath}" fill="url(#chartFill)" stroke="none"/>`+
    hover+
    `<path d="${totalPath}" class="chart-line-total" fill="none"/>`+
    `<path d="${critPath}" class="chart-line-critical" fill="none"/>`+
    `<path d="${highPath}" class="chart-line-high" fill="none"/>`+
    `<path d="${medPath}" class="chart-line-medium" fill="none"/>`+
    `<path d="${lowPath}" class="chart-line-low" fill="none"/>`+
    `<path d="${infoPath}" class="chart-line-info" fill="none"/>`+
    (chart.blocked?`<path d="${blockPath}" class="chart-line-block" fill="none"/>`:'')+
    peak+xaxis+'</svg>';
  const stats=$('#monitor-chart-stats');
  if(stats) stats.innerHTML=
    `<div class="chart-stat"><span>Total events</span><strong>${esc(chart.total)}</strong></div>`+
    `<div class="chart-stat"><span>critical</span><strong class="red">${esc(chart.critical??0)}</strong></div>`+
    `<div class="chart-stat"><span>high</span><strong class="amber">${esc((chart.high||0)-(chart.critical||0))}</strong></div>`+
    `<div class="chart-stat"><span>medium</span><strong class="violet">${esc(chart.medium??0)}</strong></div>`+
    `<div class="chart-stat"><span>low</span><strong class="blue">${esc(chart.low??0)}</strong></div>`+
    `<div class="chart-stat"><span>info</span><strong>${esc(chart.info??0)}</strong></div>`+
    `<div class="chart-stat"><span>block/ban</span><strong class="green">${esc(chart.blocked)}</strong></div>`+
    `<div class="chart-stat"><span>Peak time</span><strong>${chart.peak&&chart.total?esc(chartStamp(chart.peak.t,chart.bucket)):'—'}</strong></div>`;
  const range=$('#monitor-chart-range');
  if(range) range.textContent=`${chartRangeStamp(chart.start)} → ${chartRangeStamp(chart.end)} · bucket ${Math.round(chart.bucket/60)} minutes`;
  const note=$('#monitor-chart-note');
  if(note) note.textContent=chart.peak&&chart.total
    ? `${chartWhen(chart.peak.t)} peak events at ${chart.peak.n} events (critical: ${chart.peak.c||0}, high: ${Math.max(0,(chart.peak.h||0)-(chart.peak.c||0))}, medium: ${chart.peak.m||0}, low: ${chart.peak.l||0}, info: ${chart.peak.i||0}, block/ban ${chart.peak.k}). ${chart.note||''}`
    : (chart.note||'');
}

function renderCurrentEnforcement(d){
 const box=$('#overview-current-blocks');if(!box||!d)return;
 const labels={fail2ban:'NitroBan',nitrowaf:'NitroWAF',ufw:'UFW',iptables:'iptables',firewalld:'firewalld',nitro:'Nitro · matched native rule'};
 const waf=d.nitrowaf||{};const wafIps=waf.request_ips||[];const wafBans=waf.ban_ips||[];
 const wafLine=wafIps.length?`<p class="small"><strong>NitroWAF blocked IPs · last ${esc(waf.window_hours||24)}h:</strong> ${wafIps.map(ip=>`<code class="chip">${esc(ip)}</code>`).join(' ')}${waf.request_total>wafIps.length?` <span class="muted">+${esc(waf.request_total-wafIps.length)} more</span>`:''}</p>`:`<p class="muted small">NitroWAF: no blocked requests in the last ${esc(waf.window_hours||24)}h.</p>`;
 const wafBanLine=wafBans.length?`<p class="small"><strong>NitroWAF firewall IP bans:</strong> ${wafBans.map(ip=>`<code class="chip">${esc(ip)}</code>`).join(' ')}${waf.ban_total>wafBans.length?` <span class="muted">+${esc(waf.ban_total-wafBans.length)} more</span>`:''}</p>`:'';
 box.innerHTML=`<div class="section-heading"><h3>Block / ban · active now</h3><span class="chip">${d.pending?'Collecting':d.stale?'Refreshing snapshot':'Layer snapshot'}</span></div><div class="chart-stats"><div class="chart-stat"><span>Unique blocked IPs</span><strong class="amber">${d.pending?'—':esc(d.total)}</strong></div>${Object.entries(labels).map(([k,label])=>`<div class="chart-stat"><span>${label}</span><strong>${d.pending?'—':esc(d.layers[k]||0)}</strong></div>`).join('')}</div>${wafLine}${wafBanLine}<p class="small"><strong>Nitro firewall:</strong> ${esc(d.backend)} · ${d.dry_run===false?'Live enforcement':d.dry_run===true?'Dry run · no new rules applied':'Checking mode'} · ${esc(d.shared_ranges)} shared ranges separately · ${esc(d.nitro_unverified)} Nitro records without a matching direct rule.</p><p class="muted small">${esc(d.note)}</p><p class="muted small">${d.at?'Inspected '+esc(when(d.at)):''}${d.refreshing?' · refreshing in background':''}</p>${d.errors.map(e=>`<p class="error">${esc(e)}</p>`).join('')}`;
}

async function loadOverviewLive(force=false){
  if(state.tab!=='overview'||state.overviewPaused&&!force||state.overviewLoading&&!force)return;
  const epoch=routeEpoch;state.overviewLoading=true;
  try{
    const d=await api('/api/overview?hours='+state.hours);
    if(epoch!==routeEpoch||state.tab!=='overview')return;
    state.flags=d.flags||state.flags;paintMode();
    if(d.snapshot?.pending){setOverviewStatus('Preparing first snapshot…',false);return;}
    state.overviewData=d;state.summary={...state.summary,summary:d.summary};
    paintOverview(d);
  }catch(err){if(err.name!=='AbortError')setOverviewStatus('Connection interrupted · retrying',true);}
  finally{if(epoch===routeEpoch)state.overviewLoading=false;}
  if($('#overview-web-details')?.open)maybeLoadWebLive(force);
}

function maybeLoadWebLive(force=false){
  if(!$('#web-live-body')) return;
  if(!force && Date.now()-(state.webAt||0)<10000) return;
  loadWebLive();
}

async function loadWebLive(){
  const box=$('#web-live-body'); if(!box) return;
  state.webAt=Date.now();
  const gen=state.webGen=(state.webGen||0)+1;
  try{
    const data=await api('/api/web-logs?limit=12');
    if(gen!==state.webGen||!$('#web-live-body')) return;
    const sig=JSON.stringify(data);
    if(sig===state.webSig) { state.webAt=Date.now(); return; }
    state.webSig=sig; state.webData=data; paintWebLive();
  }catch (err) { if(err.name==='AbortError')return;
    if(gen===state.webGen&&$('#web-live-body')) $('#web-live-body').innerHTML=`<p class="error">${esc(err.message)}</p>`;
  }
}

function webStatusClass(code){
  if(!code) return 's-none';
  if(code<300) return 's-ok';
  if(code<400) return 's-move';
  if(code<500) return 's-warn';
  return 's-bad';
}

function paintWebLive(){
  const box=$('#web-live-body'); const data=state.webData; if(!box||!data) return;
  const admin=!!(state.user&&state.user.admin);
  const bannedSet=new Set((data.banned_ips||[]));
  const filter=state.webFilter||'all';
  const only=!!state.webOnlyRisky || filter==='risky' || filter==='blocked';
  const showAccess=filter!=='errors';
  const showErrors=filter!=='access';
  const servers=(data.servers||[]).filter(s=>s.configs||s.access_logs||s.error_logs);
  const head=servers.length
    ? `<div class="web-detect">${servers.map(s=>`<p>${glyph('server')}<strong>${esc(s.label)}</strong> · config <strong>${esc(s.configs)}</strong> · access log <strong>${esc(s.access_logs)}</strong> · error log <strong>${esc(s.error_logs)}</strong></p>`).join('')}</div>`
    : `<p class="muted">${esc((data.notes||[]).join(' ')||'No web server logs found.')}</p>`;
  const totals=data.totals||{};
  const chipBtn=(key,label,value,cls='')=>`<button type="button" class="chart-stat web-filter-chip ${filter===key?'active':''}" data-web-filter="${esc(key)}"><span>${label}</span><strong class="${cls}">${value}</strong></button>`;
  const chips=`<div class="chart-stats">${chipBtn('access','Access records',esc(totals.access||0),'')}${chipBtn('errors','Error records',esc(totals.errors||0),'')}${chipBtn('risky','Suspicious requests',esc(totals.suspicious||0),'red')}${chipBtn('blocked','IPs with indicators',esc(totals.blocked_ready||0),'amber')}${chipBtn('all','All',esc((totals.access||0)+(totals.errors||0)),'')}</div>`;
  const ipCell=ip=>{
    if(!ip) return '<span class="muted">Unknown</span>';
    const isBanned=bannedSet.has(ip);
    const toggle=admin?`<button class="btn small ${isBanned?'':'primary'}" type="button" data-web-toggle="${esc(ip)}" data-banned="${isBanned?1:0}" title="${isBanned?esc(ip)+': remove the Nitro ban only; other layers may still block this IP':' '+esc(ip)+': block IP'}">${isBanned?'Unblock':'Block'}</button>`:'';
    const label=admin?`<button class="ip-block" type="button" data-action="source-inspect" data-ip="${esc(ip)}" title="Inspect all enforcement layers for ${esc(ip)}">${esc(ip)}</button>`:`<span class="mono">${esc(ip)}</span>`;

    return `<span class="ip-with-toggle ${admin?'has-ip-action':''}">${label}${toggle}</span>`;
  };
  const accessRow=r=>{
    const t=r.threat;
    return `<tr class="web-row ${t?'risky':''}"><td class="small mono nowrap" data-label="Time">${esc(when(r.time))}</td>`+
      `<td class="ip-cell" data-label="Source IP">${ipCell(r.ip)}</td>`+
      `<td class="mono web-target" data-label="URL / target" title="${esc(r.method+' '+r.target+(r.query?'?'+r.query:''))}"><span class="method">${esc(r.method)}</span> ${esc(r.target)}${r.query?'<span class="muted">?'+esc(r.query)+'</span>':''}</td>`+
      `<td class="nowrap" data-label="Response"><span class="status-badge ${webStatusClass(r.status)}">${esc(r.status)}</span><span class="muted small"> ${esc(r.status_text)}</span></td>`+
      `<td class="small" data-label="Client">${esc(r.browser)}<span class="muted"> · ${esc(r.os)} · ${esc(r.device)}</span>${r.tool?' <span class="tag">'+esc(r.tool)+'</span>':''}</td>`+
      `<td data-label="Category">${t?`<span class="badge ${esc(t.severity)}">${esc(t.label)}</span><p class="muted small threat-plain">${esc(t.plain)}</p>`:'<span class="muted small">Normal request</span>'}</td></tr>`;
  };
  const errorRow=r=>`<tr class="web-row ${r.threat?'risky':''}"><td class="small mono nowrap" data-label="Time">${esc(when(r.time))}</td><td class="ip-cell" data-label="Client IP">${ipCell(r.ip)}</td>`+
    `<td class="nowrap" data-label="Level"><span class="status-badge ${r.level==='crit'?'s-bad':'s-warn'}">${esc(r.level_text)}</span></td>`+
    `<td class="small web-target" data-label="Request">${esc(r.request||r.target||'')}</td><td class="small" data-label="Message">${esc(r.message)}</td></tr>`;
  const sections=(data.sections||[]).map(section=>{
    const access=(section.access||[]).filter(r=>{
      if(!showAccess) return false;
      if(only && !r.threat) return false;
      if(filter==='blocked' && !(r.threat && r.ip)) return false;
      return true;
    });
    const errors=(section.errors||[]).filter(r=>{
      if(!showErrors) return false;
      if(only && !r.threat) return false;
      if(filter==='blocked' && !(r.threat && r.ip)) return false;
      return true;
    });
    const label=`<span class="web-server">${esc(section.label)}</span>${section.config?'<code>'+esc(section.config)+'</code>':'<span class="muted small">auto-detected</span>'}`;
    const missing=(section.missing||[]).length?`<p class="muted small">Unreadable file: ${section.missing.map(esc).join(', ')}</p>`:'';
    const accessTable=!showAccess ? '' : (access.length
      ? `<div class="table-wrap web-table-wrap"><table class="web-table"><thead><tr><th>Time</th><th>Source IP · block</th><th>URL / target</th><th>Response</th><th>Client · OS · tool</th><th>Category / explanation</th></tr></thead><tbody>${access.map(accessRow).join('')}</tbody></table></div>`
      : '<p class="muted small">No access records in this window.</p>');
    const errorTable=!showErrors ? '' : (errors.length
      ? `<details class="web-errors" ${filter==='errors'?'open':''}><summary>Error log · ${errors.length} lines</summary><div class="table-wrap web-table-wrap"><table class="web-table"><thead><tr><th>Time</th><th>Client IP</th><th>Level</th><th>Request</th><th>Server message</th></tr></thead><tbody>${errors.map(errorRow).join('')}</tbody></table></div></details>`
      : '<p class="muted small">No error records in this window.</p>');
    return `<section class="web-section"><div class="section-heading"><h4>${glyph('server')} ${label}</h4><span class="muted small">access ${esc((section.access||[]).length)} · error ${esc((section.errors||[]).length)}</span></div>${missing}${accessTable}${errorTable}</section>`;
  }).join('');
  box.innerHTML=head+chips+(sections||'<p class="muted">No readable logs.</p>')+
    '<p class="muted small">Select an IP to inspect rules across enforcement layers. The toggle manages Nitro bans only. Blocking follows the current dry-run/live policy. Missing logs do not prove the absence of attacks.</p>';
  box.querySelectorAll('[data-web-toggle]').forEach(button=>button.onclick=async()=>{
    const ip=button.dataset.webToggle;
    const isBanned=button.dataset.banned==='1';
    button.disabled=true;
    try{
      if(isBanned){
        const result=await api('/api/unban',{method:'POST',body:{ip}});
        toast(result.dry_run?`${ip}: dry run — firewall unchanged`:`${ip}: Nitro ban removed. Other layers may still apply.`);
      }else{
        if(!confirm(`${ip} will be blocked. Continue?`)) { button.disabled=false; return; }
        const result=await api('/api/ban',{method:'POST',body:{ip,reason:'blocked from live web log'}});
        toast(result.dry_run?`${ip}: dry run — firewall unchanged`:`${ip}: block applied`);
      }
      await refresh(false);
      await loadWebLive();
    }catch (err) { if(err.name==='AbortError')return;toast(err.message,true);button.disabled=false;}
  });
  box.querySelectorAll('[data-web-filter]').forEach(button=>button.onclick=()=>{
    const key=button.dataset.webFilter;
    state.webFilter = (state.webFilter===key && key!=='all') ? 'all' : key;
    paintWebLive();
  });
}

function monitorEventHtml(e,names){
  const x=e.explanation||{},labels={block:'Blocked · block',ban:'IP ban recorded',detect:'Observed · detect',challenge:'Verification · challenge','dry-run':'Simulation · dry run',failed:'Failed','not-applied':'Block not verified',unban:'Ban removed','trap-hit':'Honeypot interaction'};
  const layers=(e.response_layers||[]).map(r=>`<li><strong>${esc(r.layer)}</strong>: ${r.dry_run?'Dry run only':r.applied?'Action applied':r.ok===false?'Failed':'New enforcement rule not verified'}${r.error?' · '+esc(r.error):''}</li>`).join('');
  const linked=(e.linked_evidence||[]).map(r=>`<section class="linked-evidence"><p><strong>Evidence #${esc(r.id)}</strong> · ${esc(r.source)} · ${esc(r.attack_code)} · ${esc(when(r.epoch))}</p><p class="mono">${esc(r.path||'')}</p><pre>${esc(r.raw||'No original excerpt available.')}</pre></section>`).join('');
  return `<article class="card defense-event ${esc(e.enforcement)}" data-event-key="${esc(e.event_key)}"><div class="event-head"><span class="layer-label">${glyph(e.source==='cloudflare'?'cloud':e.source==='suricata'?'radar':'shield')}${esc(names[e.source]||e.source)}</span><span class="badge ${['ban','block'].includes(e.enforcement)?'high':'info'}">${esc(labels[e.enforcement]||e.enforcement)}</span><time class="muted small">${esc(when(e.epoch))}${e.time_inferred?' · collection time':''}</time></div><div class="event-identity"><strong class="mono">${esc(e.ip)}</strong><code>${esc(e.attack_code)}</code></div><p>${esc(e.attack)}</p><p class="mono muted event-target">${esc(e.path||e.target||'')}</p><details data-evidence><summary>Log evidence · explained</summary><div class="evidence-explanation"><h4>What happened?</h4><p>${esc(x.summary||'')}</p><h4>Why was it flagged or blocked?</h4><p>${esc(x.reason||'')}</p><p><strong>Recorded time:</strong> ${esc(when(e.epoch))}</p><dl class="evidence-fields">${(x.fields||[]).map(([label,value])=>`<div><dt>${esc(label)}</dt><dd>${esc(value)}</dd></div>`).join('')}</dl>${layers?'<h4>Results by defense layer</h4><ul>'+layers+'</ul>':''}${linked?'<h4>Original evidence used in the decision</h4>'+linked:''}<h4>Evidence limitations</h4><p>${esc(x.limits||'')}</p><details><summary>Show original log / response evidence</summary><p class="muted">${esc(x.raw_note||'')}</p><pre>${esc(e.raw||'No raw evidence stored.')}</pre></details></div></details></article>`;
}

function updateOverviewKpis() {
  const s = (state.summary && state.summary.summary) || {};
  const bySeverity = s.by_severity || {};
  const high = (bySeverity.high || 0) + (bySeverity.critical || 0);
  const host = (state.summary && state.summary.host) || {};
  const feeds = (state.summary && state.summary.feeds) || [];
  const set = (id, value) => { const el = document.getElementById(id); if (el) el.textContent = value; };
  set('ov-events', s.total || 0);
  set('ov-ips', s.unique_ips || 0);
  set('ov-high', high);
  set('ov-crit', (bySeverity.critical || 0) + ' critical');
  set('ov-blocked', ((state.summary && state.summary.ban_counts) || {}).live || 0);
  set('ov-mode', state.flags && state.flags.dry_run ? 'dry run, rules not applied' : 'live firewall');
  set('ov-updates', host.pending || 0);
  set('ov-cves', (host.cves || 0) + ' CVE row(s)');
  set('ov-feeds', state.summary ? (state.summary.feed_total || 0) : 0);
  set('ov-feedcount', feeds.length + ' feed(s)');
  updateOverviewAttackTypes(s.by_attack || []);
}

function updateOverviewAttackTypes(rows) {
  const box = $('#ov-attack-types');
  if (!box) return;
  const visible = rows.slice(0, 8);
  const signature = JSON.stringify(visible);
  if (box.dataset.signature === signature) return;
  box.dataset.signature = signature;
  box.innerHTML = attackVolumeBars(visible);
  box.querySelectorAll('.bar-fill[data-w]').forEach(el => {
    el.style.width = el.dataset.w + '%';
  });
}

function viewOverview() {
  $('#view').innerHTML=`
    <section class="overview-hero"><div><div class="eyebrow">SECURITY OPERATIONS</div><h1>Your defense, in focus.</h1><p>One view of observed activity and verified protection.</p></div><div class="overview-live"><span class="live-orb"></span><span id="overview-sync" role="status">Connecting to live data…</span><button class="btn small" id="overview-pause" type="button">Pause</button></div></section>
    <div class="grid kpi overview-kpis">
      ${[['ov-events','Recorded events','pulse','blue'],['ov-ips','Source IPs','sources','violet'],['ov-high','High + critical','attacks','rose'],['ov-blocked','Active blocked IPs','lock','teal']].map(([id,label,icon,color])=>`<article class="card kpi metric-${color}"><div class="metric-top"><span class="label">${label}</span>${glyph(icon)}</div><div class="value" id="${id}">—</div><div class="note" id="${id}-note">Waiting for telemetry</div></article>`).join('')}
    </div>
    <div class="overview-charts">
      <section class="card monitor-chart-card" id="overview-chart-card"><div class="section-heading chart-heading"><div><h3>${glyph('pulse')} Activity over time</h3><p class="muted small">Recorded events in the selected period</p></div><button class="btn small" id="overview-chart-fullscreen" type="button" aria-expanded="false">${glyph('expand')}<span>Expand</span></button></div><div class="legend"><span><i class="sw"></i>All events</span><span><i class="sw red"></i>Critical</span><span><i class="sw amber"></i>High</span><span><i class="sw purple"></i>Medium</span><span><i class="sw blue"></i>Low</span><span><i class="sw gray"></i>Info</span><span><i class="sw green"></i>Block / ban logs</span></div><div id="monitor-chart" class="monitor-chart"></div><p id="monitor-chart-range" class="muted small"></p><p class="muted small">Logs count recorded actions, including repeated actions for one IP. They are different from active firewall rules.</p></section>
      <section class="card"><div class="section-heading"><h3>${glyph('layers')} Severity mix</h3><span class="chip">Selected period</span></div><div id="overview-severity" class="severity-chart"><p class="muted">Waiting for events…</p></div><p class="muted small">Severity describes the indicator, not proof of a successful intrusion.</p></section>
    </div>
    <div class="grid two"><section class="card"><div class="section-heading"><h3>${glyph('attacks')} Attack types</h3><a href="#attacks" class="text-link">Inspect evidence ↗</a></div><div id="ov-attack-types"></div></section><section class="card"><div class="section-heading"><h3>${glyph('layers')} Defense layers</h3><a href="#monitor" class="text-link">Open live defense ↗</a></div><div id="overview-layers"></div><p class="muted small">Blue = all observations · teal = recorded block/ban actions. Empty counts do not establish that a layer is active.</p></section></div>
    <div class="grid two"><section class="card"><h3>${glyph('countries')} Top source countries</h3><div id="overview-countries"></div></section><section class="card"><h3>${glyph('terminal')} Collection health</h3><div id="overview-health"></div><p class="muted small">The interface refreshes every 3 seconds while visible. Source collection and firewall verification have their own cadence.</p><a href="#control" class="btn small">Inspect security controls</a></section></div>
    <section class="card"><div class="section-heading"><h3>${glyph('radar')} Recent high-priority evidence</h3><a class="text-link" href="#attacks">View all ↗</a></div><div id="overview-recent" class="overview-recent"></div></section>
    <details class="card overview-details"><summary>${glyph('lock')} Current enforcement details</summary><div id="overview-current-blocks"></div></details>
    <details class="card overview-details" id="overview-web-details"><summary>${glyph('server')} Web access &amp; error logs</summary><p class="muted small">Loads the latest bounded log excerpts when opened. Refreshes every 10 seconds while open.</p><div class="row"><label class="inline-check"><input type="checkbox" id="web-only-risky">Suspicious only</label><button class="btn small" id="web-refresh" type="button">Refresh logs</button></div><div id="web-live-body"></div></details>`;
  state.overviewPaused=false;
  $('#overview-pause').onclick=()=>{state.overviewPaused=!state.overviewPaused;$('#overview-pause').textContent=state.overviewPaused?'Resume':'Pause';if(state.overviewPaused)setOverviewStatus('Paused · protection continues',false);else loadOverviewLive(true);};
  $('#overview-chart-fullscreen').onclick=()=>setChartFocus(!document.body.classList.contains('chart-focus-open'));
  $('#overview-web-details').ontoggle=()=>{if($('#overview-web-details')?.open)maybeLoadWebLive(true);};
  $('#web-only-risky').onchange=e=>{state.webOnlyRisky=e.target.checked;paintWebLive();};
  $('#web-refresh').onclick=()=>loadWebLive();
  if(state.overviewData?.hours===state.hours)paintOverview(state.overviewData);
  loadOverviewLive(true);
}
function setOverviewStatus(text,bad){const el=$('#overview-sync');if(el){el.textContent=text;el.closest('.overview-live').classList.toggle('is-stale',bad);}}
function paintOverview(d){
  const s=d.summary||{},v=s.by_severity||{},current=d.current_enforcement||{};
  const put=(id,value)=>{const el=document.getElementById(id);if(!el)return;const text=String(value);if(el.textContent!==text){el.textContent=text;el.classList.remove('value-changed');void el.offsetWidth;el.classList.add('value-changed');}};
  put('ov-events',(s.total||0).toLocaleString());put('ov-ips',(s.unique_ips||0).toLocaleString());put('ov-high',((v.high||0)+(v.critical||0)).toLocaleString());put('ov-blocked',current.pending?'—':Number(current.total||0).toLocaleString());
  put('ov-events-note','Last '+state.hours+' hours');put('ov-ips-note','Distinct recorded addresses');put('ov-high-note',(v.critical||0)+' critical indicators');put('ov-blocked-note',current.pending?'Verifying native rules':current.stale?'Last verified snapshot · refreshing':'Verified '+(current.at?new Date(current.at*1000).toLocaleTimeString():'snapshot'));
  const stale=d.snapshot?.stale||d.snapshot?.error;setOverviewStatus((stale?'Delayed data · ':'Updated ')+new Date(d.at*1000).toLocaleTimeString(),!!stale);
  renderMonitorChart(d.chart);updateOverviewAttackTypes(s.by_attack||[]);renderCurrentEnforcement(current);
  const colors={critical:'#be123c',high:'#d97706',medium:'#7c3aed',low:'#2563eb',info:'#64748b'};
  const total=Object.values(v).reduce((a,b)=>a+b,0);let offset=0;const circles=Object.entries(colors).map(([name,color])=>{const count=v[name]||0,share=total?count/total*100:0;const out=`<circle cx="70" cy="70" r="52" pathLength="100" fill="none" stroke="${color}" stroke-width="16" stroke-dasharray="${share} ${100-share}" stroke-dashoffset="${-offset}" transform="rotate(-90 70 70)"><title>${name}: ${count}</title></circle>`;offset+=share;return out;}).join('');
  $('#overview-severity').innerHTML=`<svg viewBox="0 0 140 140" role="img" aria-label="Severity distribution: ${esc(Object.entries(v).map(([k,n])=>k+' '+n).join(', ')||'no events')}"><circle cx="70" cy="70" r="52" fill="none" stroke="#e7edf3" stroke-width="16"/>${circles}<text x="70" y="68" text-anchor="middle" class="donut-total">${esc(total.toLocaleString())}</text><text x="70" y="87" text-anchor="middle" class="donut-label">events</text></svg><div class="severity-key">${Object.keys(colors).map(name=>`<div><span class="severity-dot severity-${name}"></span><span>${name}</span><strong>${esc((v[name]||0).toLocaleString())}</strong></div>`).join('')}</div>`;
  const max=Math.max(1,...(d.layers||[]).map(r=>r.events));$('#overview-layers').innerHTML=(d.layers||[]).map(r=>`<div class="layer-volume"><div><strong>${esc(r.name)}</strong><span>${esc(r.events)} events · ${esc(r.blocked)} blocks</span></div><div class="layer-track"><span class="layer-all" data-width="${100*r.events/max}"></span><span class="layer-blocks" data-width="${100*r.blocked/max}"></span></div></div>`).join('')||'<p class="muted">No layer events recorded in this period.</p>';
  document.querySelectorAll('[data-width]').forEach(el=>el.style.width=el.dataset.width+'%');
  $('#overview-countries').innerHTML=(s.by_country||[]).map(r=>`<div class="country-volume"><span>${flag(r.cc)} ${esc(r.country||'Unknown location')}</span><strong>${esc(r.n.toLocaleString())}</strong></div>`).join('')||'<p class="muted">No country data recorded.</p>';
  const h=d.health||{};$('#overview-health').innerHTML=[['Log collection',h.monitor_last_ingest,''],['NitroBan',h.jail_worker_at,h.jail_worker_error],['Response worker',h.response_worker_at,h.response_worker_error],['Nitro IPS heartbeat',h.network_sensor_heartbeat,'']].map(([name,stamp,error])=>{const age=stamp?Math.max(0,Math.floor(Date.now()/1000-Number(stamp))):null;return `<div class="health-row"><span>${esc(name)}</span><span class="health-state ${error||age===null||age>120?'waiting':'healthy'}">${error?'Needs attention':age===null?'Not reported':age+'s ago'}</span></div>`;}).join('');
  $('#overview-recent').innerHTML=(d.recent||[]).map(r=>`<button class="recent-evidence" type="button" data-overview-evidence="${r.id}">${sev(r.severity)}<span><strong>${esc(r.attack||r.source)}</strong><small>${esc(r.ip)} · ${esc(when(r.epoch))}</small></span>${glyph('expand')}</button>`).join('')||'<p class="muted">No high-priority records in this period.</p>';
  document.querySelectorAll('[data-overview-evidence]').forEach(b=>b.onclick=()=>showEvent(Number(b.dataset.overviewEvidence)));
}

function adviceItem(item) {
  return `<div class="advice-item ${esc(item.severity)}">
    <b>${sev(item.severity)} ${esc(item.title)}</b>
    <span class="muted">${esc(item.why)}</span>
    ${item.action ? `<div class="fix">${esc(item.action)}</div>` : ''}</div>`;
}

function attackVolumeBars(rows) {
  if (!rows.length) return '<p class="muted">No recorded events in this time range.</p>';
  const maximum = Math.max(0, ...rows.map(row => Number(row.n) || 0));
  const items = rows.map(row => {
    const count = Math.max(0, Number(row.n) || 0);
    const share = maximum ? count / maximum : 0;
    const level = share > 0.66 ? 'high' : share > 0.33 ? 'medium' : 'low';
    const label = {low:'Low volume', medium:'Medium volume', high:'High volume'}[level];
    const detail = `${label}: ${count} recorded events; ${Math.round(share*100)}% of the largest displayed count. Volume is not attack severity.`;
    return `<div class="bar-row attack-volume-row" title="${esc(detail)}"><span title="${esc(row.attack)}">${esc(row.attack)}</span><span class="bar-track"><span class="bar-fill volume-${level}" data-w="${maximum ? Math.max(count>0?2:0,share*100) : 0}"></span></span><span class="num">${esc(count)}<span class="volume-label">${label}</span></span></div>`;
  }).join('');
  return items + `<div class="attack-volume-legend" aria-label="Event volume color index"><span><i class="volume-key volume-low" aria-hidden="true"></i><strong>Low</strong> · 0–33%</span><span><i class="volume-key volume-medium" aria-hidden="true"></i><strong>Medium</strong> · &gt;33–66%</span><span><i class="volume-key volume-high" aria-hidden="true"></i><strong>High</strong> · &gt;66–100%</span></div><p class="muted small volume-explanation">Colors compare counts with the largest displayed type (${esc(maximum)} events = 100%) in this time range. They show frequency, not attack severity. Colors and bars update as counts change.</p>`;
}

function bars(rows) {
  if (!rows.length) return '<p class="muted">No attack was seen in this range.</p>';
  const max = Math.max(...rows.map((r) => r.n));
  return rows.map((row) => `<div class="bar-row">
    <span title="${esc(row.attack)}">${esc(row.attack)}</span>
    <span class="bar-track"><span class="bar-fill sev-${esc(row.severity)}"
      data-w="${pct(row.n, max)}"></span></span>
    <span class="num">${esc(row.n)}</span></div>`).join('');
}

function drawLine(canvas, buckets) {
  if (!canvas) return;
  const now = Math.floor(Date.now() / 1000);
  const start = now - state.hours * 3600;
  const width = canvas.clientWidth || 600;
  const height = canvas.clientHeight || 180;
  const dpr = window.devicePixelRatio || 1;
  canvas.width = width * dpr; canvas.height = height * dpr;
  const ctx = canvas.getContext('2d');
  ctx.scale(dpr, dpr);
  ctx.clearRect(0, 0, width, height);
  const pad = { l: 32, r: 6, t: 8, b: 18 };
  const max = Math.max(1, ...buckets.map((b) => b.n));
  const x = (t) => pad.l + ((t - start) / (now - start)) * (width - pad.l - pad.r);
  const y = (v) => height - pad.b - (v / max) * (height - pad.t - pad.b);
  ctx.strokeStyle = '#2a3444'; ctx.lineWidth = 1; ctx.beginPath();
  for (let i = 0; i <= 3; i++) {
    const gy = pad.t + (i / 3) * (height - pad.t - pad.b);
    ctx.moveTo(pad.l, gy); ctx.lineTo(width - pad.r, gy);
  }
  ctx.stroke();
  ctx.fillStyle = '#8b98ab'; ctx.font = '10px sans-serif';
  ctx.fillText(String(max), 2, pad.t + 8);
  ctx.fillText('0', 2, height - pad.b);
  if (!buckets.length) {
    ctx.fillStyle = '#8b98ab'; ctx.fillText('No events in this range.', pad.l + 8, height / 2);
    return;
  }
  ctx.strokeStyle = '#3b82f6'; ctx.lineWidth = 2; ctx.beginPath();
  buckets.forEach((b, i) => { const px = x(b.t), py = y(b.n);
    if (i === 0) ctx.moveTo(px, py); else ctx.lineTo(px, py); });
  ctx.stroke();
  ctx.strokeStyle = '#f05d5e'; ctx.beginPath();
  buckets.forEach((b, i) => { const px = x(b.t), py = y(b.h || 0);
    if (i === 0) ctx.moveTo(px, py); else ctx.lineTo(px, py); });
  ctx.stroke();
}

async function loadRecent() {
  const rows = $('#recent-rows');
  if (!rows) return;
  try {
    const data = await api('/api/events?severity=high&limit=8&hours=' + state.hours);
    rows.innerHTML = data.events.map((e) => `
      <tr><td class="mono">${esc(when(e.epoch))}</td><td>${sev(e.severity)}</td>
      <td>${esc(e.attack)}</td>
      <td><span class="flag">${flag(e.cc)}</span> ${esc(e.ip)}</td>
      <td class="mono">${esc(e.method)} ${esc(e.target || e.path)}</td></tr>`).join('')
      || '<tr><td colspan="5" class="muted">No serious event in this range.</td></tr>';
  } catch (err) { if(err.name==='AbortError')return; rows.innerHTML = '<tr><td colspan="5" class="muted">Cannot load.</td></tr>'; }
}

/* ---------- attacks ---------- */
function attackMeta() {
  const summary = (state.summary && state.summary.summary) || {};
  const attacks = (state.summary && state.summary.attacks) || [];
  const byAttack = summary.by_attack || [];
  const total = summary.total || 0;
  const countByCode = {};
  const metaByCode = {};
  for (const a of attacks) metaByCode[a[0]] = { name: a[1], severity: a[2] };
  for (const r of byAttack) {
    countByCode[r.attack_code] = r.n;
    if (!metaByCode[r.attack_code])
      metaByCode[r.attack_code] = { name: r.attack, severity: r.severity };
  }
  const breakdownRows = Object.keys(metaByCode).map((code) => {
    const m = metaByCode[code];
    return { code, name: m.name, severity: m.severity, n: countByCode[code] || 0 };
  }).sort((x, y) => (y.n - x.n) || sevRank(x.severity) - sevRank(y.severity));
  return { summary, attacks, byAttack, total, countByCode, metaByCode, breakdownRows };
}

function historyCalendar(prefix){
  return `<form id="${prefix}-calendar" class="row history-calendar calendar-toolbar"><label>Period<select id="${prefix}-period"><option value="recent">Recent</option><option value="day">Date</option><option value="month">Month</option><option value="year">Year</option></select></label><label id="${prefix}-day-field" hidden>Date<input id="${prefix}-date" type="date" min="1970-01-01" max="9998-12-31"></label><label id="${prefix}-month-field" hidden>Month and year<input id="${prefix}-month" type="month" min="1970-01" max="9998-12"></label><label id="${prefix}-year-field" hidden>Year<input id="${prefix}-year" type="number" min="1970" max="9998" step="1"></label><button class="btn primary" type="submit">Apply</button><button class="btn" id="${prefix}-latest" type="button">Latest</button></form><p class="muted small">Calendar filters use Asia/Yangon. Recent uses the time range above.</p>`;
}

function initHistory(prefix,loader){
  state[prefix+'History']={page:1,snapshot:'',lastSnapshot:'',period:'recent',date:''};
  const parts=Object.fromEntries(new Intl.DateTimeFormat('en-CA',{timeZone:'Asia/Yangon',year:'numeric',month:'2-digit',day:'2-digit'}).formatToParts(new Date()).map(p=>[p.type,p.value]));
  $('#'+prefix+'-date').value=`${parts.year}-${parts.month}-${parts.day}`;$('#'+prefix+'-month').value=`${parts.year}-${parts.month}`;$('#'+prefix+'-year').value=parts.year;
  $('#'+prefix+'-period').onchange=()=>{
    for(const [kind,input] of [['day','date'],['month','month'],['year','year']]){
      const active=$('#'+prefix+'-period').value===kind;
      $('#'+prefix+'-'+kind+'-field').hidden=!active;$('#'+prefix+'-'+input).disabled=!active;$('#'+prefix+'-'+input).required=active;
    }
  };$('#'+prefix+'-period').onchange();
  $('#'+prefix+'-calendar').onsubmit=ev=>{
    ev.preventDefault();const h=state[prefix+'History'];h.period=$('#'+prefix+'-period').value;
    h.date=['recent','all'].includes(h.period)?'':$('#'+prefix+'-'+({day:'date',month:'month',year:'year'}[h.period])).value;
    historyReset(prefix,loader);
  };
  $('#'+prefix+'-latest').onclick=()=>{const h=state[prefix+'History'];h.period='recent';h.date='';$('#'+prefix+'-period').value='recent';$('#'+prefix+'-period').onchange();historyReset(prefix,loader);};
}

function historyReset(prefix,loader){
  const h=state[prefix+'History'];h.page=1;h.snapshot='';h.lastSnapshot='';loader();
}
function historyQuery(prefix){
  const h=state[prefix+'History'];return new URLSearchParams({hours:state.hours,page:h.page,period:h.period,date:h.date,snapshot:h.snapshot});
}
function historyPagination(prefix,p,loader){
  const h=state[prefix+'History'];h.page=p.page;h.lastSnapshot=p.snapshot;
  document.querySelectorAll('.'+prefix+'-pagination').forEach(nav=>{
    nav.innerHTML=`<button class="btn" type="button" data-direction="-1" ${p.has_previous?'':'disabled'}>Previous</button><span>Page <strong>${esc(p.page)}</strong> / ${esc(p.pages)} · ${esc(p.total)} ${prefix==='sources'?'IPs':'records'}</span><button class="btn" type="button" data-direction="1" ${p.has_next?'':'disabled'}>Next</button>`;
    nav.querySelectorAll('button').forEach(button=>button.onclick=()=>{h.snapshot=h.snapshot||h.lastSnapshot;h.page=p.page+Number(button.dataset.direction);loader();});
  });
  $('#'+prefix+'-history-status').textContent=(h.snapshot?'Browsing a stable snapshot. Select Latest to return to live.':'Latest records in the selected period.')+' 20 items per page.';
}

function viewAttacks(){
  const meta=attackMeta().metaByCode;
  $('#view').innerHTML=`<div class="card history-intro"><h2>Attacks · events and evidence</h2><p>Inspect attack indicators and defense evidence. <strong>Details</strong> to inspect what was detected, the response taken and the original evidence. Detection alone does not prove a successful attack.</p><details><summary>How to read this view</summary><p>Detect means an indicator was observed; block/ban means enforcement was recorded at that time; challenge means additional verification. Historical evidence differs from current IP protection. Missing payloads and root causes are not inferred.</p></details></div><div class="card history-tools"><div class="row"><label>Severity<select id="f-severity"><option value="">All</option><option value="critical">Critical</option><option value="high">High and above</option><option value="medium">Medium and above</option><option value="low">Low and above</option></select></label><label>Attack type<select id="f-attack"><option value="">All</option>${Object.keys(meta).sort().map(code=>`<option value="${esc(code)}">${esc(meta[code].name)} (${esc(code)})</option>`).join('')}</select></label><label>Country code<input id="f-cc" maxlength="2" placeholder="For example, MM"></label><label>Exact IP<input id="f-ip" placeholder="IPv4 / IPv6"></label><label>Record type<select id="f-kind"><option value="security">Detections / defense</option><option value="all">All records</option></select></label></div>${historyCalendar('attacks')}</div><p id="attacks-history-status" class="muted small"></p><nav class="history-pagination attacks-pagination" aria-label="Attack pages"></nav><div id="event-rows" class="activity-list">Loading…</div><nav class="history-pagination attacks-pagination" aria-label="Attack pages bottom"></nav>`;
  initHistory('attacks',loadEvents);loadEvents();
}
function eventFilters(){
  return {hours:state.hours,severity:$('#f-severity')?.value||'',attack:$('#f-attack')?.value||'',cc:$('#f-cc')?.value||'',ip:$('#f-ip')?.value||''};
}
async function loadEvents(){
  if(!$('#event-rows')||($('#modal').open&&state.attackModalId))return;
  const generation=state.attackGeneration=(state.attackGeneration||0)+1;
  const q=historyQuery('attacks'),f=eventFilters();q.set('severity',f.severity);q.set('attack',f.attack);q.set('cc',f.cc.toUpperCase());q.set('ip',f.ip.trim());q.set('kind',$('#f-kind').value);
  try{
    const data=await api('/api/events?'+q);if(state.tab!=='attacks'||generation!==state.attackGeneration)return;
    state.events=data.events;state.attackLayerNames=data.layer_names||{};
    $('#event-rows').innerHTML=data.events.map(eventRow).join('')||'<div class="card muted">No records match this period and filter.</div>';
    historyPagination('attacks',data.pagination,loadEvents);
  }catch (err) { if(err.name==='AbortError')return;toast(err.message,true);}
}
function eventRow(e){
  const action={block:'Blocked',ban:'IP banned',challenge:'Additional verification',detect:'Detection',unban:'Ban removal'}[e.enforcement]||e.enforcement;
  return `<article class="activity-item"><div class="event-head"><time>${esc(when(e.epoch))}</time>${sev(e.severity)}<span class="tag">${esc(action)}</span><span class="mini">${esc(e.source)}</span></div><div class="event-identity"><strong class="mono">${esc(e.ip)}</strong><span>${flag(e.cc)} ${esc(e.country||'Unknown location')}</span></div><h3>${esc(e.attack||e.attack_code)}</h3><p class="mono event-target">${esc(e.method||'')} ${esc(e.path||e.target||'')}</p><p class="muted">${esc(e.explanation?.summary||'')}</p><div class="row"><code>${esc(e.attack_code)}</code><button class="btn" data-action="event" data-id="${esc(e.id)}">Evidence</button></div></article>`;
}
async function showEvent(id){
  let event=state.events.find(e=>String(e.id)===String(id));
  if(!event){try{event=(await api('/api/event?id='+encodeURIComponent(id))).event;}catch(err){if(err.name!=='AbortError')toast(err.message,true);return;}}
  if(!event)return;
  state.attackModalId=event.id;
  openModal(attackEvidenceHtml(event,state.attackLayerNames||{}),{evidence:true,title:'Event #'+event.id+' · evidence'});
  $('#modal-body details[data-evidence]').open=true;
  if(!state.user?.admin)return;
  try{
    const d=await api('/api/custom-ips/detail?'+new URLSearchParams({ip:event.ip}));
    if(state.attackModalId!==event.id||!$('#modal').open||!$('#attack-current-action'))return;
    if(d.trusted){$('#attack-current-action').innerHTML=`<p><strong>Allowlisted IP</strong> · inspect layer status before assuming access.</p><button class="btn" data-action="trust-settings">Manage trusted IPs</button><button class="btn" data-action="source-inspect" data-ip="${esc(event.ip)}">Inspect current layers</button>`;return;}
    const blocked=d.layers.some(r=>r.action==='remove'&&(r.source!=='nitro'||r.state==='Recorded / applied'));
    $('#attack-current-action').innerHTML=(d.errors.length?'<p class="muted">Some layers could not be checked. Inspect available rules before changing access.</p>':'')+`<button class="btn ${blocked?'':'danger'}" data-action="${blocked?'source-inspect':'ban'}" data-ip="${esc(event.ip)}">${blocked?'Unblock':'Block IP'}</button><button class="btn" data-action="source-inspect" data-ip="${esc(event.ip)}">Inspect current layers</button>`;
  }catch (err) { if(err.name==='AbortError')return;if($('#attack-current-action'))$('#attack-current-action').textContent='Cannot verify current rules: '+err.message;}
}

function askMinutes() {
  const value = prompt('Block for how many minutes?', String(state.flags.ban_minutes || 129600));
  if (value === null) return null;
  const minutes = parseInt(value, 10);
  return Number.isFinite(minutes) && minutes > 0 ? minutes : 129600;
}

async function banIp(ip) {
  const minutes = askMinutes();
  if (minutes === null) return;
  try {
    const result = await api('/api/ban', { method: 'POST', body: { ip, minutes,
      reason: 'blocked from console' } });
    toast(result.dry_run ? `${ip} recorded (dry run).` : `${ip} blocked for ${minutes} min.`);
    await refresh();
  } catch (err) { if(err.name==='AbortError')return; toast(err.message, true); }
}

async function unbanIp(ip) {
  try {
    await api('/api/unban', { method: 'POST', body: { ip } });
    toast(`${ip} unblocked.`);
    await refresh();
  } catch (err) { if(err.name==='AbortError')return; toast(err.message, true); }
}

async function lookupIp(ip) {
  openModal(`<h2>${esc(ip)}</h2><p class="muted">Reading country and reputation…</p>`);
  try {
    const data = await api('/api/lookup', { method: 'POST', body: { ip } });
    const geo = data.geo || {};
    const vt = data.virustotal;
    openModal(`
      <h2><span class="flag">${flag(geo.cc)}</span> ${esc(ip)}</h2>
      <table>
        <tr><th>Country</th><td>${esc(geo.country || 'Unknown')} ${esc(geo.city || '')}</td></tr>
        <tr><th>Network owner</th><td>${esc(geo.isp || '—')}</td></tr>
        <tr><th>Events seen</th><td>${esc(data.events)} (last ${esc(when(data.last_seen))})</td></tr>
        <tr><th>Blacklist</th><td>${data.feed ? '<span class="badge critical">' + esc(data.feed) + '</span>' : 'not listed'}</td></tr>
        <tr><th>Blocked</th><td>${data.banned ? 'yes' : 'no'}</td></tr>
        ${vt ? (vt.available ? `<tr><th>VirusTotal</th><td>${esc(vt.malicious)} malicious,
          ${esc(vt.suspicious)} suspicious of ${esc(vt.harmless + vt.malicious + vt.undetected)} engines.
          Owner: ${esc(vt.owner || '—')}. <a href="${esc(vt.link)}" target="_blank" rel="noopener">Open report</a></td></tr>`
          : `<tr><th>VirusTotal</th><td class="muted">${esc(vt.error)}</td></tr>`) : ''}
      </table>
      <div class="row" style="margin-top:12px">
        <button class="btn" data-action="vt" data-ip="${esc(ip)}">VirusTotal lookup</button>
        <button class="btn danger" data-action="ban" data-ip="${esc(ip)}">Block IP</button>
      </div>`);
  } catch (err) { if(err.name==='AbortError')return; openModal(`<h2>${esc(ip)}</h2><p class="error">${esc(err.message)}</p>`); }
}

async function vtLookup(ip) {
  openModal(`<h2>VirusTotal</h2><p class="muted">Asking VirusTotal for ${esc(ip)}…</p>`);
  try {
    const vt = await api('/api/vt', { method: 'POST', body: { value: ip, kind: 'ip' } });
    if (!vt.available) { openModal(`<h2>VirusTotal</h2><p class="error">${esc(vt.error)}</p>`); return; }
    openModal(`<h2>VirusTotal: ${esc(ip)}</h2>
      <div class="grid kpi">
        <div class="card kpi"><div class="label">Malicious</div><div class="value">${esc(vt.malicious)}</div></div>
        <div class="card kpi"><div class="label">Suspicious</div><div class="value">${esc(vt.suspicious)}</div></div>
        <div class="card kpi"><div class="label">Harmless</div><div class="value">${esc(vt.harmless)}</div></div>
      </div>
      <p>Owner: ${esc(vt.owner || '—')} · reputation ${esc(vt.reputation === null ? '—' : vt.reputation)}</p>
      <p><a href="${esc(vt.link)}" target="_blank" rel="noopener">Open the full report</a></p>`);
  } catch (err) { if(err.name==='AbortError')return; openModal(`<h2>VirusTotal</h2><p class="error">${esc(err.message)}</p>`); }
}

/* ---------- countries ---------- */
async function viewCountries() {
  $('#view').innerHTML = `<div class="card"><h3>Countries · last ${esc(state.hours)}h</h3><p>Countries with attack/security detections appear first, highest count first. All 249 countries and territories remain available.</p><p class="muted">Origin firewall: IPv4 only. Admin/SSH addresses and Cloudflare proxy networks are excluded. Proxied visitor traffic needs Cloudflare WAF controls. Country blocks remain until explicitly removed.</p><input id="country-search" placeholder="Search country or code" aria-label="Search countries"><span id="country-count" class="muted"></span><p id="country-count-note" class="muted small"></p></div><div id="country-gate" class="card"></div><div id="unknown-country" class="card"></div><div id="country-grid" class="country-grid"></div>`;
  try {
    const data = await api('/api/countries?hours=' + state.hours);
    if (!$('#country-grid')) return;
    $('#country-count-note').textContent=data.count_note;
    renderCountryGate(data.gate,data.countries);
    const blocks = Object.fromEntries((data.blocked || []).map(b => [b.cc,b]));
    const draw = () => {
      const q = $('#country-search').value.toLowerCase();
      const countries = data.countries.filter(c => (c.country+' '+c.cc).toLowerCase().includes(q));
      $('#country-count').textContent = ` ${countries.length} countries / territories`;
      $('#country-grid').innerHTML = countries.map(c => `<article class="card country-card"><h3><span class="flag">${flag(c.cc)}</span> ${esc(c.country)}</h3><p class="mono">${esc(c.cc)} · <strong>${esc(c.n)} attack/security detections</strong></p><p class="muted">${esc(blocks[c.cc]?.detail || 'No country block')}</p>${state.user?.admin ? `<button class="btn ${blocks[c.cc] ? '' : 'danger'}" data-action="${blocks[c.cc] ? 'country-unblock' : 'country'}" data-cc="${esc(c.cc)}">${blocks[c.cc] ? 'Remove block' : 'Block country'}</button>` : ''}</article>`).join('');
    };
    $('#country-search').addEventListener('input',draw); draw();
    renderUnknownCountry(data.unknown);
  } catch (err) { if(err.name==='AbortError')return; toast(err.message,true); }
}

function renderCountryGate(policy,countries){
  const box=$('#country-gate');if(!box)return;
  const chosen=new Set(policy.allowed||['MM']);chosen.add('MM');
  box.innerHTML=`<h3>Allow Myanmar and selected countries</h3><p>Myanmar is always included. This policy denies countries and unknown locations outside your selected allowlist.</p><p><strong>Origin:</strong> ${policy.origin_enabled?'ON · direct IPv4/IPv6 inbound':'OFF'} · <strong>Cloudflare edge:</strong> ${policy.edge_enabled?'ON · proxied visitor requests':'OFF'}</p><p class="muted">Origin policy applies to inbound services on this host. Established connections, management/session IPs, private networks and Cloudflare proxies are protected. Enable edge policy for Cloudflare visitors. Allowed countries do not bypass independent IP/feed/WAF rules. Origin uses RIPEstat allocation country, which may differ from physical location, VPN exit or Cloudflare geolocation.</p>${policy.error?`<p class="error">Origin: ${esc(policy.error)}</p>`:''}${policy.edge_error?`<p class="error">Edge: ${esc(policy.edge_error)}</p>`:''}${state.user?.admin?`<label>Find allowed countries<input id="gate-country-search" type="search" placeholder="Country name / code"></label><p id="gate-selection-count"></p><div id="gate-country-options" class="gate-country-options"></div><p id="gate-selected-summary" class="muted"></p><div class="row"><button class="btn danger" id="gate-origin-apply">Apply origin policy</button><button class="btn" id="gate-origin-disable" ${policy.origin_enabled?'':'disabled'}>Disable origin policy</button><button class="btn danger" id="gate-edge-apply" ${policy.edge_ready?'':'disabled'}>Apply Cloudflare edge</button><button class="btn" id="gate-edge-disable" ${policy.edge_enabled&&policy.edge_ready?'':'disabled'}>Disable edge policy</button></div><p class="muted small">${policy.edge_ready?'Edge control is connected.':'Connect Cloudflare and enable edge control to use this policy.'} Disable one layer before changing the country list when both are enabled. Dry run does not change the firewall.</p><p id="gate-action-status" role="status"></p>`:''}`;
  if(!state.user?.admin)return;
  const sorted=[...countries].sort((a,b)=>a.cc==='MM'?-1:b.cc==='MM'?1:a.country.localeCompare(b.country));
  const draw=()=>{
    const query=$('#gate-country-search').value.toLowerCase();
    $('#gate-country-options').innerHTML=sorted.filter(c=>(c.country+' '+c.cc).toLowerCase().includes(query)).map(c=>`<label><input type="checkbox" value="${esc(c.cc)}" ${chosen.has(c.cc)?'checked':''} ${c.cc==='MM'?'disabled':''}>${flag(c.cc)} ${esc(c.country)} <span class="muted">${esc(c.cc)}${c.cc==='MM'?' · always allowed':''}</span></label>`).join('');
    $('#gate-selection-count').textContent=chosen.size+' countries allowed. Remaining '+(countries.length-chosen.size)+' countries/regions and unknown locations will be denied.';
    $('#gate-selected-summary').textContent=sorted.filter(c=>chosen.has(c.cc)).map(c=>c.country+' ('+c.cc+')').join(', ');
  };
  $('#gate-country-search').oninput=draw;
  $('#gate-country-options').onchange=ev=>{if(ev.target.type==='checkbox'){ev.target.checked?chosen.add(ev.target.value):chosen.delete(ev.target.value);chosen.add('MM');draw();}};draw();
  for(const target of ['origin','edge'])for(const enabled of [true,false]){
    $('#gate-'+target+'-'+(enabled?'apply':'disable')).onclick=async()=>{
      const names=sorted.filter(c=>chosen.has(c.cc)).map(c=>c.country).join(', ');
      const question=enabled?`${target.toUpperCase()}: ${names} only; deny all other and unknown countries. ${target==='origin'?'Applies to all inbound services on the server.':'Applies to visitors on Cloudflare-proxied websites.'} Apply this policy?`:`${target.toUpperCase()} country allow-only policy? Other block rules will remain.`;
      if(!confirm(question))return;
      box.querySelectorAll('button').forEach(b=>b.disabled=true);$('#gate-action-status').textContent='Validating and applying policy. Downloading country ranges may take a moment…';
      try{const result=await api('/api/country-gate',{method:'POST',body:{target,enabled,allowed:[...chosen]}});toast(result.dry_run?'Dry run: policy unchanged.':'Country policy updated.');await viewCountries();}
      catch (err) { if(err.name==='AbortError')return;$('#gate-action-status').textContent=err.message;toast(err.message,true);box.querySelectorAll('button').forEach(b=>b.disabled=false);}
    };
  }
}

function renderUnknownCountry(unknown) {
  const box=$('#unknown-country'); if(!box)return;
  box.innerHTML=`<h3>❔ Unknown location · ${esc(unknown.n)} detections / ${esc(unknown.ips)} source IPs</h3><p class="muted">Unknown location is missing or unresolved country data. Block specific observed IPs, not a country named Unknown. Local/private addresses, active sessions, admin allowlist and Cloudflare proxy IPs are protected. IP blocks apply at the origin firewall.</p><form id="unknown-search" class="row"><input id="unknown-ip" placeholder="Search exact unknown-source IP" aria-label="Unknown source IP"><button class="btn" type="submit">Search / refresh</button></form><p class="muted small">Showing up to 100 matching sources. Search an exact IP for more.</p><div id="unknown-rows"></div>${state.user?.admin ? '<button id="unknown-block-selected" class="btn danger">Block selected IPs…</button>' : ''}`;
  const draw=(rows)=>{
    $('#unknown-rows').innerHTML=`<div class="table-wrap"><table><thead><tr><th><input type="checkbox" id="unknown-select-all" aria-label="Select all available displayed IPs"> Select all displayed</th><th>Source IP</th><th>Detections</th><th>Last seen</th><th>Status</th></tr></thead><tbody>${rows.map(r=>`<tr><td>${state.user?.admin ? `<input type="checkbox" class="unknown-select" value="${esc(r.ip)}" aria-label="Select ${esc(r.ip)}" ${r.protected || r.blocked ? 'disabled' : ''}>` : ''}</td><td class="mono">${esc(r.ip)}</td><td>${esc(r.n)}</td><td>${esc(when(r.last))}</td><td>${esc(r.protected || (r.blocked ? 'Applied block record' : r.planned ? 'Dry run / pending record' : 'Available to block'))}</td></tr>`).join('') || '<tr><td colspan="5">No matching unknown-location attack source.</td></tr>'}</tbody></table></div>`;
  };
  $('#unknown-rows').addEventListener('change',ev=>{
    if(ev.target.id==='unknown-select-all')box.querySelectorAll('.unknown-select:not(:disabled)').forEach(el=>el.checked=ev.target.checked);
    const available=[...box.querySelectorAll('.unknown-select:not(:disabled)')],chosen=available.filter(el=>el.checked).length;
    const all=$('#unknown-select-all');if(all){all.checked=available.length>0&&chosen===available.length;all.indeterminate=chosen>0&&chosen<available.length;}
    const action=$('#unknown-block-selected');if(action)action.textContent=`Block selected IPs (${chosen})…`;
  });
  draw(unknown.rows);
  $('#unknown-search').addEventListener('submit',async ev=>{ev.preventDefault();try{const d=await api('/api/countries?'+new URLSearchParams({hours:state.hours,unknown_ip:$('#unknown-ip').value.trim()}));draw(d.unknown.rows);}catch (err) { if(err.name==='AbortError')return;toast(err.message,true);}});
  const button=$('#unknown-block-selected');
  if(button)button.addEventListener('click',async()=>{
    const ips=[...box.querySelectorAll('.unknown-select:checked')].map(el=>el.value);
    if(!ips.length){toast('Select at least one unprotected IP.',true);return;}
    const minutes=askMinutes();if(minutes===null)return;
    if(!confirm(`Block these ${ips.length} unknown-location source IPs for ${minutes} minutes?\n${ips.join(', ')}\nCurrent dry-run/live mode applies.`))return;
    button.disabled=true;
    try{
      const result=await api('/api/countries/unknown-block',{method:'POST',body:{ips,hours:state.hours,minutes}});
      const failed=result.results.filter(r=>!r.ok),applied=result.results.filter(r=>r.applied).length;
      toast(result.dry_run ? `Dry run: ${result.results.length-failed.length} planned; no firewall rules applied.` : `${applied} IP blocks applied; ${failed.length} skipped/failed.`,failed.length>0);
      if(failed.length)openModal('<h3>Skipped / failed IPs</h3>'+failed.map(r=>`<p>${esc(r.ip)}: ${esc(r.error)}</p>`).join(''));
      await viewCountries();
    }catch (err) { if(err.name==='AbortError')return;toast(err.message,true);button.disabled=false;}
  });
}

async function blockCountry(cc) {
  if (!cc || !/^[A-Z]{2}$/.test(cc)) { toast('This country code is not valid.', true); return; }
  if (!confirm(`Block all IPv4 ranges of ${cc}?`)) return;
  try {
    const result = await api('/api/country-block', { method: 'POST', body: { cc, minutes: 1440 } });
    toast(result.applied ? `${cc} blocked (${result.ranges} ranges).`
      : `${cc}: ${result.ranges} ranges prepared. ${result.error || 'Dry run.'}`);
    await viewCountries();
  } catch (err) { if(err.name==='AbortError')return; toast(err.message, true); }
}

/* ---------- blacklists ---------- */
function viewBlacklists() {
  const feeds = state.summary.feeds || [];
  const catalog = (state.summary.feeds && feeds.length) ? feeds : [];
  $('#view').innerHTML = `
    <div id="feed-guard" class="card">Loading blacklist enforcement…</div>
    <div class="card">
      <div class="row"><h3>Threat intel feeds</h3>
        <button class="btn primary" data-action="sync-feeds">Sync all feeds</button>
        <button class="btn" data-action="check-feeds">Check events against feeds</button></div>
      <div class="table-wrap" style="margin-top:10px"><table><thead><tr>
        <th>Feed</th><th>Status</th><th class="num">Ranges</th><th>Last sync</th><th>Note</th>
      </tr></thead><tbody id="feed-catalog">${catalog.map((f) => `<tr>
        <td class="mono">${esc(f.name)}</td>
        <td>${f.error ? '<span class="badge fail">error</span>' : (f.count ? '<span class="badge pass">ok</span>' : '<span class="badge warn">empty</span>')}</td>
        <td class="num">${esc(f.count || 0)}</td>
        <td class="mono">${f.updated ? esc(when(f.updated)) : 'never'}</td>
        <td class="muted small">${esc(f.error || f.url)}</td></tr>`).join('')
        || '<tr><td colspan="5" class="muted">No sync yet. Press “Sync all feeds”.</td></tr>'}
      </tbody></table></div>
      <p class="muted small"><span id="feed-total">${esc(state.summary.feed_total || 0)}</span> ranges are stored.
      Use Block all / Unblock all above. The global dry-run setting applies.</p>
    </div>`;
  loadFeedGuard();
}

async function loadFeedGuard() {
  const box=$('#feed-guard');if(!box)return;
  if(!state.user?.admin){box.textContent='Feed firewall controls require an administrator.';return;}
  try{
    const data=await api('/api/feeds/guard');if(!box.isConnected)return;
    const totalBox=$('#feed-total');if(totalBox)totalBox.textContent=data.total;
    const catalogBox=$('#feed-catalog');
    if(catalogBox)catalogBox.innerHTML=(data.feeds||[]).map(f=>`<tr><td>${esc(f.name)}</td><td>${f.error ? 'error · previous data retained' : 'ok'}</td><td>${esc(f.count)}</td><td>${esc(when(f.updated))}</td><td>${esc(f.error||f.url)}</td></tr>`).join('') || '<tr><td colspan="5">No feed snapshot yet.</td></tr>';
    box.innerHTML=`<h3>Blacklist enforcement</h3><p><strong>${data.enabled?'Feed blocking ON':'Feed blocking OFF'}</strong> · ${data.dry_run?'Dry run — no enforcement':'Live mode'} · Stored IPv4 ranges: ${esc(data.total)} · unique ranges in enabled feeds: ${esc(data.active_ranges)} ranges</p><p>These controls affect every stored blacklist range. One range can contain many IP addresses.</p><div class="row blacklist-bulk"><button class="btn danger" id="feed-block-all">Block all blacklists</button><button class="btn" id="feed-unblock-all">Unblock all blacklists</button></div><p class="muted">Block all enables every stored feed and clears feed IP exceptions. Management and Cloudflare proxy protections remain. Unblock all detaches this feed layer without deleting downloaded lists. Other IP, country, NitroBan, WAF and agent rules still apply. This policy covers origin IPv4, not Cloudflare visitor requests.</p><p class="muted small">Last applied: ${esc(when(Number(data.last_applied)))}</p><p class="error">${esc(data.last_error)}</p><details id="feed-inspection"><summary>Inspect blacklist membership and IP exceptions</summary><p>The previous range sample was removed. Search an exact IP to inspect its matching feeds.</p><form id="feed-ip-search" class="row"><input id="feed-ip" placeholder="IPv4 address" aria-label="Blacklist IPv4 address" required><button class="btn" type="submit">Search</button><button type="button" class="btn" id="feed-except">Allow this IP in feed layer</button></form><div id="feed-range-results"><p class="muted">Enter the exact IPv4 address to inspect.</p></div></details><details><summary>IP exceptions (${data.exceptions.length})</summary><div id="feed-exceptions">${data.exceptions.map(ip=>`<p class="row"><code>${esc(ip)}</code><button class="btn small feed-reblock" data-ip="${esc(ip)}">Remove exception and block</button></p>`).join('')||'<p class="muted">None.</p>'}</div></details><p id="feed-action-status" role="status"></p>`;
    const draw=d=>{
      $('#feed-range-results').innerHTML=`<p>${esc(d.matching_total)} matching range${d.exceptions.includes($('#feed-ip').value.trim())?' · this IP has a feed exception':''}</p>${d.matching_total>100?'<p class="muted">Showing up to 100 matching ranges. Enforcement checks the full list.</p>':''}<div class="table-wrap"><table><thead><tr><th>Feed</th><th>IP / range</th></tr></thead><tbody>${d.rows.map(r=>`<tr><td>${esc(r.feed)}</td><td class="mono">${esc(r.ip)}</td></tr>`).join('')||'<tr><td colspan="2">No stored blacklist range matches this IP.</td></tr>'}</tbody></table></div>`;
    };
    const act=async(action,ip='')=>{
      const question=action==='block-all'?`Blacklist range ${data.total} ranges? Enable all feeds and clear per-IP feed exceptions: ${data.exceptions.length} exceptions. Management and Cloudflare proxy protections remain.`:action==='unblock-all'?'Stop all blacklist feed enforcement? Bans owned by other layers remain.':`Feed layer: ${ip} to ${action==='except'?'allow exception':'remove exception'}? Continue?`;
      if(!confirm(question))return;
      box.querySelectorAll('button').forEach(b=>b.disabled=true);$('#feed-action-status').textContent='Updating and verifying firewall policy…';
      try{const result=await api('/api/feeds/guard-action',{method:'POST',body:{action,ip}});toast(result.dry_run?'Dry run: firewall unchanged.':'Blacklist policy updated.');await loadFeedGuard();}
      catch (err) { if(err.name==='AbortError')return;toast(err.message,true);await loadFeedGuard();}
    };
    $('#feed-block-all').onclick=()=>act('block-all');$('#feed-unblock-all').onclick=()=>act('unblock-all');
    $('#feed-except').onclick=()=>{const ip=$('#feed-ip').value.trim();if(!ip){toast('Enter an IPv4 address first.',true);return;}act('except',ip);};
    box.querySelectorAll('.feed-reblock').forEach(btn=>btn.onclick=()=>act('reblock',btn.dataset.ip));
    $('#feed-ip-search').onsubmit=async ev=>{ev.preventDefault();try{draw(await api('/api/feeds/guard?'+new URLSearchParams({ip:$('#feed-ip').value.trim()})));}catch (err) { if(err.name==='AbortError')return;toast(err.message,true);}};
  }catch (err) { if(err.name==='AbortError')return;if(box.isConnected)box.textContent=err.message;}
}

async function syncFeeds() {
  toast('Syncing feeds. This can take a minute.');
  try {
    const data = await api('/api/feeds/sync', { method: 'POST', body: {} });
    toast(`Feeds updated: ${data.total} ranges.`);
    await refresh();
  } catch (err) { if(err.name==='AbortError')return; toast(err.message, true); }
}

async function checkFeeds() {
  try {
    const data = await api('/api/feeds/check', { method: 'POST', body: {} });
    openModal(`<h2>Blacklist check</h2><p>${esc(data.checked)} source IP was checked.</p>
      ${data.hits.length ? `<table><thead><tr><th>IP</th><th>Feed</th></tr></thead><tbody>
      ${data.hits.map((h) => `<tr><td class="mono">${esc(h.ip)}</td><td>${esc(h.feed)}</td></tr>`).join('')}
      </tbody></table>` : '<p class="muted">No recent source IP is on a feed.</p>'}`);
    await refresh();
  } catch (err) { if(err.name==='AbortError')return; toast(err.message, true); }
}

/* ---------- Custom IP control ---------- */
async function viewCustom(){
 clearTimeout(state.customTimer);state.customPage=1;state.customQuery='';
 if(!state.user?.admin){$('#view').innerHTML='<div class="card">Only administrators can inspect or change IP rules.</div>';return;}
 $('#view').innerHTML=`<section class="card"><div class="section-heading"><h2>Block a custom IP</h2><span class="chip ${state.flags.dry_run?'':'bad'}">${state.flags.dry_run?'Preview / dry run':'Live firewall changes'}</span></div><p class="muted">Add an IPv4 or IPv6 address and describe why you are blocking it. This creates a timed Nitro rule using the selected firewall backend. Protected management, private and Cloudflare proxy addresses are excluded.</p><form id="custom-block-form" class="custom-block-form"><label>IP address<input id="custom-ip" maxlength="45" placeholder="Exact public IPv4 / IPv6" required></label><label>Reason<input id="custom-reason" maxlength="500" placeholder="Why should this address be blocked?" required></label><label>Duration (days)<input id="custom-days" type="number" min="0.0006944445" max="3650" step="any" value="${esc((state.flags.ban_minutes||129600)/1440)}" required></label><button class="btn primary" type="submit">Block IP</button></form><p id="custom-action-status" class="small" role="status"></p></section><section class="card"><div class="section-heading"><div><h2>IP rules and block evidence</h2><p class="muted small">NitroBan · UFW · iptables · firewalld · NitroWAF · Nitro</p></div><button class="btn" id="custom-refresh">Refresh layer inventory</button></div>${historyCalendar('custom').replace('<option value="recent">Recent</option>','<option value="recent">Selected time range</option><option value="all">All dates</option>').replace('Calendar filters use Asia/Yangon. Recent uses the time range above.','Dates use Asia/Yangon. Selected time range matches Overview. Match rule creation, manual updates or stored IP activity; current enforcement is shown separately. Native rules without a recorded date appear under All dates.')}<form id="custom-search-form" class="row"><label>Find an IP or network<input id="custom-search" type="search" maxlength="100" placeholder="Full or partial address"></label><button class="btn" type="submit">Search</button></form><p id="custom-status" class="muted small" role="status"></p><div id="custom-history-summary" class="current-enforcement-summary"></div><div id="custom-errors"></div><nav class="history-pagination custom-pagination" aria-label="Custom IP pages"></nav><div id="custom-rows" class="custom-list">Collecting layer rules…</div><nav class="history-pagination custom-pagination" aria-label="Custom IP pages bottom"></nav><p class="muted small">Direct rules and saved records are shown. Shared network rules are read-only here. Country, feed, default and indirect rules may still apply. Historical NitroWAF logs do not establish a current IP ban.</p></section>`;
 $('#custom-block-form').onsubmit=async ev=>{
  ev.preventDefault();const button=ev.submitter,ip=$('#custom-ip').value.trim(),reason=$('#custom-reason').value.trim(),minutes=Math.round(Number($('#custom-days').value)*1440);
  if(!confirm(`Block ${ip} for ${minutes} minutes? ${state.flags.dry_run?'Preview mode: no firewall rule will be written.':'Live mode: this may deny access to services on this server.'}`))return;
  button.disabled=true;$('#custom-action-status').textContent='Applying and verifying the IP rule…';
  try{const r=await api('/api/custom-ips/action',{method:'POST',body:{action:'block',ip,reason,minutes}});$('#custom-action-status').textContent=r.dry_run?'Preview saved; no block was applied.':'Nitro block applied. Inspect Details for layer ownership.';state.customPage=1;await loadCustom(true);}catch (err) { if(err.name==='AbortError')return;$('#custom-action-status').textContent=err.message;toast(err.message,true);}finally{button.disabled=false;}
 };
 $('#custom-search-form').onsubmit=ev=>{ev.preventDefault();state.customQuery=$('#custom-search').value.trim();state.customPage=1;loadCustom();};
 $('#custom-refresh').onclick=()=>loadCustom(true);
 $('#custom-rows').onclick=ev=>{const b=ev.target.closest('[data-custom-ip]');if(!b)return;if(b.dataset.customMode==='block'){$('#custom-ip').value=b.dataset.customIp;$('#custom-reason').focus();$('#custom-block-form').scrollIntoView({behavior:'smooth',block:'center'});}else customDetails(b.dataset.customIp);};
 initHistory('custom',()=>{state.customPage=1;loadCustom();});
 loadCustom();
}
async function loadCustom(refresh=false){
 if(state.tab!=='custom')return;clearTimeout(state.customTimer);
 const query=new URLSearchParams({page:state.customPage||1,ip:state.customQuery||'',hours:state.hours});if(refresh)query.set('refresh','1');const h=state.customHistory;if(h){query.set('period',h.period);query.set('date',h.date);}
 try{
  const d=await api('/api/custom-ips?'+query);if(state.tab!=='custom')return;const p=d.pagination;state.customPage=p.page;
  $('#custom-status').textContent=(d.pending?'Collecting the first layer snapshot…':`Snapshot ${when(d.collected_at)} · ${p.total} IP / range entries · 50 per page`)+(d.refreshing?' · refreshing in background':'');
  const hs=d.history_summary;
  if(hs)$('#custom-history-summary').innerHTML=`<h3>Historical block / ban · same event sources as Overview</h3><div class="chart-stats"><div class="chart-stat"><span>Block / ban logs</span><strong>${esc(hs.logs)}</strong></div><div class="chart-stat"><span>Unique IPs in those logs</span><strong>${esc(hs.unique_ips)}</strong></div>${Object.entries(hs.sources).map(([source,n])=>`<div class="chart-stat"><span>${esc(source)}</span><strong>${esc(n)}</strong></div>`).join('')}</div><p class="muted small">Use the same time range as Overview to compare log totals. One IP can have many logs; historical denials do not prove a current ban. Live layer rules refresh separately. ${hs.unassigned_logs?esc(hs.unassigned_logs)+' logs have no valid IP and cannot be listed as an IP card.':''}</p>`;
  $('#custom-errors').innerHTML=d.errors.map(e=>`<p class="error">${esc(e)}</p>`).join('');
  $('#custom-rows').innerHTML=d.rows.map(r=>`<article class="custom-item"><div class="custom-item-heading"><div><strong class="mono">${esc(r.ip)}</strong><p><span class="tag ${r.active?'on':''}">${esc(r.state)}</span></p></div><div class="action-buttons">${r.shared?'<span class="muted small">Shared range · read-only</span>':`<button class="btn small" data-custom-ip="${esc(r.ip)}" data-custom-mode="details">Details / evidence</button><button class="btn small ${r.active?'':'primary'}" data-custom-ip="${esc(r.ip)}" data-custom-mode="${r.active?'details':'block'}">${r.active?'Unblock…':'Block'}</button>`}</div></div><p><strong>Layer:</strong> ${esc(r.sources.join(' · ')||'Custom history')}</p><p><strong>Reason:</strong> ${esc(r.reason)}</p>${r.history?`<p><strong>Historical block / ban:</strong> ${esc(r.history.count)} logs · ${Object.entries(r.history.sources).map(([k,n])=>esc(k)+': '+esc(n)).join(' · ')}<br><span class="muted small">First ${esc(when(r.history.first))} · Last ${esc(when(r.history.last))}</span></p>`:''}<p class="muted small"><strong>Latest associated evidence:</strong> ${r.latest_evidence?`${esc(r.latest_evidence.attack)} · ${esc(r.latest_evidence.attack_code)} · ${esc(r.latest_evidence.source)} · ${esc(when(r.latest_evidence.epoch))}`:'No attack log is stored for this IP. Manual rules may have no attack payload.'}</p></article>`).join('')||(d.pending?'<p class="muted">Loading layer inventory…</p>':'<p class="muted">No matching direct rule or saved IP record.</p>');
  document.querySelectorAll('.custom-pagination').forEach(nav=>{nav.innerHTML=`<button class="btn" ${!p.has_previous?'disabled':''} data-page="${p.page-1}">Previous</button><span>Page <strong>${p.page}</strong> / ${p.pages} · ${p.total} entries</span><button class="btn" ${!p.has_next?'disabled':''} data-page="${p.page+1}">Next</button>`;nav.querySelectorAll('button').forEach(b=>b.onclick=()=>{state.customPage=Number(b.dataset.page);loadCustom();});});
  if(d.refreshing||d.pending)state.customTimer=setTimeout(()=>loadCustom(),1500);
 }catch (err) { if(err.name==='AbortError')return;if(state.tab==='custom')$('#custom-status').textContent=err.message;}
}
async function customDetails(ip){
 openModal(`<h2>${esc(ip)}</h2><p>Inspecting current enforcement and stored evidence…</p>`);
 try{
  const q=new URLSearchParams({ip});if(state.tab==='custom'&&state.customHistory){q.set('period',state.customHistory.period);q.set('date',state.customHistory.date);q.set('hours',state.hours);}const d=await api('/api/custom-ips/detail?'+q);if(!$('#modal').open)return;
  openModal(`<h2>${esc(d.ip)}</h2><p class="muted">Remove a rule only from the layer you intend. Every action rechecks current ownership. Other rules can remain.</p>${d.errors.map(e=>`<p class="error">${esc(e)}</p>`).join('')}<h3>Layer ownership and reasons</h3><div class="custom-layer-list">${d.layers.map((r,i)=>`<section class="custom-layer"><div class="section-heading"><h4>${esc(r.source)} ${esc(r.jail||r.zone||'')}</h4>${r.action==='remove'?`<button class="btn small custom-unblock" data-index="${i}">Unblock this layer</button>`:'<span class="tag">Read-only</span>'}</div><p>${esc(r.state)}</p><p class="small">${esc(r.note||'')}</p><pre>${esc(r.reason)}</pre>${r.action==='waf-exception'?'<p class="muted small">Historical request denials are evidence, not a persistent IP ban. This toggle does not bypass NitroWAF inspection.</p>':''}</section>`).join('')||'<p>No direct rule or recorded WAF denial was found. Other policies may still affect this IP.</p>'}</div>${d.ban?`<h3>Nitro ban record</h3><p>${esc(d.ban.reason)} · ${d.ban.applied?'Recorded as applied':'Dry run / unverified'} · expires ${d.ban.expires?esc(when(d.ban.expires)):'not set'}</p>`:''}<h3>Historical block / ban evidence · selected period</h3><p class="muted small">Latest 20 matching block/ban log records. Historical actions do not establish a current rule.</p><div class="defense-feed">${(d.block_events||[]).map(e=>monitorEventHtml(e,{})).join('')||'<p>No block/ban logs match this IP and period.</p>'}</div><h3>Other recent IP activity</h3><p class="muted">${esc(d.evidence_note)}</p><div class="defense-feed">${d.events.map(e=>monitorEventHtml(e,{})).join('')||'<p>No request or attack evidence is stored. The rule alone cannot identify an attack method or injection payload.</p>'}</div>`);
  $('#modal-body').querySelectorAll('.custom-unblock').forEach(button=>button.onclick=async()=>{
   const row=d.layers[Number(button.dataset.index)];if(!confirm(`Remove the ${row.source}${row.jail?' / '+row.jail:''} rule for ${ip}? Other layers remain. Automatic Nitro responses will be held for 60 minutes after a live removal.`))return;
   button.disabled=true;
   try{const r=await api('/api/custom-ips/action',{method:'POST',body:{action:'unblock',ip,id:row.id}});toast(r.dry_run?'Preview only; no rule was removed.':'Layer action completed. Rechecking current rules.');await customDetails(ip);if(state.tab==='custom')await loadCustom(true);}catch (err) { if(err.name==='AbortError')return;toast(err.message,true);button.disabled=false;}
  });
 }catch (err) { if(err.name==='AbortError')return;openModal(`<h2>Cannot inspect this IP</h2><p class="error">${esc(err.message)}</p>`);}
}

/* ---------- firewall (VM) ---------- */
async function viewFirewall(){
 const epoch=routeEpoch,current=()=>epoch===routeEpoch&&state.tab==='firewall';
 if(!state.user?.admin){$('#view').innerHTML='<div class="card">Only administrators can manage the server firewall. Ask an administrator for access.</div>';return;}
 $('#view').innerHTML=`
  <section class="card firewall-card" id="fw-activation"><div class="section-heading"><h2>Firewall status and policy</h2></div>
   <p class="muted small">This firewall controls network traffic to and from this server. Changes here affect real connections. Draft rules are checked in order. Existing host firewall blocks remain authoritative; allow forwarded services in the native firewall too.</p>
   <p id="fw-status" class="muted">Loading…</p>
   <div class="fw-toolbar"><button class="btn" id="fw-refresh">Refresh</button>
     <button class="btn primary" id="fw-apply-dry">Preview changes</button>
     <button class="btn danger" id="fw-apply-live" ${state.flags.dry_run?'disabled title="Turn off preview mode in Settings before applying."':''}>Apply changes now</button>
     <button class="btn" id="fw-persist">Save rule snapshot</button></div>
   <p class="muted small" id="fw-mode-note">${state.flags.dry_run?'Live apply is disabled in Dry run mode. Change the mode in Settings when you are ready.':'Apply changes now activates all enabled network and NAT drafts. Saving a draft alone does not change traffic.'}</p><p id="fw-apply-status" class="small" role="status"></p>
   <details class="card"><summary>Default policy and protection</summary>
    <div class="fw-form-grid">
     <label class="small">Default incoming <select id="fw-pol-in"><option value="drop">Drop</option><option value="reject">Reject</option><option value="accept">Accept</option></select></label>
     <label class="small">Default forwarding <select id="fw-pol-fwd"><option value="drop">Drop</option><option value="reject">Reject</option><option value="accept">Accept</option></select></label>
     <label class="small">Default outgoing <select id="fw-pol-out"><option value="drop">Drop</option><option value="reject">Reject</option><option value="accept">Accept</option></select></label>
     <label class="small"><input type="checkbox" id="fw-conntrack"> Drop invalid connections</label>
     <label class="small"><input type="checkbox" id="fw-syncookies"> SYN flood protection</label>
     <label class="small"><input type="checkbox" id="fw-hostile"> Block hostile networks (Spamhaus)</label>
     <button class="btn small" id="fw-hostile-update">Update hostile list</button>
    </div>
    <p class="muted small">Hostile networks list: <span id="fw-hostile-count">0</span> ranges.</p>
   </details>
  </section>
  <section class="card firewall-card"><div class="section-heading"><h2>Detected network interfaces</h2><span class="chip">Read-only discovery</span></div>
   <p id="fw-interface-help" class="muted small">Choose an incoming interface for traffic entering this server, or an outgoing interface for traffic leaving it. The default-route interface usually connects to the internet. Selecting an interface only limits a draft rule; it does not change IP addresses or routing. Refresh updates the detected list.</p>
   <p id="fw-interface-note" class="muted small" role="status">Detecting interfaces…</p><div id="fw-interface-list" class="fw-interface-grid"></div>
  </section>
  <section class="card firewall-card"><div class="section-heading"><div><h2>Interface network settings</h2><p class="muted small">Edit IPv4 addressing and DNS for a supported Ethernet interface. Existing IPv6 settings are preserved.</p></div></div>
   <p class="muted small">Changing a server IP or gateway can disconnect this page and SSH. Verify your provider-assigned addresses first. After Apply, reconnect and select Keep settings within 120 seconds; otherwise the previous configuration is restored. A hosting console is still needed if recovery fails.</p>
   <form id="network-settings-form"><div class="fw-form-grid">
    <label>Interface<select id="net-interface"><option value="">Choose an interface</option></select></label>
    <label>IPv4 mode<select id="net-mode"><option value="static">Static IPv4</option><option value="dhcp">Automatic · DHCP</option></select></label>
    <label>IPv4 address<input id="net-ip" placeholder="e.g. 192.0.2.10" autocomplete="off"></label>
    <label>Prefix length<input id="net-prefix" type="number" min="0" max="32" placeholder="24"></label>
    <label>Gateway<input id="net-gateway" placeholder="Optional IPv4 gateway" autocomplete="off"></label>
    <label>DNS 1<input id="net-dns1" placeholder="e.g. 1.1.1.1" autocomplete="off"></label>
    <label>DNS 2<input id="net-dns2" placeholder="Optional DNS server" autocomplete="off"></label>
    <label>MTU<input id="net-mtu" type="number" min="1280" max="9000" placeholder="Empty keeps current MTU"></label>
    <label>Additional IPv4 addresses<input id="net-additional" placeholder="192.0.2.11/24, 192.0.2.12/24"></label>
    <label>Additional DNS servers<input id="net-dns-extra" placeholder="Comma-separated IPv4 or IPv6"></label>
    <label><input id="net-ignore-dns" type="checkbox"> Use only these DNS servers with DHCP</label>
   </div><div class="fw-toolbar"><button class="btn" type="button" id="net-reload">Reload settings</button><button class="btn primary" type="submit" id="net-preview" disabled>Preview network update</button><button class="btn danger" type="button" id="net-apply" disabled>Apply with rollback protection</button></div></form>
   <p id="net-profile-status" class="muted small" role="status">Choose an interface to load its current configuration.</p>
   <div id="net-preview-result" hidden></div>
   <div id="net-transaction" class="network-transaction" hidden aria-live="polite"><strong id="net-transaction-title"></strong><p id="net-transaction-message"></p><div class="fw-toolbar"><button class="btn primary" type="button" id="net-confirm">Keep settings</button><button class="btn danger" type="button" id="net-revert">Revert now</button></div></div>
  </section>
  <section class="card firewall-card"><div class="section-heading"><h2>Network rules (allow or block traffic)</h2></div>
   <p class="muted small">STEP 1 · Save a draft rule. STEP 2 · Preview the commands. STEP 3 · Apply when ready. Each rule allows or blocks network traffic. Rules are checked in order. Leave a field empty to match "any". Choose a direction: incoming to server, forwarded through server, or outgoing from server.</p>
   <form id="fw-rule-form" class="fw-form-grid">
     <label class="small">Direction <select id="fw-chain"><option value="input">Incoming to server</option><option value="forward">Forwarded through</option><option value="output">Outgoing from server</option></select></label>
     <label class="small">Action <select id="fw-action"><option value="allow">Allow</option><option value="deny" selected>Block</option><option value="drop">Drop (silent)</option><option value="reject">Reject (notify sender)</option></select></label>
     <label class="small">Service <select id="fw-service"><option value="">Custom</option><option value="http">HTTP</option><option value="https">HTTPS</option><option value="ssh">SSH</option><option value="dns">DNS</option><option value="smtp">SMTP</option><option value="rdp">RDP</option><option value="mysql">MySQL</option><option value="postgres">PostgreSQL</option></select></label>
     <label class="small">Protocol <select id="fw-proto"><option value="any">Any</option><option value="tcp">TCP</option><option value="udp">UDP</option><option value="icmp">ICMP (ping)</option></select></label>
     <label class="small">From IP <input id="fw-src" placeholder="any"></label>
     <label class="small">To IP <input id="fw-dst" placeholder="any"></label>
     <label class="small">From port <input id="fw-sport" placeholder="any"></label>
     <label class="small">To port <input id="fw-dport" placeholder="any"></label>
     <label class="small">Interface in <select id="fw-in" aria-describedby="fw-interface-help"><option value="">Any interface</option></select></label>
     <label class="small">Interface out <select id="fw-out" aria-describedby="fw-interface-help"><option value="">Any interface</option></select></label>
     <label class="small">MAC source <input id="fw-mac" placeholder="aa:bb:cc:dd:ee:ff"></label>
     <label class="small">ICMP type <select id="fw-icmp"><option value="">Any</option><option value="echo-request">Echo request</option><option value="echo-reply">Echo reply</option><option value="destination-unreachable">Unreachable</option><option value="time-exceeded">Time exceeded</option></select></label>
     <label class="small">Connection threshold <input title="Allow matches up to this count; block matches above it. Zero disables this match." id="fw-connlimit" placeholder="0"></label>
     <label class="small">Rate limit <input id="fw-rate" placeholder="e.g. 10/minute"></label>
     <label class="small">Days <input id="fw-days" placeholder="mon,tue"></label>
     <label class="small">Time from (UTC) <input id="fw-tstart" placeholder="08:00"></label>
     <label class="small">Time to (UTC) <input id="fw-tend" placeholder="18:00"></label>
     <label class="small"><input type="checkbox" id="fw-log"> Write to log</label>
     <label class="small"><input type="checkbox" id="fw-synflood"> SYN flood</label>
     <label class="small">Note <input id="fw-comment" placeholder="optional note"></label>
     <button class="btn primary" type="submit">Save network draft</button><button class="btn" type="button" data-fw-jump="fw-activation">Preview / Apply saved drafts ↑</button>
   </form>
   <div class="table-wrap"><table><thead><tr><th>Dir</th><th>#</th><th>Action</th><th>Proto</th><th>From</th><th>To</th><th>Ports</th><th>Extra</th><th>On</th><th></th></tr></thead><tbody id="fw-rules"></tbody></table></div>
  </section>
  <section class="card firewall-card"><div class="section-heading"><h2>Address translation · NAT and port forwarding</h2></div>
   <p class="muted small">DNAT sends traffic to another host. SNAT changes the sender address. Masquerade uses the outgoing address. Redirect sends traffic to a local service. IPv4 only. Translation does not allow traffic by itself: add a matching network rule. Forwarding requires host IP forwarding and a working return route.</p>
   <form id="fw-nat-form" class="fw-form-grid">
     <label class="small">Type <select id="fw-nat-type"><option value="dnat">DNAT · Forward to a host</option><option value="portforward">Port forwarding · DNAT</option><option value="snat">SNAT · Change source address</option><option value="masquerade">Masquerade · Outgoing address</option><option value="redirect">Redirect · Local service</option></select></label>
     <label class="small">Protocol <select id="fw-nat-proto"><option value="tcp">TCP</option><option value="udp">UDP</option><option value="any">Any</option></select></label>
     <label class="small">Source IP / network <input id="fw-nat-src" placeholder="any"></label><label class="small">Source port <input id="fw-nat-sport" placeholder="any · usually leave empty"></label><label class="small">Incoming interface <select id="fw-nat-in" aria-describedby="fw-interface-help"><option value="">Any interface</option></select></label><label class="small">Outgoing interface <select id="fw-nat-out" aria-describedby="fw-interface-help"><option value="">Any interface</option></select></label><label class="small">Original destination IP <input id="fw-nat-dst" placeholder="any"></label>
     <label class="small">Destination port <input id="fw-nat-dport" placeholder="any"></label>
     <label class="small">Translation IP <input id="fw-nat-toip" placeholder="target IP"></label>
     <label class="small">Translation port <input id="fw-nat-toport" placeholder="target port"></label>
     <label class="small">Note <input id="fw-nat-comment" placeholder="optional note"></label>
     <button class="btn primary" type="submit">Save NAT draft</button><button class="btn" type="button" data-fw-jump="fw-activation">Preview / Apply saved drafts ↑</button>
   </form>
   <div class="table-wrap"><table><thead><tr><th>Type</th><th>Protocol</th><th>Source → destination</th><th>Ports (source → destination)</th><th>Send to</th><th>Note</th><th>On</th><th></th></tr></thead><tbody id="fw-nat"></tbody></table></div>
  </section>`;
 const updateNatFields=()=>{
   const type=$('#fw-nat-type').value;
   const sourceNat=['snat','masquerade'].includes(type);
   $('#fw-nat-in').disabled=sourceNat;$('#fw-nat-out').disabled=!sourceNat;
   if(sourceNat)$('#fw-nat-in').value='';else $('#fw-nat-out').value='';
   $('#fw-nat-toip').disabled=['masquerade','redirect'].includes(type);
   $('#fw-nat-toport').disabled=type==='masquerade';
   if($('#fw-nat-toip').disabled)$('#fw-nat-toip').value='';
   if($('#fw-nat-toport').disabled)$('#fw-nat-toport').value='';
   $('#fw-nat-toip').required=['dnat','portforward','snat'].includes(type);
   $('#fw-nat-toport').required=type==='redirect';
 };
 $('#fw-nat-type').onchange=updateNatFields;updateNatFields();
 await setupNetworkSettings();if(!current())return;
 await loadFirewall();if(!current())return;
 const updateDirection=()=>{
   const direction=$('#fw-chain').value;
   $('#fw-in').disabled=direction==='output';$('#fw-out').disabled=direction==='input';
   if($('#fw-in').disabled)$('#fw-in').value='';
   if($('#fw-out').disabled)$('#fw-out').value='';
 };
 $('#fw-chain').onchange=updateDirection;updateDirection();
 $('#fw-refresh').onclick=()=>loadFirewall();
 $('#fw-service').onchange=()=>{const presets={http:['tcp','80'],https:['tcp','443'],ssh:['tcp','22'],dns:['udp','53'],smtp:['tcp','25'],rdp:['tcp','3389'],mysql:['tcp','3306'],postgres:['tcp','5432']};const preset=presets[$('#fw-service').value];if(preset){$('#fw-proto').value=preset[0];$('#fw-dport').value=preset[1];}};
 $('#fw-rule-form').onsubmit=async ev=>{
   ev.preventDefault();
   const body={chain:$('#fw-chain').value,action:$('#fw-action').value,protocol:$('#fw-proto').value,service:$('#fw-service').value,src_ip:$('#fw-src').value.trim(),dst_ip:$('#fw-dst').value.trim(),src_port:$('#fw-sport').value.trim(),dst_port:$('#fw-dport').value.trim(),in_iface:$('#fw-in').value.trim(),out_iface:$('#fw-out').value.trim(),mac_src:$('#fw-mac').value.trim(),icmp_type:$('#fw-icmp').value,conn_limit:$('#fw-connlimit').value.trim(),rate_limit:$('#fw-rate').value.trim(),time_days:$('#fw-days').value.trim(),time_start:$('#fw-tstart').value.trim(),time_end:$('#fw-tend').value.trim(),log:$('#fw-log').checked,syn_flood:$('#fw-synflood').checked,comment:$('#fw-comment').value.trim()};
   try{const r=await fwSave('rule',body);if(!current())return;if(!r.ok)throw new Error(r.error||'Failed');toast('Network draft saved. Preview and apply to activate.');fwCancel('rule');await loadFirewall();}catch (err) { if(err.name==='AbortError')return;toast(err.message,true);}
 };
 $('#fw-nat-form').onsubmit=async ev=>{
   ev.preventDefault();
   const body={nat_type:$('#fw-nat-type').value,protocol:$('#fw-nat-proto').value,in_iface:$('#fw-nat-in').value.trim(),out_iface:$('#fw-nat-out').value.trim(),src_ip:$('#fw-nat-src').value.trim(),src_port:$('#fw-nat-sport').value.trim(),dst_ip:$('#fw-nat-dst').value.trim(),dst_port:$('#fw-nat-dport').value.trim(),to_ip:$('#fw-nat-toip').value.trim(),to_port:$('#fw-nat-toport').value.trim(),comment:$('#fw-nat-comment').value.trim()};
   try{const r=await fwSave('nat',body);if(!current())return;if(!r.ok)throw new Error(r.error||'Failed');toast('NAT draft saved. Preview and apply to activate.');fwCancel('nat');await loadFirewall();}catch (err) { if(err.name==='AbortError')return;toast(err.message,true);}
 };
 $('#fw-apply-dry').onclick=async()=>{try{const r=await api('/api/firewall/apply',{method:'POST',body:{dry:true}});if(!current())return;$('#fw-apply-status').textContent='Preview: '+r.filter_count+' network, '+r.nat_count+' forwarding rules. '+(r.error||'');openModal('<h2>Firewall change preview</h2><p>Review these commands before applying. No firewall rules were changed.</p><p>'+esc((r.notes||[]).join(' '))+'</p><pre>'+esc((r.commands||[]).join('\n'))+'</pre>');toast(r.ok?'Preview complete.':'Preview needs attention.',!r.ok);}catch (err) { if(err.name==='AbortError')return;toast(err.message,true);}};
 $('#fw-apply-live').onclick=async()=>{if(!confirm('Apply all rules to the server firewall now?'))return;try{const r=await api('/api/firewall/apply',{method:'POST',body:{dry:false}});if(!current())return;$('#fw-apply-status').textContent=(r.applied?'Applied. ':'')+'Network: '+r.filter_count+' Forwarding: '+r.nat_count+' '+(r.error||'');toast(r.applied?'Rules applied.':'Apply failed: '+(r.error||'Unknown error'),!r.applied);await loadFirewall();}catch (err) { if(err.name==='AbortError')return;toast(err.message,true);}};
 $('#fw-persist').onclick=async()=>{try{const r=await api('/api/firewall/persist',{method:'POST',body:{}});if(!current())return;$('#fw-apply-status').textContent=r.note||'Kernel rule snapshot saved.';toast(r.note||'Kernel rule snapshot saved.');}catch (err) { if(err.name==='AbortError')return;toast(err.message,true);}};
 $('#fw-hostile-update').onclick=async()=>{try{const r=await api('/api/firewall/hostile-update',{method:'POST',body:{}});if(!current())return;toast(r.ok?('Hostile list updated: '+r.ranges+' ranges.'):('Update failed: '+(r.error||'')));await loadFirewall();}catch (err) { if(err.name==='AbortError')return;toast(err.message,true);}};
 $('#fw-pol-in').onchange=$('#fw-pol-fwd').onchange=$('#fw-pol-out').onchange=$('#fw-conntrack').onchange=$('#fw-syncookies').onchange=$('#fw-hostile').onchange=async()=>{
   try{await api('/api/firewall/policy',{method:'POST',body:{default_input:$('#fw-pol-in').value,default_forward:$('#fw-pol-fwd').value,default_output:$('#fw-pol-out').value,conntrack_invalid:$('#fw-conntrack').checked,syncookies:$('#fw-syncookies').checked,hostile_networks:$('#fw-hostile').checked}});toast('Policy saved.');}catch (err) { if(err.name==='AbortError')return;toast(err.message,true);}
 };
 await setupFirewallWorkspace();
}
async function setupNetworkSettings(){
 const epoch=routeEpoch,isCurrent=()=>epoch===routeEpoch&&state.tab==='firewall';
 let profile=null,previewSignature='',busy=false,loadSequence=0;
 const form=$('#network-settings-form');
 const fields=['ip','prefix','gateway','additional'];
 const payload=()=>({interface:$('#net-interface').value,revision:profile?.revision||'',mode:$('#net-mode').value,ip:$('#net-ip').value.trim(),prefix:$('#net-prefix').value,additional:$('#net-additional').value.trim(),gateway:$('#net-gateway').value.trim(),dns1:$('#net-dns1').value.trim(),dns2:$('#net-dns2').value.trim(),dns_extra:$('#net-dns-extra').value.trim(),mtu:$('#net-mtu').value,ignore_auto_dns:$('#net-ignore-dns').checked});
 const controls=()=>{
  if(!isCurrent())return;
  const dhcp=$('#net-mode').value==='dhcp';
  for(const name of fields)$('#net-'+name).disabled=dhcp||!profile||busy;
  for(const name of ['mode','dns1','dns2','dns-extra','mtu','ignore-dns'])$('#net-'+name).disabled=!profile||busy;
  $('#net-preview').disabled=!profile||busy;
  $('#net-apply').disabled=!profile||busy||!previewSignature||previewSignature!==JSON.stringify(payload())||!!state.flags.dry_run;
 };
 const invalidate=()=>{previewSignature='';$('#net-preview-result').hidden=true;controls();};
 form.oninput=invalidate;
 $('#net-mode').onchange=()=>{if($('#net-mode').value==='dhcp')for(const name of fields)$('#net-'+name).value='';invalidate();};
 const load=async()=>{
  const sequence=++loadSequence,name=$('#net-interface').value;profile=null;invalidate();
  if(!name){$('#net-profile-status').textContent='Choose an interface to load its current configuration.';return;}
  $('#net-profile-status').textContent='Reading current network profile…';
  try{
   const result=await api('/api/firewall/network?interface='+encodeURIComponent(name));
   if(sequence!==loadSequence||!isCurrent())return;
   profile=result.profile;const first=profile.addresses[0]||'';
   $('#net-mode').value=profile.mode;$('#net-ip').value=first.split('/')[0]||'';$('#net-prefix').value=first.split('/')[1]||'';
   $('#net-additional').value=profile.addresses.slice(1).join(', ');$('#net-gateway').value=profile.gateway||'';
   $('#net-dns1').value=profile.dns[0]||'';$('#net-dns2').value=profile.dns[1]||'';$('#net-dns-extra').value=profile.dns.slice(2).join(', ');
   $('#net-mtu').value=Number(profile.mtu)||'';$('#net-ignore-dns').checked=profile.ignore_auto_dns;
   $('#net-profile-status').textContent=profile.backend+' · '+profile.interface+' · '+profile.ipv6_note+(state.flags.dry_run?' Preview mode is on; live network updates are disabled.':'');
   controls();
  }catch(error){if(sequence===loadSequence&&isCurrent()&&error.name!=='AbortError'){$('#net-profile-status').textContent=error.message;controls();}}
 };
 $('#net-interface').onchange=load;$('#net-reload').onclick=load;
 form.onsubmit=async event=>{
  event.preventDefault();if(!profile||busy)return;busy=true;controls();
  try{
   const data=payload(),result=await api('/api/firewall/network',{method:'POST',body:{...data,action:'preview'}});if(!isCurrent())return;
   previewSignature=JSON.stringify(data);const desired=result.preview.desired,current=result.preview.current;
   const rows=[['Mode',current.mode,desired.mode],['IPv4 addresses',current.addresses.join(', '),desired.addresses.join(', ')||'DHCP'],['Gateway',current.gateway,desired.gateway||'DHCP / no static gateway'],['DNS servers',current.dns.join(', '),desired.dns.join(', ')||'None configured'],['MTU',current.mtu,desired.mtu||'Preserve current']];
   $('#net-preview-result').innerHTML='<h3>Review network changes</h3><div class="table-wrap"><table><thead><tr><th>Property</th><th>Current configuration</th><th>Requested configuration</th></tr></thead><tbody>'+rows.map(row=>'<tr>'+row.map(value=>'<td>'+esc(value||'Not set')+'</td>').join('')+'</tr>').join('')+'</tbody></table></div><p class="muted small">No changes applied. IPv6 addresses, DNS search domains and unrelated routes are preserved. DNS input replaces the configured DNS server list.</p>';
   $('#net-preview-result').hidden=false;
  }catch(error){toast(error.message,true);}finally{busy=false;controls();}
 };
 $('#net-apply').onclick=async()=>{
  if(!previewSignature||previewSignature!==JSON.stringify(payload())||busy)return;
  if(!confirm('Apply these network settings? You may lose this connection. Reconnect and select Keep settings within 120 seconds, or the previous configuration will be restored.'))return;
  busy=true;controls();
  try{const result=await api('/api/firewall/network',{method:'POST',body:{...payload(),action:'apply'}});if(result.change){localStorage.setItem('nitro-network-change',result.change.id);pollNetworkChange(result.change.id);}else toast('Preview only; no network changes applied.');}catch(error){toast(error.message,true);}finally{busy=false;controls();}
 };
 for(const action of ['confirm','revert'])$('#net-'+action).onclick=async()=>{
  const id=localStorage.getItem('nitro-network-change');if(!id)return;
  try{await api('/api/firewall/network',{method:'POST',body:{action,change:id}});if(!isCurrent())return;$('#net-confirm').disabled=true;$('#net-revert').disabled=true;pollNetworkChange(id);}catch(error){toast(error.message,true);}
 };
 controls();
 try{const result=await api('/api/firewall/network');if(result.active){localStorage.setItem('nitro-network-change',result.active.id);pollNetworkChange(result.active.id);}else{const id=localStorage.getItem('nitro-network-change');if(id)pollNetworkChange(id);}}catch(error){toast(error.message,true);}
}
async function pollNetworkChange(id){
 clearTimeout(state.networkChangeTimer);if(state.tab!=='firewall'||!$('#net-transaction'))return;
 const epoch=routeEpoch;
 try{
  const result=await api('/api/firewall/network?change='+encodeURIComponent(id)),change=result.change;
  if(epoch!==routeEpoch||state.tab!=='firewall'||!$('#net-transaction'))return;
  $('#net-transaction').hidden=false;$('#net-transaction-title').textContent='Network update · '+change.interface+' · '+change.state.replaceAll('_',' ');
  const remaining=Math.max(0,Math.ceil(change.deadline-Date.now()/1000));
  $('#net-transaction-message').textContent=change.message+(change.state==='awaiting_confirmation'?' '+remaining+' seconds remaining.':'');
  const pending=change.state==='awaiting_confirmation'&&remaining>0;
  $('#net-confirm').hidden=$('#net-revert').hidden=!pending;$('#net-confirm').disabled=$('#net-revert').disabled=!pending;
  if(['queued','applying','awaiting_confirmation','rolling_back'].includes(change.state))state.networkChangeTimer=setTimeout(()=>pollNetworkChange(id),2000);
  else localStorage.removeItem('nitro-network-change');
 }catch(error){if(error.name==='AbortError'||epoch!==routeEpoch||state.tab!=='firewall'||!$('#net-transaction'))return;$('#net-transaction').hidden=false;$('#net-transaction-title').textContent='Reconnecting to network update…';$('#net-transaction-message').textContent='Open Nitro at the new address if it changed. Unconfirmed updates will attempt to restore the previous settings.';state.networkChangeTimer=setTimeout(()=>pollNetworkChange(id),3000);}
}

async function loadFirewall(){
 if(state.tab!=='firewall')return;
 try{
  const st=await api('/api/firewall/status');
  const pol=st.policy||{};
  const inventory=st.interfaces||{},interfaces=inventory.items||[];
  $('#fw-interface-note').textContent=inventory.note||`${interfaces.length} interface(s) detected. No interface is selected automatically.`;
  $('#fw-interface-list').innerHTML=interfaces.map(item=>`<article class="fw-interface-card"><div class="section-heading"><strong class="mono">${esc(item.name)}</strong><span class="chip">${esc(item.state||'unknown')}</span></div><p class="muted small">${item.default_route?'Default route':item.loopback?'Loopback · local traffic':'Network interface'}${item.mtu?' · MTU '+esc(item.mtu):''}</p><div class="mono">${item.addresses?.length?item.addresses.map(ip=>esc(ip)).join('<br>'):'Address details unavailable or no address assigned'}</div></article>`).join('');
  for(const id of ['fw-in','fw-out','fw-nat-in','fw-nat-out','net-interface']){
   const select=$('#'+id),selected=select.value;
   select.innerHTML='<option value="">'+(id==='net-interface'?'Choose an interface':'Any interface')+'</option>'+interfaces.map(item=>`<option value="${esc(item.name)}">${esc(item.name)} · ${esc(item.state)}${item.default_route?' · default route':''}${item.addresses?.length?' · '+esc(item.addresses.join(', ')):''}</option>`).join('');
   if(selected&&!interfaces.some(item=>item.name===selected))select.add(new Option(selected+' · unavailable (refresh selection)',selected));
   select.value=selected;
  }
  $('#fw-status').textContent='Host firewall: '+st.engine+' · Network rules: '+st.filter_rules+' ('+st.filter_enabled+' enabled drafts) · NAT rules: '+st.nat_rules+' ('+st.nat_enabled+' enabled drafts)';
  if($('#fw-pol-in')){$('#fw-pol-in').value=pol.default_input||'drop';$('#fw-pol-fwd').value=pol.default_forward||'drop';$('#fw-pol-out').value=pol.default_output||'drop';$('#fw-conntrack').checked=!!pol.conntrack_invalid;$('#fw-syncookies').checked=!!pol.syncookies;$('#fw-hostile').checked=!!pol.hostile_networks;$('#fw-hostile-count').textContent=pol.hostile_count||'0';}
  const d=await api('/api/firewall/rules');
  const rows=d.rules||[];
  $('#fw-rules').innerHTML=rows.map(r=>`<tr><td>${esc(r.chain||'input')}</td><td>${r.id}</td><td>${esc(r.action)}</td><td>${esc(r.protocol)}</td><td class="mono">${esc(r.src_ip)}</td><td class="mono">${esc(r.dst_ip)}</td><td>${esc(r.src_port)}/${esc(r.dst_port)}</td><td class="small">${esc([r.service,r.mac_src,r.icmp_type,r.time_days,r.time_start&&r.time_start+'-'+r.time_end,r.conn_limit&&'conn>'+r.conn_limit,r.rate_limit,r.in_iface&&'in: '+r.in_iface,r.out_iface&&'out: '+r.out_iface,r.syn_flood?'synflood':'',r.log?'log':''].filter(Boolean).join(', '))}</td><td><input type="checkbox" ${r.enabled?'checked':''} data-fw-toggle="rule" data-id="${r.id}"></td><td><button class="btn small danger" data-fw-del="rule" data-id="${r.id}">Remove</button></td></tr>`).join('')||'<tr><td colspan="10" class="muted">No network rules yet. Add one above.</td></tr>';
  const n=await api('/api/firewall/nat');
  const nrows=n.rules||[];
  $('#fw-nat').innerHTML=nrows.map(r=>`<tr><td>${esc(r.nat_type)}</td><td>${esc(r.protocol)}</td><td class="mono">${esc(r.src_ip)} → ${esc(r.dst_ip)}<div class="muted small">${esc(r.in_iface?'in: '+r.in_iface:r.out_iface?'out: '+r.out_iface:'Any interface')}</div></td><td>${esc(r.src_port)} → ${esc(r.dst_port)}</td><td class="mono">${esc(r.to_ip)}${r.to_port?':'+esc(r.to_port):''}</td><td>${esc(r.comment)}</td><td><input type="checkbox" ${r.enabled?'checked':''} data-fw-toggle="nat" data-id="${r.id}"></td><td><button class="btn small danger" data-fw-del="nat" data-id="${r.id}">Remove</button></td></tr>`).join('')||'<tr><td colspan="8" class="muted">No port forwarding rules yet. Add one above.</td></tr>';
  for(const [id,kind,path] of [['fw-rules','rule','rules'],['fw-nat','nat','nat']]){
   $('#'+id).querySelectorAll('input[data-fw-toggle="'+kind+'"]').forEach(cb=>cb.onchange=async()=>{
    const checked=cb.checked;cb.disabled=true;
    try{await api('/api/firewall/'+path+'/toggle',{method:'POST',body:{id:Number(cb.dataset.id),enabled:checked}});if(state.tab==='firewall')await loadFirewall();}
    catch(err){cb.checked=!checked;if(err.name!=='AbortError')toast(err.message,true);}finally{cb.disabled=false;}
   });
  }
  $('#fw-rules').querySelectorAll('button[data-fw-del="rule"]').forEach(b=>b.onclick=async()=>{if(!confirm('Remove this rule?'))return;try{await api('/api/firewall/rules/delete',{method:'POST',body:{id:Number(b.dataset.id)}});toast('Removed.');await loadFirewall();}catch (err) { if(err.name==='AbortError')return;toast(err.message,true);}});
  $('#fw-nat').querySelectorAll('button[data-fw-del="nat"]').forEach(b=>b.onclick=async()=>{if(!confirm('Remove this forwarding rule?'))return;try{await api('/api/firewall/nat/delete',{method:'POST',body:{id:Number(b.dataset.id)}});toast('Removed.');await loadFirewall();}catch (err) { if(err.name==='AbortError')return;toast(err.message,true);}});
  if($('#fw-checks')){await loadFirewallWorkspace();fwEnhanceTables();}
 }catch (err) { if(err.name==='AbortError')return;const target=$('#fw-status');if(target)target.textContent=err.message;}
}

/* ---------- vulnerabilities ---------- */
function scanProgressHtml(){
  return `<div id="vuln-scan-progress" class="scan-progress" hidden role="status" aria-live="polite"><div class="scan-progress-heading"><strong id="vuln-scan-message">Ready to check software</strong><span id="vuln-scan-percent">0%</span></div><div id="vuln-scan-meter" class="scan-progress-track" role="progressbar" aria-label="Software check progress" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0"><div id="vuln-scan-fill" class="scan-progress-fill"></div></div><p class="muted small" id="vuln-scan-note">Progress follows completed scan steps, not elapsed time. No software is installed by this check.</p></div>`;
}
function paintScanProgress(job=state.vulnScan){
  const box=$('#vuln-scan-progress');if(!box||!job)return;
  const active=job.state==='running';box.hidden=job.state==='idle';
  $('#vuln-scan-message').textContent=job.message||'Checking software…';
  $('#vuln-scan-percent').textContent=job.state==='failed'?'Stopped':Math.max(0,Math.min(100,job.percent||0))+'%';
  $('#vuln-scan-fill').style.width=Math.max(0,Math.min(100,job.percent||0))+'%';
  $('#vuln-scan-meter').setAttribute('aria-valuenow',String(job.percent||0));
  box.classList.toggle('scan-failed',job.state==='failed');
  if(job.state==='complete')$('#vuln-scan-note').textContent=(job.result?.count||0)+' finding(s) saved. '+(job.result?.note||'Review the results below. This check does not prove that the server is free of vulnerabilities.')+(job.result?.offline?' Some security notices could not be retrieved. Coverage is incomplete.':'');
  if(job.state==='failed')$('#vuln-scan-note').textContent='The scan did not complete. Saved results may be from an earlier scan. You can try again.';
  const button=$('[data-action="scan-cves"]');if(button){button.disabled=active;button.textContent=active?'Checking software…':'Scan now';}
  const patchButton=$('[data-action="patch-all"]');if(patchButton)patchButton.disabled=active;
}
async function pollVulnScan(){
  clearTimeout(state.vulnScanTimer);
  try{
    const job=await api('/api/vuln/scan/status');state.vulnScan=job;
    if(state.tab==='vuln')paintScanProgress(job);
    if(job.state==='running')state.vulnScanTimer=setTimeout(pollVulnScan,1000);
    else if(job.state==='complete'&&state.vulnScanRefreshedAt!==job.started){
      state.vulnScanRefreshedAt=job.started;
      if(state.tab==='vuln')await viewVuln(true);
    }
  }catch (err) { if(err.name==='AbortError')return;
    if(state.tab==='vuln'&&$('#vuln-scan-message'))$('#vuln-scan-message').textContent='Connection interrupted. Reconnecting to scan progress…';
    if(state.user&&state.vulnScan?.state==='running'&&!$('#app').classList.contains('hidden'))state.vulnScanTimer=setTimeout(pollVulnScan,3000);
  }
}
async function viewVuln(preserve=false) {
  const scrollY=window.scrollY;
  if(!preserve)$('#view').innerHTML='<div class="card"><p class="muted">Reading saved software findings…</p></div>';
  try {
    const data=await api('/api/vuln');if(state.tab!=='vuln')return;
    const cves=data.cves||[],pending=data.pending||[],secCount=pending.filter(p=>p.security).length;
    const isAdmin=state.user&&state.user.admin;
    $('#view').innerHTML=`
      <section class="card software-check-card"><div class="section-heading"><div><span class="eyebrow">STEP 1 · CHECK</span><h2>Check your software for known security issues</h2></div><span class="chip">Read-only check</span></div>
        <p>Compare installed software with published security notices. Start here before deciding whether to install updates.</p>
        <div class="action-panel"><div><strong>Find out what needs attention</strong><p class="muted small">Scanning reads software versions and security notices. It does not attack your website, install updates or block visitors.</p></div><div class="action-buttons">${isAdmin?'<button class="btn primary" data-action="scan-cves">Scan now</button>':'<span class="muted">Ask an administrator to start a scan.</span>'}</div></div>
        ${scanProgressHtml()}
        <p class="muted small">Server: ${esc(data.os?.name||'Unknown')} · Last saved check: ${data.updated?esc(when(data.updated)):'Not checked yet'}</p>
      </section>
      <section class="card"><div class="section-heading"><div><span class="eyebrow">STEP 2 · REVIEW</span><h2>Known software issues</h2></div><span class="chip">${cves.length} finding(s)</span></div>
        <p class="muted">A CVE is a published security issue. These are software-version matches to review, not proof that someone has broken into your server. An empty list does not guarantee safety.</p>
        <div class="scroll"><table><thead><tr><th>Priority</th><th>Software</th><th>Installed version</th><th>Fix listed in notice</th><th>Issue reference (CVE)</th><th>Security notice</th><th>Published</th><th>What it means</th></tr></thead><tbody>${cves.map(c=>`<tr><td>${sev(c.priority==='high'?'high':'medium')}</td><td class="mono">${esc(c.package)}</td><td class="mono">${esc(c.installed||'Not available')}</td><td class="mono">${esc(c.fixed)}</td><td class="mono">${esc(c.cve||'Security update')}</td><td>${esc(c.usn||'Distribution advisory')}</td><td>${esc(c.published||'Not available')}</td><td>${esc(c.summary)}</td></tr>`).join('')||'<tr><td colspan="8" class="muted">No saved findings. Run a scan to check. This does not mean every vulnerability has been ruled out.</td></tr>'}</tbody></table></div>
      </section>
      <section class="card software-update-card"><div class="section-heading"><div><span class="eyebrow">STEP 3 · UPDATE WHEN READY</span><h2>Install available security fixes</h2></div><span class="chip ${state.flags.dry_run?'':'bad'}">${state.flags.dry_run?'Preview mode':'Live changes enabled'}</span></div>
        <p>${secCount} security update(s) are currently offered by the operating system. This action installs offered security updates and checks again. A finding without an available security update may remain.</p>
        <p class="muted small">Updates can affect running services. Use a maintenance window and review the result. ${state.flags.dry_run?'Preview mode is on: no packages will be installed.':'Live mode is on: confirmed updates change installed software.'}</p>
        ${isAdmin?`<div class="update-confirm"><label><input type="checkbox" id="patch-all-confirm"> I understand that live updates can change services on this server.</label><button class="btn ${state.flags.dry_run?'':'danger'}" data-action="patch-all">${state.flags.dry_run?'Preview security fixes':'Install security fixes'}</button></div>`:'<p class="muted">Only an administrator can install updates.</p>'}
        ${state.vulnLast?`<div id="vuln-patch-result">${state.vulnLast}</div>`:''}
      </section>
      <details class="card"><summary>All available software updates · ${pending.length}</summary><p class="muted small">Security updates address known risks. Ordinary updates may add features or other fixes and are not installed by the security-fix action.</p><div class="scroll"><table><thead><tr><th>Software</th><th>New version</th><th>Update source</th><th>Type</th></tr></thead><tbody>${pending.map(p=>`<tr><td>${esc(p.package)}</td><td>${esc(p.version)}</td><td>${esc(p.origin)}</td><td>${p.security?'Security fix':'Other update'}</td></tr>`).join('')||'<tr><td colspan="4">No offered updates were returned by the current check.</td></tr>'}</tbody></table></div></details>`;
    paintScanProgress();if(preserve)window.scrollTo(0,scrollY);
    pollVulnScan();
  }catch (err) { if(err.name==='AbortError')return;if(state.tab==='vuln'){if(preserve)toast('Could not refresh findings: '+err.message,true);else $('#view').innerHTML=`<div class="card"><p class="error">${esc(err.message)}</p><button class="btn" data-action="vuln-retry">Reload saved results</button></div>`;}}
}
async function scanCves(){
  if(state.vulnScan?.state==='running')return;
  state.vulnScan={state:'running',percent:0,message:'Starting the software check…'};paintScanProgress();
  try{state.vulnScan=await api('/api/vuln/scan/start',{method:'POST',body:{}});paintScanProgress();pollVulnScan();}
  catch (err) { if(err.name==='AbortError')return;state.vulnScan={state:'failed',percent:0,message:err.message};paintScanProgress();toast(err.message,true);}
}

function vulnPatchHtml(data) {
  const badge = data.dry_run ? '<span class="badge warn">dry run</span>'
    : (data.ok ? '<span class="badge pass">done</span>' : '<span class="badge fail">failed</span>');
  const pkgs = (data.packages || []).join(', ') || 'none';
  const out = data.install ? (data.install.output_lines || []).join('\n')
    : data.error || '';
  const left = data.remaining_security && data.remaining_security.length
    ? `<p class="mini">Still waiting: ${esc(data.remaining_security.join(', '))}</p>` : '';
  const cves = data.rescan ? `<p class="mini">Rescan found ${esc(data.rescan.count)} CVE row(s).</p>` : '';
  const reboot = data.reboot_needed ? '<p class="mini">A reboot is needed. Restart the host when you are ready.</p>' : '';
  const skipped = data.skipped_cve_packages && data.skipped_cve_packages.length
    ? `<p class="mini">Skipped (no security upgrade offered): ${esc(data.skipped_cve_packages.join(', '))}</p>` : '';
  return `<p><b>Update and fix all</b> ${badge}</p>`
    + (data.message ? `<p class="mini">${esc(data.message)}</p>` : '')
    + `<p class="mini">Packages: ${esc(pkgs)} (${esc(data.count || 0)})</p>`
    + cmdText(data.commands) + cves + left + skipped + reboot
    + (out ? `<pre class="out">${esc(out)}</pre>` : '');
}

async function patchAll() {
  if (!($('#patch-all-confirm') || {}).checked) { toast('Tick the confirm box first.', true); return; }
  if (!confirm('Install available security updates and check again? Live updates may affect running services.')) return;
  toast('Updating packages. This can take a few minutes…');
  try {
    const data = await api('/api/patch/all', { method: 'POST', body: { confirm: true } });
    state.vulnLast = vulnPatchHtml(data);
    if (!data.dry_run) {
      state.flags = (await api('/api/me')).flags || state.flags;
      paintMode();
    }
    toast(data.dry_run ? 'Dry run. Nothing was changed.' : 'Update and fix done.');
    await viewVuln();
  } catch (err) { if(err.name==='AbortError')return;
    state.vulnLast = `<p class="error">${esc(err.message)}</p>`;
    await viewVuln().catch(() => {});
    toast(err.message, true);
  }
}

/* ---------- host ---------- */
async function viewHost() {
  $('#view').innerHTML = `<div class="card"><p class="muted">Reading the host state…</p></div>`;
  await loadHost();
}

async function loadHost() {
  try {
    const data = await api('/api/host');
    state.host = data.host;
    if (data.pending) {
      $('#view').innerHTML = '<div class="card"><h3>Host audit in progress</h3><p class="muted">Collecting host status in the background. This page updates automatically.</p></div>';
      return;
    }
    const host = data.host || {};
    const tools = host.tools || {};
    const chips = [
      ['Firewall (ufw)', tools.ufw_active],
      ['NitroWAF', tools.modsecurity], ['AppArmor', tools.apparmor],
      ['Unattended upgrades', tools.unattended_upgrades],
      ['iptables', tools.iptables], ['ipset', tools.ipset],
      ['Reboot needed', tools.reboot_required],
      ['SSH password auth', tools.ssh_password_auth],
    ];
    $('#view').innerHTML = `
      <div class="card">
        <h3>Host</h3>
        <p>${esc((host.os || {}).name)} · kernel ${esc((host.os || {}).kernel)}
        · load ${esc(host.load || '—')} · up ${esc(host.uptime || '—')}
        · ${esc(host.package_count || 0)} packages</p>
        <div class="row">${chips.map(([name, value]) => `<span class="chip ${value === true ? 'ok' : (value ? 'bad' : '')}">
          ${esc(name)}: ${value === true ? 'on' : (value === false ? 'off' : '?')}</span>`).join('')}</div>
      </div>
      <div class="grid two">
        <div class="card"><h3>Listening ports</h3>
          <div class="table-wrap"><table><thead><tr><th>Port</th><th>Process</th>
          <th>Address</th></tr></thead><tbody>
          ${(host.ports || []).map((p) => `<tr><td class="mono">${esc(p.proto)}/${esc(p.port)}</td>
          <td>${esc(p.process || '—')}</td>
          <td class="mono">${esc(p.addr)}${p.exposed ? ' <span class="badge warn">public</span>' : ''}</td></tr>`).join('')
          || '<tr><td colspan="3" class="muted">No listening port was read.</td></tr>'}
          </tbody></table></div></div>
        <div class="card"><h3>Advice</h3>
          <div class="advice">${(data.advice || []).map(adviceItem).join('') || '<p class="muted">Nothing to do.</p>'}</div>
        </div>
      </div>
      <div class="card"><h3>Host hardening checks</h3>
        <table><thead><tr><th>Check</th><th>Status</th><th>Detail</th><th>Fix</th></tr></thead>
        <tbody>${((host.hardening || {}).checks || []).map((c) => `<tr>
          <td>${esc(c.title)} <span class="muted mono">${esc(c.check_id)}</span></td>
          <td>${sev(c.severity)} ${esc(c.status)}</td><td>${esc(c.detail)}</td>
          <td class="muted">${esc(c.remediation)}</td></tr>`).join('')
          || '<tr><td colspan="4" class="muted">No failed check.</td></tr>'}</tbody></table></div>
      <div class="card"><h3>nginx server blocks · NitroWAF</h3>
        <p class="muted small">Module loaded: ${host.nginx && host.nginx.module_loaded === true ? 'yes' : (host.nginx && host.nginx.module_loaded === false ? 'no' : 'unknown')}.
        Turning NitroWAF on installs a validated Nitro-managed connector include for that block,
        tests with <span class="mono">nginx -t</span>, then reloads nginx. A backup is kept.</p>
        <div class="row"><button class="btn small primary" data-action="nginx-security">Apply security config</button>
          <span class="muted small">Adds the missing headers, method filter, dotfile and secret-file rules, rate limit and TLS settings. nginx is tested first.</span></div>
        <div class="table-wrap"><table><thead><tr><th>Server block</th><th>Listen</th><th>File</th><th>NitroWAF</th><th>Nitro engine</th><th>Rules file</th><th></th></tr></thead>
        <tbody>${((host.nginx || {}).server_blocks || []).map((b) => `<tr>
          <td class="mono">${esc(b.name)}${b.ssl ? ' <span class="badge info">TLS</span>' : ''}</td>
          <td class="mono">${esc(b.listen || '—')}</td>
          <td class="mono small">${esc(b.file || '')}</td>
          <td>${b.modsecurity === 'on' ? '<span class="badge pass">on</span>' : (b.modsecurity === 'off' ? '<span class="badge fail">off</span>' : '<span class="badge warn">unset</span>')}</td>
          <td>${b.nitroengine_on ? '<span class="badge pass">on</span>' : '<span class="badge warn">off</span>'}</td>
          <td>${b.has_rules_file ? 'yes' : 'no'}</td>
          <td>${b.nitroengine_on
            ? `<button class="btn small danger" data-action="nitroengine-toggle" data-index="${esc(b.index)}" data-on="0">Turn off</button>`
            : `<button class="btn small primary" data-action="nitroengine-toggle" data-index="${esc(b.index)}" data-on="1">Turn on</button>`}
</td>
        </tr>`).join('') || '<tr><td colspan="7" class="muted">No server block was read. Is nginx installed here?</td></tr>'}</tbody></table></div>
      </div>
      <div class="card"><h3>nginx SSL (Let's Encrypt)</h3>
        <p class="muted small">certbot: ${host.nginx && host.nginx.certbot_installed ? 'installed' : 'not installed'}.
        Existing certificates are detected from certbot and listed below. Use "Add SSL" on a server block, or fill the fields and issue a certificate.</p>
        <div class="row"><button class="btn small" data-action="ssl-install-certbot">Install certbot</button>
          <button class="btn small" data-action="ssl-renew">Renew certificates</button>
          <button class="btn small" data-action="ssl-enable-renew">Enable auto-renew</button></div>
        <div class="row"><input id="ssl-domains" class="w-lg" placeholder="example.com www.example.com">
          <input id="ssl-email" class="w-md" placeholder="admin@example.com">
          <input id="ssl-webroot" class="w-md" placeholder="webroot (optional)">
          <button class="btn small primary" data-action="ssl-install">Issue / install SSL</button></div>
        <div class="table-wrap"><table><thead><tr><th>Certificate</th><th>Domains</th><th>Expiry</th></tr></thead>
        <tbody>${(((host.nginx || {}).certificates || [])).map((c) => `<tr>
          <td class="mono small">${esc(c.name || '')}</td>
          <td class="mono small">${esc(c.domains || '')}</td>
          <td class="mono small">${esc(c.expiry || '')}</td></tr>`).join('')
          || '<tr><td colspan="3" class="muted">No certificate detected.</td></tr>'}</tbody></table></div>
      </div>
      <div class="card"><h3>nginx checks</h3>
        <table><thead><tr><th>Check</th><th>Status</th><th>Source</th><th>Detail</th></tr></thead>
        <tbody>${((host.nginx || {}).checks || []).map((c) => `<tr>
          <td>${esc(c.title)}</td><td>${sev(c.severity)} ${esc(c.status)}</td>
          <td class="mono small">${esc(c.source || '')}</td><td>${esc(c.detail)}</td></tr>`).join('')
          || '<tr><td colspan="4" class="muted">No failed nginx check.</td></tr>'}</tbody></table></div>
      <div class="card"><h3>Running services</h3>
        <p class="small">${(host.services || []).map((s2) => `<span class="chip">${esc(s2)}</span>`).join(' ')
          || '<span class="muted">None was read.</span>'}</p></div>`;
  } catch (err) { if(err.name==='AbortError')return;
    $('#view').innerHTML = `<div class="card"><p class="error">${esc(err.message)}</p></div>`;
  }
}

async function applyNginxSecurity() {
  if (!confirm('Apply the missing nginx security config and rate limit to every server block? nginx -t runs first.')) return;
  try {
    const data = await api('/api/nginx/security', { method: 'POST', body: { confirm: true } });
    const msgs = (data.messages || []).join(' ');
    toast(msgs || (data.dry_run ? 'Dry run: no changes.' : 'Security config applied.'));
    clearPostureCacheAndReload();
  } catch (err) { if(err.name==='AbortError')return; toast(err.message, true); }
}

async function addSsl(domains) {
  const cleaned = (domains || '').trim();
  const email = prompt('Email for Let\'s Encrypt (used for expiry notices):', '');
  if (email === null) return;
  if (!confirm('Issue a Let\'s Encrypt certificate for ' + cleaned + '?')) return;
  try {
    const data = await api('/api/nginx/ssl/install', { method: 'POST', body: { domains: cleaned, email: email.trim(), confirm: true } });
    const msgs = (data.messages || []).join(' ');
    toast(msgs || (data.dry_run ? 'Dry run: no changes.' : 'SSL installed.'));
    clearPostureCacheAndReload();
  } catch (err) { if(err.name==='AbortError')return; toast(err.message, true); }
}

async function installSsl() {
  const domains = (($('#ssl-domains') || {}).value || '').trim();
  const email = (($('#ssl-email') || {}).value || '').trim();
  const webroot = (($('#ssl-webroot') || {}).value || '').trim();
  if (!domains) { toast('Enter at least one domain.', true); return; }
  if (!confirm('Issue a Let\'s Encrypt certificate for ' + domains + '?')) return;
  try {
    const data = await api('/api/nginx/ssl/install', { method: 'POST', body: { domains, email, webroot: webroot || null, confirm: true } });
    const msgs = (data.messages || []).join(' ');
    toast(msgs || (data.dry_run ? 'Dry run: no changes.' : 'SSL installed.'));
    clearPostureCacheAndReload();
  } catch (err) { if(err.name==='AbortError')return; toast(err.message, true); }
}

async function installCertbot() {
  if (!confirm('Install certbot and the nginx plugin now?')) return;
  try {
    const data = await api('/api/nginx/ssl/install-certbot', { method: 'POST', body: { confirm: true } });
    toast((data.messages || []).join(' ') || 'certbot installed.');
    clearPostureCacheAndReload();
  } catch (err) { if(err.name==='AbortError')return; toast(err.message, true); }
}

async function renewSsl() {
  if (!confirm('Renew all Let\'s Encrypt certificates now?')) return;
  try {
    const data = await api('/api/nginx/ssl/renew', { method: 'POST', body: { confirm: true } });
    toast((data.messages || []).join(' ') || (data.dry_run ? 'Dry run: no changes.' : 'Renew finished.'));
    clearPostureCacheAndReload();
  } catch (err) { if(err.name==='AbortError')return; toast(err.message, true); }
}

async function enableSslAutoRenew() {
  if (!confirm('Enable automatic certificate renewal?')) return;
  try {
    const data = await api('/api/nginx/ssl/enable-renew', { method: 'POST', body: { confirm: true } });
    toast((data.messages || []).join(' ') || 'Auto-renew enabled.');
  } catch (err) { if(err.name==='AbortError')return; toast(err.message, true); }
}

async function toggleNitroWAF(index, on) {
  const verb = on ? 'on' : 'off';
  if (!confirm(`Turn NitroWAF ${verb} for this server block? nginx -t will run, then nginx will reload.`)) return;
  try {
    const data = await api('/api/nginx/modsecurity', { method: 'POST', body: { index: Number(index), on: !!on } });
    const block = data.result && data.result.block;
    const label = block ? `${block.file} · server_name ${block.name}` : 'server block';
    toast(`NitroWAF ${verb} for ${label}. ${data.result.changed ? 'Config changed and nginx reloaded.' : 'Already in that state.'}`);
    clearPostureCacheAndReload();
  } catch (err) { if(err.name==='AbortError')return; toast(err.message, true); }
}
async function toggleNitroEngine(index, on) {
  const verb = on ? 'on' : 'off';
  if (!confirm(`Turn Nitro engine (WAF) ${verb} for this server block? nginx -t will run, then nginx will reload.`)) return;
  try {
    const data = await api('/api/nginx/nitroengine', { method: 'POST', body: { index: Number(index), on: !!on } });
    const block = data.result && data.result.block;
    const label = block ? `${block.file} · server_name ${block.name}` : 'server block';
    toast(`Nitro engine ${verb} for ${label}. ${data.result.changed ? 'Config changed and nginx reloaded.' : 'Already in that state.'}`);
    clearPostureCacheAndReload();
  } catch (err) { if(err.name==='AbortError')return; toast(err.message, true); }
}
/* ---------- control ---------- */
function onoff(v){return v?'<span class="tag on">on</span>':'<span class="tag off">off</span>';}
function cmdText(list){if(!list||!list.length)return'';return `<p class="mini">Commands: ${list.map((c)=>`<span class="mono">${esc(Array.isArray(c)?c.join(' '):c)}</span>`).join(' · ')}</p>`;}
async function viewControl(){$('#view').innerHTML=`<div class="card"><p class="muted">Reading NitroBan, ufw, iptables, ipset and NitroWAF…</p></div>`;await loadControl();}
async function loadControl(force=false){
 try{
  state.ctrlAt=Date.now();
  const d=await api('/api/control'+(force?'?refresh=1':''));
  if(state.tab!=='control')return;
  state.ctrl=d;
  if(d.pending){
    $('#view').innerHTML=`<div class="card"><h2>Defense control</h2><p class="muted">Collecting a verified host snapshot in the background…</p><p>Firewall protection continues independently.</p>${d.collection_error?`<p class="error">${esc(d.collection_error)}</p>`:''}</div>`;
    clearTimeout(state.controlRetry);state.controlRetry=setTimeout(()=>{if(state.tab==='control')loadControl();},1500);return;
  }
  if(d.refreshing){clearTimeout(state.controlRetry);state.controlRetry=setTimeout(()=>{if(state.tab==='control'&&!$('#view input:focus, #view select:focus'))loadControl();},1500);}
  const f2b=d.nitroban||d.fail2ban||{};const ufw=d.ufw||{};const fwd=d.firewalld||{};const ips=d.ipset||{};const ipt=d.iptables||{};
  const eng=(d.nitrowaf||d.modsecurity_engine||{}).engine||'unknown';
  const sshDash=d.ssh||{};const aaDash=d.apparmor||{};const auDash=d.unattended_upgrades||{};
  const openControls=[...document.querySelectorAll('#view details[open]')].map(e=>e.querySelector('summary')?.textContent);
  const dry=d.dry_run?'dry run is ON — buttons only prepare commands':'dry run is OFF — buttons run commands now';
  $('#view').innerHTML=`
   <div class="card"><div class="row"><h3>Defense control</h3><span class="chip ${d.dry_run?'':'bad'}">${esc(dry)}</span><button class="btn small" data-action="ctl-refresh">Refresh</button></div>
   <p class="muted small">Snapshot: ${esc(when(d.collected_at))}${d.stale?' · updating':''}. Log previews show up to 10 WAF records; inspect all current IP rules in Custom.</p>${d.collection_error?`<p class="error">${esc(d.collection_error)}</p>`:''}<p class="muted small">Only admins can run these actions. A backup is kept. nginx is tested before reload. Turn dry run off in Settings only when you can reach this host another way.</p></div>
   <div class="card"><div class="section-heading"><div><h3>NitroBan &amp; NitroWAF rule updates</h3><p class="muted small">Weekly Sunday 03:30 · validated rules, rollback on failure. Upstream engine code is reviewed separately.</p></div><button class="btn small" data-action="security-rules-update">Check &amp; update rules</button></div><div id="security-rules-status" class="muted small">Reading last update…</div></div>
   <div class="ctl-grid">
    <div class="card ctl-card"><h3>NitroBan ${onoff(f2b.active)}</h3>
     <p class="mini">Native response engine · ${esc(f2b.mode||'off')} mode · jails: ${esc((f2b.jails||[]).join(', ')||'none')}</p>
     ${(f2b.jails||[]).map((j)=>{const det=(f2b.detail||{})[j]||{};const ips=det.banned_ips||[];return `<div class="row"><b>${esc(j)}</b> banned ${esc(det.currently_banned||0)} · failed ${esc(det.currently_failed||0)}</div>${ips.map((ip)=>`<div class="row"><span class="mono">${esc(ip)}</span><span class="mini">NitroBan</span><button class="btn small" data-action="f2b-unban-ip" data-jail="${esc(j)}" data-ip="${esc(ip)}">Unban</button></div>`).join('')}`;}).join('')}
     <div class="row"><button class="btn small" data-action="f2b" data-f2b="reload">Sync native policy</button><button class="btn small danger" data-action="f2b-ban">Ban IP…</button></div>
     <p class="mini">Off stops new responses; Detect only records findings; Active response applies qualifying bans. Existing bans keep their expiry.</p>
     <div class="row">${['off','detect','auto'].map(mode=>`<button class="btn small${f2b.mode===mode?' primary':''}" data-action="agent-mode" data-mode="${mode}" aria-pressed="${f2b.mode===mode}">${{off:'Off',detect:'Detect only',auto:'Active response'}[mode]}</button>`).join('')}</div>
     <details><summary class="mini">Raw status</summary><pre class="out">${esc(f2b.raw||'')}</pre></details></div>
    <div class="card ctl-card"><h3>ufw ${onoff(ufw.active)}</h3><p class="mini">${esc(ufw.installed?'installed':'not installed')}</p>
     <div class="row"><button class="btn small primary" data-action="ufw" data-ufw="enable">Enable</button><button class="btn small danger" data-action="ufw" data-ufw="disable">Disable</button></div>
     <div class="row"><input id="ctl-ufw-port" class="w-sm" value="9090"><input id="ctl-ufw-src" class="w-md" placeholder="LAN network e.g. 192.168.56.0/24"><button class="btn small" data-action="ufw-console">Allow console (LAN)</button></div>
     <div class="mini">Blocked</div>
     ${(d.ufw_blocked||[]).map((r)=>`<div class="row"><span class="mono">${esc((r.ips||[]).join(', ')||r.rule)}</span><span class="mini">${esc(r.rule)}</span><button class="btn small" data-action="ufw-unblock-ip" data-ip="${esc((r.ips||[])[0]||'')}">Unblock</button></div>`).join('')||'<p class="muted mini">None.</p>'}
     <details><summary>Allowed rules · ${(d.ufw_allowed||[]).length}</summary>
     ${(d.ufw_allowed||[]).map((r)=>`<div class="row"><span class="mono">${esc((r.ips||[]).join(', ')||r.rule)}</span><span class="mini">${esc(r.rule)}</span><button class="btn small danger" data-action="ufw-unblock-ip" data-ip="${esc((r.ips||[])[0]||'')}">Remove</button></div>`).join('')||'<p class="muted mini">None.</p>'}</details>
     <details><summary class="mini">Rules</summary><pre class="out">${esc((ufw.rules||[]).join('\n')||ufw.raw||'')}</pre></details></div>
    <div class="card ctl-card"><h3>firewalld ${onoff(fwd.active)}</h3><p class="mini">${esc(fwd.installed?'installed':'not installed')} · zone ${esc(fwd.zone||'—')}</p>
     <p class="mini">Open ports: ${esc((fwd.ports||[]).join(', ')||'none')}</p>
     <div class="mini">Rich rules</div>
     ${(fwd.rich_rules||[]).map((r)=>`<p class="mini mono">${esc(r)}</p>`).join('')||'<p class="muted mini">None.</p>'}
     <div class="mini">Agent blocks in firewalld</div>
     ${(d.firewalld_blocked||[]).map((r)=>`<div class="row"><span class="mono">${esc(r.ip)}</span><span class="mini">${esc(r.zone)}</span><button class="btn small" data-action="iptables-unblock" data-ip="${esc(r.ip)}">Unblock</button></div>`).join('')||'<p class="muted mini">None.</p>'}
     <p class="mini">This console inspects all active firewalld zones for timed IP rules. It never starts a second firewall.</p></div>
    <div class="card ctl-card"><h3>iptables</h3><p class="mini">${esc(ipt.installed?'installed':'not installed')}</p>
     <div class="mini">Blocked in ${esc(ipt.chain||'the local chain')}</div>
     ${(d.iptables_blocked||[]).map((r)=>`<div class="row"><span class="mono">${esc(r.ip)}</span><span class="mini">${esc(r.reason)}</span><button class="btn small" data-action="iptables-unblock" data-ip="${esc(r.ip)}">Unblock</button></div>`).join('')||'<p class="muted mini">None.</p>'}
     <div class="mini">Allowed (INPUT)</div>
     ${(d.iptables_allowed||[]).slice(0,20).map((r)=>`<div class="row"><span class="mono">${esc(r.source)}</span><span class="mini">${esc(r.raw)}</span></div>`).join('')||'<p class="muted mini">None.</p>'}
     <pre class="out">${esc((ipt.rules||[]).join('\n')||'No rule read. The chain may be empty.')}</pre>
     <p class="mini">Block and unblock IPs from Custom. Country blocks use ipset below.</p></div>
    <div class="card ctl-card"><h3>ipset</h3><p class="mini">${esc(ips.installed?'installed':'not installed')} · sets: ${esc((ips.sets||[]).join(', ')||'none')}</p>
     ${(ips.sets||[]).map((s)=>`<div class="row"><span class="mono">${esc(s)}</span><span class="tag">${esc(((ips.detail||{})[s]||{}).entries||0)} entries</span><button class="btn small danger" data-action="ipset-destroy" data-name="${esc(s)}">Destroy</button></div>`).join('')}
     <details><summary class="mini">Country blocks</summary>${(d.country_blocks||[]).map((b)=>`<div class="row"><span class="flag">${flag(b.cc)}</span> ${esc(b.cc)} <span class="mini">${esc(b.detail)}</span><button class="btn small" data-action="country-unblock" data-cc="${esc(b.cc)}">Unblock</button></div>`).join('')||'<p class="muted mini">None.</p>'}</details></div>
    <div class="card ctl-card"><h3>NitroWAF engine</h3><p class="mini">Managed policy: <b>${esc(eng)}</b></p>
     <div class="row"><button class="btn small primary" data-action="modsec-engine" data-engine="On">On</button><button class="btn small" data-action="modsec-engine" data-engine="DetectionOnly">Detection only</button><button class="btn small danger" data-action="modsec-engine" data-engine="Off">Off</button></div>
     <p class="mini">Nitro-managed CRS · required ModSecurity runtime. NitroBan remains independent of WAF inspection mode.</p><div class="mini">Recent rejected requests</div>
     ${(d.nitrowaf_blocked||d.modsecurity_blocked||[]).map((r)=>`<div class="row"><span class="mono">${esc(r.ip)}</span><span class="mini">${esc(r.rule_id)} ${esc(r.message)} ${esc(r.uri)}</span><button class="btn small" data-action="source-inspect" data-ip="${esc(r.ip)}">IP rules / evidence</button></div>`).join('')||'<p class="muted mini">None.</p>'}
     <p class="mini">On blocks matching requests. Detection only records evidence. Off disables managed inspection. Per-site switches are on Host. Changes are validated and rolled back on failure.</p></div>
    <div class="card ctl-card"><h3>Defense mode</h3>
     <p class="mini">Nitro engine (WAF) protects server blocks with the Nitro CRS. Turn it on per server block on the Host page.</p>
     <p class="mini">Matching web attacks are rejected inline. NitroBan can apply timed IP bans using the selected firewall. Rate limits help with request floods; upstream DDoS protection remains necessary.</p>
     <div class="row"><a class="btn small primary" href="#host">Open Host to toggle Nitro engine</a><button class="btn small" data-action="ctl-refresh">Refresh status</button></div></div>
<div class="card ctl-card"><h3>SSH ${onoff(sshDash.running)}</h3>
     <p class="mini">${esc(sshDash.installed?'installed':'not installed')} · state ${esc(sshDash.active||'?')} · boot ${esc(sshDash.enabled||'?')} · port ${esc(sshDash.port||22)}
     · password login <b>${esc(sshDash.password_auth||'default')}</b> · root login <b>${esc(sshDash.root_login||'default')}</b></p>
     <div class="row"><button class="btn small" data-action="ssh" data-ssh="test">Test config</button><button class="btn small" data-action="ssh" data-ssh="reload">Reload SSH</button><button class="btn small" data-action="ssh" data-ssh="restart">Restart SSH</button></div>
     <div class="row"><button class="btn small" data-action="ssh-set" data-set="password-auth" data-val="yes">Password login yes</button><button class="btn small danger" data-action="ssh-set" data-set="password-auth" data-val="no">no</button><button class="btn small" data-action="ssh-set" data-set="root-login" data-val="prohibit-password">Root key-only</button><button class="btn small danger" data-action="ssh-set" data-set="root-login" data-val="no">Root no</button></div>
     <div class="row"><input id="ctl-ssh-port" class="w-sm" value="22"><button class="btn small" data-action="ssh-set" data-set="port">Set SSH port</button><button class="btn small" data-action="svc-full" data-svc="ssh" data-act="status">Status</button></div>
     <p class="mini">A config change backs up sshd_config, runs sshd -t, then reloads. On fail the old file is restored. Open the new port in ufw first.</p></div>
    <div class="card ctl-card"><h3>AppArmor ${onoff(aaDash.active)}</h3>
     <p class="mini">${esc(aaDash.installed?'installed':'not installed')} · boot ${esc(aaDash.enabled||'?')} · enforce ${esc(aaDash.enforce||0)} · complain ${esc(aaDash.complain||0)}</p>
     <div class="row"><input id="ctl-aa-profile" class="w-md" placeholder="profile e.g. sshd" value="sshd"><button class="btn small primary" data-action="aa" data-aa="enforce">Enforce</button><button class="btn small" data-action="aa" data-aa="complain">Complain</button><button class="btn small danger" data-action="aa" data-aa="disable-profile">Disable profile</button></div>
     <div class="row"><button class="btn small" data-action="aa" data-aa="restart">Restart</button><button class="btn small" data-action="aa" data-aa="reload">Reload</button><button class="btn small" data-action="aa" data-aa="enable-service">Enable at boot</button><button class="btn small danger" data-action="aa" data-aa="disable-service">Disable</button></div>
     <details><summary class="mini">Raw status</summary><pre class="out">${esc(aaDash.raw||'')}</pre></details></div>
    <div class="card ctl-card"><h3>Unattended upgrades ${onoff(auDash.active)}</h3>
     <p class="mini">${esc(auDash.installed?'installed':'not installed')} · auto security updates <b>${auDash.enabled?'on':'off'}</b></p>
     <div class="row"><button class="btn small primary" data-action="auto" data-auto="enable">Auto patch on</button><button class="btn small danger" data-action="auto" data-auto="disable">off</button><button class="btn small" data-action="auto" data-auto="restart">Restart</button></div>
     <p class="mini">Writes 20auto-upgrades with a backup, then restarts the timers. Security updates install by themselves, with no reboot prompt unless the package needs it.</p>
     <p class="mini">Package lists update: <b>${esc(auDash.update_package_lists||'?')}</b> · unattended upgrade: <b>${esc(auDash.unattended_upgrade||'?')}</b></p></div>
    <div class="card ctl-card"><h3>Services</h3>
     <div class="row"><button class="btn small" data-action="svc" data-svc="nginx" data-act="reload">Reload nginx</button><button class="btn small" data-action="svc" data-svc="nginx" data-act="restart">Restart nginx</button><button class="btn small" data-action="svc" data-svc="nginx" data-act="test">Test nginx</button></div>
     <div class="row"><button class="btn small" data-action="svc" data-svc="ssh" data-act="restart">Restart ssh</button><button class="btn small" data-action="svc" data-svc="console" data-act="restart">Restart console</button></div>
     <div class="row"><button class="btn small" data-action="svc-full" data-svc="apparmor" data-act="status">AppArmor status</button><button class="btn small" data-action="svc-full" data-svc="unattended-upgrades" data-act="status">Auto-upgrades status</button></div>
     <div class="row"><select id="ctl-svc-sel" class="w-md"><option>nginx</option><option>ssh</option><option>console</option><option>ufw</option><option>apparmor</option><option>unattended-upgrades</option></select><button class="btn small" data-action="svc-full" data-act="start">Start</button><button class="btn small danger" data-action="svc-full" data-act="stop">Stop</button><button class="btn small" data-action="svc-full" data-act="enable">Enable</button><button class="btn small danger" data-action="svc-full" data-act="disable">Disable</button></div></div>
    <div class="card ctl-card"><h3>Auto patch (security)</h3><p class="mini">${esc(d.pending_security||0)} security package(s) waiting.</p>
     ${(d.pending||[]).slice(0,12).map((p)=>`<div class="row"><span class="mono">${esc(p.package)}</span><span class="mini">${esc(p.version)}</span></div>`).join('')||'<p class="muted mini">No security package.</p>'}
     <div class="row"><button class="btn small primary" data-action="patch-security">Patch security updates</button></div>
     <label class="mini"><input type="checkbox" id="patch-confirm"> I confirm this patch</label></div>
    <div class="card ctl-card"><h3>Update one service</h3>
     <div class="row"><select id="ctl-pkg" class="w-md"><option>nginx</option><option>ufw</option><option>iptables</option><option>ipset</option><option>python3</option><option>openssl</option><option>openssh-server</option><option>modsecurity-crs</option><option>libnginx-mod-http-modsecurity</option><option>ca-certificates</option><option>apparmor</option><option>unattended-upgrades</option><option>openssh-client</option></select><button class="btn small primary" data-action="update-pkg">Update</button></div>
     <label class="mini"><input type="checkbox" id="update-confirm"> I confirm this update</label></div>
   </div>
   ${state.ctlLast ? `<div class="card" id="ctl-output-card"><h3>Last action</h3><div id="ctl-output">${state.ctlLast}</div></div>` : '<div class="card" id="ctl-output-card" hidden><h3>Last action</h3><div id="ctl-output"></div></div>'}`;
  loadSecurityRuleStatus();
  document.querySelectorAll('.ctl-grid>.ctl-card').forEach(card=>{
    const heading=card.querySelector('h3');
    const header=document.createElement('header');header.className='control-card-header';
    const body=document.createElement('div');body.className='control-card-body';
    body.tabIndex=0;body.setAttribute('role','region');body.setAttribute('aria-label',heading.textContent.trim()+' controls');
    header.append(heading);
    while(card.firstChild)body.append(card.firstChild);
    card.append(header,body);
  });
  document.querySelectorAll('#view details').forEach(e=>{if(openControls.includes(e.querySelector('summary')?.textContent))e.open=true;});
 }catch (err) { if(err.name==='AbortError')return;$('#view').innerHTML=`<div class="card"><p class="error">${esc(err.message)}</p></div>`;}
}
function showCtlOutput(title,result){const lines=(result.results||[]).map((r)=>'$ '+(r.argv||[]).join(' ')+'\n'+(r.output||'')).join('\n\n');const upd=result.install?'\n'+((result.install.output_lines||[]).join('\n')):'';const html=`<p><b>${esc(title)}</b> ${result.dry_run?'<span class="badge warn">dry run</span>':(result.ok?'<span class="badge pass">ok</span>':'<span class="badge fail">failed</span>')}</p>${result.message?`<p class="mini">${esc(result.message)}</p>`:''}${cmdText(result.commands)}<pre class="out">${esc(lines+upd||result.error||'Done.')}</pre>`;state.ctlLast=html;const box=$('#ctl-output-card');const out=$('#ctl-output');if(box&&out){box.removeAttribute('hidden');out.innerHTML=html;box.scrollIntoView({behavior:'smooth',block:'nearest'});}}
async function ctlPost(path,body,title){try{const data=await api(path,{method:'POST',body});showCtlOutput(title,data);if(!data.dry_run){state.flags=(await api('/api/me')).flags||state.flags;paintMode();}toast(data.dry_run?title+' — dry run, nothing was changed.':title+' done.');return data;}catch (err) { if(err.name==='AbortError')return;toast(err.message,true);}}
async function f2bAction(action,jail,ip){const data=await ctlPost('/api/control/nitroban',{action,jail:jail||'sshd',ip:ip||''},'NitroBan '+action);if(data&&!data.dry_run)await loadControl(true);}
async function doPatch(){if(!($('#patch-confirm')||{}).checked){toast('Tick the confirm box first.',true);return;}if(!confirm('Install security updates now?'))return;const data=await ctlPost('/api/patch/security',{confirm:true},'Security patch');if(data&&!data.dry_run)await loadControl();}
async function doUpdatePkg(){if(!($('#update-confirm')||{}).checked){toast('Tick the confirm box first.',true);return;}const pkg=($('#ctl-pkg')||{}).value||'nginx';if(!confirm('Update '+pkg+' now?'))return;const data=await ctlPost('/api/update/package',{package:pkg,confirm:true},'Update '+pkg);if(data&&!data.dry_run)await loadControl();}
async function sshAction(action){if(!confirm('SSH '+action+'?'))return;await ctlPost('/api/control/ssh',{action},'SSH '+action);await loadControl();}
async function sshSet(set,val){let v=val||'';if(set==='port'){v=($('#ctl-ssh-port')||{}).value||'';}if(!v)return;if(!confirm('Set SSH '+set+' to '+v+'?'))return;const body={action:'set-'+set,value:v};await ctlPost('/api/control/ssh',body,'SSH '+set);await loadControl();}
async function aaAction(action){const profile=($('#ctl-aa-profile')||{}).value||'';if(['enforce','complain','disable-profile'].includes(action)&&!profile){toast('Type a profile name first.',true);return;}if(!confirm('AppArmor '+action+(profile?' ('+profile+')':'')+'?'))return;await ctlPost('/api/control/apparmor',{action,profile},'AppArmor '+action);await loadControl();}
async function autoAction(action){if(!confirm('Unattended upgrades '+action+'?'))return;await ctlPost('/api/control/unattended-upgrades',{action},'Unattended upgrades '+action);await loadControl();}
async function svcFull(service,action){const svc=service||($('#ctl-svc-sel')||{}).value||'';if(!svc)return;if(!confirm(action+' '+svc+'?'))return;await ctlPost('/api/control/service-full',{service:svc,action},'Service '+action);await loadControl();}

function clearPostureCacheAndReload() { loadHost(); }

/* ---------- assistant ---------- */

function bandBadge(band) {
  const cls = {act: 'fail', recommend: 'warn', watch: 'info', ignore: 'pass'}[band] || 'info';
  return `<span class="badge ${cls}">${esc(band || '')}</span>`;
}

function detectionWorkspaceHtml(d={}) {
  const network=d.network||{},policy=d.duration||{},fresh=Number(network.heartbeat)>Date.now()/1000-90;
  return `<div class="card" id="detection-workspace"><h3>Detection rules & sensors</h3><p>DVWA · OWASP Juice Shop · bWAPP · OWASP WebGoat: shared web/WAF signatures and explicit coverage limits.</p><button class="btn" data-action="browse-detection-rules">Browse rules / lab modules</button><p>Network sensor: ${esc((network.inline&&network.inline.mode)||'passive IDS')} · ${fresh?'heartbeat current':network.readable?'waiting for current heartbeat':'not running / no EVE log'}<br>Last heartbeat: ${esc(when(Number(network.heartbeat)))}<br>Inbound network signatures: ${esc((network.signatures||0)+' ('+(network.actionable_signatures||0)+' actionable, '+(network.observation_only_signatures||0)+' observation-only, '+(network.drop_signatures||0)+' drop rules)')}<br>Home networks: ${esc((network.home_networks||[]).join(', '))}</p><p class="muted">${esc(network.note||'')}</p><p class="muted">${esc(policy.note||'')}</p>${state.user?.admin ? `<form id="ban-policy-form" class="row"><label>Default block duration (days · 90 = 3 months)<input id="ban-policy-days" type="number" min="1" max="3650" value="${esc(Math.max(1,Math.round(policy.days||90)))}"></label><label>Firewall backend<select id="ban-policy-backend">${['auto','iptables','ufw','firewalld'].map(b=>`<option value="${b}" ${b===policy.backend?'selected':''}>${b}</option>`).join('')}</select></label><button type="submit" class="btn primary">Save duration / backend</button></form>` : `<p>Default block duration: ${esc(policy.days||90)} days</p>`}<p class="error">${esc(policy.fail2ban_sync_error||'')}</p><p class="muted small">Changing backend does not enable a competing firewall or migrate existing leases. Only new IP bans use the new duration.</p></div>`;
}
async function browseDetectionRules(){
  try{
    const data=await api('/api/detection/rules');
    openModal(`<h2>Rules / lab coverage</h2><p class="muted">${esc(data.note)}</p><h3>Lab modules</h3>${Object.entries(data.labs).map(([name,modules])=>`<details><summary>${esc(name)} · ${modules.length} module categories</summary>${modules.map(m=>`<p><strong>${esc(m.name)}</strong><br><code>${esc((m.detection||[]).join(', '))}</code><br>${esc(m.control)}${m.mode?`<br><strong>Coverage: ${esc(m.mode)}</strong>`:""}${m.visibility?`<br><span class="muted">${esc(m.visibility)}</span>`:""}</p>`).join('')}</details>`).join('')}<details><summary>Passive network signature rules · ${Object.keys(data.network_signatures||{}).length} signatures with MITRE ATT&CK mapping</summary><p class="muted">${Object.entries(data.network_signatures||{}).map(([sid,row])=>`<code>${esc(sid)}</code> ${esc(row[1])} — ${esc(row[0])}`).join('<br>')}</p><pre>${esc(data.network_rules||'')}</pre></details><details><summary>Inline IPS drop rules · ${esc((data.ips_rules||'').split('\n').filter(l=>l.startsWith('drop ')).length)} drop rules for web attacks, URL paths and DoS rates</summary><p class="muted">Drop rules apply only when the sensor runs inline (NFQUEUE fail-open). In passive mode they are alerts. Community sources: ${esc((data.community_rules_sources||[]).join(', '))}</p><pre>${esc(data.ips_rules||'')}</pre></details><h3>${data.rules.length} shared signature rules</h3>${data.rules.map(r=>`<details><summary>${esc(r.id)} · ${esc(r.title)} · ${esc(r.severity)}</summary><p>${esc(r.owasp)} ${esc(r.api_owasp)}<br>MITRE ATT&amp;CK: ${esc(r.mitre||'—')}<br>Lab coverage: ${esc((r.labs||[]).slice(0,6).join(', ')||'—')}<br>${r.automatic?'Eligible for evidence-based scoring; not an unconditional ban':'Observe / application context required'}</p><pre>${esc(r.patterns.join('\n'))}</pre><p>${esc(r.mitigation)}</p><button class="btn small" data-action="mitre-detail" data-code="${esc(r.id)}">View MITRE details</button></details>`).join('')}`);
  }catch (err) { if(err.name==='AbortError')return;toast(err.message,true);}
}

function defenseCoordinationHtml(c={}) {
  const workers=c.workers||{}, correlated=c.correlation||{}, feed=c.feed||{}, edge=c.cloudflare||{}, rec=c.reconcile||{};
  const paused=Number(c.pause_until)>Date.now()/1000;
  const layerHealth=c.health||{}, firewallHealth=layerHealth.firewall||{};
  return `<div class="card" id="defense-coordination"><h3>Unified defense coordination</h3><p class="muted">${esc(c.policy||'Background verification is initializing.')}</p><p>${c.pending ? 'Collecting layer status…' : `Verified snapshot ${esc(when(c.at))}${c.stale ? ' · STALE: inspect worker health' : ''}`}</p>
  <div class="grid two"><div><strong>Collection → response → verification</strong><p class="muted">Logs: ${esc(when(Number(workers.ingest_at)))}<br>Response worker: ${esc(when(Number(workers.response_at)))}<br>Native verified rules: ${esc(rec.verified_native_rules||0)}<br>Expired rules removed this pass: ${esc((rec.expired||[]).length)}</p><p class="error">${esc(workers.response_error||workers.coordination_error||'')}</p></div>
  <div><strong>Layer coverage</strong><p>NitroBan: ${(firewallHealth.nitroban_active??firewallHealth.fail2ban_active) ? 'active' : c.pending ? 'checking' : 'not active'}<br>UFW: ${firewallHealth.ufw_active ? 'active' : 'inactive / checking'}<br>NitroWAF: ${esc(layerHealth.modsecurity_engine||'checking')}<br>Feed layer: ${feed.enabled ? 'enabled' : 'disabled / pending'}<br>Cloudflare: ${edge.connected ? (edge.auto_edge ? 'connected · automatic edge response opted in' : 'connected · manual edge control') : 'not connected · origin protection only'}</p><p class="error">${esc(feed.error||edge.error||edge.verification_error||'')}</p></div></div>
  <p>${paused ? `Automatic agent responses paused until ${esc(when(Number(c.pause_until)))} · ${esc(c.pause_reason)}` : 'Automatic agent responses follow selected mode, rate limits and global dry run.'}</p>
  ${state.user?.admin ? `<div class="row"><button class="btn" data-action="defense-pause">Pause agent responses 60 min</button><button class="btn" data-action="defense-resume">Resume agent policy</button></div>` : ''}
  <p class="muted small">Pause and manual-unblock holds apply to this agent. Existing feed rules, native NitroBan jails, country rules and WAF policy remain under their own controls.</p>
  ${(c.holds||[]).length ? `<h4>Manual-unblock holds</h4>${c.holds.map(h=>`<p class="row"><code>${esc(h.ip)}</code><span>until ${esc(when(h.until))}</span>${state.user?.admin ? `<button class="btn small" data-action="defense-clear-hold" data-ip="${esc(h.ip)}">Restore agent response</button>` : ''}</p>`).join('')}` : ''}
  ${(rec.errors||[]).map(e=>`<p class="error">${esc(e)}</p>`).join('')}
  ${(c.gaps||[]).length ? `<h4>Protection gaps / setup</h4>${c.gaps.map(g=>`<p class="muted"><strong>${esc(g.layer)}:</strong> ${esc(g.message)}</p>`).join('')}` : ''}
  <h4>Correlated incidents · ${esc(correlated.hours||1)}h</h4><p class="muted small">${esc(correlated.note||'')}${correlated.bounded ? ' Latest 2,000 events examined; correlation window is bounded.' : ''}</p>
  <div class="table-wrap"><table><thead><tr><th>Source</th><th>Detections / enforcement</th><th>Evidence / layers</th><th></th></tr></thead><tbody>${(correlated.incidents||[]).map(g=>`<tr><td class="mono">${esc(g.ip)}</td><td>${esc(g.detections)} / ${esc(g.enforcement_events)}</td><td>${esc((g.sources||[]).join(', '))}<br>${esc((g.codes||[]).join(', '))}<br><span class="muted small">${esc(g.correlation)} · event IDs ${esc((g.evidence_ids||[]).join(', '))}</span><br>${esc(((c.layers||{})[g.ip]||[]).map(l=>l.owner+': '+l.state+' '+(l.scope||'')).join('; '))}</td><td><button class="btn small" data-action="coord-events" data-ip="${esc(g.ip)}">View evidence</button></td></tr>`).join('') || '<tr><td colspan="4">No recent correlated incident.</td></tr>'}</tbody></table></div></div>`;
}

async function viewAgent() {
  $('#view').innerHTML = `<div class="card"><p class="muted">Reading the AI agent…</p></div>`;
  await loadAgent();
}

async function loadAgent() {
  if (state.tab !== 'agent') return;
  try {
    state.agentAt = Date.now();
    const d = await api('/api/agent/status');
    if(state.tab !== 'agent')return;
    state.agent = d;
    state.flags.agent_mode = d.mode;
    paintMode();
    const h = d.health || {};
    const fw = h.firewall || {};
    const isAdmin = state.user && state.user.admin;
    const candRows = (d.candidates || []).map((c) => `<tr>
      <td class="mono">${esc(c.ip)}${c.feed ? ` <span class="tag">${esc(c.feed)}</span>` : ''}</td>
      <td><b>${esc(c.score)}</b> ${bandBadge(c.band)}</td>
      <td class="muted small">${esc(Object.entries(c.codes || {}).map(([k, v]) => k + '×' + v).join(', '))}</td>
      <td class="muted small">${esc((c.owasp || []).slice(0, 2).join(' · '))}</td>
      <td class="muted small">${esc((c.guards || []).join('; ') || (c.blocked_now ? 'already blocked' : '—'))}</td></tr>`).join('')
      || '<tr><td colspan="5" class="muted">No scored sources in this window.</td></tr>';
    const decRows = (d.recent || []).map((dec) => `<tr>
      <td class="mono">${dec.ts ? esc(when(dec.ts)) : '—'}</td>
      <td class="mono">${esc(dec.ip)}</td>
      <td><b>${esc(dec.score)}</b> ${bandBadge(dec.band)}</td>
      <td><span class="tag">${esc(dec.action)}</span> <span class="mini">${dec.dry_run ? 'dry run' : 'live'}${dec.applied ? ' · applied' : ''}</span></td>
      <td class="muted small">${esc(dec.reason)}</td></tr>`).join('')
      || '<tr><td colspan="5" class="muted">No decisions yet. Run a cycle.</td></tr>';
    const modeNow = d.mode || 'off';
    $('#view').innerHTML = `
    <div class="card"><div class="row"><h3>AI agent</h3>
      <span class="chip ${modeNow === 'off' ? '' : 'bad'}">mode: ${esc(modeNow)}</span>
      <span class="chip ${d.dry_run ? '' : 'bad'}">${d.dry_run ? 'dry run ON — nothing is written' : 'dry run OFF — auto mode writes rules'}</span>
      <button class="btn small" data-action="agent-refresh">Refresh</button></div>
      <p class="muted small">Detect suspicious activity, inspect evidence and coordinate a verified response across your security layers.</p>
      <details><summary>How detection and response work</summary>      <p class="muted small">The agent watches nginx (HTTP/HTTPS access log), sshd, honeypot and enforcement evidence, scores each
      source IP using the same bounded severity, repetition and diversity weights as the CLI.
      Scanner and threat-feed evidence can add context. Enforcement logs never inflate attack scores. The agent
      coordinates firewall (iptables/ufw/firewalld), NitroBan, NitroWAF and SSH checks. Private ranges, live console
      sessions and your allowlist are never acted on. Score ≥ ${esc((d.thresholds || {}).act || 55)} acts in auto mode;
      ${esc((d.thresholds || {}).recommend || 20)}–${esc((d.thresholds || {}).act || 55) - 1} recommends.</p></details></div>
    ${detectionWorkspaceHtml(d.detection)}
    ${defenseCoordinationHtml(d.coordination)}
    <div class="card"><h3>Advisory reasoning</h3>
      <label><input type="checkbox" id="ag-ai-advisory" ${d.intelligent && d.ai_reasoning ? 'checked' : ''}> Enable external-model advisory assessment</label>
      <p class="muted small">Local deterministic assessment works without a model key. Opting in here sends a bounded structured snapshot to your configured model. Log strings are untrusted evidence; model output never executes commands.</p>
      ${d.ai_plan && d.ai_plan.summary ? `<p>${esc(d.ai_plan.summary)}</p><p class="muted small">${esc(d.ai_plan.source)} · ${esc(when(Number(d.ai_at)))}</p>` : '<p class="muted small">No background assessment yet.</p>'}
    </div>
    <div class="card"><h3>Agent control</h3>
      <div class="row">
        <button class="btn small${modeNow === 'off' ? ' primary' : ''}" data-action="agent-mode" data-mode="off" aria-pressed="${modeNow === 'off'}">Off</button>
        <button class="btn small${modeNow === 'detect' ? ' primary' : ''}" data-action="agent-mode" data-mode="detect" aria-pressed="${modeNow === 'detect'}">Detect only</button>
        <button class="btn small${modeNow === 'auto' ? ' primary' : ''}" data-action="agent-mode" data-mode="auto" aria-pressed="${modeNow === 'auto'}">Active response</button>
        <button class="btn small" data-action="agent-run">Run cycle now</button>
      </div>
      <div class="grid two">
        <div>
          <label>Score window (minutes) <input id="ag-window" type="number" min="5" max="1440" value="${esc(d.window_minutes || 60)}"></label>
          <label>Max actions per cycle <input id="ag-max" type="number" min="1" max="50" value="${esc(d.max_actions || 5)}"></label>
          <label>Cooldown per IP (minutes) <input id="ag-cool" type="number" min="5" max="10080" value="${esc(d.cooldown_minutes || 180)}"></label>
        </div>
        <div>
          <p class="muted small">The agent uses the permanent allowlist. Manage entries on the <a href="#allowlist">Allowlist</a> page.</p>
          <label><input type="checkbox" id="ag-modsec" ${d.modsec_escalate ? 'checked' : ''}>
            Escalate NitroWAF DetectionOnly → On during a web attack</label>
          <button class="btn primary" data-action="agent-save">Save agent settings</button>
          <p class="muted small">Last cycle: ${d.last_run ? esc(when(d.last_run)) : 'never'}.
          ${esc(JSON.stringify(d.last_summary || {}))}</p>
        </div>
      </div>
      <p class="muted small">Tools alive: firewall engine ${esc(fw.engine || 'none')},
      NitroBan ${(fw.nitroban_active??fw.fail2ban_active) ? 'active' : 'not active'}, NitroWAF engine ${esc(h.modsecurity_engine || 'unknown')},
      SSH ${((h.ssh || {}).running ? 'running' : 'not running')} (password auth: ${esc((h.ssh || {}).password_auth || 'unknown')}).</p>
    </div>
    <div class="card"><h3>Top scored sources (${esc(d.window_minutes || 60)} min)</h3>
      <div class="table-wrap"><table><thead><tr><th>IP</th><th>Score</th><th>Attacks</th><th>Framework</th><th>Guard</th></tr></thead>
      <tbody>${candRows}</tbody></table></div></div>
    <div class="card"><h3>Recent decisions</h3>
      <div class="table-wrap"><table><thead><tr><th>Time</th><th>IP</th><th>Score</th><th>Action</th><th>Reason</th></tr></thead>
      <tbody>${decRows}</tbody></table></div></div>`;
    const policyForm=$('#ban-policy-form');
    if(policyForm)policyForm.addEventListener('submit',async ev=>{ev.preventDefault();try{const r=await api('/api/ban-policy',{method:'POST',body:{days:Number($('#ban-policy-days').value),backend:$('#ban-policy-backend').value}});state.flags=r.flags;toast(r.fail2ban?.ok ? 'Default ban policy saved and NitroBan synchronized.' : 'Policy saved; inspect NitroBan synchronization warning.');await loadAgent();}catch (err) { if(err.name==='AbortError')return;toast(err.message,true);}});
  } catch (err) { if(err.name==='AbortError')return; toast(err.message, true); }
}

async function agentRunCycle() {
  try {
    const data = await api('/api/agent/run', { method: 'POST', body: { force: true } });
    toast(data.note || 'Agent cycle done.');
    await loadAgent();
  } catch (err) { if(err.name==='AbortError')return; toast(err.message, true); }
}

async function agentSetMode(newMode) {
  // No confirm(): a cancelled dialog used to look like a failed save.
  // The mode is posted immediately and the tab redraws from the server reply.
  // Same save queue as Settings: a blur save from Settings (or a second
  // mode click) waits for the queued saves ahead of it, and the
  // flags.agent_mode compare stops a repeat of the same mode.
  try {
    const data = await enqueueSave(() => (
      newMode === state.flags.agent_mode
        ? Promise.resolve(null)
        : api('/api/agent/settings', { method: 'POST', body: { agent_mode: newMode } })));
    if (!data) return;
    state.flags = data.flags || state.flags;
    paintMode();
    toast('Agent mode: ' + newMode);
    if(state.tab==='control')await loadControl(true);else await loadAgent();
  } catch (err) { if(err.name==='AbortError')return; toast(err.message, true); }
}

function agentBody() {
  return {
    agent_window_minutes: parseInt(($('#ag-window') || {}).value, 10) || 60,
    agent_max_actions: parseInt(($('#ag-max') || {}).value, 10) || 5,
    agent_cooldown_minutes: parseInt(($('#ag-cool') || {}).value, 10) || 180,
    agent_modsec_escalate: $('#ag-modsec') ? $('#ag-modsec').checked : false };
}

function agentSaved() {
  /* state.agent holds the last good server snapshot. A failed save leaves
     it untouched. */
  const a = state.agent || {};
  return {
    agent_window_minutes: a.window_minutes || 60,
    agent_max_actions: a.max_actions || 5,
    agent_cooldown_minutes: a.cooldown_minutes || 180,
    agent_modsec_escalate: !!a.modsec_escalate };
}

async function agentSave(silent) {
  try {
    /* Queued with the mode buttons and Settings saves, and compared
       against the last good snapshot inside the queue, so a blur right
       after a save cannot post the same values twice. state.agent only
       moves on success, so a failed save retries on the next blur.
       silent=true carries a typing save: skip the toast and the redraw
       so focus and cursor stay put. */
    const body = agentBody();
    const data = await enqueueSave(async () => {
      const saved = agentSaved();
      if (['agent_window_minutes', 'agent_max_actions',
           'agent_cooldown_minutes',
           'agent_modsec_escalate'].every((k) => body[k] === saved[k])) return null;
      return api('/api/agent/settings', { method: 'POST', body });
    });
    if (!data) return;
    state.flags = data.flags || state.flags;
    if (data.agent) state.agent = data.agent;
    paintMode();
    if (silent) return;
    toast('Agent settings saved.');
    await loadAgent();
  } catch (err) { if(err.name==='AbortError')return; toast(err.message, true); }
}

/* Typing in an agent number field fires no 'change' until blur, so a
   refresh with focus still in the field would lose the value. Debounced
   valid numbers only, like set-minutes. The save stays on the queue,
   and agentSave skips the redraw, so focus and cursor stay put. Blur via
   'change' clears a pending timer and dedups against the saved
   snapshot, so one value posts once. The allowlist is managed only on
   the Allowlist page, so this tab has no text-only allowlist field. */
let agentSaveTimer = null;
document.addEventListener('input', (ev) => {
  if (!['ag-window', 'ag-max', 'ag-cool'].includes(ev.target.id)) return;
  const value = parseInt(ev.target.value, 10);
  const limits = { 'ag-window': [5, 1440], 'ag-max': [1, 50], 'ag-cool': [5, 10080] };
  const [low, high] = limits[ev.target.id];
  if (!Number.isFinite(value) || value < low || value > high) return;
  clearTimeout(agentSaveTimer);
  agentSaveTimer = setTimeout(() => {
    const el = $(`#${ev.target.id}`);
    const current = el ? parseInt(el.value, 10) : NaN;
    if (!Number.isFinite(current) || current < low || current > high) return;
    agentSave(true);
  }, 500);
});

function viewAssistant() {
  $('#view').innerHTML = `
    <div class="card">
      <h3>Ask the adviser</h3>
      <p class="muted">The adviser reads the live host state and the attack log. Examples:
      “What should I fix first?”, “How do I block a country?”, “Explain the SQL injection events”.</p>
      <div class="chat" id="chat">
        ${state.chat.map((m) => `<div class="msg ${m.role}">${m.role === 'user' ? esc(m.text) : md(m.text)}</div>`).join('')
        || '<div class="msg bot">Ask a question. An AI key is optional; the offline adviser answers common topics.</div>'}
      </div>
      <div class="row" style="margin-top:12px">
        <textarea id="question" placeholder="Write your question…"></textarea>
      </div>
      <div class="row">
        <button class="btn primary" data-action="ask">Send</button>
        <span class="muted small">${state.flags.ai ? 'AI model connected' : 'Offline adviser (no AI key)'}</span>
      </div>
    </div>`;
}
function md(text) {
  return esc(text).replace(/^## (.+)$/gm, '<h2>$1</h2>')
    .replace(/\*\*(.+?)\*\*/g, '<b>$1</b>').replace(/\n/g, '<br>');
}
async function ask() {
  const box = $('#question');
  const question = (box.value || '').trim();
  if (!question) { toast('Write a question first.', true); return; }
  state.chat.push({ role: 'user', text: question });
  box.value = '';
  viewAssistant();
  const body = $('#chat');
  body.insertAdjacentHTML('beforeend', '<div class="msg bot" id="thinking">Thinking…</div>');
  try {
    const data = await api('/api/ask', { method: 'POST', body: { question } });
    state.chat.push({ role: 'bot', text: data.answer });
  } catch (err) { if(err.name==='AbortError')return;
    state.chat.push({ role: 'bot', text: 'Error: ' + err.message });
  }
  viewAssistant();
  body.scrollTop = body.scrollHeight;
}

/* ---------- users ---------- */
async function viewUsers() {
  $('#view').innerHTML = `<div class="card"><p class="muted">Loading users…</p></div>`;
  try {
    const data = await api('/api/users');
    $('#view').innerHTML = `
      <div class="card"><h3>Admin users</h3>
        <div class="table-wrap"><table><thead><tr><th>User</th><th>Role</th>
        <th>Must change</th><th>State</th><th>Last login</th><th></th></tr></thead>
        <tbody>${data.users.map((u) => `<tr>
          <td class="mono">${esc(u.username)}</td>
          <td>${u.is_admin ? '<span class="badge pass">admin</span>' : '<span class="badge info">viewer</span>'}</td>
          <td>${u.must_change ? '<span class="badge warn">yes</span>' : 'no'}</td>
          <td>${u.disabled ? '<span class="badge fail">disabled</span>' : '<span class="badge pass">active</span>'}</td>
          <td class="mono">${u.last_login ? esc(when(u.last_login)) : 'never'}</td>
          <td class="row">
            <button class="btn small" data-action="reset-pass" data-user="${esc(u.username)}">Set password</button>
            <button class="btn small" data-action="toggle-admin" data-user="${esc(u.username)}" data-value="${u.is_admin ? 0 : 1}">${u.is_admin ? 'Remove admin' : 'Make admin'}</button>
            <button class="btn small" data-action="toggle-user" data-user="${esc(u.username)}" data-value="${u.disabled ? 0 : 1}">${u.disabled ? 'Enable' : 'Disable'}</button>
            <button class="btn small danger" data-action="delete-user" data-user="${esc(u.username)}">Delete</button>
          </td></tr>`).join('')}</tbody></table></div>
        <p class="muted small">Password rules: ${esc(data.policy)}</p>
      </div>
      <div class="card"><h3>Add an admin</h3>
        <div class="grid two">
          <div><label>Username <input id="nu-name" autocomplete="off"></label>
            <label>Password <input id="nu-pass" type="password" autocomplete="new-password"></label></div>
          <div><label><input type="checkbox" id="nu-admin" checked> Admin rights</label>
            <label><input type="checkbox" id="nu-change" checked> Must change at first login</label>
            <button class="btn primary" data-action="create-user">Create user</button></div>
        </div>
      </div>
      <div class="card"><h3>Audit log</h3>
        <div class="table-wrap"><table><thead><tr><th>Time</th><th>User</th>
        <th>Action</th><th>Detail</th></tr></thead><tbody>
        ${data.audit.map((a) => `<tr><td class="mono">${esc(a.ts)}</td>
        <td class="mono">${esc(a.username)}</td><td>${esc(a.action)}</td>
        <td class="muted small">${esc(a.detail)}</td></tr>`).join('') || '<tr><td colspan="4" class="muted">Empty.</td></tr>'}
        </tbody></table></div>
      </div>`;
  } catch (err) { if(err.name==='AbortError')return; $('#view').innerHTML = `<div class="card"><p class="error">${esc(err.message)}</p></div>`; }
}

async function createUser() {
  try {
    const data = await api('/api/users/create', { method: 'POST', body: {
      username: $('#nu-name').value, password: $('#nu-pass').value,
      is_admin: $('#nu-admin').checked, must_change: $('#nu-change').checked } });
    toast(data.message || 'User created.');
    await viewUsers();
  } catch (err) { if(err.name==='AbortError')return; toast(err.message, true); }
}

async function resetPassword(username) {
  const password = prompt(`New password for ${username} (14+ chars, upper, lower, digit, symbol):`);
  if (!password) return;
  try {
    const data = await api('/api/users/password', { method: 'POST',
      body: { username, password, must_change: true } });
    toast(data.message || 'Password set.');
  } catch (err) { if(err.name==='AbortError')return; toast(err.message, true); }
}

async function userFlags(username, body) {
  try {
    await api('/api/users/flags', { method: 'POST', body: { username, ...body } });
    await viewUsers();
  } catch (err) { if(err.name==='AbortError')return; toast(err.message, true); }
}

async function deleteUser(username) {
  if (!confirm(`Delete user ${username}?`)) return;
  try {
    await api('/api/users/delete', { method: 'POST', body: { username } });
    toast('User deleted.');
    await viewUsers();
  } catch (err) { if(err.name==='AbortError')return; toast(err.message, true); }
}

/* ---------- user activity archive ---------- */
const activityTime=epoch=>epoch?new Date(epoch*1000).toLocaleString('en-GB',{year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false}):'Not available';
async function viewActivity(){
 if(!state.user?.admin){$('#view').innerHTML='<section class="card">Only administrators can read session and command audit records.</section>';return;}
 $('#view').innerHTML=`<section class="card"><div class="section-heading"><div><span class="eyebrow">SERVER ACCOUNTABILITY</span><h2>User activity audit</h2></div><button class="btn" id="activity-refresh">Refresh</button></div><p class="muted">See recorded SSH, remote and local session events and external commands. Records are archived independently of shell history.</p><div id="activity-health" class="activity-status-grid"></div><p class="muted small">Command arguments can contain passwords or tokens. This page is administrator-only. Collection is best effort; review lost-event counts and source coverage.</p></section>
 <section class="card"><div class="section-heading"><h2>Recording and deletion protection</h2></div><p>Command recording uses Linux Audit. Archive protection blocks updates/deletes through the Nitro database guard and applies append-only flags to existing, supported Bash history files. Turning protection off permits history maintenance; it does not erase the archive.</p><div class="activity-control-grid"><div><h3>Command recording</h3><p class="muted small">External executable launches for logged-in users, including root and sudo. Shell builtins, shell input and terminal passwords are not recorded by this collector.</p><div class="action-buttons"><button class="btn primary" data-activity-control="record-on">Enable recording</button><button class="btn" data-activity-control="record-off">Pause command recording</button></div></div><div><h3>Deletion protection</h3><p class="muted small">Bash history hardening applies to future interactive Bash sessions. Other shells, alternate history files and root bypasses are not prevented. Root can change local policy or delete the database; use a separately administered remote collector for stronger retention.</p><div class="action-buttons"><button class="btn primary" data-activity-control="protect-on">Protect history</button><button class="btn" data-activity-control="protect-off">Allow history maintenance</button></div></div></div><p id="activity-control-result" role="status" class="muted small"></p></section>
 <section class="card"><div class="section-heading"><h2>Logged in now</h2><span class="chip" id="activity-online-count">Checking…</span></div><p class="muted small">Current terminal sessions from the operating system. SSH commands without a terminal may not appear here; use the audit timeline below.</p><div id="activity-online" class="table-wrap"></div></section>
 <section class="card"><h2>Search the audit timeline</h2><form id="activity-filter" class="activity-filter-grid"><label>From · date and time<input id="activity-start" type="datetime-local" step="1"></label><label>To · date and time<input id="activity-end" type="datetime-local" step="1"></label><label>User<input id="activity-user" placeholder="Exact login or effective user" maxlength="128"></label><label>Event type<select id="activity-kind"><option value="">All events</option><option value="login">Login / session opened</option><option value="logout">Logout / session closed</option><option value="command">External command</option><option value="protection">Protection event</option></select></label><label>Search command, IP or session<input id="activity-search" placeholder="e.g. systemctl, 192.0.2.10" maxlength="256"></label><div class="action-buttons"><button class="btn primary" type="submit">Search records</button><button class="btn" type="reset">Clear filters</button></div></form><p class="muted small">Date/time filters use your browser timezone: ${esc(Intl.DateTimeFormat().resolvedOptions().timeZone)}. Seconds are included. Login, session-open and session-close messages are separate source records; do not treat them as unique-user counts.</p><p id="activity-coverage" class="muted small"></p><div id="activity-results" class="activity-records"></div><div class="history-pagination"><button class="btn" id="activity-prev">Previous</button><span id="activity-page">Page 1</span><button class="btn" id="activity-next">Next</button></div></section>`;
 state.activityPage=1;
 $('#activity-filter').onsubmit=e=>{e.preventDefault();loadActivity(1);};
 $('#activity-filter').onreset=()=>setTimeout(()=>loadActivity(1),0);
 $('#activity-refresh').onclick=()=>loadActivity(state.activityPage||1);
 $('#activity-prev').onclick=()=>loadActivity((state.activityPage||1)-1);$('#activity-next').onclick=()=>loadActivity((state.activityPage||1)+1);
 for(const button of document.querySelectorAll('[data-activity-control]'))button.onclick=async()=>{
  const action=button.dataset.activityControl;
  if(!confirm('Apply '+button.textContent.toLowerCase()+'? '+(state.flags.dry_run?'Preview mode is on; changes will only be previewed.':'This changes host audit/history policy.')) )return;
  button.disabled=true;
  try{const result=await api('/api/activity/control',{method:'POST',body:{action}});$('#activity-control-result').textContent=result.dry_run?'Preview only. No host policy changed.':result.ok?'Policy updated. Existing Bash sessions must reconnect for the new profile hook.':'Some files could not be protected. Inspect the details.';if(!result.ok||result.results?.some(r=>r.returncode))openModal('<h2>History protection result</h2><pre>'+esc(JSON.stringify(result,null,2))+'</pre>');await loadActivity(state.activityPage||1);}catch(error){$('#activity-control-result').textContent=error.message;}finally{button.disabled=false;}
 };
 await loadActivity(1);
}
async function loadActivity(page=1){
 if(state.tab!=='activity')return;
 const params=new URLSearchParams({page:String(Math.max(1,page)),user:$('#activity-user').value.trim(),kind:$('#activity-kind').value,search:$('#activity-search').value.trim()});
 for(const key of ['start','end']){const value=$('#activity-'+key).value;if(value)params.set(key,String(new Date(value).getTime()/1000));}
 $('#activity-results').setAttribute('aria-busy','true');
 try{
  const data=await api('/api/activity?'+params);if(state.tab!=='activity')return;state.activityPage=data.page;
  const status=data.status;
  $('#activity-health').innerHTML=[['Command audit',status.state],['Archive deletion guard',status.archive_locked?'Protected':'Maintenance allowed'],['Existing Bash history files',(data.history_protection?.files||[]).filter(f=>f.append_only).length+'/'+(data.history_protection?.files||[]).length+' append-only'],['Kernel lost events',String(status.lost)],['Last collection',activityTime(status.last_collection)]].map(([label,value])=>'<div><span class="muted small">'+esc(label)+'</span><strong>'+esc(value)+'</strong></div>').join('');
  $('#activity-coverage').textContent=(data.first_record?'Earliest archived record: '+activityTime(data.first_record)+'. ':'No archived records yet. ')+(status.error||status.warning||'New records are collected in the background about every five seconds. Refresh to retrieve them.')+(status.immutable?' Kernel audit rules are immutable; changing recording requires a reboot.':'');
  const online=data.logged_in?.users||[];$('#activity-online-count').textContent=online.length+' terminal session(s)';
  $('#activity-online').innerHTML='<table><thead><tr><th>User</th><th>Terminal</th><th>Remote address</th><th>Login time · OS format</th></tr></thead><tbody>'+online.map(r=>`<tr><td>${esc(r.user)}</td><td>${esc(r.tty)}</td><td>${esc(r.ip||'Local or unavailable')}</td><td>${esc(r.when)}</td></tr>`).join('')+(online.length?'':'<tr><td colspan="4">No terminal sessions reported. This does not rule out non-interactive remote access.</td></tr>')+'</tbody></table>';
  $('#activity-results').innerHTML=data.rows.map(r=>`<article class="activity-record"><div class="activity-record-head"><div><span class="chip">${esc(r.kind)}</span><strong>${esc(r.username||'Unknown user')}${r.effective_user&&r.effective_user!==r.username?' → '+esc(r.effective_user):''}</strong></div><time>${esc(activityTime(r.epoch))}</time></div><div class="activity-record-facts"><span>Source: ${esc(r.source)}</span><span>Remote: ${esc(r.remote&&r.remote!=='?'?r.remote:'Not recorded')}</span><span>Session: ${esc(r.session||'Not recorded')} · TTY: ${esc(r.tty||'Not recorded')}</span><span>Result: ${esc(r.result||'Unknown')}</span></div>${r.command?'<pre class="activity-command">'+esc(r.command)+'</pre>':''}<div class="action-buttons"><button class="btn small" data-activity-evidence="${r.id}">View evidence</button></div></article>`).join('')||'<p class="muted">No matching archived records. Older command activity cannot be reconstructed if it was never recorded.</p>';
  $('#activity-page').textContent='Page '+data.page+' of '+data.pages+' · '+data.total+' records · 50 per page';$('#activity-prev').disabled=data.page<=1;$('#activity-next').disabled=data.page>=data.pages;
  for(const button of document.querySelectorAll('[data-activity-evidence]'))button.onclick=async()=>{try{const result=await api('/api/activity?id='+button.dataset.activityEvidence),r=result.record;openModal('<h2>User activity evidence</h2><div class="attack-evidence-grid"><section class="evidence-panel"><h3>Recorded identity</h3><p>Login user: '+esc(r.username||'Not recorded')+'</p><p>Effective user: '+esc(r.effective_user||'Not recorded')+'</p><p>Timestamp: '+esc(activityTime(r.epoch))+'</p><p>Session: '+esc(r.session||'Not recorded')+'</p><p>Working directory: '+esc(r.cwd||'Not recorded')+'</p><p>Executable: '+esc(r.executable||'Not recorded')+'</p></section><section class="evidence-panel"><h3>Command / original source evidence</h3><pre>'+esc(r.command||r.evidence)+'</pre></section><section class="evidence-panel evidence-wide"><h3>Original log</h3><pre>'+esc(r.evidence)+'</pre></section></div>',{title:'User activity evidence'});}catch(error){toast(error.message,true);}};
 }catch(error){toast(error.message,true);}finally{if($('#activity-results'))$('#activity-results').removeAttribute('aria-busy');}
}

/* ---------- os audit ---------- */
let auditUsers = null, auditProtection = null;
function osUserLoginCandidate(user) {
  const shell = String(user.shell || '').trim();
  const name = shell.split('/').pop();
  const uid = Number(user.uid);
  return Boolean(shell && shell.startsWith('/') && !['nologin','false','sync','shutdown','halt'].includes(name)
    && Number.isInteger(uid) && (uid === 0 || (uid >= 1000 && uid !== 65534)));
}

async function viewAudit() {
  $('#view').innerHTML = `<div class="card"><p class="muted">Loading OS users and sessions…</p></div>`;
  try {
    const data = await api('/api/os-users');
    auditUsers = data.os_users;
    auditProtection = data.protection;
    const users = data.os_users.users || [];
    const logged = data.logged_in.users || [];
    const p = data.protection || {};
    $('#view').innerHTML = `
      <div class="card"><h3>OS users (${esc(data.os_users.count)})</h3>
        <p class="muted small">Accounts in /etc/passwd. <span class="os-user-key" aria-hidden="true"></span> Blue rows identify root or regular-UID accounts with a potential interactive login shell. This does not verify human ownership, password/key access, or SSH permission.</p>
        <div class="table-wrap"><table><thead><tr><th>User</th><th>UID</th><th>Home</th><th>Shell</th><th>Type</th></tr></thead>
        <tbody>${users.map((u) => `<tr class="${osUserLoginCandidate(u)?'os-user-interactive':''}">
          <td class="mono">${esc(u.username)}</td><td class="mono">${esc(u.uid)}</td>
          <td class="mono small">${esc(u.home)}</td><td class="mono small">${esc(u.shell)}</td>
          <td>${osUserLoginCandidate(u) ? '<span class="badge info">Potential interactive account</span>' : u.system ? '<span class="badge info">System account</span>' : '<span class="badge">No interactive shell identified</span>'}</td>
        </tr>`).join('') || '<tr><td colspan="5" class="muted">None.</td></tr>'}</tbody></table></div>
      </div>
      <div class="card"><h3>Logged in now (${esc(data.logged_in.count)})</h3>
        <div class="table-wrap"><table><thead><tr><th>User</th><th>TTY</th><th>From</th><th>Since</th></tr></thead>
        <tbody>${logged.map((u) => `<tr>
          <td class="mono">${esc(u.user)}</td><td class="mono">${esc(u.tty)}</td>
          <td class="mono">${esc(u.ip || '—')}</td><td class="mono">${esc(u.when)}</td>
        </tr>`).join('') || '<tr><td colspan="4" class="muted">No one is logged in.</td></tr>'}</tbody></table></div>
      </div>
      <div class="card"><h3>Login history filter</h3>
        <div class="row">
          <input id="ah-user" class="w-md" placeholder="Username (empty = all)">
          <input id="ah-day" class="w-sm" type="number" min="1" max="31" placeholder="Day">
          <input id="ah-month" class="w-sm" type="number" min="1" max="12" placeholder="Month">
          <input id="ah-year" class="w-sm" type="number" min="2000" max="2100" placeholder="Year">
          <label class="mini"><input type="checkbox" id="ah-all"> all users</label>
          <button class="btn primary" data-action="load-login">Show logins</button>
        </div>
        <div class="table-wrap" style="margin-top:10px"><table><thead><tr><th>User</th><th>TTY</th>
        <th>From</th><th>Login</th><th>Logout</th><th>Duration</th></tr></thead>
        <tbody id="login-rows"><tr><td colspan="6" class="muted">Press “Show logins”.</td></tr></tbody></table></div>
      </div>
      <div class="card"><h3>Command history filter</h3>
        <div class="row">
          <input id="ac-user" class="w-md" placeholder="Username (empty = all human users)">
          <input id="ac-day" class="w-sm" type="number" min="1" max="31" placeholder="Day">
          <input id="ac-month" class="w-sm" type="number" min="1" max="12" placeholder="Month">
          <input id="ac-year" class="w-sm" type="number" min="2000" max="2100" placeholder="Year">
          <button class="btn primary" data-action="load-cmd">Show commands</button>
        </div>
        <div class="table-wrap" style="margin-top:10px"><table><thead><tr><th>When</th><th>User</th>
        <th>Command</th></tr></thead>
        <tbody id="cmd-rows"><tr><td colspan="3" class="muted">Press “Show commands”.</td></tr></tbody></table></div>
      </div>
      <div class="card"><h3>History tamper protection</h3>
        <p class="mini">State: ${p.on ? '<span class="badge pass">ON</span>' : '<span class="badge fail">OFF</span>'} · profile script: ${p.profile_script ? 'yes' : 'no'}
        · append-only history files: ${p.files ? p.files.filter((f) => f.append_only).length + '/' + p.files.length : '0/0'}</p>
        <div class="table-wrap"><table><thead><tr><th>File</th><th>Flags</th><th>Append-only</th></tr></thead>
        <tbody>${(p.files || []).map((f) => `<tr>
          <td class="mono small">${esc(f.path)}</td><td class="mono">${esc(f.flags)}</td>
          <td>${f.append_only ? '<span class="badge pass">yes</span>' : '<span class="badge fail">no</span>'}</td>
        </tr>`).join('') || '<tr><td colspan="3" class="muted">No history file found.</td></tr>'}</tbody></table></div>
        <div class="row" style="margin-top:8px">
          ${state.user && state.user.admin ? `
          <button class="btn primary" data-action="hist-prot" data-val="on">Turn ON</button>
          <button class="btn danger" data-action="hist-prot" data-val="off">Turn OFF</button>` : '<span class="muted small">Admin only.</span>'}
        </div>
        <p class="muted small">ON sets append-only flags on supported existing .bash_history files and installs
        a shell history-protection hook installed on the host, which appends history in future interactive Bash sessions. Shell builtins may still clear in-memory history. Root and alternate shells can bypass this policy. OFF removes the managed hardening. Independent command audit is available in User activity.</p>
      </div>`;
  } catch (err) { if(err.name==='AbortError')return; $('#view').innerHTML = `<div class="card"><p class="error">${esc(err.message)}</p></div>`; }
}

async function loadLoginHistory() {
  const user = ($('#ah-user') || {}).value || '';
  const day = ($('#ah-day') || {}).value || '';
  const month = ($('#ah-month') || {}).value || '';
  const year = ($('#ah-year') || {}).value || '';
  const all = $('#ah-all') && $('#ah-all').checked;
  const q = new URLSearchParams({ user: user.trim(), all: all ? '1' : '0' });
  if (day) q.set('day', day);
  if (month) q.set('month', month);
  if (year) q.set('year', year);
  const rows = $('#login-rows');
  if (rows) rows.innerHTML = '<tr><td colspan="6" class="muted">Loading…</td></tr>';
  try {
    const data = await api('/api/login-history?' + q.toString());
    if (rows) rows.innerHTML = (data.rows || []).map((r) => `<tr>
      <td class="mono">${esc(r.user)}</td><td class="mono">${esc(r.tty)}</td>
      <td class="mono">${esc(r.host)}</td><td class="mono">${esc(r.login)}</td>
      <td class="mono">${esc(r.logout)}</td><td class="mono">${esc(r.duration)}</td>
    </tr>`).join('') || '<tr><td colspan="6" class="muted">No login record.</td></tr>';
  } catch (err) { if(err.name==='AbortError')return; if (rows) rows.innerHTML = `<tr><td colspan="6" class="muted">${esc(err.message)}</td></tr>`; }
}

async function loadCommandHistory() {
  const user = ($('#ac-user') || {}).value || '';
  const day = ($('#ac-day') || {}).value || '';
  const month = ($('#ac-month') || {}).value || '';
  const year = ($('#ac-year') || {}).value || '';
  const q = new URLSearchParams({ user: user.trim() });
  if (day) q.set('day', day);
  if (month) q.set('month', month);
  if (year) q.set('year', year);
  const rows = $('#cmd-rows');
  if (rows) rows.innerHTML = '<tr><td colspan="3" class="muted">Loading…</td></tr>';
  try {
    const data = await api('/api/command-history?' + q.toString());
    if (rows) rows.innerHTML = (data.rows || []).map((r) => `<tr>
      <td class="mono">${esc(r.when)}</td><td class="mono">${esc(r.user)}</td>
      <td class="mono">${esc(r.command)}</td>
    </tr>`).join('') || '<tr><td colspan="3" class="muted">No command found.</td></tr>';
  } catch (err) { if(err.name==='AbortError')return; if (rows) rows.innerHTML = `<tr><td colspan="3" class="muted">${esc(err.message)}</td></tr>`; }
}

async function toggleHistoryProtection(val) {
  if (!confirm('Change history tamper protection to ' + val.toUpperCase() + '?')) return;
  try {
    const data = await api('/api/history-protection/set', { method: 'POST', body: { action: val } });
    toast(data.dry_run ? 'Prepared (dry run).' : 'Done: ' + val);
    await viewAudit();
  } catch (err) { if(err.name==='AbortError')return; toast(err.message, true); }
}

/* ---------- permanent allowlist ---------- */
const ALLOW_STATE_LABELS = {
  applied: 'Applied', verified: 'Verified', 'configuration-tested': 'Validated',
  'reload-requested': 'Reload requested', 'configured-inactive': 'Configured · service inactive',
  'not-configured': 'Not configured', 'not-installed': 'Not installed', inactive: 'Inactive',
  'not-applied': 'Not applied yet', stale: 'Stale · save again', failed: 'Failed', error: 'Failed'
};

async function viewAllowlist() {
  try {
    const d = await api('/api/allowlist');
    if (state.tab !== 'allowlist') return;
    const admin = !!(d.can_edit && state.user && state.user.admin);
    const entries = (d.entries || []);
    const rows = entries.map(ip => `<tr><td class="mono">${esc(ip)}</td>${admin ? `<td><button class="btn small danger" data-al-remove="${esc(ip)}">Remove</button></td>` : ''}</tr>`).join('')
      || `<tr><td colspan="${admin ? 2 : 1}" class="muted">No permanent allowlist entries.</td></tr>`;
    const layers = Object.entries(d.layers || {}).map(([key, item]) => {
      const code = String(item.state || 'not-applied');
      const cls = ['applied', 'verified', 'configuration-tested'].includes(code) ? 'pass'
        : code === 'reload-requested' ? 'info'
        : ['not-applied', 'stale', 'failed', 'error'].includes(code) ? 'fail' : 'warn';
      const details = [item.detail, item.note, item.error, item.validated ? 'Validation passed' : ''].filter(Boolean).join(' · ');
      const count = item.count !== undefined ? ` · ${esc(item.count)} entr${Number(item.count) === 1 ? 'y' : 'ies'}` : '';
      return `<tr><td><strong>${esc(item.name || key)}</strong></td><td><span class="badge ${cls}">${esc(ALLOW_STATE_LABELS[code] || code)}</span></td><td>${esc(details || '—')}${item.stale ? ' <span class="badge fail">stale</span>' : ''}</td><td class="muted small">${item.at ? esc(when(Number(item.at))) : '—'}${count}</td></tr>`;
    }).join('');
    $('#view').innerHTML = `
      <div class="card"><div class="section-heading"><h3>Permanent allowlist</h3>
        <div class="row"><span class="chip ${d.dry_run ? '' : 'bad'}">${d.dry_run ? 'Dry run · preview only' : 'Live · rules applied'}</span><button class="btn small" id="al-refresh">Refresh status</button></div></div>
        <p class="muted">${esc(d.note)}</p>
        ${d.report && d.report.error ? `<p class="error">Last apply failed: ${esc(d.report.error)}</p>` : ''}
        ${d.report && (d.report.rollback_errors || []).length ? `<p class="error">Rollback notes: ${esc(d.report.rollback_errors.join('; '))}</p>` : ''}
        ${admin ? `<form id="al-add-form" class="row"><label>IP addresses, CIDR or ranges<textarea id="al-new" rows="3" maxlength="16384" placeholder="203.0.113.10, 198.51.100.20&#10;2001:db8::10" required></textarea></label><button class="btn primary" type="submit">Add and apply</button></form><p class="muted small">Add one IPv4/IPv6 address, comma-separated entries, or one entry per line. CIDR blocks and inclusive start-end ranges are also supported. Up to ${esc(d.max_ips)} entries. Each change is stored in the database and applied to every available layer. Nitro-owned firewall bans for added addresses are removed automatically.</p>` : '<p class="muted small">Only administrators can change this allowlist. This view is read-only.</p>'}
        <p id="al-message" role="status" aria-live="polite"></p>
      </div>
      <div class="card"><h3>Allowlist entries · ${esc(d.count || 0)}</h3>
        <div class="table-wrap"><table><thead><tr><th>IP address / network</th>${admin ? '<th></th>' : ''}</tr></thead><tbody>${rows}</tbody></table></div>
      </div>
      <div class="card"><h3>Layer apply and validation status</h3>
        <p class="muted small">Last apply: ${d.report && d.report.at ? esc(when(Number(d.report.at))) : 'not applied yet'}. Validation covers nginx -t for NitroWAF, suricata -T for Suricata, kernel rule checks for firewalls and the NitroBan guard policy.</p>
        <div class="table-wrap"><table><thead><tr><th>Layer</th><th>State</th><th>Validation / detail</th><th>Updated</th></tr></thead><tbody>${layers}</tbody></table></div>
      </div>`;
    const applyEntries = async (next, okMessage) => {
      if (!confirm('Apply this permanent allowlist change to NitroBan, NitroWAF, firewall and Suricata? Nitro-owned firewall bans for added entries will be removed.')) return;
      const buttons=[...$('#view').querySelectorAll('button')];buttons.forEach(b=>b.disabled=true);
      if($('#al-message'))$('#al-message').textContent='Validating and applying exceptions to the available defense layers…';
      try {
        const r = await api('/api/allowlist', {method: 'POST', body: {entries: next, revision: d.revision}});
        toast(r.dry_run ? 'Dry run: allowlist preview only; nothing was applied.' : okMessage);
        if(state.tab==='allowlist')await viewAllowlist();
      } catch (err) { if(err.name==='AbortError')return; toast(err.message, true);if($('#al-message'))$('#al-message').textContent=err.message; }
      finally{buttons.forEach(b=>b.disabled=false);}
    };
    const form = $('#al-add-form');
    if (form) form.onsubmit = async ev => {
      ev.preventDefault();
      const value = (($('#al-new') || {}).value || '').trim();
      if (!value) return;
      await applyEntries([...entries, value], 'Allowlist entry added and applied.');
    };
    document.querySelectorAll('[data-al-remove]').forEach(btn => {
      btn.onclick = async () => {
        const ip = btn.dataset.alRemove;
        if (!confirm('Remove ' + ip + ' from the permanent allowlist?')) return;
        await applyEntries(entries.filter(v => v !== ip), 'Allowlist entry removed and policy restored.');
      };
    });
    const refresh = $('#al-refresh');
    if (refresh) refresh.onclick = () => viewAllowlist();
  } catch (err) { if(err.name==='AbortError')return;
    if (state.tab === 'allowlist') $('#view').innerHTML = `<div class="card error">${esc(err.message)}</div>`;
  }
}

/* ---------- settings ---------- */
function viewSettings() {
  const f = state.flags;
  const vt = f.vt ? 'Saved. Leave empty to keep it.' : 'Paste your VirusTotal API key.';
  $('#view').innerHTML = `
    <section class="http3-settings" aria-labelledby="http3-title"><div class="section-heading"><div><h2 id="http3-title">QUIC / HTTP/3</h2><p class="muted small">Two separate protocol controls. Off disables HTTP/3 negotiation; normal TCP-based HTTPS keeps its existing settings.</p></div></div><div class="grid two http3-controls">
    <section class="card protocol-card"><div class="section-heading"><h3>${glyph('firewall')} Origin HTTP/3</h3><span class="chip" id="quic-state">Checking…</span></div><p>Direct visitors → this nginx origin.</p><p class="muted small">Control the HTTP/3 protocol in the web server. This does not create a UDP/443 firewall block or change Cloudflare.</p><div class="protocol-controls"><label>HTTP/3<select id="quic-value" disabled><option value="off">Off · disable HTTP/3</option><option value="on">On · enable HTTP/3</option></select></label><button class="btn primary" id="quic-save" type="button" disabled>Apply</button><button class="btn" id="quic-refresh" type="button">Refresh</button></div><p id="quic-result" class="muted small" role="status" aria-live="polite">Checking nginx protocol support and configuration…</p><p class="muted small">On requires a compatible nginx HTTP/3 module and existing TLS/QUIC listeners. Site-owned overrides and advertisements need explicit review. Changing the protocol does not automatically install or upgrade nginx.</p></section>
    <section class="card protocol-card"><div class="section-heading"><h3>${glyph('cloud')} Cloudflare HTTP/3</h3><span class="chip" id="cf-http3-state">Checking…</span></div><p>Visitors → Cloudflare edge.</p><p class="muted small">Use Cloudflare’s actual HTTP/3 zone setting. This applies to the connected zone’s proxied websites; origin connections have a separate control.</p><div class="protocol-controls"><label>HTTP/3<select id="cf-http3-value" disabled><option value="off">Off · disable HTTP/3</option><option value="on">On · enable HTTP/3</option></select></label><button class="btn primary" id="cf-http3-save" type="button" disabled>Apply</button><button class="btn" id="cf-http3-refresh" type="button">Refresh</button></div><p id="cf-http3-result" class="muted small" role="status" aria-live="polite">Reading Cloudflare’s setting…</p><p class="muted small">Requires Zone Settings Read/Edit token permissions and edge control enabled. <a href="#cloudflare">Manage Cloudflare connection</a></p></section>
    </div><p class="muted small">Global dry run previews changes. Status is read from nginx or Cloudflare; unknown or unsupported states are never displayed as enabled. Existing connections may take time to drain.</p></section>
    <div class="card"><h3>Live monitoring sources</h3>
      <p class="muted small">Default system logs are discovered automatically. Add custom firewall or WAF logs, one absolute path per line inside /var/log.</p>
      <label>Additional log paths<textarea id="set-monitor-paths" rows="3" placeholder="/var/log/nginx/site-error.log">${esc(f.monitor_log_paths || '')}</textarea></label>
      <button class="btn" id="save-monitor-paths" type="button">Save log sources</button></div>
    <div class="card"><h3>Response</h3>
      <div class="grid two">
        <div>
          <label><input type="checkbox" id="set-dry" ${f.dry_run ? 'checked' : ''}>
            Dry run (write no firewall rule)</label>
          <label>Default block time (minutes)
            <input id="set-minutes" type="number" min="1" value="${esc(f.ban_minutes || 129600)}"></label>
          <button class="btn primary" data-action="save-response">Save response settings</button>
          <label>AI agent mode
            <select id="set-agent-mode">
              <option value="off" ${f.agent_mode === 'off' ? 'selected' : ''}>Off — agent does nothing</option>
              <option value="detect" ${f.agent_mode === 'detect' ? 'selected' : ''}>Detect — score and record only</option>
              <option value="auto" ${f.agent_mode === 'auto' ? 'selected' : ''}>Active response — block high scores</option>
            </select></label>
          <p class="muted small">Full agent control is on the AI agent tab. Dry run and
          agent mode save as soon as you change them — no separate button press needed.</p>
        </div>
        <div>
          <p class="muted small">Dry run is the safe default. Records and commands are prepared
          but no iptables rule is written. Turn dry run off only when you can reach the host
          another way.</p>
        </div>
      </div>
    </div>
    <div class="card"><h3>VirusTotal</h3>
      <label>API key <input id="set-vt" type="password" placeholder="${esc(vt)}"></label>
      <button class="btn" data-action="save-vt">Save key</button>
      ${f.vt ? '<button class="btn" data-action="clear-vt">Remove saved key</button>' : ''}
      <span class="muted small" data-busy="vt" hidden>Saving…</span>
    </div>
    <div class="card"><h3>AI model (optional)</h3>
      <div class="grid two">
        <div><label>API key <input id="set-ai" type="password" placeholder="OpenAI compatible key"></label>
          <label>Base URL <input id="set-ai-url" placeholder="https://api.openai.com/v1"></label></div>
        <div><label>Model <input id="set-ai-model" placeholder="gpt-4o-mini"></label>
          <button class="btn" data-action="save-ai">Save AI settings</button>
          ${f.ai ? '<button class="btn" data-action="clear-ai">Remove saved key</button>' : ''}
          <span class="muted small" data-busy="ai" hidden>Saving…</span>
          <p class="muted small">${f.ai ? 'A key is saved. ' : ''}Without a key the console uses the offline adviser.</p></div>
      </div>
    </div>
    <div class="card"><h3>Telegram alerts</h3>
      <p class="muted small">Send a clear alert to Telegram when Nitro blocks or bans a high or critical attack. Each alert shows date and time, source, destination, target, behavior, attack URL, attack log, MITRE ATT&CK method and evidence.</p>
      <div class="grid two">
        <div>
          <label><input type="checkbox" id="set-telegram-on" ${f.telegram_enabled ? 'checked' : ''}> Send automatic alerts</label>
          <label>Bot token <input id="set-telegram-token" type="password" placeholder="${esc(f.telegram_token ? 'Saved. Leave empty to keep it.' : 'Bot token from @BotFather')}"></label>
          <label>Telegram chat IDs (one per line or comma separated)<textarea id="set-telegram-chats" rows="3" placeholder="-1001234567890&#10;@yourgroup">${esc(f.telegram_chat_ids || '')}</textarea></label>
          <label>Minimum severity
            <select id="set-telegram-severity">
              <option value="high" ${f.telegram_min_severity !== 'critical' ? 'selected' : ''}>High and critical</option>
              <option value="critical" ${f.telegram_min_severity === 'critical' ? 'selected' : ''}>Critical only</option>
            </select></label>
          <button class="btn primary" data-action="save-telegram">Save Telegram settings</button>
          ${f.telegram_token ? '<button class="btn" data-action="clear-telegram">Remove saved token</button>' : ''}
          <button class="btn" data-action="test-telegram">Send test message</button>
          <span class="muted small" data-busy="telegram" hidden>Saving…</span>
        </div>
        <div>
          <p class="muted small">Create a bot with @BotFather, then add the bot to each group. Use a group chat ID (starts with -100...) or a public @channel name. Alerts are plain text and include attack evidence, so send them only to private trusted chats.</p>
          ${f.telegram_last_error ? `<p class="error small">Last Telegram error: ${esc(f.telegram_last_error)}</p>` : ''}
          ${f.telegram_last_ok ? `<p class="muted small">Last message sent: ${esc(when(Number(f.telegram_last_ok)))}</p>` : ''}
        </div>
      </div>
    </div>
    <div class="card"><h3>Wazuh SIEM</h3>
      <p class="muted small">Write high and critical attack logs and evidence as JSON lines for the Wazuh agent. Each alert includes the Nitro hostname and uptime. A status event is written every minute so Wazuh always shows the current hostname and uptime.</p>
      <div class="grid two">
        <div>
          <label><input type="checkbox" id="set-wazuh-on" ${f.wazuh_enabled ? 'checked' : ''}> Send high/critical events to Wazuh</label>
          <label>Minimum severity
            <select id="set-wazuh-severity">
              <option value="high" ${f.wazuh_min_severity !== 'critical' ? 'selected' : ''}>High and critical</option>
              <option value="critical" ${f.wazuh_min_severity === 'critical' ? 'selected' : ''}>Critical only</option>
            </select></label>
          <label>Wazuh events file (JSON lines) <input id="set-wazuh-file" value="${esc(f.wazuh_events_file || '/var/log/nitro/wazuh-events.jsonl')}"></label>
          <button class="btn primary" data-action="save-wazuh">Save Wazuh settings</button>
          <button class="btn" data-action="test-wazuh">Send test event</button>
          <span class="muted small" data-busy="wazuh" hidden>Saving…</span>
        </div>
        <div>
          <p class="muted small">On this host, configure the Wazuh agent to read this file with log_format json. Add deploy/wazuh-rules.xml to the Wazuh manager rules.</p>
          <p class="muted small">Nitro host: <strong>${esc(f.wazuh_hostname || '')}</strong> · Uptime: ${esc(f.wazuh_uptime || '—')}</p>
          ${f.wazuh_last_error ? `<p class="error small">Last Wazuh error: ${esc(f.wazuh_last_error)}</p>` : ''}
          ${f.wazuh_last_ok ? `<p class="muted small">Last event written: ${esc(when(Number(f.wazuh_last_ok)))}</p>` : ''}
        </div>
      </div>
    </div>
    <div class="card"><h3>Your password</h3>
      <div class="grid two">
        <div><label>Current password <input id="cp-current" type="password"></label>
          <label>New password <input id="cp-new" type="password"></label>
          <label>Repeat new password <input id="cp-repeat" type="password"></label>
          <button class="btn primary" data-action="change-pass">Change password</button></div>
        <div><p class="muted small">Rules: 14+ characters, upper case, lower case, digit,
        symbol. Do not use your username. Every other session is closed after a change.</p></div>
      </div>
    </div>`;
  $('#view').insertAdjacentHTML('afterbegin','<section class="card"><h3>Permanent allowlist</h3><p>Manage trusted IPs across NitroBan, NitroWAF, UFW/iptables/firewalld and Suricata. Add one address or comma-separated entries and inspect each layer’s status.</p><a class="btn primary" href="#allowlist">Open allowlist</a></section>');
  for(const provider of ['origin','cloudflare']){
    const prefix=provider==='origin'?'quic':'cf-http3';
    $('#'+prefix+'-refresh').onclick=()=>loadHttp3Settings(provider);
    $('#'+prefix+'-save').onclick=()=>saveHttp3Settings(provider);
    if(state.user?.admin)loadHttp3Settings(provider);
    else{$('#'+prefix+'-result').textContent='Administrator access is required.';$('#'+prefix+'-refresh').disabled=true;}
  }
}

function paintHttp3Settings(provider,data){
 const prefix=provider==='origin'?'quic':'cf-http3';const select=$('#'+prefix+'-value');if(!select)return;
 const origin=provider==='origin';const available=origin?data.available:data.connected;
 const editable=origin?data.available&&(data.can_disable||data.can_enable):data.connected&&data.editable&&data.control_enabled;
 select.disabled=!editable;$('#'+prefix+'-save').disabled=!editable;
 select.querySelector('[value="on"]').disabled=origin&&!data.can_enable;
 select.querySelector('[value="off"]').disabled=origin&&!data.can_disable;
 if(data.value)select.value=data.value;else select.value='off';
 $('#'+prefix+'-state').textContent=!available?(origin?'Unavailable':'Not connected'):data.value==='on'?'HTTP/3 on':data.value==='off'?'HTTP/3 off':'Needs review';
 const explanation=origin?(data.reason||'')+' '+(data.issues||[]).join(' '):!data.connected?'Connect your Cloudflare zone first.':`${data.zone_name||'Connected zone'} · ${!data.control_enabled?'Enable edge control to edit.':!data.editable?'Provider setting is read-only.':'Provider setting verified.'}`;
 $('#'+prefix+'-result').textContent=(data.note?data.note+' ':'')+explanation+(data.dry_run?' Dry run: changes will be previews.':'');
}
async function loadHttp3Settings(provider){
 const prefix=provider==='origin'?'quic':'cf-http3';const refresh=$('#'+prefix+'-refresh');if(!refresh)return;
 const epoch=routeEpoch;refresh.disabled=true;$('#'+prefix+'-save').disabled=true;$('#'+prefix+'-value').disabled=true;$('#'+prefix+'-state').textContent='Checking…';
 try{const data=await api(provider==='origin'?'/api/settings/http3':'/api/cloudflare/http3');if(epoch===routeEpoch)paintHttp3Settings(provider,data);}
 catch(error){if(error.name!=='AbortError'&&epoch===routeEpoch){$('#'+prefix+'-state').textContent='Unavailable';$('#'+prefix+'-result').textContent=error.message+(provider==='cloudflare'?' Check Zone Settings Read/Edit token permissions.':'');}}
 finally{if(epoch===routeEpoch&&$('#'+prefix+'-refresh'))$('#'+prefix+'-refresh').disabled=false;}
}
async function saveHttp3Settings(provider){
 const prefix=provider==='origin'?'quic':'cf-http3',value=$('#'+prefix+'-value').value;
 if(!confirm(`Set ${provider==='origin'?'origin':'the connected Cloudflare zone’s'} HTTP/3 to ${value}? ${provider==='origin'?'This controls direct origin connections.':'This affects all proxied sites in the zone.'} Global dry run is respected.`))return;
 const epoch=routeEpoch;$('#'+prefix+'-save').disabled=true;$('#'+prefix+'-refresh').disabled=true;$('#'+prefix+'-value').disabled=true;$('#'+prefix+'-result').textContent='Applying protocol setting and verifying…';
 try{const data=await api(provider==='origin'?'/api/settings/http3':'/api/cloudflare/action',{method:'POST',body:provider==='origin'?{value}:{action:'http3',value}});if(epoch===routeEpoch)paintHttp3Settings(provider,data);}
 catch(error){if(epoch===routeEpoch){$('#'+prefix+'-state').textContent='Not verified';$('#'+prefix+'-result').textContent=error.message+' Refresh status before retrying.';}}
 finally{if(epoch===routeEpoch&&$('#'+prefix+'-refresh'))$('#'+prefix+'-refresh').disabled=false;}
}

/* One save path for /api/settings and /api/agent/settings. Between
   debounced typing saves, blur and button saves, a second save can fire while
   the first request is still running and write the same value twice.
   saveQueue keeps one request at a time, and callers wait for it. They also
   compare against the last saved value before they send: the response
   flags only move after a good reply, so a failed save keeps the old value
   and the next caller retries the same value on blur. */
let saveQueue = Promise.resolve();
let minutesSaveTimer = null;
function enqueueSave(task) {
  saveQueue = saveQueue.then(task, task);
  return saveQueue;
}
/* One payload builder for the three Response-card savers (button,
   'change', debounced typing). Null element -> last known flag. */
function responseBody() {
  return {
    dry_run: $('#set-dry') ? $('#set-dry').checked : state.flags.dry_run,
    auto_block: $('#set-auto') ? $('#set-auto').checked : state.flags.auto_block,
    agent_mode: ($('#set-agent-mode') || {}).value || state.flags.agent_mode || 'off',
    ban_minutes: parseInt(($('#set-minutes') || {}).value, 10) || state.flags.ban_minutes || 129600 };
}

async function postSettings(body, done, redraw) {
  try {
    const data = await api('/api/settings', { method: 'POST', body });
    state.flags = data.flags || state.flags;
    /* flags only moves on success: a failed save leaves the old value,
       so the blur dedup misses and blur retries instead of dropping. */
    paintMode();
    toast(done || 'Saved.');
    /* redraw=false: the caller has focus in a field. refresh() rebuilds
       #view and drops focus/cursor, so typing saves must skip it. */
    if (redraw !== false) await refresh();
    return true;
  } catch (err) { if(err.name==='AbortError')return; toast(err.message, true); return false; }
}

/* The VirusTotal key and the AI settings have no server read-back (only
   the two flags 'vt' and 'ai' say a key exists), so remember the last
   body that was saved and skip an identical one. Two clicks on the same
   button, or a click that lands before the earlier reply, post once. The
   snapshot moves only after a good reply, so a failed save posts again
   on the next click. An empty field means 'keep the old value', so an
   all-empty body posts nothing. There is no blur save on these fields:
   a half-typed key must not be stored. */
const extraSaved = { vt: null, ai: null };
let telegramSaved = null;
let wazuhSaved = null;
/* The card redraws only after the reply, so the buttons look unchanged
   while the request runs. Show 'Saving…' in the card until then. */
function setKeyBusy(kind, on) {
  const hint = document.querySelector(`[data-busy="${kind}"]`);
  if (hint) hint.hidden = !on;
}
function saveExtraOnce(kind, build, done) {
  return enqueueSave(async () => {
    const body = build();
    if (!Object.values(body).some(Boolean)) return;
    if (JSON.stringify(body) === JSON.stringify(extraSaved[kind])) return;
    setKeyBusy(kind, true);
    /* postSettings catches its own errors, so this line always runs and
       the hint cannot stay on after a failed save. */
    if (await postSettings(body, done)) extraSaved[kind] = body;
    setKeyBusy(kind, false);
  });
}

/* A saved key has no other way out: an empty field keeps it. The server
   writes an empty key only with the matching '_clear' flag. The save goes
   through the queue, so a clear cannot race an earlier key save, and the
   redraw after a good reply removes the button. */
async function clearKey(kind, body, label) {
  if (!confirm('Remove the saved ' + label + ' key?')) return;
  await saveExtraOnce(kind, () => body, label + ' key removed.');
}

/* The one save path for the Response card: button, 'change' and the
   debounced typing save. The body is read inside the queue and compared
   with the saved flags, so the button click and the blur 'change' it
   causes cannot both post, and a repeat click or blur after a good save
   is skipped. A failed save leaves flags old, so the next blur retries. */
function saveResponse(done, redraw) {
  return enqueueSave(async () => {
    const body = responseBody();
    if (['dry_run', 'auto_block', 'agent_mode', 'ban_minutes']
        .every((k) => body[k] === state.flags[k])) return;
    await postSettings(body, done, redraw);
  });
}

/* Typing in #set-minutes fires no 'change' until blur, so a refresh with
   focus still in the field would lose the value. Save on 'input' instead,
   debounced, valid numbers only (>= 1), value read at fire time. The save
   skips the redraw, so focus/cursor stay put. Blur clears a still-pending
   timer: if blur lands inside the 500ms window, the 'change' save below
   covers the value and the timer would only save it twice. A blur that
   lands while a typing save is in flight (or queued) goes through the
   same queue, waits for the queued saves ahead of it, and the compare
   before sending stops a repeat if the earlier save worked. If the
   earlier save failed, the saved flags still hold the old values, the
   compare misses, and blur retries instead of dropping the value. */
document.addEventListener('input', (ev) => {
  if (ev.target.id !== 'set-minutes') return;
  const minutes = parseInt(ev.target.value, 10);
  if (!Number.isFinite(minutes) || minutes < 1) return;
  clearTimeout(minutesSaveTimer);
  minutesSaveTimer = setTimeout(() => {
    const el = $('#set-minutes');
    const value = el ? parseInt(el.value, 10) : NaN;
    if (!Number.isFinite(value) || value < 1) return;
    saveResponse('Response settings saved.', false);
  }, 500);
});

/* ---------- events wiring ---------- */
document.addEventListener('click', async (ev) => {
  const target = ev.target.closest('[data-action]');
  if (!target) return;
  const action = target.dataset.action;
  ev.preventDefault();
  try {
    if (action === 'event') { showEvent(target.dataset.id); }
    else if (action === 'ban') await banIp(target.dataset.ip);
    else if (action === 'unban') await unbanIp(target.dataset.ip);
    else if (action === 'lookup') await lookupIp(target.dataset.ip);
    else if (action === 'vt') await vtLookup(target.dataset.ip);
    else if (action === 'country') await blockCountry(target.dataset.cc);
    else if (action === 'sync-feeds') await syncFeeds();
    else if (action === 'check-feeds') await checkFeeds();
    else if (action === 'scan-cves') await scanCves();
    else if (action === 'vuln-retry') await viewVuln();
         else if (action === 'modsec-toggle') await toggleNitroWAF(target.dataset.index, target.dataset.on === '1');
     else if (action === 'nitroengine-toggle') await toggleNitroEngine(target.dataset.index, target.dataset.on === '1');
    else if (action === 'nginx-security') await applyNginxSecurity();
    else if (action === 'ssl-add') await addSsl(target.dataset.domains || '');
    else if (action === 'ssl-install') await installSsl();
    else if (action === 'ssl-install-certbot') await installCertbot();
    else if (action === 'ssl-renew') await renewSsl();
    else if (action === 'ssl-enable-renew') await enableSslAutoRenew();
    else if (action === 'ctl-refresh') await loadControl(true);
    else if (action === 'f2b') await f2bAction(target.dataset.f2b, 'sshd', '');
    else if (action === 'f2b-ban') { const ip = prompt('IP to ban in sshd jail:'); if (ip) await f2bAction('banip', 'sshd', ip.trim()); }
    else if (action === 'f2b-unban') { const ip = prompt('IP to unban from ' + target.dataset.jail + ':'); if (ip) await f2bAction('unbanip', target.dataset.jail, ip.trim()); }
    else if (action === 'f2b-unban-ip') { if (!confirm('Unban ' + target.dataset.ip + ' from ' + target.dataset.jail + '?')) return; await ctlPost('/api/control/nitroban', { action: 'unbanip', jail: target.dataset.jail, ip: target.dataset.ip }, 'NitroBan unban'); await (state.tab === 'countries' ? viewCountries() : loadControl()); }
    else if (action === 'ufw-unblock-ip') { const ip = target.dataset.ip; if (!ip) { toast('No IP found in that rule.', true); return; } if (!confirm('Remove ufw rule for ' + ip + '?')) return; await ctlPost('/api/control/ufw', { action: 'unblock-ip', ip }, 'ufw unblock'); await (state.tab === 'countries' ? viewCountries() : loadControl()); }
    else if (action === 'iptables-unblock') { if (!confirm('Unblock ' + target.dataset.ip + ' in the active firewall?')) return; await ctlPost('/api/control/iptables', { action: 'unblock-ip', ip: target.dataset.ip }, 'firewall unblock'); await (state.tab === 'countries' ? viewCountries() : loadControl()); }
    else if (action === 'modsec-unblock') { if (!confirm('Whitelist ' + target.dataset.ip + ' in NitroWAF?')) return; await ctlPost('/api/control/modsecurity-unblock', { ip: target.dataset.ip }, 'NitroWAF unblock'); await (state.tab === 'countries' ? viewCountries() : loadControl()); }
    else if (action === 'ufw') { if (!confirm('ufw ' + target.dataset.ufw + '?')) return; await ctlPost('/api/control/ufw', { action: target.dataset.ufw }, 'ufw ' + target.dataset.ufw); await (state.tab === 'countries' ? viewCountries() : loadControl()); }
    else if (action === 'ufw-console') { const port = ($('#ctl-ufw-port') || {}).value || '9090'; const src = ($('#ctl-ufw-src') || {}).value || ''; await ctlPost('/api/control/ufw', { action: 'allow-console', port, source: src }, 'ufw console rule'); await (state.tab === 'countries' ? viewCountries() : loadControl()); }
    else if (action === 'ipset-destroy') { if (!confirm('Destroy ipset ' + target.dataset.name + '?')) return; await ctlPost('/api/control/ipset', { action: 'destroy', name: target.dataset.name }, 'ipset destroy'); await (state.tab === 'countries' ? viewCountries() : loadControl()); }
    else if (action === 'country-unblock') { if (!confirm('Unblock country ' + target.dataset.cc + '?')) return; await ctlPost('/api/control/country-unblock', { cc: target.dataset.cc }, 'country unblock'); await (state.tab === 'countries' ? viewCountries() : loadControl()); }
    else if (action === 'security-rules-update') {if(!confirm('Check upstream releases and apply only validated compatible CRS updates?'))return;await api('/api/rules/updates/run',{method:'POST',body:{}});toast('Rule update queued. Previous rules remain until validation succeeds.');setTimeout(loadSecurityRuleStatus,3000);}
    else if (action === 'svc') { if (!confirm(target.dataset.act + ' ' + target.dataset.svc + '?')) return; await ctlPost('/api/control/service', { service: target.dataset.svc, action: target.dataset.act }, 'service ' + target.dataset.act); }
    else if (action === 'modsec-engine') { if (!confirm('Set NitroWAF managed policy to ' + target.dataset.engine + '?')) return; await ctlPost('/api/control/nitrowaf-engine', { engine: target.dataset.engine }, 'NitroWAF engine'); await (state.tab === 'countries' ? viewCountries() : loadControl(true)); }
    else if (action === 'patch-security') await doPatch();
    else if (action === 'patch-all') await patchAll();
    else if (action === 'update-pkg') await doUpdatePkg();
    else if (action === 'ssh') await sshAction(target.dataset.ssh);
    else if (action === 'ssh-set') await sshSet(target.dataset.set, target.dataset.val || '');
    else if (action === 'aa') await aaAction(target.dataset.aa);
    else if (action === 'auto') await autoAction(target.dataset.auto);
    else if (action === 'svc-full') await svcFull(target.dataset.svc || '', target.dataset.act);
    else if (action === 'apply-filter') historyReset('attacks',loadEvents);
    else if (action === 'filter-attack') {
      const sel = $('#f-attack');
      if (sel) sel.value = target.dataset.code || '';
      await loadEvents();
    }
    else if (action === 'ask') await ask();
    else if (action === 'browse-detection-rules') { await browseDetectionRules(); }
    else if (action === 'source-inspect') { await customDetails(target.dataset.ip); }
    else if (action === 'source-events') { closeModal();const old=state.sourcesHistory?{...state.sourcesHistory}:null;setTab('attacks');$('#f-ip').value=target.dataset.ip;$('#f-kind').value='all';if(old){state.attacksHistory.period=old.period;state.attacksHistory.date=old.date;$('#attacks-period').value=old.period;$('#attacks-period').onchange();if(old.period!=='recent')$('#attacks-'+({day:'date',month:'month',year:'year'}[old.period])).value=old.date;}historyReset('attacks',loadEvents); }
    else if (action === 'coord-events') { setTab('attacks'); $('#f-ip').value=target.dataset.ip; await loadEvents(); }
    else if (['defense-pause','defense-resume','defense-clear-hold'].includes(action)) {
      if(!confirm('Apply this agent policy change? Other independent firewall layers keep their policy.'))return;
      await api('/api/defense/action',{method:'POST',body:{action:action==='defense-pause'?'pause':action==='defense-resume'?'resume':'clear-hold',ip:target.dataset.ip||''}});await loadAgent();
    }
    else if (action === 'agent-refresh') await loadAgent();
    else if (action === 'agent-run') await agentRunCycle();
    else if(action==='trust-settings'){closeModal();location.hash='allowlist';}
    else if (action === 'agent-mode') await agentSetMode(target.dataset.mode);
    else if (action === 'agent-save') await agentSave();
    else if (action === 'create-user') await createUser();
    else if (action === 'reset-pass') await resetPassword(target.dataset.user);
    else if (action === 'toggle-admin') await userFlags(target.dataset.user,
      { is_admin: target.dataset.value === '1' });
    else if (action === 'toggle-user') await userFlags(target.dataset.user,
      { disabled: target.dataset.value === '1' });
    else if (action === 'delete-user') await deleteUser(target.dataset.user);
    else if (action === 'load-login') await loadLoginHistory();
    else if (action === 'load-cmd') await loadCommandHistory();
    else if (action === 'hist-prot') await toggleHistoryProtection(target.dataset.val);
    else if (action === 'save-response') await saveResponse('Response settings saved.');
    else if (action === 'save-vt') await saveExtraOnce('vt',
      () => ({ vt_api_key: ($('#set-vt') || {}).value || '' }), 'VirusTotal key saved.');
    else if (action === 'save-ai') await saveExtraOnce('ai',
      () => ({ ai_api_key: ($('#set-ai') || {}).value || '',
        ai_base_url: ($('#set-ai-url') || {}).value || '',
        ai_model: ($('#set-ai-model') || {}).value || '' }), 'AI settings saved.');
    else if (action === 'clear-vt') await clearKey('vt',
      { vt_api_key: '', vt_api_key_clear: true }, 'VirusTotal');
    else if (action === 'clear-ai') await clearKey('ai',
      { ai_api_key: '', ai_api_key_clear: true }, 'AI');
    else if (action === 'save-telegram') await enqueueSave(async () => {
      const tgBody = {
        telegram_enabled: !!($('#set-telegram-on') || {}).checked,
        telegram_min_severity: ($('#set-telegram-severity') || {}).value || 'high',
        telegram_chat_ids: (($('#set-telegram-chats') || {}).value || '').trim(),
        telegram_bot_token: (($('#set-telegram-token') || {}).value || '').trim() };
      if (JSON.stringify(tgBody) === JSON.stringify(telegramSaved)) return;
      setKeyBusy('telegram', true);
      if (await postSettings(tgBody, 'Telegram settings saved.')) telegramSaved = tgBody;
      setKeyBusy('telegram', false);
    });
    else if (action === 'clear-telegram') await clearKey('telegram',
      { telegram_bot_token: '', telegram_bot_token_clear: true }, 'Telegram bot');
    else if (action === 'test-telegram') {
      toast('Sending test message…');
      const data = await api('/api/telegram/test', { method: 'POST', body: {} });
      toast(data.message || 'Test message sent.');
      if (state.tab === 'settings') await refresh();
    }
    else if (action === 'save-wazuh') await enqueueSave(async () => {
      const wzBody = {
        wazuh_enabled: !!($('#set-wazuh-on') || {}).checked,
        wazuh_min_severity: ($('#set-wazuh-severity') || {}).value || 'high',
        wazuh_events_file: (($('#set-wazuh-file') || {}).value || '').trim() };
      if (JSON.stringify(wzBody) === JSON.stringify(wazuhSaved)) return;
      setKeyBusy('wazuh', true);
      if (await postSettings(wzBody, 'Wazuh settings saved.')) wazuhSaved = wzBody;
      setKeyBusy('wazuh', false);
    });
    else if (action === 'test-wazuh') {
      toast('Writing Wazuh test event…');
      const data = await api('/api/wazuh/test', { method: 'POST', body: {} });
      toast(data.message || 'Wazuh test event written.');
      if (state.tab === 'settings') await refresh();
    }
    else if (action === 'change-pass') {
      const current = $('#cp-current').value;
      const next = $('#cp-new').value;
      if (next !== $('#cp-repeat').value) { toast('The two new passwords differ.', true); return; }
      const data = await api('/api/password', { method: 'POST', body: { current, new: next } });
      toast(data.message || 'Password changed.');
    }
  } catch (err) { if(err.name==='AbortError')return; toast(err.message, true); }
});

async function signOut() {
  const button=$('#logout');if(button.disabled)return;button.disabled=true;
  try {
    await api('/api/logout', {method:'POST',body:{}});
    cancelPageReads();readCache.clear();clearInterval(state.timer);
    location.reload();
  } catch(error) {
    button.disabled=false;toast('Sign out failed. '+error.message,true);
  }
}
document.addEventListener('click', (ev) => {
  if (ev.target.closest('#logout')) {
    signOut();
  }
  if (ev.target.closest('#refresh')) { readCache.clear(); if(state.tab==='overview')loadOverviewLive(true);else setTab(state.tab); }
});

document.addEventListener('change', async (ev) => {
  if (ev.target.id === 'range') {
    state.hours = parseInt(ev.target.value, 10) || 24;
    readCache.clear(); setTab(state.tab);
  }
  /* Settings: save response controls the moment they change. Previously they
     only saved via the button above them, so changing the agent-mode select
     (rendered below the button) and refreshing silently lost the choice. */
  if (['set-dry', 'set-auto', 'set-agent-mode', 'set-minutes'].includes(ev.target.id)) {
    /* Blur inside the debounce window: drop the pending typing save; this
       'change' save covers the value (the compare before sending still
       stops a repeat when typing already saved it). */
    if (ev.target.id === 'set-minutes') {
      clearTimeout(minutesSaveTimer);
    }
    /* One queue for every save: a blur that lands while a typing save is
       still running (or queued) waits its turn, then the compare decides.
       Flags move only on a good reply, so success matches and returns;
       failure leaves the old value, the compare misses, and blur retries
       the same value. set-dry / set-auto / set-agent-mode only fire on
       'change' (no typing save), but they share the queue and the compare,
       so a fast double change cannot post the same value twice. */
    await saveResponse('Response settings saved.', true);
  }
  /* AI agent numbers: same pattern as set-minutes. Blur clears a pending
     typing timer; the shared queue serialises any save still running;
     agentSave compares against the last good snapshot before it sends. */
  if (['ag-window', 'ag-max', 'ag-cool', 'ag-modsec'].includes(ev.target.id)) {
    if (ev.target.id !== 'ag-modsec') clearTimeout(agentSaveTimer);
    await agentSave();
  }
  /* Telegram enabled auto-save on change */
  if (ev.target.id === 'set-telegram-on') {
    await enqueueSave(async () => {
      const tgBody = { telegram_enabled: !!($('#set-telegram-on') || {}).checked };
      if (tgBody.telegram_enabled === state.flags.telegram_enabled) return;
      setKeyBusy('telegram', true);
      if (await postSettings(tgBody, 'Telegram settings saved.', true)) {
        state.flags = { ...state.flags, telegram_enabled: tgBody.telegram_enabled };
        telegramSaved = { ...telegramSaved, telegram_enabled: tgBody.telegram_enabled };
      }
      setKeyBusy('telegram', false);
    });
  }
  /* Wazuh enabled auto-save on change */
  if (ev.target.id === 'set-wazuh-on') {
    await enqueueSave(async () => {
      const wzBody = { wazuh_enabled: !!($('#set-wazuh-on') || {}).checked };
      if (wzBody.wazuh_enabled === state.flags.wazuh_enabled) return;
      setKeyBusy('wazuh', true);
      if (await postSettings(wzBody, 'Wazuh settings saved.', true)) {
        state.flags = { ...state.flags, wazuh_enabled: wzBody.wazuh_enabled };
        wazuhSaved = { ...wazuhSaved, wazuh_enabled: wzBody.wazuh_enabled };
      }
      setKeyBusy('wazuh', false);
    });
  }

});

/* render bar widths after the markup is in place (CSP blocks inline style) */
const observer = new MutationObserver(() => {
  document.querySelectorAll('.bar-fill[data-w]').forEach((el) => {
    el.style.width = el.dataset.w + '%';
  });
});
observer.observe(document.body, { childList: true, subtree: true });

document.addEventListener('click', (ev) => {
  if (ev.target && ev.target.id === 'menu-toggle') { toggleSidebar(); ev.preventDefault(); return; }
  if (ev.target && ev.target.id === 'backdrop') { closeSidebar(); ev.preventDefault(); return; }
  if (ev.target && ev.target.closest && ev.target.closest('#nav a')) closeSidebar();
});

window.addEventListener('resize', () => { if (window.innerWidth > 900) closeSidebar(); });

boot();

// Log sources are an explicit admin setting, never derived from remote evidence.
document.addEventListener('click', async (ev) => {
  if (ev.target.id !== 'save-monitor-paths') return;
  try {
    const data = await api('/api/settings', {method:'POST', body:{monitor_log_paths:$('#set-monitor-paths').value}});
    state.flags = data.flags || state.flags;
    toast('Log sources saved. Collection will use them on the next cycle.');
  } catch (err) { if(err.name==='AbortError')return; toast(err.message, true); }
});

document.addEventListener('change', async (ev) => {
  if (ev.target.id !== 'ag-ai-advisory') return;
  try {
    await api('/api/agent/settings', {method:'POST', body:{agent_intelligent:ev.target.checked, agent_ai_reasoning:ev.target.checked}});
    toast('Background assessment setting saved.');
  } catch (err) { if(err.name==='AbortError')return; ev.target.checked = !ev.target.checked; toast(err.message,true); }
});
const navGlyphs = {overview:'overview',cloudflare:'cloud',monitor:'radar',attacks:'attacks',sources:'sources',countries:'countries',blacklists:'blacklists',custom:'custom',allowlist:'allowlist',vuln:'vuln',host:'server',control:'control',assistant:'assistant',agent:'agent',users:'users',audit:'audit',activity:'activity',firewall:'firewall',settings:'settings'};
document.querySelectorAll('#nav a').forEach(a => a.insertAdjacentHTML('afterbegin', glyph(navGlyphs[a.dataset.tab])));

const actionObserver=new MutationObserver(()=>explainActionButtons($('#view')));
actionObserver.observe($('#view'),{childList:true,subtree:true});

async function loadSecurityRuleStatus(){
 const box=$('#security-rules-status');if(!box)return;
 try{const r=await api('/api/rules/updates');if(!box.isConnected)return;
 box.innerHTML=`<p><strong>${esc(r.state||'Not run')}</strong> · ${r.at?esc(when(r.at)):'No completed update yet'}</p>${r.active_tag?`<p>Managed OWASP CRS: ${esc(r.active_tag)}</p>`:''}${r.error?`<p class="error">${esc(r.error)}</p>`:''}<p>${esc(r.scope||'Site-owned rules and external services are preserved.')}</p><p>${esc(r.engine_updates||'Upstream engine code is reviewed separately.')}</p>`;
 }catch(e){if(box.isConnected)box.textContent=e.message;}
}

function attackEvidenceHtml(e,names){
 const x=e.explanation||{},record=e.block_context;
 const fields=[['Source IP',e.ip],['Recorded time',when(e.epoch)],['Attack code',e.attack_code],['Defense layer',names[e.source]||e.source],['Request method',e.method||'Not recorded'],['Historical response',e.enforcement||'Detection']];
 const facts=rows=>`<dl class="evidence-facts">${rows.map(([label,value])=>`<div><dt>${esc(label)}</dt><dd>${esc(value??'Not recorded')}</dd></div>`).join('')}</dl>`;
 const layers=(e.response_layers||[]).map(r=>`<li><strong>${esc(r.layer)}</strong> · ${r.dry_run?'Preview only':r.applied?'Applied':r.ok===false?'Failed':'Not verified'}${r.error?' · '+esc(r.error):''}</li>`).join('');
 const linked=(e.linked_evidence||[]).map(r=>`<section><h4>Evidence #${esc(r.id)} · ${esc(r.source)}</h4><p class="muted small">${esc(r.attack_code)} · ${esc(when(r.epoch))}</p><p class="mono event-target">${esc(r.path||'')}</p><pre>${esc(r.raw||'No original excerpt available.')}</pre></section>`).join('');
 return `<div class="attack-evidence-grid"><section class="evidence-panel evidence-wide"><div class="section-heading"><h3>${esc(e.attack||'Security event')}</h3>${sev(e.severity)}</div>${facts(fields)}<div class="evidence-target"><strong>Request / target</strong><p class="mono">${esc(e.path||e.target||'Not recorded')}</p></div></section><section class="evidence-panel"><h3>What happened?</h3><p>${esc(x.summary||'The log records this security indicator.')}</p><h4>Why was it flagged?</h4><p>${esc(x.reason||'No additional reason was recorded.')}</p></section><section class="evidence-panel"><h3>Current IP enforcement</h3><p>${record?`Nitro database: ${record.applied?'applied ban record':'preview / unverified ban record'}. Expires ${record.expires?esc(when(record.expires)):'not specified'}.`:'No current Nitro ban record. Independent layer rules may still apply.'}</p><p class="muted small">Current protection is checked separately from this historical event.</p>${state.user?.admin?'<div id="attack-current-action" class="evidence-actions" role="status">Checking current IP rules…</div>':''}${layers?'<h4>Recorded layer results</h4><ul>'+layers+'</ul>':''}</section>${x.fields?.length?`<section class="evidence-panel evidence-wide"><h3>Recorded details</h3>${facts(x.fields)}</section>`:''}<section class="evidence-panel evidence-wide"><details data-evidence open><summary>Original log evidence</summary><p class="muted small">${esc(x.raw_note||'Original stored excerpt; missing payloads are not reconstructed.')}</p><pre tabindex="0" aria-label="Original log evidence">${esc(e.raw||'No raw evidence was stored.')}</pre></details></section>${linked?`<section class="evidence-panel evidence-wide"><h3>Linked decision evidence</h3>${linked}</section>`:''}<section class="evidence-panel evidence-wide evidence-limit"><h3>What this evidence cannot prove</h3><p>${esc(x.limits||'Detection alone does not establish that an attack succeeded or identify its root cause.')}</p></section></div>`;
}

// Keep the expanded live chart usable on keyboards and after rotation.
document.addEventListener('keydown',ev=>{if(ev.key==='Escape' && document.body.classList.contains('chart-focus-open'))setChartFocus(false);});
let chartResizeTimer;window.addEventListener('resize',()=>{clearTimeout(chartResizeTimer);chartResizeTimer=setTimeout(()=>{if(state.tab==='overview' && state.overviewChart){const box=$('#monitor-chart');if(box)delete box.dataset.sig;renderMonitorChart(state.overviewChart);}},120);});

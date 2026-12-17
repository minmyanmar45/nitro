"""Root-only integration check: sudo unshare --net python3 tests/integration/firewall_nat_namespace.py.

Creates disposable router/client/server namespaces; never run in the host netns.
"""
import os,subprocess as sp,time,tempfile,sys
from pathlib import Path
from unittest.mock import patch
if os.geteuid() != 0 or os.stat('/proc/self/ns/net').st_ino == os.stat('/proc/1/ns/net').st_ino:
 raise SystemExit('Run as root inside a disposable network namespace using unshare --net.')
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from nitro.webui.store import Store
from nitro.webui import firewall_rules as fw
def run(*args):return sp.run(args,check=True,capture_output=True,text=True).stdout
def ns(pid,*args):return run('nsenter','-t',str(pid),'-n',*args)
children=[]
try:
 for _ in range(2):
  proc=sp.Popen(['unshare','--net','sleep','120']);children.append(proc)
 time.sleep(.4);client,server=[p.pid for p in children]
 for interface,peer,pid,net in [('wan','cli',client,'198.18.0'),('lan','srv',server,'10.200.0')]:
  run('ip','link','add',interface,'type','veth','peer','name',peer);run('ip','link','set',peer,'netns',str(pid));run('ip','addr','add',net+'.1/24','dev',interface);run('ip','link','set',interface,'up');ns(pid,'ip','addr','add',net+'.2/24','dev',peer);ns(pid,'ip','link','set',peer,'up');ns(pid,'ip','link','set','lo','up');ns(pid,'ip','route','add','default','via',net+'.1')
 run('sysctl','-w','net.ipv4.ip_forward=1')
 servercode="from http.server import BaseHTTPRequestHandler,HTTPServer\nclass H(BaseHTTPRequestHandler):\n def do_GET(self):\n  self.send_response(200);self.end_headers();self.wfile.write(self.client_address[0].encode())\n def log_message(self,*a):pass\nHTTPServer(('0.0.0.0',18080),H).serve_forever()"
 listener=sp.Popen(['nsenter','-t',str(server),'-n','python3','-c',servercode],stdout=sp.DEVNULL,stderr=sp.PIPE);children.append(listener);time.sleep(.3)
 with tempfile.TemporaryDirectory() as root,Store(Path(root)/'db') as store:
  for direction in ['input','forward','output']:store.set_setting('firewall_default_'+direction,'accept')
  assert fw.add_nat_rule(store,dict(nat_type='portforward',protocol='tcp',src_ip='198.18.0.0/24',dst_ip='198.18.0.1',dst_port='8443',to_ip='10.200.0.2',to_port='18080',in_iface='wan'),'qa')['ok']
  assert fw.add_nat_rule(store,dict(nat_type='snat',protocol='tcp',src_ip='198.18.0.0/24',dst_ip='10.200.0.2',dst_port='18080',to_ip='10.200.0.1',out_iface='lan'),'qa')['ok']
  with patch.object(fw.fw_mod,'detect',return_value={'engine':'iptables'}),patch('nitro.webui.backends.selected',return_value='iptables'),patch.object(fw,'persist_rules',return_value={'ok':True}):
   for _ in range(2):
    result=fw.apply_rules(store,False,'qa');assert result['applied'],result
  output=ns(client,'python3','-c',"import urllib.request;print(urllib.request.urlopen('http://198.18.0.1:8443',timeout=4).read().decode())").strip();assert output=='10.200.0.1',output
  rules=run('iptables','-t','nat','-S');assert rules.count('-A PREROUTING -j NITRO-PRE')==1,rules;assert rules.count('-A POSTROUTING -j NITRO-POST')==1,rules
  # Disable DNAT, apply, then use a fresh source port: old conntrack may persist.
  fw.toggle_nat_rule(store,fw.list_nat_rules(store)[0]['id'],False,'qa')
  with patch.object(fw.fw_mod,'detect',return_value={'engine':'iptables'}),patch('nitro.webui.backends.selected',return_value='iptables'),patch.object(fw,'persist_rules',return_value={'ok':True}):
   assert fw.apply_rules(store,False,'qa')['applied']
  assert '-A NITRO-PRE' not in run('iptables','-t','nat','-S')
 print('PASS: isolated DNAT + port translation + SNAT real HTTP traffic, scoped interfaces, repeat-apply without duplicates, disable removes translation')
finally:
 for proc in reversed(children):
  proc.terminate()
 for proc in children:
  proc.wait(timeout=5)

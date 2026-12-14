import json,re,time,hashlib,subprocess,ipaddress,configparser,collections,uuid
from pathlib import Path
D=Path('/etc/aftech-waf');CRS=Path('/opt/aftech-waf/crs/current')
def readjson(name,default):
 try:return json.loads((D/name).read_text())
 except FileNotFoundError:return default
def stamp():return time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())
def reason(req):
 r=str(req.get('reason','')).strip()
 if not 8<=len(r)<=200 or any(ord(x)<32 for x in r):raise ValueError('Give an explanation between8 and200 characters')
 return r
def audit(action,req,details):
 with (D/'dashboard-history.jsonl').open('a') as f:f.write(json.dumps({'time':stamp(),'action':action,'admin':req.get('admin','root'),'reason':req.get('reason',''),'details':details})+'\n')
def digest(s):return hashlib.sha256(s.encode()).hexdigest()
def transact(files,req,core):
 before={p:p.read_text() if p.exists() else None for p in files};history=D/'history';history.mkdir(exist_ok=True,mode=0o700)
 key=str(int(time.time()))+'-'+uuid.uuid4().hex[:8]
 for p,text in before.items():
  if text is not None:core['atom'](history/(key+'-'+p.name),text)
 try:
  for p,text in files.items():core['atom'](p,text)
  if not any(p.suffix=='.conf' and before[p]!=text for p,text in files.items()):
   __import__('policy_tools').checkpoint(D,'nginx',before,req);return key
  r=subprocess.run(['nginx','-t'],capture_output=True,text=True,timeout=50)
  if r.returncode:raise ValueError('Nginx rejected the draft; previous configuration restored. '+r.stderr[-1700:])
  r=subprocess.run(['systemctl','reload','nginx'],capture_output=True,text=True,timeout=50)
  if r.returncode:raise ValueError('Nginx reload failed; previous configuration restored')
 except Exception:
  for p,text in before.items():
   if text is None:p.unlink(missing_ok=True)
   else:core['atom'](p,text)
  raise
 __import__('policy_tools').checkpoint(D,'nginx',before,req)
 return key

def parse_rules(text,source,origin):
 cmds=[];current=[]
 for line_no,line in enumerate(text.splitlines(),1):
  if not current:
   if not re.match(r'^\s*Sec(?:Rule\s|Action\s)',line):continue
   start=line_no
  current.append(line)
  if not line.rstrip().endswith('\\'):
   cmds.append((start,'\n'.join(current)));current=[]
 out=[]
 for start,body in cmds:
  m=re.search(r'\bid\s*:\s*[\'\"]?(\d+)',body)
  if not m:
   if out:out[-1]['source']+='\n'+body
   continue
  def attr(key):
   m=re.search(r'\b'+key+r':\s*\'((?:\\.|[^\'])*)\'',body)
   if not m:m=re.search(r'\b'+key+r':\s*([^,\s\"]+)',body)
   return m.group(1) if m else ''
  out.append({'id':m.group(1),'message':attr('msg') or 'Configuration / control rule','severity':attr('severity') or 'Control','phase':attr('phase'),'file':source,'line':start,'origin':origin,'source':body,'tags':re.findall(r"\btag:\s*'([^']+)'",body)})
 return out

def catalog():
 rows=[]
 files=[(p,'vendor') for p in sorted((CRS/'rules').glob('*.conf'))]+[(p,'vendor') for p in sorted((CRS/'plugins').glob('*.conf'))]
 files += [(D/n,'managed') for n in ('engine.conf','crs-setup.conf','runtime.conf','manual-ip-blocks.conf','wp-protections.conf','website-security.conf')]+[(D/'custom-rules.conf','custom')]
 for p,origin in files:
  if p.exists():rows+=parse_rules(p.read_text(),str(p),origin)
 overrides=readjson('rule-overrides.json',{})
 for r in rows:
  r['disabled']=r['id'] in overrides;r['override']=overrides.get(r['id']);r['protected']=r['origin']=='managed' or r['id'].startswith(('901','949','959','980'))
 return rows

def category(ids):
 for prefix,label in [('23','WordPress security policy'),('2100101','Malicious scanner / bad bot'),('210010','Malicious scan'),('901001','WAF configuration warning'),('942','SQL injection'),('941','Cross-site scripting'),('930','Path traversal / file access'),('931','Remote file inclusion'),('932','Command execution'),('933','PHP attack'),('934','Application attack'),('913','Scanner / bot'),('920','Protocol anomaly'),('921','Protocol abuse'),('2000001','Manual IP block')]:
  if any(x.startswith(prefix) for x in ids):return label
 return 'Other rule match'

def message_detail(message):
 details=message.get('details',{})
 prefix=str(details.get('match','')).split(' (Value:',1)[0]
 found=re.search(r'against variable [`"\x27]?([A-Z_]+(?::[A-Za-z0-9_.:\[\]-]+)?)',prefix)
 variable=found.group(1) if found else ''
 direct=variable.removeprefix('MATCHED_VARS:')
 argument=direct[5:] if direct.startswith('ARGS:') else ''
 return {'id':str(details.get('ruleId','')),'message':message.get('message','')[:240],'severity':details.get('severity',''),'variable':variable,'argument':argument}

def events():
 p=Path('/var/log/modsecurity/audit.jsonl');out=[]
 if not p.exists():return out
 with p.open('rb') as f:f.seek(max(0,p.stat().st_size-24*1024*1024));lines=f.read().decode('utf8','replace').splitlines()
 for line in reversed(lines):
  try:
   t=json.loads(line).get('transaction',{});msgs=t.get('messages',[])
   if not msgs:continue
   r=t.get('request',{})
   if __import__('wp_exposure').is_admin_probe(r.get('uri',''),r.get('hostname') or r.get('headers',{}).get('Host',''),t.get('client_ip','')):continue
   status=t.get('response',{}).get('http_code',0);rules=[message_detail(m) for m in msgs]
   host=r.get('hostname',r.get('headers',{}).get('Host',''));ids=[m['id'] for m in rules]
   out.append({'id':t.get('unique_id',''),'time':t.get('time_stamp',''),'ip':t.get('client_ip',''),'host':host,'path':str(r.get('uri','')).split('?',1)[0][:220],'status':status,'blocked':bool(t.get('is_interrupted')) and int(status)==403,'category':category(ids),'rules':rules})
  except (ValueError,TypeError):continue
  if len(out)>=1000:break
 return out
def jail_ips(jail):
 r=subprocess.run(['fail2ban-client','get',jail,'banip'],capture_output=True,text=True,timeout=15)
 if r.returncode:return []
 return [x for x in r.stdout.split() if valid_ip(x)]
def valid_ip(s):
 try:ipaddress.ip_address(s);return True
 except ValueError:return False
def protected_networks(client=''):
 nets=['127.0.0.0/8','::1/128']
 c=configparser.RawConfigParser(strict=False);c.read('/etc/fail2ban/jail.d/zz-aftech-web-protection.local')
 if c.has_option('modsecurity','ignoreip'):nets+=c.get('modsecurity','ignoreip').split()
 text=Path('/etc/firehol/firehol.conf').read_text()
 for k,val in re.findall(r'(?m)^(pro|andrei|ck|cristi|cluj|cluj_geo|seby)="([^"]+)"',text):nets+=val.split(',')
 if valid_ip(client):nets.append(client)
 raw=subprocess.run(['iptables-legacy','-S','in_wan'],capture_output=True,text=True,timeout=10)
 nets+=re.findall(r'(?:^| )-s ([0-9a-fA-F:./]+)',raw.stdout)
 r=subprocess.run(['ip','-j','address'],capture_output=True,text=True,timeout=10)
 if not r.returncode:
  for interface in json.loads(r.stdout):
   for addr in interface.get('addr_info',[]):nets.append(addr['local'])
 out=[]
 for n in nets:
  try:out.append(ipaddress.ip_network(n,strict=False))
  except ValueError:pass
 return out

def normalize_ip(value,block=False,client=''):
 try:ip=ipaddress.ip_address(str(value).strip())
 except ValueError:raise ValueError('Enter one valid IPv4 or IPv6 address, not a range')
 if getattr(ip,'ipv4_mapped',None):ip=ip.ipv4_mapped
 if block and (ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local or any(ip.version==n.version and ip in n for n in protected_networks(client))):raise ValueError('This address is protected: administrator, server, loopback, infrastructure or trusted proxy')
 return str(ip)

def blocks():
 manual=readjson('manual-ip-blocks.json',{});network={}
 for jail in ('modsecurity','wordpress','aftech-wp-auth'):
  for ip in jail_ips(jail):network.setdefault(ip,[]).append(jail)
 result=[]
 for ip in sorted(set(manual)|set(network)):
  result.append({'ip':ip,'manual':ip in manual,'jails':network.get(ip,[]),'reason':manual.get(ip,{}).get('reason','Automatic repeated web attack detection'),'created':manual.get(ip,{}).get('time','')})
 return result

def manual_rules(rows):
 if not rows:return '# No manual client-IP blocks. Managed by dashboard.\n'
 return 'SecRule REMOTE_ADDR "@ipMatch '+','.join(sorted(rows))+'" "id:2000001,phase:1,deny,status:403,log,msg:\'Manually blocked client IP\',tag:\'aftech/manual-ip\',ctl:ruleEngine=On"\n'

def history():
 p=D/'dashboard-history.jsonl';out=[]
 if p.exists():
  for line in p.read_text().splitlines()[-100:]:
   try:out.append(json.loads(line))
   except ValueError:pass
 return list(reversed(out))

def custom_validate(text):
 if len(text.encode())>65536 or '\x00' in text:raise ValueError('Local rules must be at most64KiB, without NUL bytes')
 logical=[];cur=''
 for line in text.splitlines():
  if not cur and (not line.strip() or line.lstrip().startswith('#')):continue
  cur+=line+'\n'
  if not line.rstrip().endswith('\\'):logical.append(cur);cur=''
 if cur:raise ValueError('An unfinished continuation remains at the end of the rule')
 for command in logical:
  if not re.match(r'^\s*SecRule\s',command):raise ValueError('Local editor accepts SecRule detection rules only. Use scoped exceptions or rule overrides for tuning')
  if re.search(r'\b(exec|ctl|allow|pass|skip|skipAfter|redirect|proxy|nolog|noauditlog|logdata|setvar)\s*[:,]',command,re.I):raise ValueError('Execution, bypass, score manipulation and sensitive-payload logging actions are not allowed in local rules')
 rows=parse_rules(text,'custom-rules.conf','custom');ids=[]
 for r in rows:
  ids.append(r['id'])
  if not 2100000<=int(r['id'])<=2199999:raise ValueError('Use unique local rule IDs2100000–2199999')
  if not re.search(r'\bphase:[12]\b',r['source']) or not re.search(r'\bdeny\b',r['source']) or not re.search(r'\bstatus:403\b',r['source']) or not re.search(r'\blog\b',r['source']):raise ValueError('Each local rule needs phase1 or2, deny,status:403,log actions')
 if len(ids)!=len(set(ids)):raise ValueError('Duplicate local rule IDs')
 if text.strip() and logical and not rows:raise ValueError('No valid rule IDs found')
 return rows
def dispatch(req,s,v,core):
 action=req['action']
 if action=='dashboard-status':
  ev=events();rs=catalog();cat=collections.Counter(x['category'] for x in ev);manual=readjson('manual-ip-blocks.json',{})
  return {'ok':True,'settings':s,'sites':[{'host':h,'mode':s['sites'].get(h,s['default_mode']),'override':s['sites'].get(h,'Inherit'),'wordpress':h in v['wordpress']} for h in v['domains']],'events':ev,'blocks':blocks(),'rule_count':len(rs),'metrics':{'matched':len(ev),'blocked':sum(x['blocked'] for x in ev),'clients':len(set(x['ip'] for x in ev)),'categories':dict(cat)},'versions':managed_versions(),'history':history(),'window':'Most recent 1000 matched transactions in up to 24 MiB of the current audit file','updated':stamp()}
 if action=='list-rules':
  text=(D/'custom-rules.conf').read_text();return {'ok':True,'rules':catalog(),'custom_text':text,'custom_hash':digest(text),'overrides':readjson('rule-overrides.json',{})}
 if action=='dashboard-history':return {'ok':True,'history':history()}
 if action=='save-custom':
  why=reason(req);text=str(req.get('text',''));old=(D/'custom-rules.conf').read_text()
  if req.get('base_hash')!=digest(old):raise ValueError('Local rules changed since you opened the editor. Reload before saving')
  rows=custom_validate(text);key=transact({D/'custom-rules.conf':text},req,core);audit(action,req,{'rules':len(rows),'backup':key});return {'ok':True,'message':'Local rules saved. Nginx validated and gracefully reloaded','custom_hash':digest(text)}
 if action=='set-rule-state':
  why=reason(req);rule=str(req.get('rule',''));enabled=str(req.get('enabled','')) in ('1','true','On')
  row=next((x for x in catalog() if x['id']==rule),None)
  if not row or row['origin']!='vendor':raise ValueError('Use the local editor for custom rules; managed control rules cannot be disabled')
  if row['protected'] or not rule.startswith(('920','921','922','930','931','932','933','934','941','942','943','944','950','951','952','953','954','955','956','957','958')):raise ValueError('This is an initialization, evaluation or protected control rule. Use a scoped request exception for the underlying detection instead')
  overrides=readjson('rule-overrides.json',{})
  if enabled:overrides.pop(rule,None)
  else:overrides[rule]={'reason':why,'time':stamp(),'admin':req.get('admin','root')}
  text='# Local global detection-rule overrides; vendor files remain intact.\n'+''.join('SecRuleRemoveById '+x+'\n' for x in sorted(overrides))
  key=transact({D/'rule-overrides.conf':text,D/'rule-overrides.json':json.dumps(overrides,indent=2)},req,core);audit(action,req,{'rule':rule,'enabled':enabled,'backup':key});return {'ok':True,'message':'Rule override applied after Nginx validation. Vendor CRS files unchanged'}
 if action in ('ban-ip','unban-ip'):
  why=reason(req);ip=normalize_ip(req.get('ip',''),action=='ban-ip',str(req.get('client_ip','')));manual=readjson('manual-ip-blocks.json',{})
  if action=='ban-ip':manual[ip]={'reason':why,'time':stamp(),'admin':req.get('admin','root')}
  else:manual.pop(ip,None)
  key=transact({D/'manual-ip-blocks.json':json.dumps(manual,indent=2),D/'manual-ip-blocks.conf':manual_rules(manual)},req,core);warnings=[]
  for jail in (('modsecurity',) if action=='ban-ip' else ('modsecurity','wordpress','aftech-wp-auth')):
   r=subprocess.run(['fail2ban-client','set',jail,'banip' if action=='ban-ip' else 'unbanip',ip],capture_output=True,text=True,timeout=20)
   if r.returncode:warnings.append('Network jail '+jail+' could not update; inspect its active bans')
  audit(action,req,{'ip':ip,'backup':key,'warnings':warnings})
  return {'ok':True,'message':('Client IP blocked in WAF and web jail' if action=='ban-ip' else 'Manual WAF block removed and both web jails unbanned')+('. '+'; '.join(warnings) if warnings else ''),'warnings':warnings}
 raise ValueError('Unknown dashboard action')
def active_automatic():
 rows=readjson('automatic-ip-blocks.json',{});now=time.time()
 return {ip:{j:r for j,r in src.items() if r.get('expires',0)>now} for ip,src in rows.items() if any(r.get('expires',0)>now for r in src.values())}
def all_ip_rules(manual,automatic):
 ips=sorted(set(manual)|set(automatic))
 if not ips:return '# No manual or automatic client-IP blocks.\n'
 return 'SecRule REMOTE_ADDR "@ipMatch '+','.join(ips)+'" "id:2000001,phase:1,deny,status:403,log,msg:\'Blocked client IP (manual or automatic)\',tag:\'aftech/client-ip\',ctl:ruleEngine=On"\n'

def blocks():
 manual=readjson('manual-ip-blocks.json',{});automatic=active_automatic();network={}
 for jail in ('modsecurity','wordpress','aftech-wp-auth'):
  for ip in jail_ips(jail):network.setdefault(ip,[]).append(jail)
 result=[]
 for ip in sorted(set(manual)|set(automatic)|set(network)):
  sources=automatic.get(ip,{})
  expiry=max((r['expires'] for r in sources.values()),default=0)
  result.append({'ip':ip,'manual':ip in manual,'automatic':bool(sources),'automatic_sources':sources,'jails':network.get(ip,[]),'reason':manual.get(ip,{}).get('reason',next((r.get('reason','Automatic web-jail detection') for r in sources.values()),'Automatic web-jail detection')),'created':manual.get(ip,{}).get('time',next((r.get('time','') for r in sources.values()),'')),'expires':time.strftime('%Y-%m-%d %H:%M:%S UTC',time.gmtime(expiry)) if expiry else ''})
 return result

def handle_manual(req,core):
 action=req['action'];why=reason(req);ip=normalize_ip(req.get('ip',''),action=='ban-ip',str(req.get('client_ip','')));manual=readjson('manual-ip-blocks.json',{});automatic=active_automatic()
 if action=='ban-ip':manual[ip]={'reason':why,'time':stamp(),'admin':req.get('admin','root')}
 else:manual.pop(ip,None);automatic.pop(ip,None)
 key=transact({D/'manual-ip-blocks.json':json.dumps(manual,indent=2),D/'automatic-ip-blocks.json':json.dumps(automatic,indent=2),D/'manual-ip-blocks.conf':all_ip_rules(manual,automatic)},req,core)
 for jail in (('modsecurity',) if action=='ban-ip' else ('modsecurity','wordpress','aftech-wp-auth','aftech-sensitive-file-scan')):
  subprocess.Popen(['fail2ban-client','set',jail,'banip' if action=='ban-ip' else 'unbanip',ip],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
 audit(action,req,{'ip':ip,'backup':key})
 return {'ok':True,'message':'Global real-client WAF block active; web-jail ban queued' if action=='ban-ip' else 'Manual/automatic WAF block removed; both web-jail unbans queued'}

_base_dispatch=dispatch
def dispatch(req,s,v,core):
 action=req['action']
 if action in ('ban-ip','unban-ip'):return handle_manual(req,core)
 if action in ('auto-ban','auto-unban'):
  jail=str(req.get('jail',''))
  if jail not in ('modsecurity','aftech-wp-auth'):raise ValueError('Only configured attack/authentication jails may create automatic WAF blocks')
  try:ip=normalize_ip(req.get('ip',''),action=='auto-ban')
  except ValueError as e:
   audit('auto-ban-protected',{'admin':'fail2ban','reason':str(e)},{'ip':req.get('ip','')});return {'ok':True,'message':'Protected address skipped'}
  rows=active_automatic()
  if action=='auto-ban':
   ttl=int(req.get('bantime',3600))
   if not 1<=ttl<=604800:raise ValueError('Invalid automatic ban duration')
   rows.setdefault(ip,{})[jail]={'time':stamp(),'expires':int(time.time())+ttl,'reason':'Repeated WordPress authentication failures' if jail=='aftech-wp-auth' else 'Repeated blocked attacks or malicious scans'}
  elif ip in rows:
   rows[ip].pop(jail,None)
   if not rows[ip]:rows.pop(ip,None)
  core['atom'](D/'automatic-ip-blocks.json',json.dumps(rows,indent=2));audit(action,{'admin':'fail2ban','reason':'Automatic web-jail synchronization'},{'ip':ip,'jail':jail});return {'ok':True,'message':'Automatic real-client deny update queued'}
 if action=='sync-ip-blocks':
  rows=active_automatic();manual=readjson('manual-ip-blocks.json',{});text=all_ip_rules(manual,rows)
  if text!=(D/'manual-ip-blocks.conf').read_text():
   key=transact({D/'manual-ip-blocks.conf':text},req,core);audit(action,{'admin':'system','reason':'Coalesced real-client ban synchronization'},{'backup':key,'ips':len(set(manual)|set(rows))})
  if rows!=readjson('automatic-ip-blocks.json',{}):core['atom'](D/'automatic-ip-blocks.json',json.dumps(rows,indent=2))
  core['atom'](D/'ip-sync-status.json',json.dumps({'ok':True,'time':stamp(),'ips':len(set(manual)|set(rows))}));return {'ok':True,'message':'Client-IP deny set is current'}
 result=_base_dispatch(req,s,v,core)
 if action=='dashboard-status':result['ip_sync']=readjson('ip-sync-status.json',{})
 return result

# Public-site presentation filters never change the protected Nginx inventory.
_dashboard_with_all_hosts = dispatch

def dispatch(req,s,v,core):
 result = _dashboard_with_all_hosts(req,s,v,core)
 if req['action']=='dashboard-status':
  all_sites=result.get('sites',[])
  public=[x for x in all_sites if not re.match(r'^(?:admin|webmail|mail)\.',x['host'],re.I)]
  names={x['host'] for x in public}
  for site in public:
   site['primary_host']=site['host'][4:] if site['host'].startswith('www.') and site['host'][4:] in names else site['host']
   site['alias']=site['primary_host']!=site['host']
  result['sites']=public
  result['site_counts']={'websites':len({x['primary_host'] for x in public}),'public_domains':len(public),'protected_hostnames':len(all_sites),'hidden_management_aliases':len(all_sites)-len(public)}
  result['incidents']=readjson('incidents.json',[])
 return result

# Persistent counters and per-website drill-down. No request payloads are indexed.
_site_dispatch = dispatch

def dispatch(req,s,v,core):
 import site_activity,sys
 module=sys.modules[__name__]
 if req['action']=='sync-ip-blocks':site_activity.sync(module)
 if req['action']=='site-status':
  host=str(req.get('domain','')).lower()
  if host not in v['domains'] or re.match(r'^(?:admin|webmail|mail)\.',host):raise ValueError('Choose a public hosted website')
  site_activity.sync(module)
  return {'ok':True,'host':host,**site_activity.details(host,module)}
 result=_site_dispatch(req,s,v,core)
 if req['action']=='dashboard-status':
  site_activity.sync(module);result['totals']=site_activity.totals()
  con=site_activity.database();result['events']=[json.loads(row[0]) for row in con.execute('SELECT data FROM events ORDER BY rowid DESC LIMIT 1000')];con.close();result['window']='Most recent 1,000 indexed security events; cumulative counters retain older indexed activity'
  for site in result['sites']:site['totals']=result['totals']['sites'].get(site_activity.canonical(site['host']),{'matched':0,'blocked':0})
  result['ban_policy']={'attempts':5,'window':600,'duration':3600,'description':'5 blocked malicious scans / attack detections in 10 minutes, or 10 rejected WordPress logins in 10 minutes; 1 hour global ban'}
 return result

# Keep raw audit evidence; omit agent-generated private probes from real activity counts.
_events_including_validation=events
def events():
 from site_activity import is_validation
 return [x for x in _events_including_validation() if not is_validation(x['ip'],x['path'])]


_evidence_dispatch=dispatch
def dispatch(req,s,v,core):
 if req['action']=='event-detail':
  from request_evidence import find_json_event
  event_id=str(req.get('id',''))
  if not event_id or len(event_id)>200:raise ValueError('Choose a recorded security event')
  if event_id.startswith(('auth:','user:')):
   import site_activity
   con=site_activity.database();row=con.execute('SELECT data FROM events WHERE id=?',(event_id,)).fetchone();con.close()
   event=json.loads(row[0]) if row else {}
   if event.get('evidence'):return {'ok':True,'evidence':event['evidence']}
   return {'ok':True,'evidence':{'username':event.get('username'),'parameters':[],'matches':[],'note':'WordPress rejected this login. Passwords are never recorded. Older login events may not include the attempted username.'}}
  return {'ok':True,'evidence':find_json_event(Path('/var/log/modsecurity/audit.jsonl'),event_id)}
 return _evidence_dispatch(req,s,v,core)

_before_site_filters=dispatch
def dispatch(req,s,v,core):
 result=_before_site_filters(req,s,v,core)
 import site_facts
 if req['action']=='dashboard-status':result['php_available']=site_facts.enrich(result['sites'],'nginx')
 if req['action']=='site-status':
  info=site_facts.facts(req['domain'],server='nginx');result['system'].update(php=info['php_version'],application=info['app_type'])
 return result


_before_dashboard_controls=dispatch
def dispatch(req,s,v,core):
 action=req['action']
 if action in ('wp-exposure-check','wp-protection-status','set-wp-protection'):
  import wp_security,site_facts
  host=str(req.get('domain','')).lower()
  if host not in v['domains'] or site_facts.facts(host,server='nginx')['app_type']!='WordPress':raise ValueError('Choose a currently configured WordPress website')
  if action=='wp-exposure-check':
   import wp_exposure
   reason(req);result=wp_exposure.check(host,D);audit(action,req,{'domain':host,'public_values':len(result['exposure']['users'])});return result
  if action=='wp-protection-status':return wp_security.status(host,D,catalog(),s['sites'].get(host,s['default_mode']))
  reason(req)
  def commit_wp(files,request):
   key=transact(files,request,core);audit(action,request,{'domain':host,'protection':request['id'],'enabled':request['enabled'],'backup':key})
   return {'ok':True,'message':'WordPress protection updated; Nginx configuration tested and reloaded'}
  return wp_security.change(req,D,D/'wp-protections.conf',catalog(),commit_wp)
 if action in ('alert-settings','save-alert-settings','alert-reports','alert-report','ack-alert-report','process-alerts','send-test-alert'):
  import alert_manager
  context=_before_dashboard_controls({'action':'dashboard-status'},s,v,core) if action=='process-alerts' else {}
  rows=context.get('sites')
  if action in ('save-alert-settings','send-test-alert'):reason(req)
  try:result=alert_manager.dispatch(req,D,__import__('socket').getfqdn(),rows,context.get('blocks',[]))
  except Exception as e:
   if action in ('process-alerts','send-test-alert'):alert_manager.write(D/'alert-delivery.json',{'ok':False,'time':stamp(),'message':str(e)})
   raise
  if action in ('save-alert-settings','send-test-alert'):audit(action,req,{'enabled':result.get('settings',{}).get('enabled')})
  return result
 result=_before_dashboard_controls(req,s,v,core)
 if action=='dashboard-status':
  import alert_manager
  result.update(alert_manager.notification_summary(D,req.get('admin','root')))
 return result


_before_policy_tools_dispatch=dispatch
def dispatch(req,s,v,core):
 import policy_tools
 if req['action'] in ('policy-history','policy-compare','policy-restore','remediation-history','sort-issue'):
  if req['action'] in ('policy-restore','sort-issue'):req.setdefault('reason','Administrator requested policy action')
  return policy_tools.dispatch(req,D,'nginx',lambda files,request:transact(files,request,core))
 result=_before_policy_tools_dispatch(req,s,v,core)
 if req['action']=='dashboard-status':result['incidents']=policy_tools.overview_issues(D)
 return result


_before_website_security=dispatch
def dispatch(req,s,v,core):
 # Customer domain reports
 if req['action'].startswith('domain-report-') or req['action']=='domain-mode-save':
  import domain_reports,site_facts,website_security,sys,copy
  domain=str(req.get('domain','')).lower();canonical=domain.removeprefix('www.')
  if domain not in v['domains'] or re.match(r'^(?:admin|webmail|mail)\.',domain):raise ValueError('Choose a configured public website')
  entry=site_facts.nginx_sites().get(domain,site_facts.nginx_sites().get(canonical,{}));root=entry.get('root') or site_facts.virtualmin().get(canonical,{}).get('root','')
  context=website_security.context_clean({'host':canonical,'root':root,**site_facts.facts(domain,server='nginx'),'mode':s['sites'].get(domain,s['default_mode'])})
  if req['action']=='domain-mode-save':
   mode=req.get('mode')
   if mode not in ('On','DetectionOnly','Inherit'):raise ValueError('Choose Blocking, Detection only or Inherit global')
   updated=copy.deepcopy(s);aliases=[h for h in (canonical,'www.'+canonical) if h in v['domains']]
   for h in aliases:
    if mode=='Inherit':updated['sites'].pop(h,None)
    else:updated['sites'][h]=mode
   core['apply'](updated,req.get('admin','root'));audit('set-mode',req,{'domain':canonical,'mode':mode,'aliases':aliases})
   return {'ok':True,'message':'Protection mode saved for this domain and its public www alias'}
  if req['action']=='domain-report-prepare':__import__('site_activity').sync(sys.modules[__name__])
  return domain_reports.dispatch(req,D,context,__import__('socket').getfqdn(),blocks() if req['action']=='domain-report-prepare' else None)
 if req['action'].startswith('security-'):
  import website_security,site_facts
  if req['action']=='security-bulk-history':
   import bulk_security
   return bulk_security.history(D)
  if req['action'] in ('security-bulk-plan','security-bulk-apply'):
   import bulk_security
   if req['action']=='security-bulk-apply':return bulk_security.queue(req,D)
   requested=json.loads(req.get('text','{}'));contexts=[]
   for host in requested.get('domains',[]):
    host=str(host).lower()
    if host not in v['domains']:raise ValueError('Choose configured bulk targets')
    canonical=host.removeprefix('www.');entry=site_facts.nginx_sites().get(host,site_facts.nginx_sites().get(canonical,{}));root=entry.get('root') or site_facts.virtualmin().get(canonical,{}).get('root','')
    paths=[str(p.resolve()) for p in Path('/etc/nginx/sites-enabled').glob('*') if p.is_file() and re.search(r'\bserver_name\s+[^;]*\b'+re.escape(host)+r'\b',p.read_text())]
    contexts.append({'host':canonical,'root':root,'config_files':paths,**site_facts.facts(host,server='nginx')})
   return bulk_security.plan(req,D,contexts)
  host=str(req.get('domain','')).lower()
  if req['action']=='security-job':return website_security.dispatch(req,D,'nginx',{})
  if host not in v['domains']:raise ValueError('Choose a configured website')
  canonical=host.removeprefix('www.');entry=site_facts.nginx_sites().get(host,site_facts.nginx_sites().get(canonical,{}))
  root=entry.get('root') or site_facts.virtualmin().get(canonical,{}).get('root','')
  facts=site_facts.facts(host,server='nginx')
  paths=[]
  for path in Path('/etc/nginx/sites-enabled').glob('*'):
   if path.is_file() and re.search(r'\bserver_name\s+[^;]*\b'+re.escape(host)+r'\b',path.read_text()):paths.append(str(path.resolve()))
  context={'host':canonical,'root':root,'config_files':list(dict.fromkeys(paths)),**facts}
  return website_security.dispatch(req,D,'nginx',context)
 return _before_website_security(req,s,v,core)

def managed_versions():
 try:return json.loads(Path('/var/lib/modsecurity-maintenance/active.json').read_text())['versions']
 except (OSError,ValueError,KeyError):return {'engine':'unknown','connector':'unknown','crs':'unknown'}

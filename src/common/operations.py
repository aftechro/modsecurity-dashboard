#!/usr/bin/python3
"""Bounded diagnostics, reviewed actions and authenticated configuration recovery."""
import os,sys,json,re,time,uuid,hashlib,subprocess,pathlib,fcntl,datetime,shutil,difflib,ipaddress,socket,ssl,sqlite3,base64,io,tarfile,concurrent.futures,urllib.parse,contextlib
P=pathlib.Path;ROOT=P('/var/lib/modsecurity-operations');CONFIG=P('/etc/modsecurity-operations/config.json');ACCESS=P('/etc/modsecurity-operations/access.json')
FEATURES=[('coverage','Protection coverage and drift'),('timeline','Unified incident timeline'),('exclusions','Exclusion health review'),('regression','Website policy regression tests'),('performance','Performance and storage health'),('ips','IP-block review centre'),('maintenance','Reviewed maintenance queue'),('certificates','SSL, DNS and website checks'),('access','Administrator permissions'),('recovery','Encrypted configuration recovery')]
READS={'ops-status','ops-result','ops-timeline','ops-job','ops-history','ops-plan-view','ops-maintenance-list','ops-regression-list','ops-access-list','ops-export-file','ops-export-list','ops-audit'}
CHECKS={'ops-scan','ops-regression-run','ops-plan','ops-propose'}
LEGACY_READS={'dashboard-status','site-status','events-page','event-detail','wp-diagnose-presets','wp-diagnose-last','wp-diagnose-history','wp-diagnose-history-item','site-logs','log-storage','site-runtime','site-nginx','site-apache','configuration','read-config','domain-report-history','domain-report-file','security-bulk-history','security-status','security-job','security-change-preview','policy-history','policy-compare','remediation-history','wp-protection-status','alert-settings','alert-reports','alert-report','list-rules','dashboard-history','updates-status','updates-job'}
def now():return datetime.datetime.now(datetime.timezone.utc).isoformat()
def read(p,default=None):
 try:return json.loads(P(p).read_text())
 except FileNotFoundError:return default
def atom(p,value,mode=0o600):
 p=P(p);p.parent.mkdir(parents=True,exist_ok=True);tmp=p.with_name('.'+p.name+'.'+uuid.uuid4().hex);tmp.write_text(json.dumps(value,indent=2)+'\n');tmp.chmod(mode);os.replace(tmp,p)
def sha(p):return hashlib.sha256(P(p).read_bytes()).hexdigest()
def digest(text):return hashlib.sha256(text.encode()).hexdigest()
def cfg():return read(CONFIG)
def canon(value):return str(value or '').lower().rstrip('.').removeprefix('www.')
def nginx_names_match(text,domain):
 names={canon(name) for row in re.findall(r'(?m)^\s*server_name\s+([^;]+);',text) for name in row.split()}
 return domain in names or any(name.startswith('*.') and domain.endswith(name[1:]) for name in names)
def curl_address(value):return '['+value+']' if ':' in value else value
def site_address(domain):
 item=next((x for x in read(ROOT/'inventory.json',[]) if canon(x.get('host'))==canon(domain)),{})
 return item.get('address') or cfg()['address']
def host(value):
 value=canon(value)
 if not re.fullmatch(r'[a-z0-9][a-z0-9.-]{1,250}\.[a-z]{2,63}',value):raise ValueError('Choose a configured website hostname')
 return value
def clean(value,limit=12000):
 value=str(value)
 value=re.sub(r'(?im)\b(authorization|proxy-authorization|cookie|set-cookie)\s*:\s*[^\r\n]*',r'\1: [redacted]',value)
 value=re.sub(r'''(?i)(["'](?:password|passwd|secret|api[_-]?key|access[_-]?token)["']\s*:\s*)["'][^"']*["']''',r'\1"[redacted]"',value)
 value=re.sub(r'(?im)(authorization|cookie|set-cookie|password|passwd|secret|api[_-]?key|access[_-]?token)([\s\"\x27:=]+)[^\s,;\"\x27]+',r'\1\2[redacted]',value)
 value=re.sub(r'([A-Z]+\s+/[^?\s\"]*)\?[^\s\"]+',r'\1?[redacted]',value)
 return value[-limit:]
def event_time(value):
 value=str(value);patterns=[(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)?',None),(r'\d\d/[A-Za-z]{3}/\d{4}:\d\d:\d\d:\d\d\s+[+-]\d{4}','%d/%b/%Y:%H:%M:%S %z'),(r'[A-Za-z]{3}\s+[A-Za-z]{3}\s+\d{1,2}\s+\d\d:\d\d:\d\d\.\d+\s+\d{4}','%a %b %d %H:%M:%S.%f %Y'),(r'[A-Za-z]{3}\s+[A-Za-z]{3}\s+\d{1,2}\s+\d\d:\d\d:\d\d\s+\d{4}','%a %b %d %H:%M:%S %Y'),(r'\d{4}/\d\d/\d\d \d\d:\d\d:\d\d','%Y/%m/%d %H:%M:%S'),(r'\d\d-[A-Za-z]{3}-\d{4} \d\d:\d\d:\d\d','%d-%b-%Y %H:%M:%S')]
 for pattern,fmt in patterns:
  match=re.search(pattern,value[:300])
  if not match:continue
  try:
   dt=datetime.datetime.fromisoformat(match[0].replace('Z','+00:00')) if fmt is None else datetime.datetime.strptime(match[0],fmt)
   return dt.astimezone(datetime.timezone.utc).isoformat()
  except ValueError:pass
 return ''
def run(args,timeout=60,check=True,input=None):
 r=subprocess.run(list(map(str,args)),capture_output=True,text=True,timeout=timeout,input=input)
 if check and r.returncode:raise ValueError(clean('Command failed: '+str(args[0])+': '+r.stderr,3500))
 return r
def legacy(req):
 r=run([cfg()['backend']],timeout=110,input=json.dumps(req));data=json.loads(r.stdout)
 if not data.get('ok'):raise ValueError(data.get('error','Existing dashboard action failed'))
 return data
def lock(name):
 ROOT.mkdir(parents=True,exist_ok=True,mode=0o700);f=(ROOT/(name+'.lock')).open('a');fcntl.flock(f,fcntl.LOCK_EX);return f
def role(user):
 c=cfg()
 if user in c['administrators']:return {'role':'administrator','domains':[]}
 value=read(ACCESS,{'users':{}}).get('users',{}).get(user)
 if not value:raise ValueError('No Operations role is assigned to this Webmin account')
 return value
def allowed(req):
 user=req.get('admin','');r=role(user);a=req.get('action','');kind=r['role']
 if kind=='administrator':return r
 if a in {'ops-access-list','ops-access-save','ops-export-file','ops-export','ops-export-list','ops-import-plan','read-config','configuration','domain-report-file','domain-report-history','alert-settings','alert-reports','alert-report'}:raise ValueError('This action requires an administrator')
 if kind=='site-viewer':
  if a not in {'dashboard-status','site-status','events-page','ops-status','ops-result','ops-timeline','ops-regression-list'}:raise ValueError('Website viewers can inspect only their assigned websites')
  if a not in {'dashboard-status','ops-status'} and canon(req.get('domain')) not in {canon(x) for x in r.get('domains',[])}:raise ValueError('This website is outside your assigned scope')
 elif a not in READS|LEGACY_READS and not (kind=='proposer' and a in CHECKS):raise ValueError('Your role can inspect findings'+(' and propose changes' if kind=='proposer' else '')+'; an administrator must apply changes')
 return r
def filter_result(req,result,r):
 if r['role']!='site-viewer':return result
 domains={canon(x) for x in r.get('domains',[])};a=req['action']
 if a=='dashboard-status':
  sites=[s for s in result.get('sites',[]) if canon(s.get('host')) in domains];events=[e for e in result.get('events',[]) if canon(e.get('host')) in domains]
  return {'ok':True,'sites':sites,'settings':{'default_mode':result.get('settings',{}).get('default_mode','DetectionOnly'),'sites':{k:v for k,v in result.get('settings',{}).get('sites',{}).items() if canon(k) in domains},'exclusions':[]},'events':events,'blocks':[],'history':[],'incidents':[],'versions':result.get('versions',{}),'metrics':{'matched':len(events),'blocked':sum(bool(e.get('blocked')) for e in events),'clients':len({e.get('ip') for e in events}),'categories':{}},'totals':{'matched':len(events),'blocked':sum(bool(e.get('blocked')) for e in events),'clients':len({e.get('ip') for e in events}),'scope':'Assigned websites only'},'window':'Assigned websites only','updated':now(),'php_available':[],'site_counts':{'websites':len(sites),'public_domains':len(sites),'protected_hostnames':len(sites),'hidden_management_aliases':0}}
 if a=='site-status':
  return {k:v for k,v in result.items() if k in ['ok','site','events','totals']}|{'blocks':[],'history':[]}
 if a=='ops-status':return {**result,'reports':{},'role':r,'history':[],'jobs':[],'queue':[],'proposals':[],'sites':[s for s in result.get('sites',[]) if canon(s.get('host')) in domains]}
 if a=='ops-result':
  return {'ok':True,'report':{'findings':[x for x in result.get('report',{}).get('findings',[]) if canon(x.get('domain')) in domains]}}
 if a=='ops-regression-list':return {**result,'profiles':[p for p in result.get('profiles',[]) if canon(p.get('domain')) in domains]}
 if a=='events-page':return {**result,'events':[e for e in result.get('events',[]) if canon(e.get('host')) in domains]}
 return result
def audit(action,req,details):
 with lock('audit'):
  p=ROOT/'audit.jsonl';previous='0'*64
  if p.exists():
   with p.open('rb') as f:f.seek(0,2);f.seek(max(0,f.tell()-65536));lines=f.read().splitlines()
   if lines:
    try:
     last=json.loads(lines[-1]);previous=last.pop('hash')
     if digest(json.dumps(last,sort_keys=True))!=previous:raise ValueError('Audit hash mismatch')
    except (ValueError,KeyError):raise ValueError('Operations audit chain is damaged; inspect before writing')
  row={'time':now(),'action':action,'admin':req.get('admin','root'),'reason':clean(req.get('reason',''),500),'details':details,'previous':previous};row['hash']=digest(json.dumps(row,sort_keys=True))
  with p.open('a') as f:f.write(json.dumps(row)+'\n')
def audit_rows():
 rows=[];previous=None;valid=True
 path=ROOT/'audit.jsonl';lines=tail(path,2*1024*1024).splitlines()
 if path.exists() and path.stat().st_size>2*1024*1024:lines=lines[1:]
 for raw in lines:
  try:
   row=json.loads(raw);claimed=row.pop('hash');ok=digest(json.dumps(row,sort_keys=True))==claimed and (previous is None or row['previous']==previous);row['hash']=claimed;row['chain_valid']=ok;previous=claimed;valid=valid and ok;rows.append(row)
  except (ValueError,KeyError):valid=False
 return {'ok':True,'valid':valid,'entries':rows[-200:],'note':'Hash-linked local audit records. A privileged server administrator can alter local storage; this is not an external immutable archive.'}
def inventory():
 c=cfg();data=legacy({'action':'dashboard-status','admin':c['administrators'][0]});records={};local=set()
 try:local={a['local'] for n in json.loads(run(['ip','-j','address','show']).stdout) for a in n.get('addr_info',[]) if not ipaddress.ip_address(a['local']).is_loopback and not ipaddress.ip_address(a['local']).is_link_local}
 except (OSError,ValueError,KeyError):pass
 for p in P('/etc/webmin/virtual-server/domains').glob('*'):
  if p.is_file() and p.name.isdigit():
   d=dict(line.split('=',1) for line in p.read_text(errors='replace').splitlines() if '=' in line)
   if d.get('dom'):records[canon(d['dom'])]=d
 result=[];seen=set()
 for s in data.get('sites',[]):
  h=canon(s.get('primary_host') or s['host'])
  if h in seen:continue
  seen.add(h);d=records.get(h,{})
  item={**s,'host':h,'user':s.get('user') or d.get('user',''),'home':d.get('home') or str(P(s.get('root','/nonexistent')).parent),'root':s.get('root') or str(P(d.get('home','/nonexistent'))/'public_html')}
  if c['server']=='nginx':
   matches=[]
   for p in P('/etc/nginx/sites-enabled').glob('*'):
    if p.is_file() and nginx_names_match(p.read_text(errors='replace'),h):matches.append(str(p.resolve()))
   item['configs']=sorted(set(matches))
  else:item['configs']=[s['config']] if s.get('config') else []
  addresses=[]
  for file in item['configs']:
   text=P(file).read_text(errors='replace')
   if c['server']=='nginx':addresses+=re.findall(r'(?m)^\s*listen\s+([0-9.]+):443\b',text)
   else:addresses+=re.findall(r'(?i)<VirtualHost\s+(?:[^>]*\s)?([0-9.]+):443',text)
  addresses.append(d.get('ip','').strip('[]'));item['address']=next((v for v in addresses if v in local),c['address']);result.append(item)
 return result,data
def tail(p,limit=40000):
 try:
  with P(p).open('rb') as f:f.seek(0,2);f.seek(max(0,f.tell()-limit));return f.read(limit).decode(errors='replace')
 except OSError:return ''
def known_files():
 c=cfg();files=[]
 if c['server']=='nginx':
  output=run(['nginx','-T'],check=False).stdout
  files=[P(x) for x in re.findall(r'# configuration file ([^:]+):',output)]
 else:
  output=run(['apachectl','-t','-D','DUMP_INCLUDES'],check=False);files=[P(x) for x in re.findall(r'^\s*\([^)]*\)\s+(/[^\n]+)',output.stdout+output.stderr,re.M)]
 for base in [P(c['policy']),P(c['rules'])]:
  files+=list(base.glob('*.conf'))
  for folder in ['dashboard-global','dashboard-sites','crs']:files+=list((base/folder).glob('*.conf'))
 files+=[P(c['policy'])/x for x in ['settings.json','exclusions.json','rule-overrides.json','wp-protections.json','website-security.json']]
 allowed_roots=[P('/etc/apache2'),P('/etc/nginx'),P('/etc/modsecurity'),P('/etc/apache-waf'),P('/etc/aftech-waf')]
 return sorted({p.resolve() for p in files if p.is_file() and p.stat().st_size<=2*1024*1024 and any(p.resolve().is_relative_to(root) for root in allowed_roots) and p.name not in ['manual-ip-blocks.conf','automatic-ip-blocks.conf'] and not re.search(r'(?:csrf|password|passwd|private|secret|\.key)',p.name,re.I)})
def hashes():return {str(p):sha(p) for p in known_files() if p.name not in ['manual-ip-blocks.conf','automatic-ip-blocks.conf']}
def finding(kind,severity,title,detail,domain='',repair=None):return {'id':digest(kind+domain+title)[:16],'type':kind,'severity':severity,'title':title,'detail':clean(detail,5000),'domain':domain,'repair':repair}
def jail_ips(jail):
 values=set()
 for token in re.split(r'[\s,\[\]\x27\"]+',run(['fail2ban-client','get',jail,'banip']).stdout):
  try:values.add(str(ipaddress.ip_address(token)))
  except ValueError:pass
 return values
def coverage(sites,data):
 c=cfg();rows=[];r=run(['/usr/local/sbin/modsecurity-maintenance','--check'],check=False)
 if r.returncode:rows.append(finding('coverage','critical','Managed WAF integrity/configuration check failed',r.stderr or r.stdout))
 default=data.get('settings',{}).get('default_mode','On')
 if default!='On':rows.append(finding('coverage','info','Global policy is detection-only','Inherited websites follow the existing global choice. Review traffic before changing blocking settings.'))
 for s in sites:
  h=s['host']
  if not s['configs']:rows.append(finding('coverage','warning','No active configuration found','Review the Virtualmin/web-server binding for this website.',h));continue
  if s.get('mode')!='On' and not (default!='On' and s.get('override')=='Inherit'):rows.append(finding('coverage','warning','Website is in detection-only mode','This can be intentional. Enable blocking only after reviewing legitimate traffic.',h,{'kind':'enable-blocking','domain':h}))
  for name in s['configs']:
   text='\n'.join(l for l in P(name).read_text(errors='replace').splitlines() if not l.lstrip().startswith('#'))
   bypass=re.findall(r'(?im)^\s*(?:modsecurity\s+off;|SecRuleEngine\s+Off\b|.*ctl:ruleEngine=Off.*)',text)
   if bypass:rows.append(finding('coverage','warning','Web-server policy contains a WAF bypass',name+': '+clean('\n'.join(bypass),1800)+'; review its scope before changing it.',h))
 current=hashes();baseline=read(ROOT/'baseline.json')
 if baseline is None:atom(ROOT/'baseline.json',{'created_at':now(),'files':current});baseline={'files':current}
 for path,value in current.items():
  if path in baseline['files'] and baseline['files'][path]!=value:rows.append(finding('drift','info','Configuration changed since the accepted baseline',path,repair={'kind':'accept-baseline'}))
 for path in baseline['files']:
  if path not in current:rows.append(finding('drift','warning','Previously tracked configuration is missing or no longer loaded',path))
 return {'checked_at':now(),'findings':rows,'websites':len(sites),'site_modes':[{'domain':s['host'],'mode':s.get('mode'),'override':s.get('override')} for s in sites],'integrity_ok':r.returncode==0,'tracked_files':len(current),'baseline_at':baseline.get('created_at')}
def exclusion_review(sites,data):
 rows=[];items=data.get('settings',{}).get('exclusions',[]);seen={};active=read('/var/lib/modsecurity-maintenance/active.json',{});rules=set()
 for folder in [P(active.get('crs_path','/nonexistent'))/'rules',P(cfg()['rules'])]:
  for p in folder.glob('*.conf'):rules.update(re.findall(r'\bid:\s*[\x27\"]?(\d+)',p.read_text(errors='replace')))
 observed={str(r.get('id')) for e in data.get('events',[]) for r in e.get('rules',[])}
 for item in items:
  key=tuple(str(item.get(k,'')) for k in ['domain','path','rule','arg','method','action']);domain=canon(item.get('domain'));reason=[];repair=None
  if key in seen:reason.append('Duplicates another exclusion');repair={'kind':'remove-exclusion','id':item.get('id'),'domain':domain}
  seen[key]=True
  if item.get('expires_at') and int(item['expires_at'])<int(time.time()):reason.append('Expired');repair={'kind':'remove-exclusion','id':item.get('id'),'domain':domain}
  if not item.get('arg'):reason.append('Exempts the whole underlying rule at this path; consider a specific request input')
  if str(item.get('rule')) not in rules:reason.append('Underlying rule ID was not found in the selected vendor/local rules')
  if str(item.get('rule')) not in observed:reason.append('Not observed in the loaded recent event window; this alone does not prove it is unused')
  if reason:rows.append(finding('exclusion','warning' if repair or not item.get('arg') else 'info','Exclusion review: '+str(item.get('rule')),item.get('path','')+' — '+'; '.join(reason),domain,repair))
 return {'checked_at':now(),'findings':rows,'exclusions':items,'count':len(items),'note':'No exclusions are deleted automatically. Recent evidence is a bounded window.'}
def performance():
 c=cfg();rows=[];memory={k:int(v.split()[0])*1024 for k,v in (line.split(':',1) for line in P('/proc/meminfo').read_text().splitlines())};disk=shutil.disk_usage('/');storage=[]
 for name,path in [('Audit log',c['audit']),('Indexed events',str(P(c['policy'])/'activity.sqlite'))]:
  p=P(path);storage.append({'name':name,'path':path,'bytes':p.stat().st_size if p.exists() else 0})
 if disk.free/disk.total<.15:rows.append(finding('storage','warning','Root filesystem has less than 15% free space',str(disk.free)+' bytes free; review storage cleanup before changing retention.'))
 if memory.get('MemAvailable',0)/memory['MemTotal']<.1:rows.append(finding('performance','warning','Available memory is below 10%','Inspect PHP-FPM pools and worker usage before increasing limits.'))
 pid=run(['systemctl','show',c['service'],'--property=MainPID','--value']).stdout.strip();stale=[]
 if pid!='0':
  candidates=[pid];ps=run(['ps','-eo','pid=,ppid=,rss=,comm=']).stdout;children=[]
  for line in ps.splitlines():
   parts=line.split(None,3)
   if len(parts)==4 and parts[1]==pid:children.append({'pid':parts[0],'rss_kib':int(parts[2]),'name':parts[3]})
  candidates+=[x['pid'] for x in children[:8]]
  for current in candidates:
   for fd in list(P('/proc',current,'fd').glob('*'))[:160]:
    try:target=os.readlink(fd)
    except OSError:continue
    if c['audit'] in target and (target.endswith(' (deleted)') or target!=c['audit']):stale.append({'pid':current,'target':target})
  if stale:rows.append(finding('logging','warning','A web-server process has an old audit-log file open',json.dumps(stale[:8])+'; check rotation and consider a reviewed graceful reload.',repair={'kind':'reload'}))
 else:children=[];rows.append(finding('service','critical','Web-server service has no main process','Inspect the service journal before attempting recovery.'))
 cursor={};db=P(c['policy'])/'activity.sqlite'
 if db.exists():
  try:
   conn=sqlite3.connect('file:'+str(db)+'?mode=ro',uri=True,timeout=2);columns=[r[1] for r in conn.execute('pragma table_info(cursor)')]
   if 'offset' in columns and 'inode' in columns:
    inode=P(c['audit']).stat().st_ino;v=conn.execute('select offset from cursor where inode=?',(inode,)).fetchone();cursor={'current_inode':inode,'indexed_offset':v[0] if v else None,'bytes_remaining':max(0,P(c['audit']).stat().st_size-v[0]) if v else None}
   conn.close()
  except (sqlite3.Error,OSError):pass
 php={};limits={}
 for p in P('/etc/php').glob('*/fpm/pool.d/*.conf'):
  raw=p.read_text(errors='replace');pool=re.search(r'(?m)^\s*\[([^]]+)\]',raw);cap=re.search(r'(?m)^\s*pm\.max_children\s*=\s*(\d+)',raw)
  if pool and cap:limits[(p.parents[2].name,pool[1])]=int(cap[1])
 for line in run(['ps','-eo','pid=,ppid=,pcpu=,rss=,comm=']).stdout.splitlines():
  parts=line.split(None,4)
  if len(parts)!=5 or not parts[4].startswith('php-fpm'):continue
  try:cmd=P('/proc',parts[0],'cmdline').read_bytes().replace(b'\0',b' ').decode(errors='replace')
  except OSError:continue
  pool=re.search(r'php-fpm: pool ([A-Za-z0-9_.-]+)',cmd)
  if not pool:continue
  branch=re.search(r'php-fpm([0-9.]+)',parts[4]);v=branch[1] if branch else 'unknown';key=(v,pool[1]);item=php.setdefault(key,{'version':v,'pool':pool[1],'resident_workers':0,'cpu_percent':0.0,'rss_bytes':0,'max_children':limits.get(key)})
  item['resident_workers']+=1;item['cpu_percent']+=float(parts[2]);item['rss_bytes']+=int(parts[3])*1024
 for p in P('/var/log').glob('php*-fpm.log'):
  warnings=[l for l in tail(p,60000).splitlines() if 'server reached pm.max_children' in l]
  if warnings:rows.append(finding('php-capacity','warning','PHP-FPM log contains process-capacity warnings',str(p)+'\n'+'\n'.join(warnings[-4:])+'\nCheck the timestamps and queue pressure before changing pool limits.'))
 if not audit_rows()['valid']:rows.append(finding('audit','critical','Operations audit-chain verification failed','Inspect local audit storage before accepting new changes.'))
 return {'checked_at':now(),'findings':rows,'load_average':list(os.getloadavg()),'memory':{'total':memory['MemTotal'],'available':memory.get('MemAvailable',0)},'disk':{'total':disk.total,'free':disk.free},'storage':storage,'workers':children,'php_pools':list(php.values()),'collector':cursor,'note':'PHP resident workers are not a count of busy requests. Capacity warnings are log evidence; inspect timestamps. No PHP status endpoints or pool limits are changed.'}
def probe(domain,path='/'):
 c=cfg();h=host(domain)
 if not path.startswith('/') or len(path)>1000:raise ValueError('Invalid local request path')
 r=run(['curl','-k','-sS','-I','--connect-timeout','4','--max-time','10','--resolve',h+':443:'+curl_address(site_address(h)),'-A','WAF-Operations-Healthcheck','-o','/dev/null','-w','%{http_code} %{time_total}','https://'+h+path],timeout=13,check=False)
 parts=r.stdout.split();return {'domain':h,'status':parts[0] if parts else '000','seconds':float(parts[1]) if len(parts)>1 else None,'error':clean(r.stderr,500) if r.returncode else ''}
def redirect_check(domain,configured):
 c=cfg();url='https://'+host(domain)+'/';seen=set();chain=[]
 for _ in range(6):
  parsed=urllib.parse.urlsplit(url);h=parsed.hostname;port=parsed.port or (443 if parsed.scheme=='https' else 80)
  if parsed.scheme not in ('http','https') or port not in (80,443) or canon(h) not in configured or parsed.username:return {'state':'external','chain':chain,'note':'Redirect leaves configured websites; it was not followed'}
  if url in seen:return {'state':'loop','chain':chain}
  seen.add(url);r=run(['curl','-k','-sS','-I','--connect-timeout','3','--max-time','8','--resolve',h+':'+str(port)+':'+curl_address(site_address(h)),'-A','WAF-Operations-Healthcheck',url],timeout=10,check=False)
  status=re.findall(r'^HTTP/\S+ (\d+)',r.stdout,re.M);locations=re.findall(r'(?im)^location:\s*([^\r\n]+)',r.stdout);chain.append({'url':parsed.scheme+'://'+h+parsed.path,'status':status[-1] if status else '000'})
  if not locations or not status or not status[-1].startswith('3'):return {'state':'ok' if r.returncode==0 else 'error','chain':chain}
  url=urllib.parse.urljoin(url,locations[-1].strip())
 return {'state':'limit','chain':chain}
def certificates(sites):
 c=cfg();rows=[];results=[];expected=read(ROOT/'expected-dns.json',{})
 def check(s):
  h=s['host'];certs=[]
  for file in s['configs']:
   t=P(file).read_text(errors='replace');pattern=r'(?m)^\s*ssl_certificate\s+([^;]+);' if c['server']=='nginx' else r'(?im)^\s*SSLCertificateFile\s+([^\r\n]+)'
   certs+=re.findall(pattern,t)
  certs=sorted({x.strip().strip('\"\x27') for x in certs if '$' not in x});record={'domain':h,'certificates':[],'probe':probe(h),'expected_dns':expected.get(h,[s.get('address',c['address'])])}
  tls=run(['curl','-sS','-I','--connect-timeout','3','--max-time','8','--resolve',h+':443:'+curl_address(s.get('address',c['address'])),'-o','/dev/null','https://'+h+'/'],timeout=10,check=False);record['tls_trusted']=tls.returncode==0;record['tls_error']=clean(tls.stderr,600) if tls.returncode else ''
  for name in certs:
   p=P(name)
   if not p.is_file():record['certificates'].append({'path':name,'error':'Certificate file missing'});continue
   output=run(['openssl','x509','-in',p,'-noout','-enddate','-checkhost',h],check=False)
   expiry=re.search(r'notAfter=(.+)',output.stdout);item={'path':name,'hostname_matches':'does match certificate' in output.stdout}
   if expiry:
    end=datetime.datetime.strptime(expiry[1],'%b %d %H:%M:%S %Y %Z').replace(tzinfo=datetime.timezone.utc);item.update(expires_at=end.isoformat(),days_remaining=(end-datetime.datetime.now(datetime.timezone.utc)).days)
   record['certificates'].append(item)
  record['configured_certificate_paths']=certs
  try:
   served=run(['openssl','s_client','-connect',curl_address(s.get('address',c['address']))+':443','-servername',h,'-showcerts'],input='',timeout=8,check=False);pem=re.search(r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----',served.stdout,re.S)
   if pem:
    output=run(['openssl','x509','-noout','-enddate','-checkhost',h],input=pem[0],check=False);expiry=re.search(r'notAfter=(.+)',output.stdout);item={'path':'Served certificate (SNI)','hostname_matches':'does match certificate' in output.stdout,'confirmed_live':True}
    if expiry:
     end=datetime.datetime.strptime(expiry[1],'%b %d %H:%M:%S %Y %Z').replace(tzinfo=datetime.timezone.utc);item.update(expires_at=end.isoformat(),days_remaining=(end-datetime.datetime.now(datetime.timezone.utc)).days)
    record['certificates']=[item]
  except subprocess.TimeoutExpired:record['certificate_probe_note']='Live certificate retrieval timed out; configured certificate files are shown instead.'
  try:
   dns=run(['getent','ahostsv4',h],timeout=6,check=False);record['dns_addresses']=sorted({line.split()[0] for line in dns.stdout.splitlines() if line.split()});record['expected_dns']=expected.get(h,[s.get('address',c['address'])])
  except subprocess.TimeoutExpired:record['dns_addresses']=[];record['dns_error']='DNS lookup timed out'
  record['redirects']=redirect_check(h,{s['host'] for s in sites});return record
 with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
  for r in pool.map(check,sites):
   results.append(r);h=r['domain']
   for cert in r['certificates']:
    if cert.get('error') or not cert.get('hostname_matches') or cert.get('days_remaining',999)<21:rows.append(finding('certificate','critical' if cert.get('days_remaining',1)<0 else 'warning','Certificate needs review',json.dumps(cert),h))
   if not r['certificates']:rows.append(finding('certificate','info','No certificate path found in the website configuration','The certificate may be inherited from an included or shared configuration; inspect Virtualmin SSL settings.',h))
   if not r['tls_trusted']:rows.append(finding('certificate','warning','Origin HTTPS validation failed',r['tls_error'] or 'Inspect certificate trust, hostname and connection availability.',h))
   if not set(r.get('dns_addresses',[]))&set(r.get('expected_dns',[])):rows.append(finding('dns','info','DNS differs from the expected route','Observed '+', '.join(r.get('dns_addresses',[]))+'; expected '+', '.join(r.get('expected_dns',[]))+'. A CDN or external host can make this intentional.',h))
   if r['probe']['status'].startswith('5') or r['probe']['error']:rows.append(finding('availability','warning','Website health request failed',json.dumps(r['probe']),h))
   if r['redirects']['state'] in ('loop','limit','error'):rows.append(finding('redirect','warning','Redirect chain needs review',json.dumps(r['redirects']),h))
 return {'checked_at':now(),'findings':rows,'websites':results,'note':'Health requests target this server. DNS differences may be intentional. No certificate, DNS or redirect settings are changed automatically.'}
def ip_review(data):
 result=[];events=data.get('events',[])
 for block in data.get('blocks',[]):
  ip=block.get('ip');seen=[e for e in events if e.get('ip')==ip];jails=block.get('jails',[])
  result.append({**block,'recent_events':len(seen),'websites':sorted({e.get('host','') for e in seen}),'methods':sorted({e.get('method') or e.get('evidence',{}).get('method','') for e in seen}),'categories':sorted({e.get('category','') for e in seen}),'evidence_window':'Loaded recent dashboard events; absence here is not evidence that a ban is invalid','overlap':len(jails)>1 or bool(block.get('manual') and (block.get('automatic') or jails))})
 return {'checked_at':now(),'findings':[],'blocks':result,'note':'Removing one jail ban preserves manual WAF pins and other jail bans. Requests remain blocked while another protection applies.'}
def timeline(domain):
 h=host(domain);c=cfg();data=legacy({'action':'site-status','domain':h,'admin':c['administrators'][0]});events=data.get('events',[])[:150];records=[]
 for e in events:records.append({'source':'WAF' if e.get('kind')!='auth' else 'WordPress authentication','time':event_time(e.get('time','')) or e.get('time',''),'id':e.get('audit_id') or e.get('id',''),'message':clean(e.get('category','')+' '+e.get('path',''),1800),'status':e.get('status'),'ip':e.get('ip'),'method':e.get('method') or e.get('evidence',{}).get('method',''),'actor':e.get('verified_user') if e.get('identity_verified') else 'Not verified','correlation':'Request evidence','rules':[r.get('id') for r in e.get('rules',[])]})
 logs=legacy({'action':'site-logs','domain':h,'admin':c['administrators'][0]})
 for item in logs.get('logs',[])[:4]:
  for line in item.get('text','').splitlines()[-100:]:
   field=re.search(r'(?:\[unique_id\s+[\"\x27]?|\"request_id\"\s*:\s*\")([^\s\]\"\x27]+)',line);ident=field[1] if field and field[1] in {str(e.get('audit_id') or e.get('id')) for e in events} else None
   records.append({'source':P(item.get('path','error')).name,'time':event_time(line),'id':ident or '', 'message':clean(line,2200),'correlation':'Matching logged transaction ID' if ident else 'Website log evidence; relationship unconfirmed'})
 records.sort(key=lambda r:r.get('time',''),reverse=True)
 return {'ok':True,'domain':h,'records':records[:400],'note':'Recognised timestamps are normalised to UTC and shown newest first. Shared logged identifiers support correlation; nearby lines alone do not prove cause. Credentials and query strings are redacted.'}
def start_job(req,kind):
 ident=datetime.datetime.now().strftime('%Y%m%d%H%M%S')+'-'+uuid.uuid4().hex[:8];job={'id':ident,'kind':kind,'domain':req.get('domain',''),'admin':req.get('admin','root'),'created_at':now(),'status':'queued'};atom(ROOT/'jobs'/ (ident+'.json'),job)
 run(['systemd-run','--quiet','--collect','--unit=waf-operations-'+ident,'--property=Nice=10','--property=TimeoutStartSec=600','/usr/bin/python3',__file__,'--job',ident]);return {'ok':True,'job':job,'message':'Background check started'}
def job_worker(ident):
 path=ROOT/'jobs'/(ident+'.json');j=read(path);j.update(status='running');atom(path,j)
 try:
  with lock('scan'):
   if j['kind']=='regression':result=regression(j)
   else:
    sites,data=inventory();atom(ROOT/'inventory.json',sites);wanted=j['kind'];result={}
    for key,callback in [('coverage',lambda:coverage(sites,data)),('exclusions',lambda:exclusion_review(sites,data)),('performance',performance),('certificates',lambda:certificates(sites)),('ips',lambda:ip_review(data))]:
     if wanted in ('all',key):
      report=callback();atom(ROOT/'reports'/(key+'.json'),report);result[key]={'findings':len(report.get('findings',[]))}
   j.update(status='succeeded',result=result)
 except Exception as e:j.update(status='failed',error=clean(e,4000))
 j['finished_at']=now();atom(path,j)
def list_json(folder,limit=40):return sorted([read(p) for p in (ROOT/folder).glob('*.json')],key=lambda x:x.get('created_at',''),reverse=True)[:limit]
def public_history(item):return {k:v for k,v in item.items() if k!='changes'}|{'can_revert':not item.get('reverted') and bool(item.get('changes') or item.get('kind')=='jail-unban')}
def verify_id(ident):
 if not re.fullmatch(r'[A-Za-z0-9_-]{8,80}',ident or ''):raise ValueError('Invalid record ID')
 return ident
def create_plan(kind,req,payload=None):
 c=cfg();payload=payload or {};ident=uuid.uuid4().hex;plan={'id':ident,'kind':kind,'domain':req.get('domain',''),'created_at':now(),'admin':req.get('admin'),'reason':clean(req.get('reason',''),500),'status':'proposed','expires_at':time.time()+86400,'expected':hashes(),'changes':{},'payload':payload,'notes':[]}
 if kind=='enable-blocking':
  h=host(req.get('domain'));sites,_=inventory()
  if h not in {s['host'] for s in sites}:raise ValueError('Website is not configured')
  plan['payload']={'action':'set-mode','domain':h,'mode':'On'};plan['notes']=['This enables blocking for the selected hostname. Review legitimate traffic first.']
 elif kind in ('remove-exclusion','narrow-exclusion'):
  _,d=inventory();item=next((e for e in d.get('settings',{}).get('exclusions',[]) if str(e.get('id'))==str(payload.get('id'))),None)
  if not item:raise ValueError('Exclusion no longer exists')
  plan['domain']=canon(item.get('domain'));plan['payload']={'action':'delete-exclusion','id':item['id']};plan['notes']=['Remove exactly this exclusion; the underlying rule remains enabled.',clean(json.dumps(item),3000)]
  if kind=='narrow-exclusion':
   argument=payload.get('arg','')
   if not re.fullmatch(r'[A-Za-z0-9_.:\[\]-]{1,100}',argument) or item.get('method') or item.get('action') or item.get('expires_at'):raise ValueError('Automatic narrowing supports permanent, path-scoped exclusions; use the existing request editor for expiring/method-specific exceptions')
   plan['payload']={'old':item,'arg':argument};plan['notes']=['Replace this whole-rule path exception with an exception for only the specified request input.',json.dumps({k:item.get(k) for k in ['domain','path','rule']}),'Input: '+argument,'The original scope is checked again after applying; mismatches restore the prior policy.']
 elif kind=='jail-unban':
  ip=str(ipaddress.ip_address(payload.get('ip','')));jail=str(payload.get('jail',''))
  text=run(['fail2ban-client','status']).stdout;names=re.findall(r'Jail list:\s*(.*)',text)
  if not names or jail not in [x.strip() for x in names[0].split(',')]:raise ValueError('Choose an installed Fail2ban jail')
  if ip not in jail_ips(jail):raise ValueError('This IP is not currently banned in the selected jail')
  plan['payload']={'ip':ip,'jail':jail};plan['notes']=['Remove only this jail ban. Manual WAF pins and other jail bans remain active.','Recovery can restore this jail ban using its current configured duration.']
 elif kind in ('reload','configtest','accept-baseline'):plan['notes']=[{'reload':'Validate the active WAF, gracefully reload the web server and compare website responses.','configtest':'Run the native configuration and managed WAF integrity checks.','accept-baseline':'Accept the current configuration hashes as the drift-monitoring baseline.'}[kind]]
 elif kind=='patch':
  for path,value in payload.items():
   p=P(path).resolve()
   previously=read(ROOT/'baseline.json',{}).get('files',{})
   if str(p) not in plan['expected'] and not (not p.exists() and str(p) in previously):raise ValueError('Restore target is not a tracked configuration: '+str(p))
   plan['changes'][str(p)]={'before':p.read_text() if p.exists() else None,'after':value,'hash':sha(p) if p.exists() else None}
  plan['notes']=['Restore the selected configuration bundle. Versioned module/rule releases are managed separately in Updates.']
  plan['payload']={}
 else:raise ValueError('Unsupported reviewed action')
 plan['review_hash']=digest(json.dumps(plan,sort_keys=True));atom(ROOT/'plans'/(ident+'.json'),plan);audit('plan-created',req,{'id':ident,'kind':kind,'domain':plan['domain']});return plan
def preview(plan):
 result={k:v for k,v in plan.items() if k not in ['changes','expected']};result['changes']=[{'path':p,'diff':clean(''.join(difflib.unified_diff((ch['before'] or '').splitlines(True),ch['after'].splitlines(True),fromfile='Current',tofile='Proposed')),24000)} for p,ch in plan['changes'].items()];return result
def configuration_test():
 run(['nginx','-t'] if cfg()['server']=='nginx' else ['apachectl','configtest']);run(['/usr/local/sbin/modsecurity-maintenance','--check'])
def write_config(path,value):
 p=P(path);st=p.stat() if p.exists() else None;tmp=p.with_name('.'+p.name+'.ops-'+uuid.uuid4().hex);tmp.write_text(value);os.chmod(tmp,(st.st_mode&0o777) if st else 0o644)
 if st:os.chown(tmp,st.st_uid,st.st_gid)
 os.replace(tmp,p)
def health():return {h:probe(h) for h in cfg()['health_hosts'][:5]}
def graceful():run(['systemctl','reload',cfg()['service']]);time.sleep(5);run(['systemctl','is-active',cfg()['service']])
def transaction(changes,callback=None,reload=True):
 before={p:P(p).read_text() if P(p).exists() else None for p in changes};baseline=health();attempted=False
 with (P(cfg()['policy'])/'management.lock').open('a') as management:
  fcntl.flock(management,fcntl.LOCK_EX)
  try:
   for p,value in changes.items():
    if value is None:P(p).unlink(missing_ok=True)
    else:write_config(p,value)
   if callback:callback()
   configuration_test()
   if reload:attempted=True;graceful()
   after=health()
   for h,value in baseline.items():
    if value['status']!='000' and after[h]['status']!=value['status']:raise ValueError('Website health response changed: '+h)
   return {'before':baseline,'after':after}
  except Exception:
   for p,value in before.items():
    if value is None:P(p).unlink(missing_ok=True)
    else:write_config(p,value)
   configuration_test()
   if attempted:graceful()
   raise
def policy_snapshot():
 return {str(p):p.read_text() for p in known_files() if p.name not in ['manual-ip-blocks.conf','automatic-ip-blocks.conf']}
def apply_plan(ident,review_hash,req):
 plan=read(ROOT/'plans'/(verify_id(ident)+'.json'))
 if not plan or plan['status']!='proposed':raise ValueError('Plan is missing or has already been applied')
 if plan['review_hash']!=review_hash:raise ValueError('Review token changed; preview the plan again')
 if time.time()>plan['expires_at']:raise ValueError('Plan expired; create a fresh preview')
 if hashes()!=plan['expected']:raise ValueError('Configuration changed since the preview; create a new plan')
 for path,ch in plan['changes'].items():
  if (sha(path) if P(path).exists() else None)!=ch['hash']:raise ValueError('A restore target changed since preview: '+path)
 before=policy_snapshot();kind=plan['kind'];details={}
 if kind=='accept-baseline':atom(ROOT/'baseline.json',{'created_at':now(),'files':hashes()})
 elif kind=='configtest':configuration_test()
 elif kind=='reload':details=transaction({})
 elif kind=='patch':details=transaction({p:v['after'] for p,v in plan['changes'].items()})
 elif kind in ('enable-blocking','remove-exclusion','narrow-exclusion'):
  baseline=health()
  try:
   if kind=='narrow-exclusion':
    old=plan['payload']['old'];argument=plan['payload']['arg'];legacy({'action':'add-exclusion','domain':old['domain'],'path':old['path'],'rule':str(old['rule']),'arg':argument,'reason':'Reviewed narrower request-input exclusion','admin':req['admin'],'duration':'0'})
    current=inventory()[1]['settings']['exclusions'];match=next((x for x in current if x.get('domain')==old['domain'] and x.get('path')==old['path'] and str(x.get('rule'))==str(old['rule']) and x.get('arg')==argument and not x.get('method') and not x.get('action')),None)
    if not match:raise ValueError('The existing adapter did not preserve the reviewed exception scope')
    legacy({'action':'delete-exclusion','id':old['id'],'admin':req['admin'],'reason':'Replace broad exclusion with reviewed input-specific scope'})
   else:legacy({**plan['payload'],'admin':req['admin'],'reason':req.get('reason') or 'Reviewed Operations change'})
   configuration_test();after=health()
   for h,value in baseline.items():
    if value['status']!='000' and after[h]['status']!=value['status']:raise ValueError('Website response changed: '+h)
   details={'before':baseline,'after':after}
  except Exception:
   changed={p:value for p,value in before.items() if P(p).exists() and P(p).read_text()!=value};transaction(changed);raise
 elif kind=='jail-unban':
  if plan['payload']['ip'] not in jail_ips(plan['payload']['jail']):raise ValueError('The selected jail ban expired or changed after preview')
  run(['fail2ban-client','set',plan['payload']['jail'],'unbanip',plan['payload']['ip']])
 after=policy_snapshot();changed={p:{'before':before.get(p),'after_hash':sha(p)} for p in after if after[p]!=before.get(p)}
 record={'id':uuid.uuid4().hex,'created_at':now(),'admin':req['admin'],'kind':kind,'domain':plan['domain'],'plan_id':ident,'details':details,'changes':changed,'payload':plan['payload'],'reverted':False};atom(ROOT/'history'/(record['id']+'.json'),record)
 plan['status']='applied';atom(ROOT/'plans'/(ident+'.json'),plan);audit('plan-applied',req,{'id':ident,'history':record['id'],'kind':kind});return {'ok':True,'message':'Reviewed action applied and verified','record':{k:v for k,v in record.items() if k!='changes'}}
def revert(ident,req):
 p=ROOT/'history'/(verify_id(ident)+'.json');item=read(p)
 if not item or item['reverted']:raise ValueError('Recovery record is missing or already reverted')
 if item['kind']=='jail-unban':
  if item['payload']['ip'] in [req.get('client_ip'),cfg()['address']]:raise ValueError('The current administrator and server addresses are protected from this recovery ban')
  run(['fail2ban-client','set',item['payload']['jail'],'banip',item['payload']['ip']])
 elif item['changes']:
  for path,value in item['changes'].items():
   if not P(path).exists() or sha(path)!=value['after_hash']:raise ValueError('A changed file was edited again; review a fresh recovery plan')
  transaction({path:value['before'] for path,value in item['changes'].items()})
 else:raise ValueError('This action has no configuration changes to restore')
 item['reverted']=True;item['reverted_at']=now();atom(p,item);audit('action-reverted',req,{'history':ident});return {'ok':True,'message':'Saved state restored and verified'}
def regression(req):
 c=cfg();profiles=read(ROOT/'regression.json',{'profiles':[]});spec=__import__('importlib.util',fromlist=['util']);s=spec.spec_from_file_location('updates','/usr/local/lib/modsecurity-updates/manager.py');m=spec.module_from_spec(s);s.loader.exec_module(m);job={'id':'ops-regression-'+uuid.uuid4().hex[:8],'checks':[]};m.save=lambda x:None
 work=m.STATE/'staging'/job['id'];work.mkdir(parents=True,mode=0o700)
 try:
  with (m.STATE/'worker.lock').open('a') as worker:
   fcntl.flock(worker,fcntl.LOCK_EX)
   with (P(c['policy'])/'management.lock').open('a') as management:
    fcntl.flock(management,fcntl.LOCK_EX);m.canary(m.active(),{},work,m.conf(),job)
 finally:
  report={'checked_at':now(),'profiles':profiles['profiles'],'tests':job.get('canary',[]),'note':'Synthetic WAF-policy checks run in a private static server; they do not prove that the real WordPress application completes a transaction.'};atom(ROOT/'reports/regression.json',report)
 return report
def save_regression(payload,req):
 profiles=payload.get('profiles',[])
 if len(profiles)>80:raise ValueError('At most 80 synthetic cases are supported')
 configured={s['host'] for s in inventory()[0]};out=[]
 for case in profiles:
  h=host(case.get('domain'));method=case.get('method','GET');path=case.get('path','');body=case.get('body','')
  if h not in configured or method not in ['GET','HEAD','POST','PUT','PATCH','DELETE','OPTIONS'] or not re.fullmatch(r'/[A-Za-z0-9_./%+@?=&:-]{0,500}',path) or len(body)>4096:raise ValueError('Invalid synthetic request; use a configured host, relative path and a body under 4 KiB')
  if re.search(r'password|passwd|authorization|cookie|secret|token',body,re.I):raise ValueError('Synthetic cases must not contain credentials, cookies or tokens')
  expected=case.get('expected','baseline')
  if expected not in ['allow','block','baseline']:raise ValueError('Expected policy result must be allow, block or baseline')
  out.append({'domain':h,'name':clean(case.get('name',path),100),'method':method,'path':path,'body':body,'expected':expected,'content_type':'application/json' if case.get('content_type')=='application/json' else 'application/x-www-form-urlencoded'})
 atom(ROOT/'regression.json',{'profiles':out});audit('regression-profiles-saved',req,{'cases':len(out)});return {'ok':True,'message':'Synthetic website cases saved','profiles':out}
def schedule(req,payload):
 ident=verify_id(payload.get('id'));plan=read(ROOT/'plans'/(ident+'.json'))
 if not plan or plan['review_hash']!=payload.get('review_hash'):raise ValueError('Review the plan before scheduling it')
 when=datetime.datetime.fromisoformat(payload.get('at','').replace('Z','+00:00'))
 if when.tzinfo is None:raise ValueError('Provide a time with an explicit timezone')
 seconds=(when-datetime.datetime.now(datetime.timezone.utc)).total_seconds()
 if not 30<=seconds<=90*86400:raise ValueError('Schedule between 30 seconds and 90 days ahead')
 plan['expires_at']=max(plan['expires_at'],when.timestamp()+900);atom(ROOT/'plans'/(ident+'.json'),plan)
 record={'id':uuid.uuid4().hex,'created_at':now(),'admin':req['admin'],'plan_id':ident,'review_hash':plan['review_hash'],'at':when.isoformat(),'status':'scheduled','reason':clean(req.get('reason',''),500)};atom(ROOT/'queue'/(record['id']+'.json'),record)
 run(['systemd-run','--quiet','--unit=waf-maintenance-'+record['id'],'--on-calendar='+when.astimezone(datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC'),'--timer-property=Persistent=true','/usr/bin/python3',__file__,'--scheduled',record['id']]);audit('maintenance-scheduled',req,{'id':record['id'],'at':record['at']});return {'ok':True,'message':'Reviewed maintenance scheduled','record':record}
def scheduled_worker(ident):
 with lock('changes'):
  p=ROOT/'queue'/(verify_id(ident)+'.json');item=read(p)
  if item['status']!='scheduled':return
  item['status']='running';atom(p,item)
  try:item['result']=apply_plan(item['plan_id'],item['review_hash'],{'admin':item['admin'],'reason':item['reason']});item['status']='succeeded'
  except Exception as e:item.update(status='failed',error=clean(e,3000))
  atom(p,item)
def exports(req,payload):
 from cryptography.hazmat.primitives.ciphers.aead import AESGCM
 from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
 secret=payload.get('passphrase','')
 if not 12<=len(secret)<=256:raise ValueError('Use a recovery passphrase of 12–256 characters')
 key=lambda salt:Scrypt(salt=salt,length=32,n=2**15,r=8,p=1).derive(secret.encode())
 if req['action']=='ops-export':
  files={str(p):p.read_bytes() for p in known_files()};total=sum(map(len,files.values()))
  if total>20*1024*1024:raise ValueError('Selected configuration exceeds the 20 MiB recovery limit')
  machine=digest(P('/etc/machine-id').read_text())[:20];manifest={'format':1,'server':cfg()['server'],'machine':machine,'created_at':now(),'versions':read('/var/lib/modsecurity-maintenance/active.json')['versions'],'files':{p:hashlib.sha256(v).hexdigest() for p,v in files.items()}}
  stream=io.BytesIO()
  with tarfile.open(fileobj=stream,mode='w:gz') as archive:
   raw=json.dumps(manifest).encode();info=tarfile.TarInfo('manifest.json');info.size=len(raw);archive.addfile(info,io.BytesIO(raw))
   for i,(path,value) in enumerate(files.items()):info=tarfile.TarInfo('files/'+str(i));info.size=len(value);archive.addfile(info,io.BytesIO(value))
  salt=os.urandom(16);nonce=os.urandom(12);encrypted=b'WAFREC1'+salt+nonce+AESGCM(key(salt)).encrypt(nonce,stream.getvalue(),b'WAFREC1');ident=uuid.uuid4().hex;folder=ROOT/'exports';folder.mkdir(exist_ok=True,mode=0o700);(folder/(ident+'.wafbak')).write_bytes(encrypted);os.chmod(folder/(ident+'.wafbak'),0o600)
  atom(folder/(ident+'.json'),{'id':ident,'created_at':now(),'admin':req['admin'],'bytes':len(encrypted),'files':len(files),'versions':manifest['versions']});audit('recovery-export-created',req,{'id':ident,'files':len(files)});return {'ok':True,'id':ident,'message':'Authenticated encrypted recovery bundle created; keep its passphrase separately'}
 blob=base64.b64decode(payload.get('bundle',''),validate=True)
 if len(blob)>12*1024*1024 or not blob.startswith(b'WAFREC1'):raise ValueError('Invalid or oversized recovery bundle')
 try:plain=AESGCM(key(blob[7:23])).decrypt(blob[23:35],blob[35:],b'WAFREC1')
 except Exception:raise ValueError('Bundle authentication failed: wrong passphrase or modified data')
 with tarfile.open(fileobj=io.BytesIO(plain)) as archive:
  entry=archive.getmember('manifest.json')
  if not entry.isfile() or entry.size>1024*1024:raise ValueError('Invalid recovery manifest')
  manifest=json.load(archive.extractfile(entry))
  if manifest.get('machine')!=digest(P('/etc/machine-id').read_text())[:20] or manifest.get('server')!=cfg()['server']:raise ValueError('Bundle belongs to a different server')
  if manifest.get('versions')!=read('/var/lib/modsecurity-maintenance/active.json')['versions']:raise ValueError('Install the matching engine/CRS release in Updates before restoring this configuration bundle')
  if len(manifest['files'])>800:raise ValueError('Too many files in the recovery bundle')
  changes={};size=0;tracked=set(map(str,known_files()))|set(read(ROOT/'baseline.json',{}).get('files',{}))
  for i,(path,h) in enumerate(manifest['files'].items()):
   if path not in tracked:raise ValueError('Restore path is not a currently tracked configuration: '+path)
   entry=archive.getmember('files/'+str(i))
   if not entry.isfile() or entry.size>2*1024*1024:raise ValueError('Invalid recovery member')
   raw=archive.extractfile(entry).read();size+=len(raw)
   if size>20*1024*1024 or hashlib.sha256(raw).hexdigest()!=h:raise ValueError('Recovery integrity check failed')
   if not P(path).exists() or raw!=P(path).read_bytes():changes[path]=raw.decode()
 if not changes:return {'ok':True,'message':'Bundle matches the current tracked configuration; no restore is needed'}
 plan=create_plan('patch',req,changes);return {'ok':True,'plan':preview(plan),'message':'Bundle authenticated; review the configuration differences before applying'}
def access_save(req,payload):
 user=payload.get('user','');kind=payload.get('role');domains=payload.get('domains',[])
 users={line.split(':',1)[0] for line in P('/etc/webmin/miniserv.users').read_text().splitlines() if ':' in line}
 if user not in users or user in cfg()['administrators']:raise ValueError('Choose an existing, non-protected Webmin account')
 if kind not in ['analyst','proposer','site-viewer','remove']:raise ValueError('Choose a supported delegated role')
 configured={s['host'] for s in inventory()[0]};domains=[host(h) for h in domains]
 if kind=='site-viewer' and (not domains or any(h not in configured for h in domains)):raise ValueError('Assign at least one configured website')
 current=read(ACCESS,{'users':{}})
 if kind=='remove':current['users'].pop(user,None)
 else:current['users'][user]={'role':kind,'domains':domains if kind=='site-viewer' else []}
 if payload.get('enable_module') and kind!='remove':
  acl=P('/etc/webmin/webmin.acl');lines=acl.read_text().splitlines();found=False
  for i,line in enumerate(lines):
   if line.startswith(user+':'):
    modules=line.split(':',1)[1].split()
    if 'modsecurity' not in modules and '*' not in modules:modules.append('modsecurity');lines[i]=user+': '+' '.join(modules)
    found=True;break
  if not found:raise ValueError('Existing Webmin module-access record was not found; configure it in Webmin first')
  backup=ROOT/'access-checkpoints'/ (uuid.uuid4().hex+'.json');atom(backup,{'created_at':now(),'before':acl.read_text(),'user':user});write_config(acl,'\n'.join(lines)+'\n')
 atom(ACCESS,current,0o644);audit('delegated-role-changed',req,{'user':user,'role':kind,'domains':domains,'module_enabled':bool(payload.get('enable_module'))});return {'ok':True,'message':'Dashboard role saved. Removing a role immediately denies dashboard access; existing Webmin module assignments are retained.'}
def dispatch(req):
 if os.geteuid()!=0:raise ValueError('Root management service required')
 r=allowed(req);a=req['action'];payload=json.loads(req.get('text') or '{}') if a not in {'ops-export-file'} else {}
 if a=='ops-status':
  reports={key:read(ROOT/'reports'/(key+'.json'),{}) for key,_ in FEATURES};summary={k:{'checked_at':v.get('checked_at'),'findings':len(v.get('findings',[]))} for k,v in reports.items() if v}
  jobs=list_json('jobs',8)
  for j in jobs:
   if j['status'] in ['queued','running']:
    unit=run(['systemctl','is-active',j.get('unit','waf-operations-'+j['id']+'.service')],check=False)
    if unit.stdout.strip() not in ['active','activating'] and time.time()-(ROOT/'jobs'/(j['id']+'.json')).stat().st_mtime>45:j.update(status='failed',error='The diagnostic worker stopped unexpectedly; see its system journal.');atom(ROOT/'jobs'/(j['id']+'.json'),j)
  result={'ok':True,'role':r,'features':[{'id':key,'name':name,'status':'implemented','verification':read(ROOT/'verification.json',{}).get(key,'pending')} for key,name in FEATURES],'reports':summary,'history':[public_history(x) for x in list_json('history')],'jobs':jobs,'queue':list_json('queue'),'proposals':[{k:v for k,v in x.items() if k not in ['expected','changes','payload']} for x in list_json('plans',20)],'sites':[{k:s.get(k) for k in ['host','wordpress','mode']} for s in read(ROOT/'inventory.json',[])]}
 elif a=='ops-result':result={'ok':True,'report':read(ROOT/'reports'/(req.get('mode','coverage')+'.json'),{})} if req.get('mode') in [k for k,_ in FEATURES] else (_ for _ in ()).throw(ValueError('Unknown report'))
 elif a=='ops-scan':
  if req.get('mode','all') not in ['all','coverage','exclusions','performance','certificates','ips']:raise ValueError('Unknown check group')
  result=start_job(req,req.get('mode','all'))
 elif a=='ops-job':result={'ok':True,'job':read(ROOT/'jobs'/(verify_id(req.get('id'))+'.json'))}
 elif a=='ops-timeline':result=timeline(req.get('domain'))
 elif a=='ops-history':result={'ok':True,'history':[public_history(x) for x in list_json('history')]}
 elif a=='ops-audit':result=audit_rows()
 elif a in ['ops-plan','ops-propose']:
  if req.get('mode')=='patch' and r['role']!='administrator':raise ValueError('Configuration recovery plans require an administrator')
  with lock('changes'):plan=create_plan(req.get('mode'),req,payload)
  result={'ok':True,'plan':preview(plan)}
 elif a=='ops-plan-view':
  plan=read(ROOT/'plans'/(verify_id(req.get('id'))+'.json'))
  if not plan:raise ValueError('Plan not found')
  if plan['kind']=='patch' and r['role']!='administrator':raise ValueError('Configuration recovery previews require an administrator')
  result={'ok':True,'plan':preview(plan)}
 elif a=='ops-apply':
  with lock('changes'):result=apply_plan(req.get('id'),req.get('base_hash'),req)
 elif a=='ops-revert':
  with lock('changes'):result=revert(req.get('id'),req)
 elif a=='ops-regression-list':result={'ok':True,**read(ROOT/'regression.json',{'profiles':[]})}
 elif a=='ops-regression-save':result=save_regression(payload,req)
 elif a=='ops-dns-save':
  h=host(req.get('domain'));values=payload.get('addresses',[])
  if h not in {s['host'] for s in inventory()[0]} or not values or len(values)>12:raise ValueError('Choose a configured website and up to 12 expected IP addresses')
  values=[str(ipaddress.ip_address(v)) for v in values]
  with lock('changes'):
   current=read(ROOT/'expected-dns.json',{});current[h]=values;atom(ROOT/'expected-dns.json',current);audit('expected-dns-saved',req,{'domain':h,'addresses':values})
  result={'ok':True,'message':'Expected DNS route saved for monitoring; DNS provider records were not changed'}
 elif a=='ops-regression-run':result=start_job(req,'regression')
 elif a=='ops-maintenance-list':result={'ok':True,'queue':list_json('queue')}
 elif a=='ops-maintenance-schedule':
  with lock('changes'):result=schedule(req,payload)
 elif a=='ops-maintenance-cancel':
  with lock('changes'):
   p=ROOT/'queue'/(verify_id(req.get('id'))+'.json');item=read(p)
   if not item or item['status']!='scheduled':raise ValueError('Only a pending scheduled action can be cancelled')
   run(['systemctl','stop','waf-maintenance-'+item['id']+'.timer']);item['status']='cancelled';atom(p,item);audit('maintenance-cancelled',req,{'id':item['id']});result={'ok':True,'message':'Pending maintenance cancelled'}
 elif a=='ops-access-list':result={'ok':True,'access':read(ACCESS,{'users':{}}),'administrators':cfg()['administrators'],'users':sorted(line.split(':',1)[0] for line in P('/etc/webmin/miniserv.users').read_text().splitlines() if ':' in line)}
 elif a=='ops-access-save':
  with lock('changes'):result=access_save(req,payload)
 elif a in ['ops-export','ops-import-plan']:
  with lock('changes'):result=exports(req,payload)
 elif a=='ops-export-list':result={'ok':True,'exports':list_json('exports')}
 elif a=='ops-export-file':
  ident=verify_id(req.get('id'));p=ROOT/'exports'/(ident+'.wafbak');result={'ok':True,'name':'modsecurity-'+ident+'.wafbak','data':base64.b64encode(p.read_bytes()).decode()}
 else:raise ValueError('Unknown Operations action')
 return filter_result(req,result,r)
if __name__=='__main__':
 if len(sys.argv)>2 and sys.argv[1]=='--job':job_worker(verify_id(sys.argv[2]))
 elif len(sys.argv)>2 and sys.argv[1]=='--scheduled':scheduled_worker(sys.argv[2])
 elif len(sys.argv)>1 and sys.argv[1]=='--scheduled-scan':
  ident=datetime.datetime.now().strftime('%Y%m%d%H%M%S')+'-'+uuid.uuid4().hex[:8];atom(ROOT/'jobs'/(ident+'.json'),{'id':ident,'kind':'all','domain':'','admin':'scheduled read-only check','unit':'modsecurity-operations-check.service','created_at':now(),'status':'queued'});job_worker(ident)
 else:
  try:print(json.dumps(dispatch(json.load(sys.stdin))))
  except Exception as e:print(json.dumps({'ok':False,'error':clean(e,4000)}));raise SystemExit(1)

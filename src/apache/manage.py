#!/usr/bin/python3
"""Live Apache adapter for the existing ModSecurity dashboard interface."""
import os,sys,json,re,time,hashlib,fcntl,sqlite3,ipaddress,subprocess,shutil,uuid,base64
from pathlib import Path
import backend as core
import site_backend as sites
import source_helpers as helpers
import request_evidence as evidence
import site_facts
import dashboard_ops
from functools import lru_cache
from types import SimpleNamespace
from datetime import datetime
D=Path('/etc/apache-waf');CONF=Path('/etc/modsecurity/dashboard-global')
helpers.D=D

def managed_versions():
 try:return json.loads(Path('/var/lib/modsecurity-maintenance/active.json').read_text())['versions']
 except (OSError,ValueError,KeyError):return {'engine':'unknown','crs':'unknown'}

def read(name,default):
 try:return json.loads((D/name).read_text())
 except FileNotFoundError:return default
def atom(p,text):
 p.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
 t=p.with_name(p.name+'.tmp-'+uuid.uuid4().hex);t.write_text(text);t.chmod(0o600);os.replace(t,p)
def stamp():return helpers.stamp()
def history():return helpers.history()
def audit(req,details):helpers.audit(req['action'],req,details)
def commit(files,req):
 before={p:p.read_text() if p.exists() else None for p in files};key=stamp().replace(':','')+'-'+uuid.uuid4().hex[:8]
 folder=D/'history'/key;folder.mkdir(parents=True,mode=0o700)
 for n,(p,text) in enumerate(before.items()):
  if text is not None:atom(folder/(str(n)+'-'+p.name),text)
 atom(folder/'manifest.json',json.dumps({str(i):str(p) for i,p in enumerate(before)}))
 try:
  for p,text in files.items():
   oldstat=p.stat() if p.exists() else None
   atom(p,text)
   if oldstat:os.chmod(p,oldstat.st_mode & 0o777);os.chown(p,oldstat.st_uid,oldstat.st_gid)
  result=core.run(['apachectl','configtest'])
  if result.returncode:raise ValueError('Apache rejected the draft: '+result.stderr[-1400:])
  result=core.run(['systemctl','reload','apache2'])
  if result.returncode:raise ValueError('Apache reload failed: '+result.stderr[-1000:])
 except Exception:
  for p,text in before.items():
   if text is None:p.unlink(missing_ok=True)
   else:
    oldstat=p.stat();atom(p,text);os.chmod(p,oldstat.st_mode & 0o777);os.chown(p,oldstat.st_uid,oldstat.st_gid)
  core.run(['apachectl','configtest']);core.run(['systemctl','reload','apache2']);raise
 __import__('policy_tools').checkpoint(D,'apache',before,req)
 audit(req,{'backup':str(folder),**{k:req[k] for k in ('domain','rule','path','mode','ip') if req.get(k)}})
 return {'ok':True,'message':'Saved; Apache configuration validated and reloaded successfully'}

@lru_cache(maxsize=1)
def inventory():
 result=[];seen=set()
 for item in core.sites():
  try:s=sites.site(item['domain']);info=sites.summary(s)
  except (ValueError,OSError):continue
  for host in [s['domain'],*s['hosts']]:
   if host in seen or not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9.-]+\.[a-zA-Z]{2,}',host):continue
   seen.add(host);primary=host[4:] if host.startswith('www.') else host
   result.append({'host':host,'primary_host':primary,'alias':host.startswith('www.'),'wordpress':(Path(s['docroot'])/'wp-config.php').exists(),'mode':info['mode'],'mode_label':info['mode_label'],'override':sites.policy(s)['mode'].replace('inherit','Inherit'),'virtualmin_domain':s['domain'],'owner_domain':s.get('shared_with',s['domain']),'config':s['config'],'root':s['docroot'],'user':s['user']})
 site_facts.enrich(result,'apache')
 return sorted(result,key=lambda x:x['host'])
def get_site(host):
 # Preserve the inventory's first-matching-vhost order without calculating every
 # site's rule counts and PHP facts to look up one host.
 for item in core.sites():
  try:s=sites.site(item['domain'])
  except (ValueError,OSError):continue
  if host!=s['domain'] and host not in s['hosts']:continue
  if s.get('shared_with'):
   try:return sites.site(s['shared_with'])
   except ValueError:pass
  return s
 raise ValueError('Choose a currently configured website')
def default_mode():
 rows=[r for r in sites.scoped() if not any(c['kind'].lower() in ('virtualhost','directory','directorymatch','location','locationmatch') for c in r['scopes']) and re.match(r'SecRuleEngine\s',r['text'],re.I)]
 return rows[-1]['text'].split()[1] if rows else 'DetectionOnly'
def catalog(domain=''):
 description=sites.describe(get_site(domain)) if domain else None
 rows=description['rules'] if description else [r for r in sites.scoped() if 'id' in r]
 disabled=read('rule-overrides.json',{});result=[];seen=set()
 global_removed=[r['text'].split(None,1)[1] for r in sites.scoped() if re.match(r'SecRuleRemoveById\s',r['text'],re.I) and not any(c['kind'].lower() in ('virtualhost','directory','directorymatch','location','locationmatch') for c in r['scopes'])]
 for r in rows:
  if r['id'] in seen:continue
  seen.add(r['id']);origin='vendor' if any(root in r['file'] for root in ('/usr/share/modsecurity-crs/','/opt/modsecurity/crs/')) else 'custom' if str(CONF/'custom-rules.conf')==r['file'] else 'managed'
  parsed=helpers.parse_rules(r['text'],r['file'],origin)
  rule=parsed[0] if parsed else {'id':r['id'],'source':r['text'],'message':r.get('message',''),'tags':r.get('tags',[]),'phase':''}
  rule.update(file=r['file'],line=r['line'],origin=origin,disabled=r['id'] in disabled or r.get('status')=='disabled' or any(sites.id_match(r['id'],x) for x in global_removed),protected=origin=='managed' or r['id'].startswith(('901','949','959','980')),scope=r.get('scope','Loaded configuration'),status=r.get('status','available'),notes=r.get('notes',[]))
  result.append(rule)
 return result

def db():
 c=sqlite3.connect(D/'activity.sqlite',timeout=25)
 c.execute('PRAGMA journal_mode=WAL');c.execute('CREATE TABLE IF NOT EXISTS events (id TEXT PRIMARY KEY, site TEXT, ip TEXT, blocked INTEGER, data TEXT)');c.execute('CREATE INDEX IF NOT EXISTS site_events ON events(site)');return c
def canon(h):return h.lower().split(':',1)[0].removeprefix('www.')
def attr(text,key):
 m=re.search(r'\['+key+r' "((?:\\.|[^"\\])*)"\]',text)
 return m[1].replace('\\"','"') if m else ''
def serial_events():
 paths={'/var/log/apache2/modsec_audit.log'}
 for r in sites.scoped():
  if re.match('SecAuditLog ',r['text']):paths.add(r['text'].split(None,1)[1].strip('"').replace('${APACHE_LOG_DIR}','/var/log/apache2'))
 output=[]
 for name in paths:
  p=Path(name)
  if not p.is_absolute() or not p.resolve().is_relative_to('/var/log'):continue
  text=dashboard_ops.tail_incremental(p,D)
  for block in re.split(r'(?=^--[\w]+-A--\s*$)',text,flags=re.M):
   first=re.match(r'^--([\w]+)-A--\s*\n\[([^\]]+)\]\s+(\S+)\s+(\S+)',block)
   if not first or not re.search(r'^--[\w]+-Z--',block,re.M):continue
   sections={m[1]:m[2] for m in re.finditer(r'^--[\w]+-([A-Z])--\s*\n(.*?)(?=^--[\w]+-[A-Z]--|\Z)',block,re.M|re.S)}
   header=sections.get('B','');h=sections.get('H','');req=re.match(r'(\w+)\s+(\S+)\s+HTTP/',header)
   host=re.search(r'^Host:\s*([^\r\n]+)',header,re.M|re.I)
   if not req or not host or not ('[id "' in h or 'ModSecurity:' in h):continue
   if __import__('wp_exposure').is_admin_probe(req[2],host[1],first[4]):continue
   rules=[];messages=[];seen_rules=set()
   for line in h.splitlines():
    ident=attr(line,'id')
    if not ident.isdigit():continue
    raw=attr(line,'data');var=re.search(r'(?:found within|against variable)\s+([A-Z_]+(?::[A-Za-z0-9_.:\[\]-]+)?)',raw+' '+line)
    variable=var[1] if var else ''
    key=(ident,variable,raw)
    if key in seen_rules:continue
    seen_rules.add(key)
    messages.append({'message':attr(line,'msg'),'details':{'ruleId':ident,'data':raw,'match':'against variable `'+variable+'`','severity':attr(line,'severity')}})
    rules.append({'id':ident,'message':evidence.clean(attr(line,'msg'),240),'severity':attr(line,'severity'),'variable':variable,'argument':variable[5:] if variable.startswith('ARGS:') else ''})
   status=re.search(r'^HTTP/\S+\s+(\d+)',sections.get('F',''),re.M)
   status=int(status[1]) if status else 0
   blocked=bool(re.search(r'Access denied with code \d+|^Action: Intercepted',h,re.I|re.M))
   try:url,params=evidence.uri_evidence(req[2])
   except ValueError:url,params=req[2].split('?',1)[0],[]
   t={'request':{'method':req[1],'uri':req[2]},'messages':messages}
   try:ev=evidence.transaction(t)
   except ValueError:ev={'parameters':[],'matches':[],'note':'Request query could not be decoded safely.'}
   # A login username may exist in a URL-encoded POST audit section; passwords are never exposed.
   body=sections.get('C','')
   if '/wp-login.php' in req[2].split('?',1)[0] and len(body)<131072:
    t['request']['body']=body
    try:ev['username']=evidence.transaction(t).get('username')
    except ValueError:pass
   try:
    from urllib.parse import parse_qs,urlsplit
    actions=parse_qs(urlsplit(req[2]).query,max_num_fields=200)
    if body and len(body)<131072:actions.update(parse_qs(body,max_num_fields=300))
    action=actions.get('action',[''])[0]
    if re.fullmatch(r'[A-Za-z0-9_-]{1,80}',action):ev['action']=action
   except ValueError:pass
   from wordpress_identity import verify_audit_identity
   identity=verify_audit_identity(host[1].strip().split(':',1)[0].lower(),header,blocked,first[2],D)
   if identity:ev.update(identity)
   ident=first[3]
   when=first[2]
   for fmt in ('%d/%b/%Y:%H:%M:%S.%f %z','%d/%b/%Y:%H:%M:%S %z'):
    try:when=datetime.strptime(first[2],fmt).isoformat();break
    except ValueError:pass
   output.append({'id':ident,'time':when,'ip':first[4],'host':host[1].strip().split(':',1)[0].lower(),'path':req[2].split('?',1)[0][:220],'status':status,'blocked':blocked,'category':helpers.category([r['id'] for r in rules]),'rules':rules,'evidence':ev,**({'verified_user':identity['verified_user'],'identity_verified':True,'user_id':identity['user_id']} if identity else {})})
 return output
def sync():
 c=db()
 c.execute('CREATE TABLE IF NOT EXISTS verified_events (id TEXT PRIMARY KEY, site TEXT, ip TEXT, blocked INTEGER, data TEXT)')
 c.execute('CREATE INDEX IF NOT EXISTS verified_site ON verified_events(site)')
 for event in serial_events():
  if event.get('verified_user'):c.execute('INSERT OR IGNORE INTO verified_events VALUES(?,?,?,?,?)',(event['id'],canon(event['host']),event['ip'],int(event['blocked']),json.dumps(event)))
  c.execute('INSERT OR IGNORE INTO events VALUES(?,?,?,?,?)',(event['id'],canon(event['host']),event['ip'],int(event['blocked']),json.dumps(event)))
  old=c.execute('SELECT data FROM events WHERE id=?',(event['id'],)).fetchone()
  if old:
   previous=json.loads(old[0])
   if '/' in previous.get('time','') or any(not str(r['id']).isdigit() for r in previous.get('rules',[])):
    if previous.get('verified_user'):
     event.update(verified_user=previous['verified_user'],user_id=previous['user_id']);event['evidence'].update(verified_user=previous['verified_user'],user_id=previous['user_id'])
    c.execute('UPDATE events SET data=? WHERE id=?',(json.dumps(event),event['id']))
 c.execute('CREATE TABLE IF NOT EXISTS cursor (inode INTEGER PRIMARY KEY, offset INTEGER)')
 p=Path('/var/log/auth.log')
 if p.exists():
  stat=p.stat();row=c.execute('SELECT offset FROM cursor WHERE inode=?',(stat.st_ino,)).fetchone();offset=row[0] if row and row[0]<=stat.st_size else max(0,stat.st_size-2*1024*1024)
  with p.open('rb') as f:
   f.seek(offset)
   for raw in f:
    if not raw.endswith(b'\n'):break
    offset+=len(raw);line=raw.decode(errors='replace')
    m=re.search(r'apache-wordpress(?:\[\d+\])?: auth_failed host=([a-zA-Z0-9.-]+) client=([0-9a-fA-F:.]+) event=([0-9a-f]+) username64=([A-Za-z0-9+/=]*)\s*$',line)
    if not m:continue
    try:username=evidence.clean(base64.b64decode(m[4],validate=True).decode('utf8','replace'),200)
    except ValueError:username='Not recorded'
    ident='auth:'+m[3];host=canon(m[1]);event={'id':ident,'kind':'auth','time':line.split()[0],'ip':m[2],'host':host,'path':'/wp-login.php','status':401,'blocked':False,'category':'Failed WordPress login','rules':[{'id':'wp_login_failed','message':'WordPress rejected authentication'}],'evidence':{'username':username,'parameters':[],'matches':[],'note':'WordPress rejected this login. Passwords, cookies and request bodies are not recorded by the login hook.'}}
    c.execute('INSERT OR IGNORE INTO events VALUES(?,?,?,?,?)',(ident,host,m[2],0,json.dumps(event)))
  c.execute('INSERT OR REPLACE INTO cursor VALUES(?,?)',(stat.st_ino,offset))
 from authenticated_activity import read_failures
 c.execute('CREATE TABLE IF NOT EXISTS verified_events (id TEXT PRIMARY KEY, site TEXT, ip TEXT, blocked INTEGER, data TEXT)')
 c.execute('CREATE INDEX IF NOT EXISTS verified_site ON verified_events(site)')
 for event in read_failures(D):
  c.execute('INSERT OR IGNORE INTO verified_events VALUES(?,?,?,?,?)',(event['id'],canon(event['host']),event['ip'],0,json.dumps(event)))
  if event.get('kind')=='user':continue
  c.execute('INSERT OR IGNORE INTO events VALUES(?,?,?,?,?)',(event['id'],canon(event['host']),event['ip'],0,json.dumps(event)))
  request_id=event['evidence'].get('request_id')
  previous=c.execute('SELECT data FROM events WHERE id=?',(request_id,)).fetchone() if request_id else None
  if previous:
   waf=json.loads(previous[0])
   if canon(waf['host'])==canon(event['host']) and waf['path']==event['path']:
    waf['verified_user']=event['verified_user'];waf['user_id']=event['user_id'];waf['identity_verified']=True
    waf['evidence'].update(verified_user=event['verified_user'],user_id=event['user_id'],action=event['application_action'])
    c.execute('UPDATE events SET data=? WHERE id=?',(json.dumps(waf),request_id))
    c.execute('INSERT OR REPLACE INTO verified_events VALUES(?,?,?,?,?)',(waf['id'],canon(waf['host']),waf['ip'],int(waf['blocked']),json.dumps(waf)))
    c.execute('DELETE FROM verified_events WHERE id=?',(event['id'],))
 c.commit();c.close();dashboard_ops.flush_cursors(sys.modules[__name__]);os.chmod(D/'activity.sqlite',0o600)
def legacy_indexed(host=''):
 c=db();sql=' WHERE site=?' if host else '';args=(canon(host),) if host else ()
 rows=[json.loads(r[0]) for r in c.execute('SELECT data FROM events'+sql+' ORDER BY rowid DESC LIMIT 1000',args)]
 totals=c.execute('SELECT COUNT(*),COALESCE(SUM(blocked),0),COUNT(DISTINCT ip) FROM events'+sql,args).fetchone();first=c.execute('SELECT data FROM events'+sql+' ORDER BY rowid LIMIT 1',args).fetchone();c.close()
 return rows,{'matched':totals[0],'blocked':totals[1],'clients':totals[2],'first_event':json.loads(first[0]).get('time','') if first else '','scope':'Cumulative indexed events, initially the most recent 16 MiB of the audit log; up to 1,000 recent events shown'}
def indexed(host=''):
 return dashboard_ops.recent(sys.modules[__name__],host)

def jails():
 r=core.run(['fail2ban-client','status']);m=re.search(r'Jail list:\s*(.*)',r.stdout)
 return [j.strip() for j in m[1].split(',')] if m else []
def blocks():
 pins=read('manual-ip-blocks.json',{});out={ip:{'ip':ip,'manual':True,'automatic':False,'automatic_sources':{},'jails':[],'reason':x['reason'],'created':x['time'],'expires':''} for ip,x in pins.items()}
 for jail in jails():
  r=core.run(['fail2ban-client','get',jail,'banip'])
  if r.returncode:continue
  for ip in r.stdout.split():
   try:ipaddress.ip_address(ip)
   except ValueError:continue
   x=out.setdefault(ip,{'ip':ip,'manual':False,'automatic':False,'automatic_sources':{},'jails':[],'reason':'Existing Fail2ban jail','created':'','expires':'Jail policy'});x['jails'].append(jail)
 if shutil.which('cscli'):
  r=core.run(['cscli','decisions','list','-o','json'])
  try:decisions=json.loads(r.stdout) or []
  except ValueError:decisions=[]
  for d in decisions:
   ip=d.get('value','')
   if d.get('scope','').lower()!='ip':continue
   x=out.setdefault(ip,{'ip':ip,'manual':False,'automatic':True,'automatic_sources':{},'jails':[],'reason':d.get('scenario','CrowdSec decision'),'created':'','expires':d.get('duration','')});x['jails'].append('CrowdSec')
 return list(out.values())
def safe_ip(raw,req):
 ip=ipaddress.ip_address(raw)
 if not ip.is_global:raise ValueError('Only public client IPs can be blocked')
 protected=[req.get('client_ip','')]
 r=core.run(['ip','-j','address'])
 if not r.returncode:
  for interface in json.loads(r.stdout):protected += [a['local'] for a in interface.get('addr_info',[])]
 if str(ip) in protected:raise ValueError('The current administrator or a server address cannot be blocked')
 return str(ip)
def render_exceptions(rows):
 lines=['# Exact host/path exceptions managed by the dashboard']
 for n,x in enumerate(rows):
  control='ctl:ruleRemoveTargetById='+x['rule']+';ARGS:'+x['arg'] if x['arg'] else 'ctl:ruleRemoveById='+x['rule']
  start=len(lines)
  lines += ['# '+re.sub(r'[\r\n]+',' ',x['reason']),'SecRule REQUEST_HEADERS:Host "@rx ^'+re.escape(x['domain'])+'(?::[0-9]+)?$" "id:'+str(2200000+n)+',phase:'+('2' if x.get('action') else '1')+',pass,nolog,t:lowercase,chain"',' SecRule REQUEST_FILENAME "@streq '+x['path']+'" "t:none,'+control+'"']
  if x.get('method'):lines.insert(start+2,' SecRule REQUEST_METHOD "@streq '+x['method']+'" "t:none,chain"')
  if x.get('action'):lines.insert(start+2,' SecRule ARGS:action "@streq '+x['action']+'" "t:none,chain"')
  if x.get('expires_at'):lines.insert(start+2,' SecRule TIME_EPOCH "@lt '+str(int(x['expires_at']))+'" "t:none,chain"')
 return '\n'.join(lines)+'\n'

def main(req):
 action=req.get('action','dashboard-status');domain=req.get('domain','')
 if action.startswith('wp-diagnose-'):
  import wp_troubleshoot
  return wp_troubleshoot.dispatch(sys.modules[__name__],req)
 if action in ('events-page','log-storage','index-refresh','clear-event-history','site-logs','site-runtime','site-runtime-probe','site-runtime-fix','site-runtime-owner-plan','site-runtime-owner-apply','site-handler-plan','site-handler-apply','site-apache','site-apache-save','site-apache-test','allow-verified-request'):
  return dashboard_ops.dispatch(sys.modules[__name__],req)
 # Customer domain reports
 if action.startswith('domain-report-') or action=='domain-mode-save':
  import domain_reports,website_security
  row=next((r for r in inventory() if r['host']==domain),None)
  if not row or re.match(r'^(?:admin|webmail|mail)\.',domain):raise ValueError('Choose a configured public website')
  if action=='domain-mode-save':
   if req.get('mode') not in ('On','DetectionOnly','Inherit'):raise ValueError('Choose Blocking, Detection only or Inherit global')
   return main({**req,'action':'set-mode','reason':'Protection mode changed from the domain overview'})
  context=website_security.context_clean({'host':domain.removeprefix('www.'),'root':row['root'],**{k:row.get(k,'') for k in ('app_type','php_version','php_handler')},'mode':row['mode']})
  if action=='domain-report-prepare':sync()
  return domain_reports.dispatch(req,D,context,__import__('socket').getfqdn(),blocks() if action=='domain-report-prepare' else None)
 if action.startswith('security-'):
  import website_security
  if req['action']=='security-bulk-history':
   import bulk_security
   return bulk_security.history(D)
  if action in ('security-bulk-plan','security-bulk-apply'):
   import bulk_security
   if action=='security-bulk-apply':return bulk_security.queue(req,D)
   wanted=json.loads(req.get('text','{}')).get('domains',[]);rows={r['host']:r for r in inventory()};contexts=[]
   for host in wanted:
    row=rows.get(host)
    if not row:raise ValueError('Choose configured bulk targets')
    contexts.append({'host':host.removeprefix('www.'),'root':row['root'],'config_files':[str(Path(row['config']).resolve())],**{k:row[k] for k in ('app_type','php_version','php_handler')}})
   return bulk_security.plan(req,D,contexts)
  if action=='security-job':return website_security.dispatch(req,D,'apache',{})
  site=get_site(domain);facts=site_facts.facts(domain,site['docroot'],site['config'],'apache')
  context={'host':domain.removeprefix('www.'),'root':site['docroot'],'config_files':[str(Path(site['config']).resolve())],**facts}
  return website_security.dispatch(req,D,'apache',context)

 if action in ('policy-history','policy-compare','policy-restore','remediation-history','sort-issue'):
  return __import__('policy_tools').dispatch(req,D,'apache',commit)

 if action in ('wp-exposure-check','wp-protection-status','set-wp-protection'):
  import wp_security
  website=get_site(domain);info=site_facts.facts(domain,website['docroot'],website['config'],'apache')
  if info['app_type']!='WordPress':raise ValueError('Choose a currently configured WordPress website')
  if action=='wp-exposure-check':
   import wp_exposure
   helpers.reason(req);result=wp_exposure.check(domain,D);audit(req,{'domain':domain,'public_values':len(result['exposure']['users'])});return result
  if action=='wp-protection-status':return wp_security.status(domain,D,catalog(domain),sites.summary(website)['mode'])
  helpers.reason(req);return wp_security.change(req,D,CONF/'wp-protections.conf',catalog(),commit)
 if action in ('alert-settings','save-alert-settings','alert-reports','alert-report','ack-alert-report','process-alerts','send-test-alert'):
  import alert_manager
  if action in ('save-alert-settings','send-test-alert'):helpers.reason(req)
  if action=='process-alerts':sync()
  try:result=alert_manager.dispatch(req,D,__import__('socket').getfqdn(),inventory() if action=='process-alerts' else None,blocks() if action=='process-alerts' else None)
  except Exception as e:
   if action in ('process-alerts','send-test-alert'):alert_manager.write(D/'alert-delivery.json',{'ok':False,'time':stamp(),'message':str(e)})
   raise
  if action in ('save-alert-settings','send-test-alert'):audit(req,{'enabled':result.get('settings',{}).get('enabled')})
  return result

 if action=='event-detail':
  c=db();row=c.execute('SELECT data FROM events WHERE id=?',(req.get('id',''),)).fetchone();c.close()
  if not row:raise ValueError('This request is no longer in the indexed audit history')
  return {'ok':True,'evidence':evidence.normalize(dashboard_ops.present_event(json.loads(row[0])).get('evidence',{'note':'No request input was retained for this older event.'}))}
 if action in ('dashboard-status','site-status'):
  events,totals=indexed(domain if action=='site-status' else '');bs=blocks();exclusions=read('exclusions.json',[])
  if action=='site-status':
   s=get_site(domain);description=sites.describe(s);logs={'logs':[],'diagnoses':[]};ips={e['ip'] for e in events}
   facts=site_facts.facts(domain,s['docroot'],s['config'],'apache')
   info={'owner':s['user'],'root':s['docroot'],'root_exists':Path(s['docroot']).exists(),'application':facts['app_type'],'php_mode':'See Apache configuration','php':facts['php_version'],'backup_jobs':[]}
   for p in Path('/etc/webmin/virtual-server/domains').glob('*'):
    if not p.is_file():continue
    d=dict(l.split('=',1) for l in p.read_text().splitlines() if '=' in l)
    if d.get('dom')==s['domain']:info.update(php_mode=d.get('php_mode',''),disabled=d.get('disabled')=='1');break
   info['apache_php_upstreams']=facts.get('php_handler','')
   if facts.get('php_handler'):info['php_mode']='fcgid (Apache .php wrapper)' if facts['php_handler'].startswith('fcgid:') else 'FPM (Apache handler)'
   return {'ok':True,'host':domain,'system':info,'totals':totals,'events':events,'blocks':[dict(b,observed_here=b['ip'] in ips) for b in bs],'history':[h for h in history() if h.get('details',{}).get('domain') in (domain,s['domain']) or h.get('details',{}).get('ip') in ips],'setup':{'mode':description['mode_label'],'modes':description['modes'],'exceptions':description['exceptions'],'directives':description['directives']},'logs':[{**l,'text':evidence.clean(l.get('text',''),30000)} for l in logs['logs']],'diagnoses':[{**d,'text':evidence.clean(d.get('text',''),3000)} for d in logs['diagnoses']]}
  inv=inventory();public=[s for s in inv if not re.match(r'^(?:admin|webmail|mail)\.',s['host'])];names={s['host'] for s in public}
  for s in public:s['primary_host']=s['host'][4:] if s['host'].startswith('www.') and s['host'][4:] in names else s['host'];s['alias']=s['primary_host']!=s['host']
  from collections import Counter
  rules=read('rule-count.json',[])
  return {'ok':True,'updated':stamp(),**__import__('alert_manager').notification_summary(D,req.get('admin','root')),'php_available':site_facts.pool_index()[2],'settings':{'default_mode':default_mode(),'sites':{s['host']:s['mode'] for s in public if s['override']!='Inherit'},'exclusions':exclusions},'sites':public,'site_counts':{'websites':len({s['primary_host'] for s in public}),'public_domains':len(public),'protected_hostnames':len(inv),'hidden_management_aliases':len(inv)-len(public)},'events':[{**{k:v for k,v in e.items() if k!='evidence'},'method':e.get('evidence',{}).get('method','')} for e in events],'totals':totals,'blocks':bs,'metrics':{'matched':totals['matched'],'blocked':totals['blocked'],'categories':dict(Counter(e['category'] for e in events))},'history':history(),'incidents':__import__('policy_tools').overview_issues(D),'rule_count':len(rules),'versions':managed_versions(),'window':totals['scope'],'ban_policy':{'description':'Current CrowdSec and Fail2ban policies; manual IP bans are managed here. This dashboard does not add an automatic web-login ban policy'}}
 if action=='list-rules':
  text=(CONF/'custom-rules.conf').read_text();return {'ok':True,'rules':catalog(domain),'custom_text':text,'custom_hash':helpers.digest(text)}
 if action=='dashboard-history':return {'ok':True,'history':history()}
 if action=='configuration':
  s=get_site(domain) if domain else None
  return {'ok':True,'files':[str(core.allowed(p)) for p in core.config_files() if any(re.match(r'^\s*Sec\w+',l) for l in Path(p).read_text(errors='replace').splitlines())], 'setup':sites.describe(s) if s else {'directives':[r for r in sites.scoped() if 'id' not in r]}}
 if action=='read-config':
  data=core.readfile(req.get('path',''));return {'ok':True,**data}
 helpers.reason(req)
 if action=='save-config':
  p=core.allowed(req.get('path',''));old=p.read_text()
  if req.get('base_hash')!=helpers.digest(old):raise ValueError('Configuration changed since it was opened; refresh before editing')
  text=str(req.get('text',''))
  if len(text)>2*1024*1024 or '\0' in text:raise ValueError('Invalid configuration text')
  return commit({p:text},req)
 if action=='refresh-inventory':return {'ok':True,'message':'Apache website inventory is read live on every refresh'}
 if action=='set-mode':
  mode=req.get('mode')
  if mode not in ('On','DetectionOnly','Inherit','Off'):raise ValueError('Invalid mode')
  if domain:
   s=get_site(domain);pol=sites.policy(s)
   result=sites.change({'action':'site_mode','domain':s['domain'],'revision':pol['revision'],'mode':'inherit' if mode=='Inherit' else mode,'user':req.get('admin','root')})
   audit(req,{'domain':domain,'mode':mode,'policy_owner':s['domain']});return {'ok':True,**result}
  if mode=='Inherit':raise ValueError('The global default cannot inherit')
  p=Path('/etc/modsecurity/modsecurity.conf');text=p.read_text();text,n=re.subn(r'^\s*SecRuleEngine\s+(?:On|Off|DetectionOnly)\s*$', 'SecRuleEngine '+mode,text,flags=re.M)
  if n!=1:raise ValueError('Inspect the current engine configuration under Setup before changing the global mode')
  return commit({p:text},req)
 if action=='save-custom':
  text=str(req.get('text',''));helpers.custom_validate(text);old=(CONF/'custom-rules.conf').read_text()
  if helpers.digest(old)!=req.get('base_hash'):raise ValueError('Local rules changed since you opened this page')
  ids={r['id'] for r in catalog() if r['file']!=str(CONF/'custom-rules.conf')}
  if any(r['id'] in ids for r in helpers.parse_rules(text,'','')):raise ValueError('A rule ID conflicts with an existing loaded rule')
  return commit({CONF/'custom-rules.conf':text},req)
 if action=='set-rule-state':
  rid=req.get('rule','');rule=next((r for r in catalog(domain) if r['id']==rid),None)
  if not rule or rule['protected']:raise ValueError('This rule is protected; inspect its configuration or use a scoped exception')
  if domain:
   s=get_site(domain);pol=sites.policy(s);enabled=req.get('enabled')=='1'
   if enabled and rid not in pol['disabled']:raise ValueError('This exception comes from an existing configuration file. Open Current setup to edit its source.')
   result=sites.change({'action':'site_enable' if enabled else 'site_disable','domain':s['domain'],'revision':pol['revision'],'rule':rid,'user':req.get('admin','root')});audit(req,{'domain':domain,'rule':rid});return {'ok':True,**result}
  rows=read('rule-overrides.json',{})
  if req.get('enabled')=='1':
   if rid not in rows and rule['disabled']:raise ValueError('This rule was disabled in an existing configuration. Open Current global setup to inspect and edit its source.')
   rows.pop(rid,None)
  else:rows[rid]={'reason':req['reason'],'time':stamp()}
  return commit({D/'rule-overrides.json':json.dumps(rows,indent=2),CONF/'rule-overrides.conf':'# Dashboard global rule overrides\n'+''.join('SecRuleRemoveById '+r+'\n' for r in sorted(rows))},req)
 if action in ('add-exclusion','delete-exclusion'):
  rows=read('exclusions.json',[])
  if action=='delete-exclusion':rows=[x for x in rows if x['id']!=req.get('id')]
  else:
   get_site(domain);path=req.get('path','');rid=req.get('rule','');arg=req.get('arg','')
   if not re.fullmatch(r'/[A-Za-z0-9_./%+@=-]{0,220}',path) or '..' in path:raise ValueError('Use an exact URL path without a query')
   if rid.startswith(('901','949','959','980')) or rid not in {r['id'] for r in catalog(domain)}:raise ValueError('Choose an underlying configured detection rule')
   if arg and not re.fullmatch(r'[A-Za-z0-9_.:\[\]-]{1,100}',arg):raise ValueError('Invalid request argument')
   rows.append({'id':uuid.uuid4().hex[:16],'domain':domain,'path':path,'rule':rid,'arg':arg,'reason':req['reason'],'expires_at':__import__('policy_tools').expiry(req)})
  return commit({D/'exclusions.json':json.dumps(rows,indent=2),CONF/'runtime.conf':render_exceptions(rows)},req)
 if action in ('ban-ip','unban-ip'):
  ip=str(ipaddress.ip_address(req.get('ip','')));pins=read('manual-ip-blocks.json',{})
  if action=='ban-ip':safe_ip(ip,req);pins[ip]={'reason':req['reason'],'time':stamp(),'admin':req.get('admin','root')}
  else:pins.pop(ip,None)
  text='# Dashboard manual IP bans\n'
  if pins:
   # Explicit engine enable applies only to an address the administrator banned.
   text+='SecRule REMOTE_ADDR "@ipMatch '+','.join(sorted(pins))+'" "id:2299998,phase:1,pass,nolog,ctl:ruleEngine=On"\n'
   text+='SecRule REMOTE_ADDR "@ipMatch '+','.join(sorted(pins))+'" "id:2299999,phase:1,deny,status:403,log,msg:\'Manually blocked client IP\'"\n'
  result=commit({D/'manual-ip-blocks.json':json.dumps(pins,indent=2),CONF/'manual-ip-blocks.conf':text},req)
  if action=='unban-ip':
   errors=[]
   for jail in jails():
    r=core.run(['fail2ban-client','set',jail,'unbanip',ip])
    if r.returncode:errors.append(jail)
   if shutil.which('cscli'):
    r=core.run(['cscli','decisions','delete','--ip',ip])
    if r.returncode:errors.append('CrowdSec')
   if errors:result['message']+='; check unban status for '+', '.join(errors)
  return result
 raise ValueError('Unknown management action')

if __name__=='__main__':
 try:
  if os.geteuid()!=0:raise ValueError('Administrator privileges required')
  os.umask(0o077);D.mkdir(exist_ok=True,mode=0o700)
  with (D/'management.lock').open('a') as lock:
   req=json.load(sys.stdin)
   readonly=req.get('action') in ('dashboard-status','site-status','events-page','event-detail','log-storage','site-logs','site-runtime','site-apache','wp-diagnose-presets','wp-diagnose-last','wp-diagnose-history','wp-diagnose-history-item','wp-protection-status','security-status','security-job','policy-history','remediation-history','dashboard-history','list-rules','configuration','read-config','alert-settings','alert-reports','alert-report')
   if not readonly:fcntl.flock(lock,fcntl.LOCK_EX)
   telemetry=(D/'telemetry.lock').open('a')
   if readonly or req.get('action')=='clear-event-history':fcntl.flock(telemetry,fcntl.LOCK_SH if readonly else fcntl.LOCK_EX)
   cache=D/('view-cache-'+hashlib.sha256(req.get('admin','root').encode()).hexdigest()+'.json')
   if req.get('action')=='dashboard-status' and cache.exists() and time.time()-cache.stat().st_mtime<20:
    print(cache.read_text())
   else:
    result=main(req)
    if req.get('action')=='dashboard-status':atom(cache,json.dumps(result))
    elif not readonly:
     for old in D.glob('view-cache-*.json'):old.unlink(missing_ok=True)
    print(json.dumps(result))
 except Exception as error:print(json.dumps({'ok':False,'error':str(error)}));sys.exit(1)

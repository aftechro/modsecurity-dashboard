"""Explicit, domain-scoped customer reports with private snapshots and PDF mail."""
import os,re,json,time,uuid,sqlite3,subprocess,shutil,base64,ipaddress
from pathlib import Path
from datetime import datetime,timezone,timedelta
from urllib.parse import urlsplit
from email.message import EmailMessage
from email.utils import formatdate,make_msgid
from functools import lru_cache
import website_security as security
from domain_report_design import html_report,pdf_report,SECURITY_NOTICE

LABELS={'sensitive_paths':'Sensitive file / backup protection','path_traversal':'Path-traversal protection','directory_listing':'Directory-listing protection','frame_protection':'Clickjacking protection','content_type_protection':'Content-type protection','login_protection':'Failed-login protection','admin_restrict':'Admin IP restrictions','file_editor':'WordPress file editor disabled','pingbacks':'WordPress pingbacks disabled','application_passwords':'WordPress application passwords disabled','monitor':'Scheduled health monitoring'}
PREPARER_DEFAULT={'organisation':'Site security','email':'admin@example.com','name':'','notes':''}
PROTECTION_HELP={
 'Sensitive file / backup protection':'Blocks web access to environment files, source-control folders, WordPress configuration, debug logs and common backup/database files.',
 'Path-traversal protection':'Blocks URL path patterns that attempt to reach files outside the intended website path.',
 'Directory-listing protection':'Disables the web server’s automatic directory listings.',
 'Clickjacking protection':'Restricts other websites from embedding this website in a frame.',
 'Content-type protection':'Tells browsers to follow declared content types rather than guessing file types.',
 'Failed-login protection':'Blocks repeated rejected WordPress logins using this website’s configured attempt threshold and ban duration.',
 'Admin IP restrictions':'Restricts configured administration and login paths to approved IP addresses, with configured trusted-IP exceptions.',
 'WordPress file editor disabled':'Removes WordPress’s built-in theme and plugin code editors to reduce the impact of an account compromise.',
 'WordPress pingbacks disabled':'Removes XML-RPC pingback methods while preserving other XML-RPC integrations.',
 'WordPress application passwords disabled':'Disables WordPress application-password authentication for programmatic integrations.',
 'Scheduled health monitoring':'Checks configured public pages and certificate status, and records failures for administrator review.',
 'Prevent user enumeration':'Blocks author-ID lookups, WordPress user-list API requests and user sitemap requests that can reveal account names.',
 'Disable XML-RPC':'Blocks access to the WordPress XML-RPC endpoint.',
 'Prevent PHP execution in uploads':'Blocks requests that attempt to execute PHP-related files inside the WordPress uploads directory.',
 'Protect sensitive WordPress files':'Blocks web requests for WordPress configuration files, environment files, source-control metadata and common database dumps.'}

def preparer(value):
 if not isinstance(value,dict) or set(value)-set(PREPARER_DEFAULT):raise ValueError('Invalid report preparer details')
 result={**PREPARER_DEFAULT,**value}
 for key,limit in [('organisation',100),('name',100),('notes',1200)]:
  text=result[key]
  if not isinstance(text,str) or len(text)>limit or any(ord(c)<32 and not (key=='notes' and c in '\n\r\t') for c in text):raise ValueError('Invalid '+key+'; use plain text up to '+str(limit)+' characters')
  result[key]=text.strip().replace('\r\n','\n').replace('\r','\n')
 if not result['organisation']:raise ValueError('Enter the organisation preparing this report')
 result['email']=address(result['email'])
 return result

def preparer_defaults(folder,admin):
 return {**PREPARER_DEFAULT,**security.read(folder/'domain-report-preparers.json',{}).get(admin,{})}
def clean(value,limit=180):return ''.join(c for c in str(value) if ord(c)>=32)[:limit]
def address(value):
 value=str(value).strip()
 if len(value)>254 or not re.fullmatch(r"[A-Za-z0-9.!#$%&'*+/=?^_\x60{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\.[A-Za-z]{2,63}",value):raise ValueError('Enter a valid email address without a display name')
 local,domain=value.split('@')
 if local.startswith('.') or local.endswith('.') or '..' in local or any(not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?',part) for part in domain.split('.')):raise ValueError('Enter a valid email address')
 return value
def recipients(req):
 value=json.loads(req.get('text','{}'));to=address(value.get('to',''));cc=value.get('cc',[])
 if not isinstance(cc,list) or len(cc)>10:raise ValueError('Use at most ten CC addresses')
 unique={to.casefold()};result=[]
 for item in cc:
  item=address(item)
  if item.casefold() not in unique:result.append(item);unique.add(item.casefold())
 return to,result
@lru_cache(maxsize=65536)
def event_epoch(value):
 """Read existing ISO, Apache audit and native Nginx ctime timestamps."""
 if not isinstance(value,str) or len(value)>100:return None
 try:return datetime.fromisoformat(value.replace('Z','+00:00')).timestamp()
 except ValueError:pass
 formats=('%d/%b/%Y:%H:%M:%S.%f %z','%d/%b/%Y:%H:%M:%S %z') if '/' in value else ('%a %b %d %H:%M:%S %Y',)
 for fmt in formats:
  try:return datetime.strptime(value,fmt).timestamp()
  except (ValueError,OverflowError,OSError):pass
 return None

def report_time(value):
 epoch=event_epoch(value)
 return datetime.fromtimestamp(epoch,timezone.utc).strftime('%Y-%m-%d %H:%M:%S') if epoch is not None else 'Not recorded'

def safe_path(value):
 try:path=urlsplit(str(value)).path
 except ValueError:path='/'
 if not path.startswith('/'):path='/'
 path=re.sub(r'(?i)(?<=/)[A-Za-z0-9_-]{24,}(?=/|$)','[redacted]',path)
 return clean(path,200)
def safe_ip(value):
 try:return str(ipaddress.ip_address(value))
 except ValueError:return 'Not recorded'
def since_stamp(value):return datetime.fromisoformat(value.replace('Z','+00:00')).astimezone(timezone.utc)
def observed_actions(e,bans,site_bans):
 values=['ModSecurity blocked this request' if e.get('blocked') else 'WordPress rejected authentication; no WAF block confirmed' if e.get('kind')=='auth' else 'Application returned an error; no WAF block confirmed' if e.get('kind')=='application' else 'Detection recorded; no WAF interruption confirmed']
 ban=next((b for b in bans if b.get('ip')==e.get('ip')),None)
 if ban:
  if ban.get('manual'):values.append('Global manual WAF IP ban active at report time')
  if ban.get('automatic'):values.append('Global automatic WAF IP ban active at report time')
  for jail in ban.get('jails',[]):
   values.append('CrowdSec decision active at report time' if jail=='CrowdSec' else 'Fail2ban ban active at report time (scope depends on its jail/service)')
 if any(b.get('ip')==e.get('ip') and security.ban_active(b) for b in site_bans):values.append('Domain-specific IP ban active at report time')
 return list(dict.fromkeys(values))
def statistics(folder,host,since,until,bans):
 metrics=dict.fromkeys(('events','blocked','ips','logins','applications','detected','unparsed_times'),0);categories=[];events=[]
 dbpath=folder/'activity.sqlite'
 if not dbpath.exists():return metrics,categories,events
 start=time.monotonic()
 with sqlite3.connect('file:'+str(dbpath)+'?mode=ro',uri=True,timeout=8) as db:
  db.set_progress_handler(lambda:1 if time.monotonic()-start>20 else 0,50000)
  db.create_function('report_epoch',1,event_epoch,deterministic=True);db.execute('BEGIN')
  where="site IN (?,?) AND report_epoch(json_extract(data,'$.time')) >= ? AND report_epoch(json_extract(data,'$.time')) <= ?"
  args=(host,'www.'+host,event_epoch(since),event_epoch(until))
  kind="CASE WHEN blocked THEN 'blocked' WHEN json_extract(data,'$.kind')='auth' THEN 'auth' WHEN json_extract(data,'$.kind')='application' THEN 'application' ELSE 'detected' END"
  row=db.execute("SELECT count(*),coalesce(sum(blocked),0),count(distinct ip),coalesce(sum(("+kind+")='auth'),0),coalesce(sum(("+kind+")='application'),0),coalesce(sum(("+kind+")='detected'),0) FROM events WHERE "+where,args).fetchone()
  metrics.update(dict(zip(('events','blocked','ips','logins','applications','detected'),[int(v) for v in row])))
  metrics['unparsed_times']=db.execute("SELECT count(*) FROM events WHERE site IN (?,?) AND report_epoch(json_extract(data,'$.time')) IS NULL",args[:2]).fetchone()[0]
  categories=[{'name':clean(name or 'Other detection',100),'count':count} for name,count in db.execute("SELECT json_extract(data,'$.category'),count(*) FROM events WHERE "+where+" GROUP BY json_extract(data,'$.category') ORDER BY count(*) DESC LIMIT 50",args)]
  remaining=metrics['events']-sum(c['count'] for c in categories)
  if remaining:categories.append({'name':'Other categories','count':remaining})
  site_bans=[b for b in security.read(folder/'security-bans.json',[]) if b.get('host')==host]
  buckets={}
  for group in ('blocked','detected','auth','application'):
   buckets[group]=[json.loads(raw) for (raw,) in db.execute("SELECT data FROM events WHERE "+where+" AND ("+kind+")=? ORDER BY report_epoch(json_extract(data,'$.time')) DESC,rowid DESC LIMIT 40",(*args,group))]
  # Fairly sample all activity types. A login flood must not hide WAF attacks.
  while len(events)<40 and any(buckets.values()):
   for group,rows in buckets.items():
    if not rows or len(events)>=40:continue
    e=rows.pop(0)
    if security.canon(str(e.get('host','')).split(':')[0].rstrip('.'))!=host:continue
    events.append({'group':group,'time':report_time(e.get('time','')),'path':safe_path(e.get('path','/')),'ip':safe_ip(e.get('ip','')),'category':clean(e.get('category','Security event'),100),'status':e.get('status') if isinstance(e.get('status'),int) else 'Not recorded','rules':list(dict.fromkeys(str(r.get('id','')) for r in e.get('rules',[]) if re.fullmatch(r'\d{1,10}',str(r.get('id','')))))[:10],'outcome':'WAF blocked' if e.get('blocked') else 'Login rejected' if e.get('kind')=='auth' else 'Application failed' if e.get('kind')=='application' else 'Detection recorded','actions':observed_actions(e,bans,site_bans)})
 return metrics,categories,events

def build(folder,context,req,bans):
 days=str(req.get('mode','7'))
 if days not in ('1','7','30','90'):raise ValueError('Choose a 1, 7, 30 or 90 day reporting period')
 host=context['host'];now=datetime.now(timezone.utc);since=(now-timedelta(days=int(days))).strftime('%Y-%m-%dT%H:%M:%SZ');until=now.strftime('%Y-%m-%dT%H:%M:%SZ')
 metrics,categories,events=statistics(folder,host,since,until,bans)
 settings=security.merged(security.profiles(folder).get(host,{}),context['wordpress']);protections=[]
 for key,name in LABELS.items():
  if not context['wordpress'] and key in ('file_editor','pingbacks','application_passwords','login_protection'):continue
  protections.append({'name':name,'status':'Enabled' if settings[key] else 'Disabled'})
 protections.append({'name':'Content Security Policy','status':'Disabled' if settings['csp_mode']=='off' else 'Enabled - '+settings['csp_mode']})
 if context['wordpress']:
  import wp_security
  wp=wp_security.load(folder).get(host,{})
  for control in wp_security.CONTROLS:protections.append({'name':control['name'],'status':'Enabled' if wp.get(control['id']) else 'Disabled'})
 protections=[{**p,'description':PROTECTION_HELP.get(p['name'],'')} for p in protections if p['status'].startswith('Enabled')]
 for p in protections:
  if p['name']=='Content Security Policy':p['description']='Sends the configured browser security policy in report-only mode; violations can appear in the browser console without enforcing restrictions.' if settings['csp_mode']=='report' else 'Enforces the configured browser security policy for permitted scripts, frames and other resources.'
  if p['name']=='Failed-login protection':p['description']+=' '+str(settings['login_threshold'])+' failures within '+str(settings['login_window'])+' seconds; '+('permanent ban until an administrator unbans the address.' if settings['ban_seconds']==0 else str(settings['ban_seconds'])+' second ban.')
 if context['mode'] in ('On','DetectionOnly'):
  protections.insert(0,{'name':'Baseline WAF '+('blocking' if context['mode']=='On' else 'monitoring'),'status':'Enabled' if context['mode']=='On' else 'Enabled - detection only','description':'Uses installed ModSecurity / OWASP CRS rules to '+('block requests that meet configured detection thresholds, including SQL injection, XSS and protocol violations. Site exceptions still apply.' if context['mode']=='On' else 'record rule matches such as SQL injection, XSS and protocol violations. Detection-only baseline rules do not interrupt requests.')})
 customer_names={'WordPress file editor disabled':'WordPress file editor protection','WordPress pingbacks disabled':'WordPress pingback protection','WordPress application passwords disabled':'WordPress application-password restriction','Disable XML-RPC':'XML-RPC access protection'}
 for p in protections:p['name']=customer_names.get(p['name'],p['name'])
 import report_hosting
 hosting=report_hosting.facts(context,folder)
 if hosting.get('configured_branches'):context={**context,'php_version':', '.join(hosting['configured_branches'])}
 elif hosting.get('runtime_undetermined'):context={**context,'php_version':'PHP undetermined'}
 health=security.read(folder/'security-health.json',{}).get(host)
 if health:health={'time':clean(health.get('time',''),30),'healthy':bool(health.get('healthy')),'checks':[{'path':safe_path(c.get('path','/')),'status':c.get('status',0),'elapsed_ms':c.get('elapsed_ms',0)} for c in health.get('checks',[])[:10]],'certificate':{k:health.get('certificate',{}).get(k) for k in ('valid','days_left')}}
 software=security.read(folder/'security-software.json',{}).get(host,{})
 software_rows=[['PHP branch',clean(context.get('php_version') or 'Not detected',30)]]
 if software.get('time'):software_rows.append(['Inventory checked',clean(software['time'],30)])
 if context['wordpress']:
  software_rows.append(['WordPress core',clean(software.get('current_core','Not scanned'),40)])
  for item in software.get('core_updates',[])[:1]:software_rows.append(['WordPress update available',clean(item.get('version','Unknown'),40)])
  for kind in ('plugins','themes'):
   for item in software.get(kind,[])[:40]:software_rows.append([kind[:-1].title()+': '+clean(item.get('name',''),75),clean(item.get('version','Unknown'),40)+(' -> '+clean(item['update_version'],40) if item.get('update_version') else '')])
 else:
  for name,version in list(software.get('dependencies',{}).items())[:40]:software_rows.append([clean(name,75),clean(version,60)])
 changes=[];path=folder/'dashboard-history.jsonl'
 if path.exists():
  from collections import deque
  with path.open() as stream:
   for line in deque(stream,maxlen=5000):
    try:item=json.loads(line)
    except ValueError:continue
    if item.get('details',{}).get('domain') not in (host,'www.'+host):continue
    try:within=since_stamp(since)<=since_stamp(item['time'])<=now
    except (ValueError,KeyError):continue
    if within:changes.append({'time':clean(item['time'],30),'action':clean(item.get('action','Configuration updated'),80)})
 changes=list(reversed(changes))[:30]
 exceptions=[];config=security.read(folder/('settings.json' if folder.name=='aftech-waf' else 'exclusions.json'),{})
 exception_rows=config.get('exclusions',[]) if isinstance(config,dict) else config
 for row in exception_rows:
  if row.get('domain') not in (host,'www.'+host):continue
  expires=row.get('expires_at')
  if expires and expires<time.time():continue
  exceptions.append({'path':safe_path(row.get('path','/')),'rule':clean(row.get('rule',''),12),'expiry':datetime.fromtimestamp(expires,timezone.utc).strftime('%Y-%m-%d %H:%M UTC') if expires else 'No expiry'})
 recommendations=[]
 if context['mode']!='On':recommendations.append('The baseline WAF is '+context['mode']+'. Review whether blocking is appropriate after checking legitimate traffic.')
 branch=next(iter(re.findall(r'\b\d+\.\d+\b',context.get('php_version',''))),'')
 if branch and tuple(map(int,branch.split('.')))<(8,2):recommendations.append('This PHP branch is outside the recorded upstream security-support lifecycle. Plan a compatibility-tested upgrade.')
 if health and not health['healthy']:recommendations.append('The latest public health checks need attention. Review the results and related application/security logs.')
 if not health:recommendations.append('Run a public health check to establish website and TLS status.')
 if software.get('core_updates') or any(i.get('update_version') for kind in ('plugins','themes') for i in software.get(kind,[])):recommendations.append('Software updates are available. Review compatibility and take backups before applying selected updates.')
 if hosting['package_updates']:recommendations.append('PHP package updates are available in the server’s cached package metadata. Review compatibility before applying them.')
 if hosting.get('runtime_undetermined'):recommendations.append('The configured PHP executable could not be confirmed. Review the website handler before assessing its PHP patch status.')
 return {'content_version':5,'data_version':2,'id':uuid.uuid4().hex,'host':host,'generated':now.strftime('%Y-%m-%d %H:%M:%S'),'time':until,'since':since,'until':until,'days':int(days),'admin':req.get('admin','root'),'site':{'app_type':context.get('app_type','Undetermined'),'php':', '.join(hosting['php_versions']) or clean(context.get('php_version',''),30),'php_branches':clean(context.get('php_version',''),30),'mode':context['mode']},'hosting_rows':hosting['rows'],'metrics':metrics,'categories':categories,'events':events,'protections':protections,'health':health,'software_rows':software_rows,'changes':changes,'exceptions':exceptions,'recommendations':recommendations,'delivery':'Draft - not sent'}

def get(folder,host,key):
 if not re.fullmatch('[a-f0-9]{32}',str(key)):raise ValueError('Choose a saved domain report')
 report=security.read(folder/'domain-reports'/(key+'.json'),None)
 if not report or report['host']!=host:raise ValueError('This report belongs to another domain or is unavailable')
 return report
def info(r):return {k:r.get(k) for k in ('id','host','time','days','delivery','to','cc','sent_time','prepared_by','data_version','content_version')}
def message(r,to,cc,hostname,pdf,body):
 msg=EmailMessage();msg['From']='modsecurity@'+hostname;msg['To']=to
 if r.get('prepared_by',{}).get('email'):msg['Reply-To']=address(r['prepared_by']['email'])
 if cc:msg['Cc']=', '.join(cc)
 msg['Subject']='Website security report - '+r['host']+' - '+str(r['days'])+' days';msg['Date']=formatdate(localtime=False);msg['Message-ID']=make_msgid(domain=hostname)
 lines=['Website security report: '+r['host'],'Period: '+r['since']+' to '+r['until']+' UTC','Security events: '+str(r['metrics']['events']),'WAF blocks: '+str(r['metrics']['blocked']),'Baseline WAF: '+r['site']['mode'],'','Recommended next steps:',*r['recommendations'],'','The attached PDF contains the full domain report.']
 lines+=['','Hosting and PHP:']+[str(name)+': '+str(value) for name,value in r.get('hosting_rows',[])]+['','Enabled protections:']+[p['name']+': '+p['description'] for p in r['protections']]
 lines+=['','Security and maintenance responsibilities:',SECURITY_NOTICE]
 if r.get('prepared_by'):
  prepared=r['prepared_by'];lines+=['','Prepared by: '+prepared['organisation'],prepared.get('name',''),prepared['email'],'Prepared: '+r['generated']+' UTC',prepared.get('notes','')]
 msg.set_content('\n'.join(lines));msg.add_alternative(body,subtype='html');msg.add_attachment(pdf,maintype='application',subtype='pdf',filename=r['host']+'-security-report-'+r['time'][:10]+'.pdf');return msg
def dispatch(req,folder,context,hostname,bans=None):
 host=context['host'];action=req['action'];directory=folder/'domain-reports'
 if action=='domain-report-history':
  rows=[]
  for p in directory.glob('*.json'):
   r=security.read(p,{})
   if r.get('host')==host:rows.append(info(r))
  return {'ok':True,'reports':sorted(rows,key=lambda r:r['time'],reverse=True)[:50],'prepared_by_defaults':preparer_defaults(folder,req.get('admin','root'))}
 if action=='domain-report-prepare':
  try:options=json.loads(req.get('text') or '{}')
  except (ValueError,TypeError):raise ValueError('Invalid report details')
  if not isinstance(options,dict) or set(options)-{'prepared_by'}:raise ValueError('Invalid report details')
  prepared=preparer(options.get('prepared_by',preparer_defaults(folder,req.get('admin','root'))))
  r=build(folder,context,req,bans or [])
  r['prepared_by']={**prepared,'prepared_at':r['time']}
  body=html_report(r);pdf=pdf_report(r)
  directory.mkdir(mode=0o700,parents=True,exist_ok=True)
  for extension,data in [('html',body.encode()),('pdf',pdf)]:
   path=directory/(r['id']+'.'+extension)
   with path.open('wb') as stream:os.fchmod(stream.fileno(),0o600);stream.write(data)
  security.write(directory/(r['id']+'.json'),r)
  saved=security.read(folder/'domain-report-preparers.json',{});saved[req.get('admin','root')]={**prepared,'notes':''};security.write(folder/'domain-report-preparers.json',saved)
  return {'ok':True,'report':info(r),'metrics':r['metrics'],'message':'Domain report prepared. Nothing has been emailed.'}
 r=get(folder,host,req.get('id',''))
 if action=='domain-report-file':
  extension='html' if req.get('mode')=='html' else 'pdf';path=directory/(r['id']+'.'+extension)
  if not path.is_file():raise ValueError('The report attachment is unavailable')
  return {'ok':True,'data':base64.b64encode(path.read_bytes()).decode(),'format':extension,'filename':host+'-security-report-'+r['time'][:10]+'.'+extension}
 if action=='domain-report-send':
  if r.get('data_version')!=2:raise ValueError('This report predates the attack-log reporting fix. Prepare a fresh report before sending.')
  if r.get('content_version')!=5:raise ValueError('Prepare a fresh customer report with current hosting details and enabled protections before sending.')
  to,cc=recipients(req)
  if r['delivery']!='Draft - not sent':raise ValueError('This report already has a submission attempt. Check its delivery history before preparing another report.')
  if time.time()-since_stamp(r['time']).timestamp()>86400:raise ValueError('This preview is more than 24 hours old. Prepare a fresh report.')
  sendmail=shutil.which('sendmail') or '/usr/sbin/sendmail'
  if not Path(sendmail).is_file():raise ValueError('A sendmail-compatible transport is required')
  payload=message(r,to,cc,hostname,(directory/(r['id']+'.pdf')).read_bytes(),(directory/(r['id']+'.html')).read_text()).as_bytes()
  r.update(delivery='Submission pending - check mail queue if interrupted',to=to,cc=cc,sent_time=security.stamp(),sent_by=req.get('admin','root'));security.write(directory/(r['id']+'.json'),r)
  try:
   result=subprocess.run([sendmail,'-t','-oi'],input=payload,capture_output=True,timeout=45)
   if result.returncode:raise ValueError('The local mail transport did not confirm acceptance')
  except Exception:
   r['delivery']='Submission not confirmed - inspect mail queue before retrying';security.write(directory/(r['id']+'.json'),r);raise ValueError(r['delivery'])
  r['delivery']='Accepted by local mail queue';security.write(directory/(r['id']+'.json'),r)
  with (folder/'dashboard-history.jsonl').open('a') as stream:stream.write(json.dumps({'time':security.stamp(),'action':'domain-report-send','admin':req.get('admin','root'),'details':{'domain':host,'report_id':r['id']},'reason':'Customer report accepted by local mail queue'})+'\n')
  return {'ok':True,'report':info(r),'message':'HTML email and PDF attachment accepted by the local mail queue. Inbox delivery is not yet confirmed.'}
 raise ValueError('Unknown domain report action')

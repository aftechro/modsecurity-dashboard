"""Opt-in, deduplicated email digests and private dashboard reports."""
import json,re,time,uuid,sqlite3,hashlib,subprocess,shutil,html,os
from pathlib import Path
from email.message import EmailMessage

DEFAULT={'enabled':False,'email':'','interval':15,'waf_blocks':True,'wordpress_policy':True,'verified_failures':True,'login_failures':False,'login_threshold':10,'block_threshold':1}
def read(p,default):
 try:return json.loads(p.read_text())
 except FileNotFoundError:return default
def write(p,obj):
 p.parent.mkdir(exist_ok=True,parents=True,mode=0o700);t=p.with_name(p.name+'.tmp');t.write_text(json.dumps(obj,indent=2));t.chmod(0o600);os.replace(t,p)
def settings(folder):return {**DEFAULT,**read(folder/'alert-settings.json',{})}
def read_state_path(folder,admin):
 key=hashlib.sha256(str(admin or 'root').encode()).hexdigest()
 return folder/'alert-read-state'/(key+'.json')

def reports(folder,admin='root',limit=100):
 seen=read(read_state_path(folder,admin),{});out=[]
 for p in (folder/'alert-reports').glob('*.json'):
  r=read(p,{})
  if r:
   item={k:r[k] for k in ('id','time','event_count','domains','categories','delivery') if k in r}
   item.update(read=r['id'] in seen,read_at=seen.get(r['id'],''))
   out.append(item)
 out=sorted(out,key=lambda r:r['time'],reverse=True)
 return out if limit is None else out[:limit]

def notification_summary(folder,admin='root'):
 rows=reports(folder,admin,limit=None)
 return {'alert_report_count':len(rows),'alert_unread_count':sum(not r['read'] for r in rows),'alert_reports':rows[:5]}

def acknowledge(folder,key,admin):
 if not re.fullmatch('[a-f0-9]{32}',key):raise ValueError('Choose a recorded alert report')
 if not (folder/'alert-reports'/(key+'.json')).is_file():raise ValueError('This alert report is not available')
 path=read_state_path(folder,admin);seen=read(path,{})
 seen.setdefault(key,time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()))
 write(path,seen)
 return {'ok':True,'id':key,'read':True,'read_at':seen[key],**notification_summary(folder,admin)}

def cursor(folder):
 p=folder/'activity.sqlite'
 if not p.exists():return 0
 c=sqlite3.connect(p);row=c.execute('SELECT COALESCE(MAX(rowid),0) FROM events').fetchone();c.close();return row[0]
def save(folder,value):
 unknown=set(value)-set(DEFAULT)
 if unknown:raise ValueError('Unknown alert setting')
 result={**DEFAULT,**value};email=str(result['email']).strip()
 if email and (len(email)>250 or not re.fullmatch(r'[A-Za-z0-9.!#$%&\x27*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\.[A-Za-z]{2,63}',email)):raise ValueError('Enter one valid destination email address')
 if result['enabled'] and not email:raise ValueError('Set an email recipient before enabling alerts')
 if int(result['interval']) not in (5,15,30,60,1440):raise ValueError('Choose an available report interval')
 for key in ('login_threshold','block_threshold'):
  result[key]=int(result[key])
  if not 1<=result[key]<=1000:raise ValueError('Alert thresholds must be between 1 and 1,000')
 for key in ('enabled','waf_blocks','wordpress_policy','verified_failures','login_failures'):result[key]=bool(result[key])
 if result['enabled'] and not any(result[k] for k in ('waf_blocks','wordpress_policy','verified_failures','login_failures')):raise ValueError('Select at least one alert type')
 old=settings(folder);result['email']=email
 if not old['enabled'] and result['enabled']:write(folder/'alert-state.json',{'cursor':cursor(folder),'last_sent':0})
 write(folder/'alert-settings.json',result)
 return {'ok':True,'message':'Alert settings saved. Reports are '+('enabled for the configured recipient.' if result['enabled'] else 'disabled.'),'settings':result}

def selected(events,config):
 login={};blocks={};chosen={}
 for e in events:
  if config['verified_failures'] and e.get('kind')=='application' and e.get('verified_user'):chosen[e['id']]=e
  if e.get('kind')=='auth':login.setdefault((e.get('host'),e.get('ip')),[]).append(e)
  if e.get('blocked'):
   blocks.setdefault(e.get('host'),[]).append(e)
   if config['wordpress_policy'] and any('WordPress security:' in r.get('message','') for r in e.get('rules',[])):chosen[e['id']]=e
 if config['login_failures']:
  for rows in login.values():
   if len(rows)>=config['login_threshold']:
    for e in rows:chosen[e['id']]=e
 if config['waf_blocks']:
  for rows in blocks.values():
   if len(rows)>=config['block_threshold']:
    for e in rows:chosen[e['id']]=e
 return list(chosen.values())

def message(report,recipient,hostname):
 msg=EmailMessage();msg['From']='modsecurity@'+hostname;msg['To']=recipient
 msg['Subject']='ModSecurity: '+str(report['event_count'])+' selected events on '+str(len(report['domains']))+' websites · '+hostname
 url='https://'+hostname+':10000/modsecurity/#report='+report['id']
 lines=['ModSecurity alert report',hostname,report['time'],url,'',str(report['event_count'])+' matching events. Showing up to 100 detailed records.','']
 rows=[]
 for e in report['events']:
  outcome='Application failed' if e.get('kind')=='application' else 'Login rejected' if e.get('kind')=='auth' else 'WAF blocked' if e.get('blocked') else 'Detected'
  values=[e.get('time',''),e.get('host',''),e.get('app_type','Undetermined'),e.get('php_version','Undetermined'),e.get('category',''),outcome,'; '.join(e.get('actions',[])),e.get('path',''),e.get('ip',''),', '.join(dict.fromkeys(r['id'] for r in e.get('rules',[]))),e.get('verified_user','')]
  lines.append(' | '.join(str(v) for v in values))
  rows.append('<tr>'+''.join('<td style="padding:8px;border-bottom:1px solid #ddd;vertical-align:top">'+html.escape(str(v))+'</td>' for v in values)+'</tr>')
 msg.set_content('\n'.join(lines)+'\n\nDashboard access requires the existing Webmin login. Raw passwords, cookies, tokens and request bodies are not included.\n')
 from email_template import render
 body=render(report,hostname,url)
 msg.add_alternative(body,subtype='html');return msg

def security_actions(event,bans):
 actions=[]
 if event.get('blocked'):actions.append('ModSecurity interrupted this request (HTTP '+str(event.get('status',403))+')')
 elif event.get('kind')=='auth':actions.append('WordPress rejected authentication; no WAF interruption confirmed')
 elif event.get('kind')=='application':actions.append('WordPress/application returned HTTP '+str(event.get('status','error'))+'; no WAF interruption confirmed')
 else:actions.append('ModSecurity recorded a detection; no interruption confirmed')
 ban=next((b for b in bans if b.get('ip')==event.get('ip')),None)
 if ban:
  if ban.get('manual'):actions.append('Manual ModSecurity IP ban active until administrator unbans it')
  if ban.get('automatic'):actions.append('Automatic WAF IP ban active; expiry: '+(ban.get('expires') or 'not supplied'))
  for jail in ban.get('jails',[]):
   if jail=='CrowdSec':actions.append('CrowdSec decision active; reason: '+ban.get('reason','Not supplied')+'; expiry/duration: '+(ban.get('expires') or 'not supplied'))
   else:actions.append('Fail2ban jail '+jail+' currently bans this IP; scope is defined by that jail; expiry: '+(ban.get('expires') or 'not supplied'))
  if ban.get('reason'):actions.append('Ban reason: '+ban['reason'])
 else:actions.append('No active Fail2ban/CrowdSec/dashboard IP ban observed at report time')
 return actions

def process(folder,hostname,sites,bans=None):
 config=settings(folder)
 if not config['enabled'] or not config['email']:return {'ok':True,'message':'Email alerts are disabled'}
 state=read(folder/'alert-state.json',{'cursor':cursor(folder),'last_sent':0})
 if time.time()-state.get('last_sent',0)<int(config['interval'])*60:return {'ok':True,'message':'Next selected report interval has not elapsed'}
 c=sqlite3.connect(folder/'activity.sqlite');rows=c.execute('SELECT rowid,data FROM events WHERE rowid>? ORDER BY rowid LIMIT 10000',(state.get('cursor',0),)).fetchall();c.close()
 if not rows:return {'ok':True,'message':'No new events'}
 events=selected([json.loads(r[1]) for r in rows],config)
 if not events:
  # Retain the current reporting window so repeated logins can reach their threshold.
  if time.time()-state.get('window_started',time.time())>=int(config['interval'])*60:
   state.update(cursor=rows[-1][0],window_started=time.time())
  else:state.setdefault('window_started',time.time())
  write(folder/'alert-state.json',state);return {'ok':True,'message':'No selected threshold reached'}
 lookup={s['host']:s for s in sites}
 for e in events:
  e['attempted_username']=e.get('username') or e.get('evidence',{}).get('username') or ''
  e['request_method']=e.get('evidence',{}).get('method','')
  s=lookup.get(e.get('host'),lookup.get(str(e.get('host','')).removeprefix('www.'),{}));e.update(app_type=s.get('app_type','Undetermined'),php_version=s.get('php_version','Undetermined'),actions=security_actions(e,bans or []))
 detailed=[]
 for e in events[-100:]:detailed.append({k:v for k,v in e.items() if k!='evidence'})
 report={'id':uuid.uuid4().hex,'time':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),'event_count':len(events),'blocked_count':sum(bool(e.get('blocked')) for e in events),'domains':sorted({e.get('host','') for e in events}),'categories':sorted({e.get('category','Other') for e in events}),'events':detailed,'delivery':'Awaiting local mail queue'}
 sendmail=shutil.which('sendmail') or '/usr/sbin/sendmail'
 if not Path(sendmail).is_file():raise ValueError('No local sendmail-compatible mail transport is installed')
 result=subprocess.run([sendmail,'-t','-oi'],input=message(report,config['email'],hostname).as_bytes(),capture_output=True,timeout=45)
 if result.returncode:raise ValueError('The local mail transport rejected the report: '+result.stderr.decode(errors='replace')[-300:])
 report['delivery']='Accepted by local mail queue';write(folder/'alert-reports'/(report['id']+'.json'),report)
 write(folder/'alert-state.json',{'cursor':rows[-1][0],'last_sent':time.time(),'window_started':time.time()})
 write(folder/'alert-delivery.json',{'time':report['time'],'ok':True,'message':report['delivery'],'report_id':report['id']})
 return {'ok':True,'message':report['delivery'],'report_id':report['id']}

def dispatch(req,folder,hostname,site_rows=None,bans=None):
 action=req['action']
 if action=='alert-settings':return {'ok':True,'settings':settings(folder),'mail_available':Path(shutil.which('sendmail') or '/usr/sbin/sendmail').is_file(),'delivery':read(folder/'alert-delivery.json',{})}
 if action=='save-alert-settings':return save(folder,json.loads(req.get('text','{}')))
 if action=='alert-reports':return {'ok':True,'reports':reports(folder,req.get('admin','root')),**notification_summary(folder,req.get('admin','root'))}
 if action=='ack-alert-report':return acknowledge(folder,str(req.get('id','')),req.get('admin','root'))
 if action=='alert-report':
  key=str(req.get('id',''))
  if not re.fullmatch('[a-f0-9]{32}',key):raise ValueError('Choose a recorded alert report')
  report=read(folder/'alert-reports'/(key+'.json'),None)
  if not report:raise ValueError('This alert report is not available')
  return {'ok':True,'report':report}
 if action=='process-alerts':return process(folder,hostname,site_rows or [],bans)
 if action=='send-test-alert':
  config=settings(folder)
  if not config['email']:raise ValueError('Save an email recipient first')
  report={'id':uuid.uuid4().hex,'time':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),'event_count':0,'domains':[],'categories':['Email delivery test'],'events':[],'delivery':'Awaiting local mail queue'}
  sendmail=shutil.which('sendmail') or '/usr/sbin/sendmail'
  if not Path(sendmail).is_file():raise ValueError('No local sendmail-compatible transport is available')
  r=subprocess.run([sendmail,'-t','-oi'],input=message(report,config['email'],hostname).as_bytes(),capture_output=True,timeout=45)
  if r.returncode:raise ValueError('The local mail transport rejected the test report')
  report['delivery']='Accepted by local mail queue';write(folder/'alert-reports'/(report['id']+'.json'),report)
  write(folder/'alert-delivery.json',{'ok':True,'time':report['time'],'message':'Test email accepted by local mail queue','report_id':report['id']})
  return {'ok':True,'message':'Test email accepted by local mail queue'}
 raise ValueError('Unknown alert action')

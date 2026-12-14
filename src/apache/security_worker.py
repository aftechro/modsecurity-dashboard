#!/usr/bin/python3
"""Run bounded site jobs outside Webmin requests; never execute site PHP as root."""
import sys,os,time,json,fcntl,subprocess,sqlite3,ipaddress,re,base64,hmac,hashlib
from pathlib import Path
import website_security as security

folder=Path(sys.argv[1]).resolve()
if folder not in (Path('/etc/aftech-waf'),Path('/etc/apache-waf')):raise SystemExit('Unknown dashboard state directory')
engine='nginx' if folder.name=='aftech-waf' else 'apache'
os.umask(0o077)
lock=(folder/'security-worker.lock').open('a')
try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
except BlockingIOError:raise SystemExit(0)

def process_jobs():
 for path in sorted((folder/'security-jobs').glob('*.json'),key=lambda p:p.stat().st_mtime):
  job=security.read(path,{})
  if job.get('status')=='running' and time.time()-job.get('started',0)>900:
   job.update(status='failed',message='Worker interrupted or timed out; inspect any retained backup before retrying.');security.write(path,job)
  if job.get('status')!='queued':continue
  context=job['context'] if job.get('kind')=='bulk' else security.context_clean(job['context']);job.update(status='running',started=time.time());security.write(path,job)
  try:
   if job.get('kind')!='bulk' and context.get('uid')!=job['context'].get('uid'):raise ValueError('Website ownership changed since this job was queued; review and queue it again.')
   if job['kind']=='health':result=security.health(folder,context)
   elif job['kind']=='software':result=security.software_scan(folder,context)
   elif job['kind']=='update':result=security.apply_update(folder,context,job['options']['plan'])
   elif job['kind']=='software-restore':result=security.restore_software(folder,context,job['options']['backup_id'])
   elif job['kind']=='php-compatibility':result=security.php_compatibility(folder,context,job['options']['version'])
   elif job['kind']=='php-switch':result=security.php_switch(folder,engine,context,job['options']['plan'])
   elif job['kind']=='bulk':
    import bulk_security
    result=bulk_security.execute(folder,engine,job,path)
   else:raise ValueError('Unknown maintenance job')
   job.update(status='complete',result=result,message=result.get('message','Check completed'))
  except Exception as error:job.update(status='failed',message=str(error)[:1800])
  job['finished']=security.stamp();security.write(path,job)

def tick():
 with (folder/'management.lock').open('a') as management:
  fcntl.flock(management,fcntl.LOCK_EX)
  rows=security.profiles(folder);bans=security.read(folder/'security-bans.json',[])
  old_bans=list(bans);bans=[b for b in bans if security.ban_active(b)]
  counters=security.read(folder/'security-login-windows.json',{})
  contexts=[];maxrow=0;db=None;failures={}
  if (folder/'activity.sqlite').exists():
   db=sqlite3.connect(folder/'activity.sqlite');maxrow=db.execute('SELECT COALESCE(MAX(rowid),0) FROM events').fetchone()[0]
  path=Path('/var/log/auth.log')
  if path.is_file():
   cursor=security.read(folder/'security-auth-cursor.json',{});stat=path.stat()
   offset=cursor.get('offset',0) if cursor.get('inode')==stat.st_ino and cursor.get('offset',0)<=stat.st_size else max(0,stat.st_size-4*1024*1024)
   with path.open('rb') as source:
    source.seek(max(offset,stat.st_size-4*1024*1024))
    for line in source:
     if not line.endswith(b'\n'):break
     offset=source.tell();match=re.search(rb'dashboard-site-login(?:\[\d+\])?: failed ([A-Za-z0-9+/=]+) ([a-f0-9]{64})\s*$',line)
     if not match:continue
     try:
      event=json.loads(base64.b64decode(match[1],validate=True));host=security.canon(event['host']);profile=rows.get(host)
      if not profile or not security.merged(profile)['login_protection']:continue
      signature=hmac.new(profile['observer_key'].encode(),match[1],hashlib.sha256).hexdigest()
      if not hmac.compare_digest(signature,match[2].decode()):continue
      if int(event['time'])<profile.get('enabled_epoch',0) or abs(time.time()-int(event['time']))>3600:continue
      event['host']=host;failures.setdefault(host,[]).append(event)
      if db and not event.get('legacy'):
       username=str(event.get('username',''))[:128];record={'id':'site-login:'+str(event['event']),'host':host,'ip':event['ip'],'time':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime(int(event['time']))),'kind':'auth','category':'Failed WordPress login','path':'/wp-login.php','status':200,'blocked':False,'rules':[],'username':username,'evidence':{'username':username,'note':'WordPress rejected authentication. Passwords and request bodies are not recorded.','parameters':[],'matches':[]}}
       columns={r[1] for r in db.execute('PRAGMA table_info(events)')}
       if 'observed' in columns:db.execute('INSERT OR IGNORE INTO events(id,site,ip,blocked,observed,data) VALUES(?,?,?,?,?,?)',(record['id'],host,event['ip'],0,int(time.time()),json.dumps(record)))
       else:db.execute('INSERT OR IGNORE INTO events(id,site,ip,blocked,data) VALUES(?,?,?,?,?)',(record['id'],host,event['ip'],0,json.dumps(record)))
     except (ValueError,KeyError,TypeError):continue
   security.write(folder/'security-auth-cursor.json',{'inode':stat.st_ino,'offset':offset})
  for host,profile in rows.items():
   settings=security.merged(profile);context=profile['context']
   if settings['login_protection']:
    state=counters.setdefault(host,{'cursor':profile.get('login_cursor',maxrow),'clients':{}})
    events=failures.get(host,[])
    security.process_login_events(host,profile,events,state,bans)
    state['cursor']=maxrow
    state['clients']={ip:[t for t in ts if t>time.time()-settings['login_window']] for ip,ts in state['clients'].items() if any(t>time.time()-settings['login_window'] for t in ts)}
   if settings['monitor']:
    last=security.read(folder/'security-health.json',{}).get(host,{}).get('time')
    import calendar
    when=calendar.timegm(time.strptime(last,'%Y-%m-%dT%H:%M:%SZ')) if last else 0
    pending=any(j['status'] in ('queued','running') and j['kind']=='health' for j in security.job_list(folder,host))
    if time.time()-when>=settings['check_interval'] and not pending:contexts.append(context)
  if db:db.commit();db.close()
  security.write(folder/'security-login-windows.json',counters)
  if bans!=old_bans and rows:
   # Validate and reload only when the managed ban set changes.
   context=next(iter(rows.values()))['context']
   security.transaction(folder,engine,{folder / 'security-bans.json': json.dumps(bans, indent=2), folder / 'website-security.conf': security.render_waf(rows, bans)},{'action':'security-login-bans','admin':'system'},context)
 for context in contexts:security.enqueue(folder,'health',context)

try:
 tick();process_jobs()
except Exception as error:
 security.write(folder/'security-worker-status.json',{'time':security.stamp(),'ok':False,'error':str(error)[:1000]})
 raise
else:security.write(folder/'security-worker-status.json',{'time':security.stamp(),'ok':True})

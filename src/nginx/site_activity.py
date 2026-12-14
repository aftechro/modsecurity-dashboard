import json,re,sqlite3,time,os,base64
from pathlib import Path
D=Path('/etc/aftech-waf')
def canonical(host):
 host=host.lower().split(':',1)[0].rstrip('.')
 return host[4:] if host.startswith('www.') else host

def database():
 previous_umask=os.umask(0o077)
 try:con=sqlite3.connect(D/'activity.sqlite',timeout=20)
 finally:os.umask(previous_umask)
 con.execute('PRAGMA journal_mode=WAL')
 con.execute('CREATE TABLE IF NOT EXISTS cursor (inode INTEGER PRIMARY KEY, offset INTEGER)')
 con.execute('CREATE TABLE IF NOT EXISTS events (id TEXT PRIMARY KEY, site TEXT, ip TEXT, blocked INTEGER, observed INTEGER, data TEXT)')
 con.execute('CREATE INDEX IF NOT EXISTS site_events ON events(site,observed DESC)')
 return con

def sync(core):
 p=Path('/var/log/modsecurity/audit.jsonl')
 if not p.exists():return
 con=database();con.execute('BEGIN IMMEDIATE')
 try:
  files=[]
  for path in (p.with_name('audit.jsonl.1'),p):
   if not path.exists():continue
   stat=path.stat();row=con.execute('SELECT offset FROM cursor WHERE inode=?',(stat.st_ino,)).fetchone()
   if path!=p and row is None:continue
   offset=row[0] if row and row[0]<=stat.st_size else 0
   with path.open('rb') as f:
    f.seek(offset)
    for line in f:
     if not line.endswith(b'\n'):break
     offset+=len(line)
     try:
      t=json.loads(line).get('transaction',{});messages=t.get('messages',[])
      if not messages:continue
      r=t.get('request',{})
      if __import__('wp_exposure').is_admin_probe(r.get('uri',''),r.get('hostname') or r.get('headers',{}).get('Host',''),t.get('client_ip','')):continue
      host=canonical(r.get('hostname') or r.get('headers',{}).get('Host',''))
      rules=[core.message_detail(m) for m in messages];status=int(t.get('response',{}).get('http_code',0));blocked=bool(t.get('is_interrupted')) and status==403
      event={'id':t.get('unique_id',''),'time':t.get('time_stamp',''),'ip':t.get('client_ip',''),'host':host,'path':str(r.get('uri','')).split('?',1)[0][:220],'status':status,'blocked':blocked,'category':core.category([r['id'] for r in rules]),'rules':rules}
      if is_validation(event['ip'],event['path']):continue
      uid=str(stat.st_ino)+':'+str(offset)
      con.execute('INSERT OR IGNORE INTO events VALUES(?,?,?,?,?,?)',(uid,host,event['ip'],int(blocked),int(time.time()),json.dumps(event)))
     except (ValueError,TypeError,KeyError):continue
   con.execute('INSERT OR REPLACE INTO cursor VALUES(?,?)',(stat.st_ino,offset))
  con.commit()
 finally:con.close()
 os.chmod(D/'activity.sqlite',0o600)

def totals(host=None):
 con=database();where=' WHERE site=?' if host else '';args=(canonical(host),) if host else ()
 row=con.execute('SELECT COUNT(*),COALESCE(SUM(blocked),0),COUNT(DISTINCT ip) FROM events'+where,args).fetchone()
 sites={r[0]:{'matched':r[1],'blocked':r[2]} for r in con.execute('SELECT site,COUNT(*),SUM(blocked) FROM events GROUP BY site')}
 first=con.execute('SELECT data FROM events'+where+' ORDER BY rowid LIMIT 1',args).fetchone();con.close()
 return {'matched':row[0],'blocked':row[1],'clients':row[2],'sites':sites,'first_event':json.loads(first[0])['time'] if first else '', 'scope':'Indexed audit records from the current log when tracking was enabled; cumulative thereafter'}

def details(host,core):
 con=database();events=[json.loads(r[0]) for r in con.execute('SELECT data FROM events WHERE site=? ORDER BY rowid DESC LIMIT 1000',(canonical(host),))];con.close()
 info={};cfg=lambda p:dict(l.split('=',1) for l in p.read_text().splitlines() if '=' in l)
 for p in Path('/etc/webmin/virtual-server/domains').iterdir():
  if not p.is_file():continue
  d=cfg(p)
  if canonical(d.get('dom',''))!=canonical(host):continue
  root=Path(d.get('public_html_dir','public_html'));root=root if root.is_absolute() else Path(d.get('home','/'))/root
  pools=list(Path('/etc/php').glob('*/fpm/pool.d/'+p.name+'.conf'));pool=pools[0] if pools else None;text=pool.read_text() if pool else ''
  def value(key):
   m=re.search(r'(?m)^'+re.escape(key)+r'\s*=\s*(.+)',text);return m.group(1).strip() if m else ''
  backups=[]
  for b in Path('/etc/webmin/virtual-server/backups').iterdir():
   if b.is_file():
    bc=cfg(b)
    if bc.get('enabled')=='1' and (bc.get('all')=='1' or p.name in bc.get('doms','').split()):backups.append(bc.get('desc',b.name))
  active_nginx=Path('/etc/nginx/sites-enabled/'+d.get('dom','')+'.conf')
  upstreams=[];effective=[]
  if active_nginx.exists():
   upstreams=[x for x in re.findall(r'(?m)^\s*fastcgi_pass\s+([^;]+);',active_nginx.read_text()) if 'fcgiwrap' not in x]
   keys={x.removeprefix('unix:') for x in upstreams}
   for candidate in Path('/etc/php').glob('*/fpm/pool.d/*.conf'):
    match=re.search(r'(?m)^listen\s*=\s*(.+)',candidate.read_text())
    if match and match.group(1).strip() in keys:effective.append(candidate)
  if effective:
   pool=effective[0];text=pool.read_text()
  info={'virtualmin_id':p.name,'owner':d.get('user',''),'root':str(root),'root_exists':root.exists(),'php':', '.join(sorted({q.parts[3] for q in effective})) if effective else (pool.parts[3] if pool else d.get('php_version','')),'nginx_php_upstreams':', '.join(dict.fromkeys(upstreams)),'php_mode':d.get('php_mode',''),'fpm_process_mode':value('pm'),'max_children':value('pm.max_children'),'memory_limit':value('php_admin_value[memory_limit]') or value('php_value[memory_limit]'),'application':'WordPress' if (root/'wp-config.php').exists() else 'Laravel' if (root.parent/'artisan').exists() or (root/'artisan').exists() else 'PHP / static / proxy (see web configuration)','backup_jobs':backups,'disabled':d.get('disabled')=='1'};break
 con=database();ips={r[0] for r in con.execute('SELECT DISTINCT ip FROM events WHERE site=?',(canonical(host),))};con.close();blocks=core.blocks()
 return {'events':events,'system':info,'totals':totals(host),'blocks':[dict(x,observed_here=x['ip'] in ips) for x in blocks],'history':[x for x in core.history() if canonical(x.get('details',{}).get('domain',''))==canonical(host) or x.get('details',{}).get('ip') in ips]}

# Authentication failures are emitted without usernames/passwords by the MU plugin.
_audit_sync=sync

def sync(core):
 _audit_sync(core)
 p=Path('/var/log/auth.log')
 if not p.exists():return
 con=database();con.execute('BEGIN IMMEDIATE')
 try:
  stat=p.stat();row=con.execute('SELECT offset FROM cursor WHERE inode=?',(stat.st_ino,)).fetchone();offset=row[0] if row and row[0]<=stat.st_size else 0
  with p.open('rb') as f:
   f.seek(offset)
   recent_login={}
   for raw in f:
    if not raw.endswith(b'\n'):break
    offset+=len(raw);line=raw.decode(errors='replace')
    context=re.search(r'aftech-wordpress(?:\[\d+\])?: auth_context event=([0-9a-f]+) username64=([A-Za-z0-9+/=]*)\s*$',line)
    if context:
     previous=recent_login.get(context[1])
     if previous:
      try:
       username=base64.b64decode(context[2],validate=True).decode('utf8','replace')[:200]
       username=''.join(c for c in username if ord(c)>=32)
       previous['username']=username
       con.execute('UPDATE events SET data=? WHERE id=?',(json.dumps(previous),previous['id']))
      except ValueError:pass
     continue
    match=re.search(r'aftech-wordpress(?:\[\d+\])?: auth_failed host=([a-zA-Z0-9.-]+) client=([0-9a-fA-F:.]+)(?: event=([0-9a-f]+))?\s*$',line)
    if not match:continue
    host,ip,login_event=match.groups()
    if is_validation(ip,''):continue
    event={'id':'auth:'+str(stat.st_ino)+':'+str(offset),'kind':'auth','time':line.split()[0],'ip':ip,'host':canonical(host),'path':'WordPress authentication','status':0,'blocked':False,'category':'Failed WordPress login','rules':[{'id':'wp_login_failed','message':'WordPress rejected authentication. Credentials and usernames are not logged.'}]}
    con.execute('INSERT OR IGNORE INTO events VALUES(?,?,?,?,?,?)',(event['id'],canonical(host),ip,0,int(time.time()),json.dumps(event)))
    if login_event:
     recent_login[login_event]=event
     if len(recent_login)>200:recent_login.pop(next(iter(recent_login)))
  con.execute('INSERT OR REPLACE INTO cursor VALUES(?,?)',(stat.st_ino,offset));con.commit()
 finally:con.close()

VALIDATION_IPS={'198.51.100.234','198.51.100.235','203.0.113.201','203.0.113.202','203.0.113.21'}
def is_validation(ip,path):
 return ip in VALIDATION_IPS or path.startswith(('/__private_waf_verification__','/__benign_waf_validation__'))

_before_authenticated_sync=sync
def sync(core):
 _before_authenticated_sync(core)
 from authenticated_activity import read_failures
 con=database()
 for event in read_failures():
  con.execute('INSERT OR IGNORE INTO events VALUES(?,?,?,?,?,?)',(event['id'],canonical(event['host']),event['ip'],0,int(time.time()),json.dumps(event)))
 con.commit();con.close()

# Nginx dashboard v5: one bounded collector for scheduled maintenance.
def sync(core):
 import nginx_dashboard,nginx_collector
 return nginx_collector.sync(nginx_dashboard)

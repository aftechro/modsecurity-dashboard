"""Bounded JSON-line audit indexing. No cookie, credentials or body is stored."""
import json,re,time,os,ipaddress,fcntl
from pathlib import Path
from urllib.parse import parse_qsl,urlsplit
import dashboard_ops,authenticated_activity,wordpress_identity,request_evidence,site_activity

def action_from(request):
    values=[]
    try:values+=parse_qsl(urlsplit(str(request.get('uri',''))).query,max_num_fields=200)
    except ValueError:pass
    body=request.get('body','')
    if isinstance(body,dict):values+=list(body.items())[:200]
    elif isinstance(body,str) and len(body)<131072:
        try:values+=parse_qsl(body,max_num_fields=300)
        except ValueError:pass
    action=next((str(v) for k,v in values if k=='action'),'')
    return action if re.fullmatch(r'[A-Za-z0-9_-]{1,80}',action) else ''

def audit_event(t,key,manager):
    messages=t.get('messages',[])
    if not messages:return None
    req=t.get('request',{});headers=req.get('headers',{});host=str(req.get('hostname') or next((v for k,v in headers.items() if k.lower()=='host'),'')).lower().split(':')[0].rstrip('.')
    if not re.fullmatch(r'[A-Za-z0-9.-]+',host):return None
    ip=str(ipaddress.ip_address(t.get('client_ip','')));path=str(req.get('uri','')).split('?',1)[0][:500]
    if site_activity.is_validation(ip,path):return None
    rules=[manager.message_detail(m) for m in messages];status=int(t.get('response',{}).get('http_code',0));interrupted=t.get('is_interrupted')
    confirmed=interrupted is True or str(interrupted).lower() in ('true','1') or any(re.search(r'Access denied with code (?:403|406|429)',str(m.get('message','')),re.I) for m in messages)
    blocked=confirmed and status>=400
    ev=request_evidence.transaction(t);ev['action']=action_from(req)
    event={'id':key,'audit_id':str(t.get('unique_id','')),'kind':'waf','time':str(t.get('time_stamp','')),'ip':ip,'host':host,'path':path,'status':status,'blocked':blocked,'category':manager.category([r['id'] for r in rules]),'rules':rules,'evidence':ev}
    cookie=next((str(v) for k,v in headers.items() if k.lower()=='cookie'),'')
    identity=wordpress_identity.verify_audit_identity(host,'Cookie: '+cookie,blocked,event['time'],manager.D) if cookie else None
    if identity:event.update(verified_user=identity['verified_user'],user_id=identity['user_id'],identity_verified=True);ev.update(identity)
    return event

def store(c,event):
    c.execute('INSERT OR IGNORE INTO events VALUES(?,?,?,?,?,?)',(event['id'],site_activity.canonical(event['host']),event['ip'],int(event['blocked']),int(time.time()),json.dumps(event)))
    if event.get('identity_verified'):c.execute('INSERT OR REPLACE INTO verified_events VALUES(?,?,?,?,?)',(event['id'],site_activity.canonical(event['host']),event['ip'],int(event['blocked']),json.dumps(event)))

def sync(manager,budget=2,limit=4*1024*1024):
    lock=(manager.D/'index.lock').open('a')
    try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BlockingIOError:lock.close();return {'ok':True,'message':'Indexer already running'}
    start=time.monotonic();done=0;scanned=0;c=site_activity.database();skipping=manager.read('collector-oversized.json',{})
    try:
        c.execute('CREATE TABLE IF NOT EXISTS verified_events (id TEXT PRIMARY KEY, site TEXT, ip TEXT, blocked INTEGER, data TEXT)');c.execute('CREATE INDEX IF NOT EXISTS verified_site ON verified_events(site)')
        audit=dashboard_ops.AUDIT_LOG
        for path in (audit.with_name(audit.name+'.1'),audit):
            if not path.is_file():continue
            s=path.stat();previous=c.execute('SELECT offset FROM cursor WHERE inode=?',(s.st_ino,)).fetchone()
            if path!=audit and previous is None:continue
            offset=previous[0] if previous and previous[0]<=s.st_size else 0
            with path.open('rb') as f:
                f.seek(offset)
                while time.monotonic()-start<budget and scanned<limit:
                    raw=f.readline(2*1024*1024+1)
                    if not raw:break
                    if not raw.endswith(b'\n'):
                        if len(raw)>2*1024*1024 or skipping.get(str(s.st_ino)):
                            offset+=len(raw);scanned+=len(raw);skipping[str(s.st_ino)]=True
                        break
                    offset+=len(raw);scanned+=len(raw)
                    if skipping.pop(str(s.st_ino),False):continue
                    try:
                        t=json.loads(raw).get('transaction',{});event=audit_event(t,str(s.st_ino)+':'+str(offset),manager)
                        if event:store(c,event);done+=1
                    except (ValueError,TypeError,KeyError):continue
            c.execute('INSERT OR REPLACE INTO cursor VALUES(?,?)',(s.st_ino,offset))
        # Preserve failed-login evidence from syslog without treating attempted
        # usernames as verified WordPress identities.
        path=Path('/var/log/auth.log')
        if path.is_file():
            s=path.stat();previous=c.execute('SELECT offset FROM cursor WHERE inode=?',(s.st_ino,)).fetchone();offset=previous[0] if previous and previous[0]<=s.st_size else max(0,s.st_size-1024*1024)
            with path.open('rb') as f:
                f.seek(offset)
                while time.monotonic()-start<budget+0.5:
                    raw=f.readline(65537)
                    if not raw or not raw.endswith(b'\n'):break
                    offset+=len(raw);line=raw.decode(errors='replace');m=re.search(r'aftech-wordpress(?:\[\d+\])?: auth_failed host=([a-zA-Z0-9.-]+) client=([0-9a-fA-F:.]+)',line)
                    if not m:continue
                    host,ip=m.groups()
                    if site_activity.is_validation(ip,''):continue
                    store(c,{'id':'auth:'+str(s.st_ino)+':'+str(offset),'kind':'auth','time':line.split()[0],'ip':ip,'host':site_activity.canonical(host),'path':'WordPress authentication','status':0,'blocked':False,'category':'Failed WordPress login','rules':[]})
            c.execute('INSERT OR REPLACE INTO cursor VALUES(?,?)',(s.st_ino,offset))
        for event in authenticated_activity.read_failures(manager.D):store(c,event);done+=1
        c.commit();dashboard_ops.flush_cursors(manager);manager.atom(manager.D/'collector-oversized.json',json.dumps(skipping))
        manager.atom(manager.D/'index-status.json',json.dumps({'time':manager.stamp(),'processed':done,'bytes':scanned,'elapsed_ms':int((time.monotonic()-start)*1000)}))
        dashboard_ops.index_changes(manager.D,budget=0.25)
        return {'ok':True,'processed':done}
    finally:c.close();lock.close()

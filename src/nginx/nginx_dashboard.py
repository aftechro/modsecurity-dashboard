"""Nginx-native extension adapter; existing protection/settings remain authoritative."""
import os,sys,re,json,time,uuid,hashlib,sqlite3,subprocess,fcntl,collections,pwd
from pathlib import Path
from types import SimpleNamespace
from functools import lru_cache
import dashboard as legacy,site_activity,site_facts,request_evidence as evidence,dashboard_ops as ops
D=Path('/etc/aftech-waf');CONF=D
canon=site_activity.canonical
stamp=legacy.stamp
helpers=SimpleNamespace(reason=legacy.reason,digest=legacy.digest)

def atom(path,text):
    path=Path(path);path.parent.mkdir(parents=True,mode=0o700,exist_ok=True);p=path.with_name('.'+path.name+'.'+uuid.uuid4().hex);p.write_text(text);p.chmod(0o600);p.replace(path)
def read(name,default):
    if name=='exclusions.json':return read('settings.json',{}).get('exclusions',[])
    try:return json.loads((D/name).read_text())
    except FileNotFoundError:return default
def db():return site_activity.database()
def audit(req,details):legacy.audit(req['action'],req,details)
def run(command):return subprocess.run(command,capture_output=True,text=True,timeout=50)
def tail(path,limit=32768):
    try:
        with Path(path).open('rb') as f:f.seek(0,2);f.seek(max(0,f.tell()-limit));return f.read(limit).decode(errors='replace')
    except OSError:return ''
core=SimpleNamespace(run=run,tail=tail)
blocks=legacy.blocks
message_detail=legacy.message_detail
category=legacy.category
def catalog(domain=''):return legacy.catalog()
def render_exceptions(rows):return CORE['render']({**read('settings.json',{}),'exclusions':rows})
def commit(files,req):
    metadata={str(p):Path(p).stat() for p in files if Path(p).exists()}
    def preserve(path,text):
        atom(path,text);previous=metadata.get(str(path))
        if previous:os.chmod(path,previous.st_mode&0o777);os.chown(path,previous.st_uid,previous.st_gid)
    key=legacy.transact(files,req,{**CORE,'atom':preserve});audit(req,{'domain':req.get('domain'),'backup':key});return {'ok':True,'message':'Saved after Nginx validation and graceful reload.','backup':key}

@lru_cache(maxsize=1)
def records():
    result=[]
    for p in Path('/etc/webmin/virtual-server/domains').glob('*'):
        if not p.is_file():continue
        d=dict(l.split('=',1) for l in p.read_text(errors='replace').splitlines() if '=' in l)
        if d.get('dom'):result.append((p.name,d))
    return result

@lru_cache(maxsize=1)
def config_index():
    result={}
    for path in sorted(Path('/etc/nginx/sites-enabled').glob('*')):
        if not path.is_file():continue
        text=path.read_text(errors='replace');names=[n for row in re.findall(r'(?m)^\s*server_name\s+([^;]+);',text) for n in row.split() if re.fullmatch(r'[A-Za-z0-9.-]+',n)]
        for name in {canon(n) for n in names}:result.setdefault(name,[]).append({'path':str(path.resolve()),'text':text,'hosts':sorted(set(names))})
    return result

def get_site(domain):
    if not re.fullmatch(r'[A-Za-z0-9.-]+',domain):raise ValueError('Choose a configured website')
    canonical=canon(domain);meta=next(((ident,d) for ident,d in records() if canon(d['dom'])==canonical),None)
    entries=config_index().get(canonical,[])
    if not entries:raise ValueError('No active Nginx server configuration was found for this hostname')
    entry=entries[0];expanded,included=__import__('nginx_config').expand(entry['path']);roots=[x.strip('"\x27 ') for x in re.findall(r'(?m)^\s*root\s+([^;]+);',entry['text']) if '$' not in x]
    if meta:
        ident,d=meta;home=d.get('home','');root=Path(d.get('public_html_dir','public_html'));root=root if root.is_absolute() else Path(home)/root
        # Active Nginx root wins over stale Virtualmin metadata, but never invent
        # a writable application root for reverse proxy sites.
        if roots and len(set(roots))==1:root=Path(roots[0])
        user=d.get('user','')
    else:
        if not roots or len(set(roots))!=1:raise ValueError('A unique local document root was not identified; review this proxy/server individually')
        root=Path(roots[0]);account=pwd.getpwuid(root.stat().st_uid);user=account.pw_name;home=account.pw_dir;ident=''
    if not user or not root.is_absolute() or root==Path('/'):raise ValueError('No safe local website root identified')
    return {'domain':canonical,'hosts':entry['hosts'],'docroot':str(root),'home':home,'user':user,'config':entry['path'],'config_files':[x['path'] for x in entries],'ambiguous_config':len(entries)>1,'id':ident,'included_files':included}

def scoped():
    rows=[]
    for path in D.glob('*.conf'):
        for line in path.read_text(errors='replace').splitlines():
            if line.strip() and not line.lstrip().startswith('#'):rows.append({'text':line.strip(),'file':str(path)})
    return rows
sites=SimpleNamespace(scoped=scoped)

def recent(host=''):
    events,total=ops.recent(sys.modules[__name__],host);return events,total

def history():
    rows=[]
    for line in tail(D/'dashboard-history.jsonl',128000).splitlines():
        try:rows.append(json.loads(line))
        except ValueError:pass
    return list(reversed(rows))[:150]

def overview(req):
    settings=read('settings.json',{});inventory=read('inventory.json',{});events,total=recent();rows=[]
    names={h for h in inventory.get('domains',[]) if not re.match(r'^(admin|mail|webmail)\.',h,re.I)}
    for host in sorted(names):
        primary=host[4:] if host.startswith('www.') and host[4:] in names else host
        rows.append({'host':host,'primary_host':primary,'alias':host!=primary,'mode':settings['sites'].get(host,settings['default_mode']),'override':settings['sites'].get(host,'Inherit'),'wordpress':host in inventory.get('wordpress',[]),'totals':{'matched':0,'blocked':0}})
    available=site_facts.enrich(rows,'nginx')
    import alert_manager,policy_tools
    return {'ok':True,'settings':settings,'sites':rows,'site_counts':{'websites':len({r['primary_host'] for r in rows}),'public_domains':len(rows),'protected_hostnames':len(inventory.get('domains',[])),'hidden_management_aliases':len(inventory.get('domains',[]))-len(rows)},'events':events,'totals':total,'blocks':blocks(),'rule_count':len(catalog()),'metrics':{'matched':total['matched'],'blocked':total['blocked'],'clients':total['clients'],'categories':dict(collections.Counter(e['category'] for e in events))},'versions':{**legacy.managed_versions(),'dashboard':'5.1.1-nginx'},'history':history(),'window':total['scope'],'updated':stamp(),'php_available':available,'incidents':policy_tools.overview_issues(D),'ban_policy':{'description':'Existing global and per-website ban settings are retained. Review their configured thresholds in IP protection.'},**alert_manager.notification_summary(D,req.get('admin','root'))}

def site_status(domain):
    missing=False
    try:site=get_site(domain)
    except ValueError:
        meta=next(((ident,d) for ident,d in records() if canon(d['dom'])==canon(domain)),None)
        if not meta or domain not in read('inventory.json',{}).get('domains',[]):raise
        ident,d=meta;root=Path(d.get('public_html_dir','public_html'));root=root if root.is_absolute() else Path(d['home'])/root
        site={'domain':canon(domain),'docroot':str(root),'home':d['home'],'user':d['user'],'config':'','id':ident,'ambiguous_config':False};missing=True
    events,total=recent(domain);facts=site_facts.facts(domain,server='nginx');ipset={e['ip'] for e in events}
    import nginx_runtime
    try:info=nginx_runtime.runtime(site);pool=info['selected_pool']
    except (OSError,ValueError,KeyError):info={};pool=None
    system={'owner':site['user'],'root':site['docroot'],'root_exists':Path(site['docroot']).is_dir(),'php':facts['php_version'],'application':facts['app_type'],'php_mode':'fpm' if pool else 'Nginx proxy / inherited / unresolved','nginx_php_upstreams':facts['php_handler'],'virtualmin_id':site['id'],'backup_jobs':[]}
    return {'ok':True,'host':domain,'events':events,'totals':total,'system':system,'blocks':[dict(b,observed_here=b['ip'] in ipset) for b in blocks()],'history':[h for h in history() if canon(h.get('details',{}).get('domain',''))==canon(domain)],'configuration_warnings':['No active Nginx server configuration was found. Historical events remain available; review the hostname binding before running site configuration repairs.'] if missing else ['Multiple active Nginx files advertise this hostname; review duplicate server names before handler repairs.'] if site['ambiguous_config'] else []}

def clear_history(req):
    helpers.reason(req)
    if req.get('text')!='CLEAR EVENT HISTORY':raise ValueError('Type CLEAR EVENT HISTORY to confirm telemetry deletion')
    c=db()
    try:
        c.execute('BEGIN EXCLUSIVE');c.execute('DELETE FROM events');c.execute('DELETE FROM verified_events');c.execute('DELETE FROM cursor')
        for path in (ops.AUDIT_LOG,Path('/var/log/auth.log')):
            if path.exists():s=path.stat();c.execute('INSERT OR REPLACE INTO cursor VALUES(?,?)',(s.st_ino,s.st_size))
        c.commit()
        if req.get('enabled')=='1':
            fd=os.open(str(ops.AUDIT_LOG),os.O_WRONLY|os.O_NOFOLLOW)
            with os.fdopen(fd,'wb') as f:f.truncate(0)
            s=ops.AUDIT_LOG.stat();c.execute('INSERT OR REPLACE INTO cursor VALUES(?,?)',(s.st_ino,0));c.commit()
        c.execute('PRAGMA wal_checkpoint(TRUNCATE)');c.execute('VACUUM')
    finally:c.close()
    p=Path('/var/log/auth.log')
    if p.exists():s=p.stat();atom(D/'authenticated-cursor.json',json.dumps({'inode':s.st_ino,'offset':s.st_size}))
    for name in ('security-login-windows.json','website-security.json'):
        value=read(name,{})
        for row in value.values():
            if isinstance(row,dict):
                if 'cursor' in row:row['cursor']=0
                if 'login_cursor' in row:row['login_cursor']=0
        if (D/name).exists():atom(D/name,json.dumps(value))
    audit(req,{'preserved':'Existing IP blocks, rules, exclusions, website protection settings and administrator history','raw_audit_cleared':req.get('enabled')=='1'})
    return {'ok':True,'message':'Event telemetry cleared; existing block rules, exclusions and protection settings retained.'}

READS={'dashboard-status','site-status','events-page','log-storage','site-runtime','site-nginx','site-logs','configuration','read-config','wp-diagnose-presets','wp-diagnose-last','wp-diagnose-history','wp-diagnose-history-item','event-detail'}
NEW=READS|{'index-refresh','clear-event-history','allow-verified-request','site-nginx-test','site-nginx-save','site-runtime-probe','site-runtime-fix','site-handler-plan','site-handler-apply','site-runtime-owner-plan','site-runtime-owner-apply','wp-diagnose-check','wp-diagnose-preview','wp-diagnose-apply','wp-diagnose-revert-preview','wp-diagnose-revert'}
def handles(action):return action in NEW

def entry(req,original):
    global CORE
    CORE=original;os.umask(0o077);action=req['action'];manager=sys.modules[__name__]
    with (D/'management.lock').open('a') as lock:
        if action not in READS:fcntl.flock(lock,fcntl.LOCK_EX)
        return dispatch(req,manager)

def dispatch(req,manager):
    action=req['action'];domain=req.get('domain','')
    if action=='dashboard-status':return overview(req)
    if action=='site-status':return site_status(domain)
    if action=='index-refresh':
        from nginx_collector import sync
        return sync(manager)
    if action.startswith('wp-diagnose-'):return __import__('wp_troubleshoot').dispatch(manager,req)
    if action=='events-page':
        if domain:get_site(domain)
        return ops.events(manager,domain,req.get('id',''),req.get('duration','100'),req.get('mode',''))
    if action=='log-storage':return {'ok':True,'database_bytes':sum(p.stat().st_size for p in (D/'activity.sqlite',D/'activity.sqlite-wal') if p.exists()),'audit_bytes':ops.AUDIT_LOG.stat().st_size if ops.AUDIT_LOG.exists() else 0,'updated':read('index-status.json',{})}
    if action=='event-detail':
        c=db();row=c.execute('SELECT data FROM events WHERE id=?',(req.get('id',''),)).fetchone();c.close()
        if row:
            event=ops.present_event(json.loads(row[0]))
            if event.get('evidence'):return {'ok':True,'evidence':evidence.normalize(event['evidence'])}
            raw=event.get('audit_id',event.get('id',''))
        else:raw=req.get('id','')
        return {'ok':True,'evidence':evidence.find_json_event(ops.AUDIT_LOG,raw)}
    if action in ('configuration','read-config'):
        files=[str(p) for p in D.glob('*.conf')]
        if action=='configuration':return {'ok':True,'files':[{'path':p,'name':Path(p).name} for p in files]}
        if req.get('path') not in files:raise ValueError('Choose a loaded dashboard configuration file')
        p=Path(req['path']);return {'ok':True,'path':str(p),'text':p.read_text(),'hash':helpers.digest(p.read_text())}
    if action=='clear-event-history':return clear_history(req)
    if action=='allow-verified-request':return ops.dispatch(manager,req)
    site=get_site(domain)
    if action=='site-nginx':
        p=Path(site['config']);text=p.read_text();return {'ok':True,'path':str(p),'text':text,'hash':helpers.digest(text),'shared_hosts':site['hosts'],'warnings':['Multiple active configs match this hostname.'] if site['ambiguous_config'] else [],'includes':[{'path':name,'text':Path(name).read_text()} for name in site.get('included_files',[])[1:12]]}
    if action=='site-logs':
        rows=[]
        for p in (Path(site['home'])/'logs/error_log',Path(site['home'])/'logs/php_log'):
            if p.is_file():rows.append({'path':str(p),'text':evidence.clean(tail(p),30000)})
        return {'ok':True,'logs':rows,'diagnoses':[]}
    if action=='site-runtime':
        import nginx_runtime
        return {'ok':True,'runtime':nginx_runtime.runtime(site),'last_probe':read('runtime-probe-'+hashlib.sha256(site['domain'].encode()).hexdigest()+'.json',{})}
    helpers.reason(req)
    if action=='site-runtime-probe':
        result=ops.probe(site);atom(D/('runtime-probe-'+hashlib.sha256(site['domain'].encode()).hexdigest()+'.json'),json.dumps(result));audit(req,{'domain':domain});return result
    if action in ('site-nginx-test','site-nginx-save'):
        p=Path(site['config'])
        if action=='site-nginx-test':
            r=run(['nginx','-t']);return {'ok':r.returncode==0,'message':evidence.clean(r.stdout+r.stderr,3000)}
        if site['ambiguous_config']:raise ValueError('Multiple active configurations match this domain; review them individually before saving')
        if helpers.digest(p.read_text())!=req.get('base_hash'):raise ValueError('Nginx configuration changed; reload the file before saving')
        text=req.get('text','')
        if len(text)>512000 or not text.strip():raise ValueError('Provide a bounded, non-empty server configuration')
        return commit({p:text},req)
    if action=='site-runtime-fix':return __import__('nginx_runtime').private_fix(manager,site,req)
    if action in ('site-handler-plan','site-handler-apply'):return ops.handler_profile(manager,site,req)
    if action in ('site-runtime-owner-plan','site-runtime-owner-apply'):return ops.native_owner(manager,site,req)
    raise ValueError('Unsupported Nginx dashboard operation')

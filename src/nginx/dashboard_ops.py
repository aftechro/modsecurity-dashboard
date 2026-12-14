"""Bounded dashboard reads and explicit administrator maintenance operations."""
import os,re,json,time,sqlite3,hashlib,subprocess,pwd,secrets,stat,grp,ipaddress
from pathlib import Path
from datetime import datetime,timezone
PENDING_CURSORS={}
AUDIT_LOG=Path('/var/log/modsecurity/audit.jsonl')
AUTH_LOG=Path('/var/log/auth.log')
ISOLATION_POLICY=Path('/etc/site-isolation/policy.json')

def flush_cursors(manager):
    for path,value in PENDING_CURSORS.items():manager.atom(path,json.dumps(value))
    PENDING_CURSORS.clear()

def present_event(event):
    if not event.get('identity_verified'):
        event.pop('verified_user',None);event.pop('user_id',None)
        evidence=event.get('evidence',{})
        evidence.pop('verified_user',None);evidence.pop('user_id',None)
    return event

def metadata(path,fields):
    """Read small root-level scalar fields without loading multi-MiB snapshots."""
    try:
        with Path(path).open('rb') as f:
            head=f.read(8192);f.seek(0,2);size=f.tell();f.seek(max(0,size-4096));tail=f.read(4096)
        result={}
        for data in (head,tail):
            for key,raw in re.findall(r'^  "([a-z_]+)": (.+?)(?:,)?\s*$',data.decode(errors='replace'),re.M):
                if key not in fields:continue
                try:result[key]=json.loads(raw)
                except ValueError:pass
        if not result and size<=8192:
            whole=json.loads(head);result={key:whole[key] for key in fields if key in whole}
        return result
    except (OSError,ValueError):return {}

def change_db(folder):
    c=sqlite3.connect(folder/'checkpoint-index.sqlite',timeout=10)
    c.execute('PRAGMA journal_mode=WAL')
    c.execute('CREATE TABLE IF NOT EXISTS changes (id TEXT PRIMARY KEY, host TEXT, time TEXT, action TEXT, admin TEXT, failed INTEGER, mtime INTEGER)')
    c.execute('CREATE INDEX IF NOT EXISTS changes_host_time ON changes(host,time DESC)')
    return c

def index_change(folder,entry):
    c=change_db(folder);path=folder/'security-changes'/(entry['id']+'.json')
    c.execute('INSERT OR REPLACE INTO changes VALUES(?,?,?,?,?,?,?)',(entry['id'],entry['host'],entry['time'],entry['action'],entry.get('admin','root'),int(bool(entry.get('failed'))),path.stat().st_mtime_ns))
    c.commit();c.close()

def change_list(folder,host):
    c=change_db(folder);rows=c.execute('SELECT id,host,time,action,admin FROM changes WHERE host=? AND failed=0 ORDER BY time DESC LIMIT 30',(host,)).fetchall();c.close()
    return [dict(zip(('id','host','time','action','admin'),row)) for row in rows]

def index_changes(folder,budget=3):
    c=change_db(folder);known=dict(c.execute('SELECT id,mtime FROM changes'));started=time.monotonic();done=0;pending=0
    entries=sorted((e for e in os.scandir(folder/'security-changes') if e.name.endswith('.json') and e.is_file(follow_symlinks=False)),key=lambda e:e.stat().st_mtime_ns,reverse=True) if (folder/'security-changes').is_dir() else []
    for e in entries:
        s=e.stat();ident=e.name[:-5]
        if known.get(ident)==s.st_mtime_ns:continue
        if time.monotonic()-started>budget:pending+=1;continue
        row=metadata(Path(e.path),('id','host','time','action','admin','failed'))
        if not all(k in row for k in ('id','host','time','action')):continue
        c.execute('INSERT OR REPLACE INTO changes VALUES(?,?,?,?,?,?,?)',(row['id'],row['host'],row['time'],row['action'],row.get('admin','root'),int(bool(row.get('failed'))),s.st_mtime_ns));done+=1
    c.commit();count=c.execute('SELECT COUNT(*) FROM changes').fetchone()[0];c.close()
    return {'processed':done,'indexed':count,'pending':pending}

def tail_incremental(path,folder,limit=2*1024*1024):
    path=Path(path)
    if not path.is_file():return ''
    key=hashlib.sha256(str(path).encode()).hexdigest()
    cursor=folder/('audit-cursor-'+key+'.json')
    try:old=json.loads(cursor.read_text())
    except (OSError,ValueError):old={}
    with path.open('rb') as f:
        s=os.fstat(f.fileno());offset=old.get('offset',max(0,s.st_size-limit))
        if old.get('inode',s.st_ino)!=s.st_ino or offset>s.st_size:offset=0
        f.seek(offset);raw=f.read(limit)
    # Commit only complete transactions; a partial trailing record is retried.
    ends=list(re.finditer(rb'^--[\w]+-Z--[^\n]*\n',raw,re.M))
    if not ends:
        if len(raw)==limit:offset+=len(raw) # oversized/incomplete audit record
        PENDING_CURSORS[cursor]={'inode':s.st_ino,'offset':offset};return ''
    size=ends[-1].end();PENDING_CURSORS[cursor]={'inode':s.st_ino,'offset':offset+size}
    return raw[:size].decode(errors='replace')

def events(manager,host='',before='',limit=100,kind=''):
    limit=max(1,min(int(limit or 100),100));c=manager.db()
    terms=[];args=[]
    if host:terms.append('site=?');args.append(manager.canon(host))
    if before:terms.append('rowid<?');args.append(int(before))
    where=' WHERE '+' AND '.join(terms) if terms else ''
    # Authentication records are sparse; their own small indexed table avoids JSON scans.
    source='verified_events' if kind=='verified' else 'events'
    c.execute('CREATE TABLE IF NOT EXISTS verified_events (id TEXT PRIMARY KEY, site TEXT, ip TEXT, blocked INTEGER, data TEXT)')
    c.execute('CREATE INDEX IF NOT EXISTS verified_site ON verified_events(site)')
    found=c.execute('SELECT rowid,data,id FROM '+source+where+' ORDER BY rowid DESC LIMIT ?',(*args,limit+1)).fetchall()
    counts={}
    if kind=='verified':
        scope=' WHERE site=?' if host else '';values=(manager.canon(host),) if host else ()
        count=c.execute('SELECT COUNT(*),COALESCE(SUM(blocked),0),COALESCE(SUM(CAST(json_extract(data,\'$.status\') AS INTEGER)>=400),0) FROM verified_events'+scope,values).fetchone()
        counts={'genuine':count[0],'blocked':count[1],'failed':count[2]}
    c.close()
    rows=[present_event(dict(json.loads(x[1]),id=x[2],cursor=x[0])) for x in found[:limit]]
    return {'ok':True,'events':rows,'next':str(found[limit-1][0]) if len(found)>limit else '', 'limit':limit,'counts':counts}

def recent(manager,host=''):
    rows=events(manager,host)['events'];ips={x['ip'] for x in rows}
    totals={'matched':len(rows),'blocked':sum(bool(x['blocked']) for x in rows),'clients':len(ips),'first_event':rows[-1].get('time','') if rows else '', 'scope':'Latest 100 indexed events. Use Older events for retained history; totals describe this bounded window.'}
    return rows,totals

def site_meta(site):
    for p in Path('/etc/webmin/virtual-server/domains').glob('*'):
        if not p.is_file():continue
        d=dict(l.split('=',1) for l in p.read_text(errors='replace').splitlines() if '=' in l)
        if d.get('dom')==site['domain']:return {**d,'id':p.name}
    raise ValueError('Virtualmin website record not found')

def runtime(site):
    import nginx_runtime
    return nginx_runtime.runtime(site)

def probe(site,extra_php=None):
    root=Path(site['docroot']);token=secrets.token_hex(24);name='waf-check-'+secrets.token_hex(16)+'.php';p=root/name
    account=pwd.getpwnam(site['user'])
    code="<?php if (!isset($_SERVER['HTTP_X_WAF_PROBE']) || $_SERVER['HTTP_X_WAF_PROBE'] !== '"+token+"') {http_response_code(404);exit;} header('Content-Type: application/json');$waf_data=array('php'=>PHP_VERSION,'sapi'=>PHP_SAPI,'uid'=>function_exists('posix_geteuid')?posix_geteuid():null,'document_writable'=>is_writable(__DIR__),'wp_content_writable'=>is_writable(__DIR__.'/wp-content'),'sessions'=>session_save_path(),'session_writable'=>is_writable(session_save_path()),'tmp'=>sys_get_temp_dir(),'tmp_writable'=>is_writable(sys_get_temp_dir()));"
    code+=extra_php if extra_php is not None else 'echo json_encode($waf_data);'
    try:
        fd=os.open(str(p),os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o644)
        with os.fdopen(fd,'w') as f:os.fchown(f.fileno(),account.pw_uid,account.pw_gid);f.write(code)
        errors=[]
        # Virtualmin binds many vhosts to the server's public address, not loopback.
        ip_result=subprocess.run(['ip','-j','address'],capture_output=True,text=True,timeout=3)
        local={a['local'] for interface in json.loads(ip_result.stdout) for a in interface.get('addr_info',[])} if ip_result.returncode==0 else set()
        targets=[]
        for address in re.findall(r'(?m)^\s*listen\s+([^;\s]+)',Path(site['config']).read_text()):
            address=address.rsplit(':',1)[0].strip('[]') if ':' in address else address
            if address in local and address not in targets:targets.append(address)
        target=targets[0] if targets else '127.0.0.1'
        if ':' in target:target='['+target+']'
        hosts=[site['domain']]
        alternate='www.'+site['domain']
        if alternate in site.get('hosts',[]):hosts.append(alternate)
        for host in hosts:
            for port,scheme in ((443,'https'),(80,'http')):
                seconds=15 if extra_php else 3
                r=subprocess.run(['curl','--noproxy','*','--max-time',str(seconds),'--silent','--insecure','--resolve',host+':'+str(port)+':'+target,'-H','X-Waf-Probe: '+token,scheme+'://'+host+'/'+name],capture_output=True,timeout=seconds+2)
                try:
                    result=json.loads(r.stdout)
                    if not isinstance(result,dict) or 'sapi' not in result:raise ValueError()
                    if result.get('uid') is not None:result['user']=pwd.getpwuid(result['uid']).pw_name
                    return {'ok':True,'actual':result,'time':datetime.now(timezone.utc).isoformat(),'host_checked':host,'scheme_checked':scheme}
                except (ValueError,KeyError):errors.append(scheme+'://'+host+' did not return the protected probe')
        raise ValueError('; '.join(errors)+'. Existing routing/access controls were retained.')
    finally:p.unlink(missing_ok=True)

def native_owner(manager,site,req):
    import nginx_runtime
    return nginx_runtime.native_owner(manager,site,req)

def handler_profile(manager,site,req):
    import nginx_runtime
    return nginx_runtime.handler_profile(manager,site,req)

def dispatch(manager,req):
    action=req['action'];domain=req.get('domain','')
    if action=='allow-verified-request':
        manager.helpers.reason(req)
        c=manager.db();row=c.execute('SELECT data FROM events WHERE id=?',(req.get('id',''),)).fetchone();c.close()
        if not row:raise ValueError('Request is no longer retained')
        event=json.loads(row[0]);ev=event.get('evidence',{})
        if not event.get('identity_verified') or not event.get('verified_user') or not event.get('blocked'):raise ValueError('A verified WordPress identity and a confirmed ModSecurity block are required')
        if manager.canon(event['host'])!=manager.canon(domain):raise ValueError('Request does not belong to this website')
        rule=next((x for x in event['rules'] if x['id']==req.get('rule')),None)
        if not rule or not rule.get('argument') or not re.fullmatch(r'[A-Za-z0-9_.:\[\]-]{1,100}',rule['argument']):raise ValueError('Select a recorded argument-specific detection rule; whole-rule bypasses require manual review')
        rid=rule['id'];path=event['path'];method=ev.get('method','');action=ev.get('action','')
        loaded=next((r for r in manager.catalog(domain) if r['id']==rid),None)
        if not rid.isdigit() or rid.startswith(('901','949','959','980')) or not loaded:raise ValueError('Choose an underlying loaded detection rule')
        if action and str(loaded.get('phase',''))!='2':raise ValueError('An action-specific automatic exclusion requires a phase 2 rule. Review this rule manually.')
        if not re.fullmatch(r'/[A-Za-z0-9_./%+@=-]{0,220}',path) or '..' in path or not re.fullmatch(r'(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)',method):raise ValueError('This request cannot be safely scoped automatically')
        if action and not re.fullmatch(r'[A-Za-z0-9_-]{1,80}',action):raise ValueError('Action cannot be safely scoped')
        rows=manager.read('exclusions.json',[])
        item={'id':secrets.token_hex(8),'domain':event['host'],'path':path,'method':method,'action':action,'rule':rid,'arg':rule['argument'],'reason':req['reason'],'event_id':event['id'],'verified_user':event['verified_user']}
        if any(all(x.get(k,'')==item.get(k,'') for k in ('domain','path','method','action','rule','arg')) for x in rows):return {'ok':True,'message':'This exact request exclusion already exists'}
        rows.append(item)
        return manager.commit({manager.D/'settings.json':json.dumps({**manager.read('settings.json',{}),'exclusions':rows},indent=2),manager.CONF/'runtime.conf':manager.render_exceptions(rows)},req)
    raise ValueError('This engine-specific action is handled by the Nginx adapter')

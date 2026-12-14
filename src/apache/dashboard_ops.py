"""Bounded dashboard reads and explicit administrator maintenance operations."""
import os,re,json,time,sqlite3,hashlib,subprocess,pwd,secrets,stat,grp,ipaddress
from pathlib import Path
from datetime import datetime,timezone
PENDING_CURSORS={}
AUDIT_LOG=Path('/var/log/apache2/modsec_audit.log')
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
    found=c.execute('SELECT rowid,data FROM '+source+where+' ORDER BY rowid DESC LIMIT ?',(*args,limit+1)).fetchall()
    counts={}
    if kind=='verified':
        scope=' WHERE site=?' if host else '';values=(manager.canon(host),) if host else ()
        count=c.execute('SELECT COUNT(*),COALESCE(SUM(blocked),0),COALESCE(SUM(CAST(json_extract(data,\'$.status\') AS INTEGER)>=400),0) FROM verified_events'+scope,values).fetchone()
        counts={'genuine':count[0],'blocked':count[1],'failed':count[2]}
    c.close()
    rows=[present_event(dict(json.loads(x[1]),cursor=x[0])) for x in found[:limit]]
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
    d=site_meta(site);owner=pwd.getpwnam(site['user']);root=Path(site['docroot']);rows=[];issues=[]
    for path in Path('/etc/php').glob('*/fpm/pool.d/'+d['id']+'.conf'):
        raw=path.read_text();values=dict(re.findall(r'^\s*([^;\s][^=\n]*?)\s*=\s*([^;\n]+)',raw,re.M))
        rows.append({'path':str(path),'version':path.parts[3],'user':values.get('user','').strip(),'group':values.get('group','').strip(),'listen':values.get('listen','').strip()})
    text=Path(site['config']).read_text();selected=[x for x in rows if x['listen'] and x['listen'] in text]
    active=selected[0] if len(selected)==1 else None
    rt=[x.pw_name for x in pwd.getpwall() if x.pw_name.startswith('rt_') and (x.pw_name=='rt_'+d['id'] or any(p['user']==x.pw_name for p in rows))]
    private=[]
    for sub in ('sessions','tmp','logs'):
        p=Path('/var/lib/site-runtime')/d['id']/sub
        if p.exists():
            s=p.stat();name=pwd.getpwuid(s.st_uid).pw_name
            private.append({'path':str(p),'owner':name,'mode':oct(stat.S_IMODE(s.st_mode))})
            if active and name!=active['user']:issues.append(sub+' owner differs from the configured PHP runtime; sessions/uploads/logging can fail.')
    if rt and active and active['user'].startswith('rt_'):issues.append('This pool uses an rt_ identity separate from the deployment owner. Dashboard updates may fail when WordPress files belong to the Virtualmin owner; review the native-owner profile.')
    if active and active['user']!=site['user']:issues.append('PHP runtime and Virtualmin owner differ. Review whether deployment isolation is intended before changing the pool.')
    if not active:issues.append('No unique FPM pool is selected by this vhost. Use the actual HTTP request check to detect fcgid or a global mod_php override.')
    s=root.stat()
    return {'owner':site['user'],'uid':owner.pw_uid,'document_owner':pwd.getpwuid(s.st_uid).pw_name,'document_mode':oct(stat.S_IMODE(s.st_mode)),'configured_mode':d.get('php_mode',''),'pools':rows,'selected_pool':active,'rt_accounts':rt,'private_directories':private,'issues':issues,'profile':'Repair private sessions/tmp/log ownership to the effective FPM pool; retain PHP version and application files.','pool_id':d['id']}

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
        for block in re.findall(r'<VirtualHost\s+([^>]+)>',Path(site['config']).read_text(),re.I):
            for binding in block.split():
                address=binding.rsplit(':',1)[0].strip('[]')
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
    info=runtime(site);pool=info['selected_pool']
    if not pool or not (Path(site['docroot'])/'wp-config.php').is_file():raise ValueError('This profile requires WordPress with a unique per-site FPM handler')
    owner=pwd.getpwnam(site['user']);group=grp.getgrgid(owner.pw_gid).gr_name
    if owner.pw_uid in (0,33):raise ValueError('A dedicated Virtualmin owner is required')
    for path in (Path(site['docroot']),Path(site['docroot'])/'wp-content',Path(site['docroot'])/'wp-config.php'):
        if path.is_symlink() or path.stat().st_uid!=owner.pw_uid:raise ValueError('WordPress files must already belong to the Virtualmin owner. Review deployment ownership before applying this profile.')
    p=Path(pool['path']);old=p.read_text();digest=manager.helpers.digest(old)
    if req['action'].endswith('-plan'):return {'ok':True,'hash':digest,'current':pool,'desired_user':owner.pw_name,'desired_group':group,'message':'Use the Virtualmin owner for this FPM pool and its private sessions/tmp/log state. Keep PHP '+pool['version']+', socket access, application files and WordPress update/editor policy.'}
    if req.get('base_hash')!=digest:raise ValueError('Pool configuration changed. Preview the profile again.')
    if pool['user']==owner.pw_name and pool['group']==group:return {'ok':True,'message':'This FPM pool already uses the Virtualmin owner. Use the private-permissions repair if needed.'}
    before=probe(site)['actual']
    if before.get('uid')!=pwd.getpwnam(pool['user']).pw_uid:raise ValueError('Actual HTTP handler differs from this pool. Review Apache configuration first.')
    new,n=re.subn(r'(?m)^\s*user\s*=\s*[^;\n]+','user = '+owner.pw_name,old)
    new,m=re.subn(r'(?m)^\s*group\s*=\s*[^;\n]+','group = '+group,new)
    if n!=1 or m!=1:raise ValueError('Expected exactly one pool user and group')
    backup=manager.D/'runtime-repairs'/(time.strftime('%Y%m%d-%H%M%S')+'-'+secrets.token_hex(4));backup.mkdir(parents=True,mode=0o700)
    manager.atom(backup/'pool-before.conf',old)
    policy_path=ISOLATION_POLICY;policy=policy_path.read_text() if policy_path.exists() else None
    if policy is not None:manager.atom(backup/'isolation-policy-before.json',policy)
    manifest=backup/'state-before.json';meta=p.stat();reload_attempted=False
    try:
        manager.atom(p,new);os.chmod(p,stat.S_IMODE(meta.st_mode));os.chown(p,meta.st_uid,meta.st_gid)
        check=manager.core.run(['/usr/sbin/php-fpm'+pool['version'],'--test'])
        if check.returncode:raise ValueError('PHP-FPM rejected the new pool')
        # Record intent before reloading so the external policy audit agrees with the profile.
        if policy is not None:
            data=json.loads(policy)
            for entry in data.get('sites',[]):
                if entry.get('domain')==site['domain']:
                    entry['runtime']=owner.pw_name;entry.setdefault('expected_pool',{}).update(user=owner.pw_name,group=group)
            manager.atom(policy_path,json.dumps(data,indent=2))
        reload_attempted=True;reload=manager.core.run(['systemctl','reload','php'+pool['version']+'-fpm'])
        if reload.returncode:raise ValueError('PHP-FPM reload failed')
        actual=probe(site)['actual']
        if actual.get('uid')!=owner.pw_uid:raise ValueError('HTTP runtime did not switch to the expected owner')
        result=subprocess.run(['/usr/local/sbin/site-runtime-permission-guard','--fix','--pool',info['pool_id'],'--manifest',str(manifest)],capture_output=True,text=True,timeout=35)
        if result.returncode:raise ValueError('Private-state repair needs review: '+result.stdout[-700:])
    except Exception:
        if manifest.exists():
            for item in json.loads(manifest.read_text()).get('changes',[]):
                q=Path(item['path'])
                if not q.is_relative_to(Path('/var/lib/site-runtime')/info['pool_id']):continue
                try:
                    relative=q.relative_to('/var/lib/site-runtime');parent=os.open('/var/lib/site-runtime',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
                    try:
                        for component in relative.parts[:-1]:
                            nxt=os.open(component,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent);os.close(parent);parent=nxt
                        fd=os.open(relative.parts[-1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
                    finally:os.close(parent)
                    try:
                        if os.fstat(fd).st_uid==owner.pw_uid:os.fchown(fd,item['old_uid'],item['old_gid']);os.fchmod(fd,item['old_mode'])
                    finally:os.close(fd)
                except FileNotFoundError:pass
        manager.atom(p,old);os.chmod(p,stat.S_IMODE(meta.st_mode));os.chown(p,meta.st_uid,meta.st_gid)
        if policy is not None:manager.atom(policy_path,policy)
        if reload_attempted:manager.core.run(['systemctl','reload','php'+pool['version']+'-fpm'])
        raise
    manager.audit(req,{'domain':site['domain'],'profile':'Virtualmin owner','backup':str(backup),'php':pool['version']})
    return {'ok':True,'message':'Native owner profile applied and verified over HTTP. PHP version retained.','actual':actual}

def handler_profile(manager,site,req):
    info=runtime(site);p=Path(site['config']);old=p.read_text();pool=info['selected_pool']
    if pool:
        listener=pool['listen']
        if not re.fullmatch(r'/run/php/[A-Za-z0-9_.-]+\.sock',listener):raise ValueError('This profile requires a dedicated local PHP-FPM Unix socket')
        target='proxy:unix:'+listener+'|fcgi://localhost/';expected_user=pool['user'];version=pool['version'];sapi='fpm-fcgi'
    elif info['configured_mode']=='fcgid':
        wrappers,versions=manager.site_facts.primary_fcgid(old)
        if len(wrappers)!=1 or len(versions)!=1:raise ValueError('No unique configured fcgid wrapper/version was found')
        target='fcgid-script';expected_user=site['user'];version=versions.pop();sapi='cgi-fcgi'
    else:raise ValueError('No unique configured FPM or fcgid handler can be safely enforced. Review this vhost manually.')
    uid=pwd.getpwnam(expected_user).pw_uid
    if uid in (0,33):raise ValueError('This profile requires a dedicated per-site runtime user')
    blocks=re.findall(r'<VirtualHost\b[^>]*>(.*?)</VirtualHost>',old,re.S|re.I)
    if not blocks:raise ValueError('VirtualHost sections were not found')
    for block in blocks:
        roots=re.findall(r'(?im)^\s*DocumentRoot\s+"?([^"\n]+)',block)
        if any(Path(r.strip())!=Path(site['docroot']) for r in roots):raise ValueError('This file contains different document roots. Use the Apache editor for an individual vhost review.')
    base=re.sub(r'\n?\s*# BEGIN DASHBOARD PHP HANDLER\n.*?# END DASHBOARD PHP HANDLER\n?', '\n',old,flags=re.S)
    fragment='\n# BEGIN DASHBOARD PHP HANDLER\n# Enforce the configured per-site handler; retain its PHP branch and runtime identity.\n<FilesMatch "\\.php$">\n SetHandler "'+target+'"\n</FilesMatch>\n# END DASHBOARD PHP HANDLER\n'
    draft=re.sub(r'</VirtualHost>',lambda m:fragment+m[0],base,flags=re.I)
    plan={'ok':True,'hash':manager.helpers.digest(old),'user':expected_user,'php':version,'handler':target,'draft':draft,'shared_hosts':site['hosts'],'message':'Enforce this site’s existing '+sapi+' handler. Keep PHP '+version+' and user '+expected_user+'. Validate, back up and gracefully reload Apache; restore the original vhost if the HTTP check fails.'}
    if req['action'].endswith('-plan'):return plan
    if req.get('base_hash')!=plan['hash']:raise ValueError('The vhost changed. Preview the handler profile again.')
    def matches(result):return result.get('uid')==uid and result.get('sapi')==sapi and result.get('php','').startswith(version+'.')
    try:
        if matches(probe(site)['actual']):return {'ok':True,'message':'Actual HTTP requests already use the configured handler, PHP branch and runtime owner. No change needed.'}
    except ValueError:pass
    manager.commit({p:draft},req)
    try:
        result=probe(site)
        if not matches(result['actual']):raise ValueError('Actual HTTP runtime did not match the reviewed handler profile')
    except Exception:
        manager.commit({p:old},{**req,'action':'site-handler-rollback','reason':'Restore vhost after handler verification failed: '+req['reason']});raise
    manager.atom(manager.D/('runtime-probe-'+hashlib.sha256(req['domain'].encode()).hexdigest()+'.json'),json.dumps(result))
    return {'ok':True,'message':'Configured handler applied and verified over HTTP. PHP branch and runtime identity retained.','actual':result['actual']}

def clear_history(manager,req):
    if req.get('text')!='CLEAR EVENT HISTORY':raise ValueError('Type CLEAR EVENT HISTORY to confirm telemetry deletion')
    # The management lock also guards security-worker DB access. Never touch policy files.
    c=manager.db();c.execute('PRAGMA wal_checkpoint(TRUNCATE)');c.close()
    paths={str(AUDIT_LOG)}
    for row in manager.sites.scoped():
        if row['text'].startswith('SecAuditLog '):paths.add(row['text'].split(None,1)[1].strip('"').replace('${APACHE_LOG_DIR}','/var/log/apache2'))
    for name in paths:
        p=Path(name)
        if p.is_file() and p.resolve().is_relative_to(AUDIT_LOG.parent.parent.resolve()):
            s=p.stat();key=hashlib.sha256(str(p).encode()).hexdigest()
            if req.get('enabled')=='1':
                fd=os.open(str(p),os.O_WRONLY|os.O_NOFOLLOW)
                with os.fdopen(fd,'wb') as f:f.truncate(0)
                s=p.stat()
            manager.atom(manager.D/('audit-cursor-'+key+'.json'),json.dumps({'inode':s.st_ino,'offset':s.st_size}))
    for suffix in ('','-wal','-shm'):(manager.D/('activity.sqlite'+suffix)).unlink(missing_ok=True)
    c=manager.db();p=AUTH_LOG
    c.execute('CREATE TABLE IF NOT EXISTS cursor (inode INTEGER PRIMARY KEY, offset INTEGER)')
    if p.exists():s=p.stat();c.execute('INSERT INTO cursor VALUES(?,?)',(s.st_ino,s.st_size))
    c.commit();c.close()
    manager.atom(manager.D/'authenticated-cursor.json',json.dumps({'inode':p.stat().st_ino,'offset':p.stat().st_size}) if p.exists() else '{}')
    windows=manager.read('security-login-windows.json',{})
    for state in windows.values():state['cursor']=0
    manager.atom(manager.D/'security-login-windows.json',json.dumps(windows))
    profiles=manager.read('website-security.json',{})
    for profile in profiles.values():profile['login_cursor']=0
    manager.atom(manager.D/'website-security.json',json.dumps(profiles))
    manager.audit(req,{'preserved':'All manual/automatic IP blocks, exclusions, policies and administrator change history','raw_audit_cleared':req.get('enabled')=='1'})
    return {'ok':True,'message':'Event history cleared. IP blocks, exclusions and security policies preserved.'}

def dispatch(manager,req):
    action=req['action'];domain=req.get('domain','')
    if action=='events-page':return events(manager,domain,req.get('id',''),req.get('duration','100'),req.get('mode',''))
    if action=='log-storage':
        p=manager.D/'activity.sqlite';audit=AUDIT_LOG
        return {'ok':True,'database_bytes':p.stat().st_size if p.exists() else 0,'audit_bytes':audit.stat().st_size if audit.exists() else 0,'preserved':['IP blocks','Exclusions','Security policies','Administrator change history'],'updated':manager.read('index-status.json',{})}
    if action=='index-refresh':
        manager.sync();manager.atom(manager.D/'index-status.json',json.dumps({'time':manager.stamp()}))
        index_changes(manager.D)
        if not (manager.D/'rule-count.json').exists():manager.atom(manager.D/'rule-count.json',json.dumps([r['id'] for r in manager.catalog()]))
        return {'ok':True}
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
        return manager.commit({manager.D/'exclusions.json':json.dumps(rows,indent=2),manager.CONF/'runtime.conf':manager.render_exceptions(rows)},req)
    if action=='clear-event-history':manager.helpers.reason(req);return clear_history(manager,req)
    site=manager.get_site(domain)
    if action=='site-logs':
        logs=manager.sites.activity(site['domain'])
        return {'ok':True,'logs':[{**l,'text':manager.evidence.clean(l.get('text',''),30000)} for l in logs['logs']],'diagnoses':[{**d,'text':manager.evidence.clean(d.get('text',''),3000)} for d in logs['diagnoses']]}
    if action=='site-runtime':
        info=runtime(site);last=manager.read('runtime-probe-'+hashlib.sha256(domain.encode()).hexdigest()+'.json',manager.read('runtime-probe-'+hashlib.sha256(site['domain'].encode()).hexdigest()+'.json',{}));actual=last.get('actual',{})
        if actual and info['selected_pool'] and actual.get('user')!=info['selected_pool']['user']:info['issues'].append('Actual HTTP PHP user differs from the selected FPM pool. A global or more-specific Apache handler may be overriding this vhost. Preview the configured-handler profile before applying it.')
        if actual and not actual.get('session_writable'):info['issues'].append('The actual PHP request reports its session directory as unwritable. Review its owner and the effective runtime before applying a private-permissions repair.')
        return {'ok':True,'runtime':info,'last_probe':last}
    if action=='site-apache':
        p=Path(site['config']);raw=p.read_text()
        return {'ok':True,'path':str(p),'text':raw,'hash':manager.helpers.digest(raw),'shared_hosts':site['hosts']}
    manager.helpers.reason(req)
    if action in ('site-runtime-owner-plan','site-runtime-owner-apply'):return native_owner(manager,site,req)
    if action in ('site-handler-plan','site-handler-apply'):return handler_profile(manager,site,req)
    if action=='site-runtime-probe':
        result=probe(site);manager.atom(manager.D/('runtime-probe-'+hashlib.sha256(domain.encode()).hexdigest()+'.json'),json.dumps(result));manager.audit(req,{'domain':domain,'actual_user':result['actual'].get('user'),'actual_sapi':result['actual']['sapi']});return result
    if action=='site-runtime-fix':
        info=runtime(site)
        if not info['selected_pool']:raise ValueError('A unique FPM handler must be identified before repairing private state')
        actual=probe(site)['actual'];expected=pwd.getpwnam(info['selected_pool']['user']).pw_uid
        if actual.get('uid')!=expected:raise ValueError('Actual HTTP runtime differs from this pool. Review the Apache handler before applying private-directory fixes.')
        backup=manager.D/'runtime-repairs'/time.strftime('%Y%m%d-%H%M%S');backup.mkdir(parents=True,mode=0o700,exist_ok=True)
        preflight=subprocess.run(['/usr/local/sbin/site-runtime-permission-guard','--pool',info['pool_id'],'--manifest',str(backup/'proposed.json')],capture_output=True,text=True,timeout=35)
        if preflight.returncode not in (0,1):raise ValueError('Permission guard preflight requires review; no repair applied: '+preflight.stdout[-800:]+preflight.stderr[-800:])
        r=subprocess.run(['/usr/local/sbin/site-runtime-permission-guard','--fix','--pool',info['pool_id'],'--manifest',str(backup/'before.json')],capture_output=True,text=True,timeout=35)
        manager.audit(req,{'domain':domain,'pool':info['pool_id'],'exit_code':r.returncode})
        if r.returncode:raise ValueError('Permission guard refused repair: '+r.stderr[-800:]+r.stdout[-800:])
        return {'ok':True,'message':'Private runtime permissions checked/repaired for this website only. PHP version and application ownership retained.','runtime':runtime(site)}
    if action in ('site-apache-test','site-apache-save'):
        if action=='site-apache-test':
            r=manager.core.run(['apachectl','configtest'])
            return {'ok':r.returncode==0,'message':(r.stdout+r.stderr)[-2000:],'error':(r.stdout+r.stderr)[-2000:]}
        p=Path(site['config']);raw=p.read_text();draft=req.get('text','')
        if manager.helpers.digest(raw)!=req.get('base_hash'):raise ValueError('Apache configuration changed. Reload the editor before saving.')
        if not draft or len(draft)>1024*1024 or '\0' in draft:raise ValueError('Invalid Apache configuration')
        return manager.commit({p:draft},req)
    raise ValueError('Unknown dashboard operation')

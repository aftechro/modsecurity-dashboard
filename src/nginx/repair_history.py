"""Private repair journal, post-checks and conservative, conflict-checked rollback.

No website change is made by diagnostics. Only a reviewed, proposed fix enters
this transaction. Snapshots can contain wp-config secrets and never leave disk.
Rollback is deliberately refused when a newer edit or runtime file conflicts.
"""
import base64,hashlib,json,os,re,stat,time,uuid
from pathlib import Path
import dashboard_ops as ops

FILE_FIXES={'enable-updates','direct-filesystem','configured-handler','editor-php-limits','native-owner'}
META_FIXES={'wordpress-ownership','private-permissions','native-owner'}

def folder(manager):
    p=manager.D/'troubleshooting'/'repairs';p.mkdir(parents=True,mode=0o700,exist_ok=True)
    return p

def index_path(manager,domain):return folder(manager)/('index-'+hashlib.sha256(domain.encode()).hexdigest()+'.json')
def ids(manager,domain):
    p=index_path(manager,domain)
    return json.loads(p.read_text()) if p.exists() else []

def load(manager,domain,ident):
    if not re.fullmatch(r'[a-f0-9]{32}',ident):raise ValueError('Choose a repair from this website’s history')
    r=json.loads((folder(manager)/(ident+'.json')).read_text())
    if r['domain']!=domain:raise ValueError('This repair belongs to another website')
    return r

def save(manager,r):
    manager.atom(folder(manager)/(r['id']+'.json'),json.dumps(r))
    manager.atom(folder(manager)/(r['id']+'.summary.json'),json.dumps(public(r)))

def public(r):
    keys=('id','domain','issue','fix','label','time','admin','reason','status','message','regressions','transitions','reverted_at','reverted_by','rollback_error','parent')
    out={k:r[k] for k in keys if k in r}
    out.update(scopes=r.get('scopes',[]),can_revert=r.get('status') in ('applied','needs-review','failed-partial') and bool(r.get('_changed')))
    return out

def parent_fd(path):
    path=Path(path)
    if not path.is_absolute():raise ValueError('Repair target must be absolute')
    fd=os.open('/',os.O_RDONLY|os.O_DIRECTORY)
    try:
        for component in path.parent.parts[1:]:
            nxt=os.open(component,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd);os.close(fd);fd=nxt
        return fd
    except Exception:os.close(fd);raise

def snapshot(path,contents=False):
    path=Path(path);parent=parent_fd(path)
    try:fd=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
    finally:os.close(parent)
    try:
        s=os.fstat(fd)
        if not (stat.S_ISDIR(s.st_mode) or stat.S_ISREG(s.st_mode)) or stat.S_IMODE(s.st_mode)&0o6000:raise ValueError('Special files and privileged modes need individual review')
        out={'path':str(path),'uid':s.st_uid,'gid':s.st_gid,'mode':stat.S_IMODE(s.st_mode),'inode':s.st_ino,'device':s.st_dev,'directory':stat.S_ISDIR(s.st_mode)}
        if stat.S_ISREG(s.st_mode) and (contents or s.st_uid==0):
            if contents and s.st_size>8*1024*1024:raise ValueError('Configuration snapshot exceeds the safe size limit')
            digest=hashlib.sha256();parts=[]
            while True:
                part=os.read(fd,65536)
                if not part:break
                digest.update(part)
                if contents:parts.append(part)
            out['hash']=digest.hexdigest()
            if contents:out['data']=base64.b64encode(b''.join(parts)).decode()
        return out
    finally:os.close(fd)

def private_paths(info):
    root=Path('/var/lib/site-runtime')/info['pool_id'];paths=[]
    for sub in ('sessions','tmp','logs'):
        p=root/sub
        if not p.exists():continue
        if p.is_symlink():raise ValueError('Symlinked private state needs individual review')
        paths.append(str(p))
        for parent,dirs,files in os.walk(p,followlinks=False):
            for name in dirs+files:
                q=Path(parent)/name
                if q.is_symlink():raise ValueError('Private state contains a symlink; review it individually')
                paths.append(str(q))
                if len(paths)>20000:raise ValueError('Private state exceeds the reversible repair limit')
    return sorted(paths)

def capture(manager,site,report,fix):
    import wp_troubleshoot as wp
    info=ops.runtime(site);files=[];metadata=[];services=[]
    if fix in ('enable-updates','direct-filesystem'):files.append(str(wp.wp_config(site)))
    if fix.startswith('verified-request-'):
        files.extend([str(manager.D/'settings.json'),str(manager.CONF/'runtime.conf')]);services.append('nginx')
    if fix=='configured-handler':files.append(site['config']);services.append('nginx')
    if fix in ('editor-php-limits','php-memory-limit','native-owner'):
        pool=info.get('selected_pool')
        if not pool:raise ValueError('A unique per-site FPM pool is required')
        files.append(pool['path']);services.append('php'+pool['version']+'-fpm')
    if fix=='native-owner' and ops.ISOLATION_POLICY.exists():files.append(str(ops.ISOLATION_POLICY))
    if fix=='wordpress-ownership':metadata=[x['path'] for x in report.get('_ownership',[])]
    if fix in ('private-permissions','native-owner'):metadata=__import__('nginx_runtime').private_paths(site)
    return {'files':[snapshot(p,True) for p in dict.fromkeys(files)],'metadata':[snapshot(p) for p in dict.fromkeys(metadata)],'services':services,'pool_id':info['pool_id'],'private':False,'dedicated_state':fix in ('private-permissions','native-owner')}

def changed(before,after):
    return any(before[k]!=after[k] for k in ('files','metadata'))

def after_capture(before):
    return {**before,'files':[snapshot(x['path'],True) for x in before['files']],'metadata':[snapshot(x['path']) for x in before['metadata']]}

def compare_reports(before,after):
    old={x['id']:x for x in before.get('findings',[])};transitions=[];regressions=[]
    for f in after.get('findings',[]):
        prev=old.get(f['id'])
        if prev and prev['status']!=f['status']:
            transitions.append({'id':f['id'],'title':f['title'],'before':prev['status'],'after':f['status']})
            if prev['status']=='pass' and f['status'] in ('problem','warning','unknown'):regressions.append({'issue':after['issue'],'title':f['title'],'detail':f['detail']})
    return transitions,regressions

def runtime_regressions(before,after):
    mapping={'wordpress_loaded':('fatal','WordPress bootstrap'),'session_writable':('login','Session directory'),'tmp_writable':('uploads','Temporary directory'),'document_writable':('updates','Document root'),'wp_content_writable':('uploads','WordPress content directory')}
    return [{'issue':issue,'title':title+' stopped passing','detail':'This passed before the repair and is now failing or unavailable. Reproduce the affected action to establish whether the repair caused it.'} for key,(issue,title) in mapping.items() if before.get(key) is True and after.get(key) is not True]

def health(manager,site,report):
    import wp_troubleshoot as wp
    source=Path(wp.__file__).with_name('wordpress-diagnostic.php').read_text().removeprefix('<?php').replace('__WAF_LOGIN__','IiI=').replace('__WAF_NETWORK__','false')
    try:
        probe=ops.probe(site,source);actual=probe['actual']
    except Exception:probe={};actual={}
    endpoints={}
    for path in ('/','/wp-json/','/wp-admin/admin-ajax.php'):
        try:endpoints[path]=wp.http_check(site,probe.get('host_checked',site['domain']),probe.get('scheme_checked','https'),path)['status']
        except Exception:endpoints[path]=0
    return {'actual':actual,'endpoints':endpoints}

def health_regressions(before,after):
    results=runtime_regressions(before.get('actual',{}),after.get('actual',{}))
    for path,old in before.get('endpoints',{}).items():
        current=after.get('endpoints',{}).get(path,0)
        expected=(200,400) if 'admin-ajax' in path else (200,)
        if old in expected and current not in expected:
            results.append({'issue':'fatal' if path=='/' else 'rest-api','title':'HTTP check changed: '+path,'detail':'Before: '+str(old)+'; after: '+str(current)+'. This is a possible regression; confirm it with the affected action.'})
    return results

def apply(manager,req):
    import wp_troubleshoot as wp
    # Validate report, revisions and eligibility before saving a transaction.
    plan=wp.preview(manager,req)
    if not plan.get('can_apply'):raise ValueError(plan.get('error','This repair cannot be applied automatically'))
    report=json.loads((manager.D/'troubleshooting'/(req['id']+'.json')).read_text());site=manager.get_site(req['domain'])
    baseline=health(manager,site,report)
    before=capture(manager,site,report,req['rule'])
    ident=uuid.uuid4().hex;history=ids(manager,req['domain'])
    r={'id':ident,'domain':req['domain'],'issue':report['issue'],'fix':req['rule'],'label':next(f['fix']['label'] for f in report['findings'] if f.get('fix',{}).get('id')==req['rule']),'time':manager.stamp(),'admin':req.get('admin','root'),'reason':req['reason'],'status':'applying','parent':req.get('base_hash','') if re.fullmatch(r'[a-f0-9]{32}',req.get('base_hash','')) else None,'scopes':list(dict.fromkeys(['Website configuration' for _ in before['files']]+(['Reviewed ownership/permission metadata'] if before['metadata'] else []))),'_before':before,'_report':req['id']}
    r['_health_before']=baseline;r['_site_identity']=wp.site_identity(site)
    save(manager,r);manager.atom(index_path(manager,req['domain']),json.dumps([ident]+history))
    error=None
    try:
        result=wp.apply_core(manager,req);r['message']=result.get('message','Repair applied.');r['status']='applied'
    except Exception as e:error=str(e);r['message']=error;r['status']='failed'
    try:r['_after']=after_capture(before);r['_changed']=changed(before,r['_after'])
    except Exception as e:r['_changed']=True;r['status']='needs-review';r['message']+=' Snapshot verification needs review: '+str(e)
    if error and r['_changed']:r['status']='failed-partial'
    save(manager,r)
    after=None
    try:
        after=wp.check(manager,{'domain':req['domain'],'mode':report['issue'],'arg':report.get('_user',''),'ip':report.get('_ip','')})
        raw=json.loads((manager.D/'troubleshooting'/(after['id']+'.json')).read_text())
        r['transitions'],r['regressions']=compare_reports(report,after)
        current_health=health(manager,site,report);r['_health_after']=current_health
        r['regressions']+=health_regressions(baseline,current_health)
        r['_after_report']=after['id']
        if r['regressions'] and r['status']=='applied':r['status']='needs-review'
    except Exception as e:
        r['regressions']=[{'issue':'fatal','title':'Post-repair verification did not complete','detail':str(e)}]
        if r['status']=='applied':r['status']='needs-review'
    save(manager,r)
    manager.audit(req,{'repair':ident,'domain':req['domain'],'fix':req['rule'],'status':r['status']})
    return {'ok':not bool(error),'error':error,'message':r['message'],'repair':public(r),'report':after}

def ensure_current(manager,r):
    import wp_troubleshoot as wp
    if r.get('_site_identity')!=wp.site_identity(manager.get_site(r['domain'])):raise ValueError('Website ownership or document root changed. Automatic rollback needs individual review; no files were changed')
    if not public(r)['can_revert'] or '_after' not in r:raise ValueError('This record has no complete reversible change; inspect its backup individually')
    newer=[]
    for ident in ids(manager,r['domain']):
        if ident==r['id']:break
        item=load(manager,r['domain'],ident)
        if item.get('_changed') and item['status']!='reverted':newer.append(ident)
    if newer:raise ValueError('Revert the newer website repairs first, then review this repair again')
    before=r['_before'];after=r['_after']
    if before.get('dedicated_state') and sorted(__import__('nginx_runtime').private_paths(manager.get_site(r['domain'])))!=sorted(x['path'] for x in after['metadata']):raise ValueError('Dedicated PHP state files changed. Automatic rollback needs individual review; no files were changed')
    if before['private'] and private_paths({'pool_id':before['pool_id']})!=sorted(x['path'] for x in after['metadata']):raise ValueError('Private runtime files were created or removed after this repair. Automatic rollback needs an individual review; no files were changed')
    for kind in ('files','metadata'):
        for old,want in zip(before[kind],after[kind]):
            now=snapshot(want['path'],kind=='files')
            # Atomic config replacement changes inode; compare content/owner/mode.
            keys=('hash','uid','gid','mode') if kind=='files' else ('inode','device','uid','gid','mode','directory')
            if any(now.get(k)!=want.get(k) for k in keys):raise ValueError('A repair target has newer changes. Automatic rollback refused; no files were changed')
            if kind=='metadata' and old['uid']==0 and not old['directory']:
                current=snapshot(want['path'],True)
                if current.get('hash')!=old.get('hash'):raise ValueError('File contents changed; refusing to restore trusted root ownership')
                if want['uid']!=0:raise ValueError('Restoring trusted root ownership after an application has had write access needs individual review; no files were changed')
    return before,after

def write_file(item):
    p=Path(item['path']);fd=parent_fd(p);name='.'+p.name+'.repair-'+uuid.uuid4().hex
    try:
        target=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
        with os.fdopen(target,'wb') as out:
            out.write(base64.b64decode(item['data']));out.flush();os.fchown(out.fileno(),item['uid'],item['gid']);os.fchmod(out.fileno(),item['mode']);os.fsync(out.fileno())
        os.replace(name,p.name,src_dir_fd=fd,dst_dir_fd=fd)
    finally:
        try:os.unlink(name,dir_fd=fd)
        except FileNotFoundError:pass
        os.close(fd)

def write_metadata(item):
    p=Path(item['path']);parent=parent_fd(p)
    try:fd=os.open(p.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
    finally:os.close(parent)
    try:
        s=os.fstat(fd)
        if (s.st_ino,s.st_dev)!=(item['inode'],item['device']):raise ValueError('A target was replaced during rollback')
        os.fchown(fd,item['uid'],item['gid']);os.fchmod(fd,item['mode'])
    finally:os.close(fd)

def validate(manager,site,state):
    for service in state['services']:
        command=['nginx','-t'] if service=='nginx' else ['/usr/sbin/php-fpm'+service[3:-4],'--test']
        if manager.core.run(command).returncode:raise ValueError('Restored service configuration failed syntax validation')
    if any(Path(x['path']).name=='wp-config.php' for x in state['files']):
        import subprocess
        actual=ops.probe(site)['actual'];branch='.'.join(actual['php'].split('.')[:2])
        config=next(x['path'] for x in state['files'] if Path(x['path']).name=='wp-config.php')
        if subprocess.run(['/usr/sbin/runuser','-u',site['user'],'--','/usr/bin/php'+branch,'-l',config],capture_output=True,timeout=10).returncode:raise ValueError('Restored WordPress configuration failed syntax validation')

def revert(manager,req):
    import wp_troubleshoot as wp
    manager.helpers.reason(req);r=load(manager,req['domain'],req['id']);before,after=ensure_current(manager,r)
    token=hashlib.sha256(json.dumps(after,sort_keys=True).encode()).hexdigest()
    if req.get('base_hash')!=token:raise ValueError('Review the rollback plan before applying it')
    site=manager.get_site(req['domain']);reload_attempted=False
    try:
        for item in before['files']:write_file(item)
        for item in reversed(before['metadata']):write_metadata(item)
        validate(manager,site,before)
        reload_attempted=True
        for service in before['services']:
            if manager.core.run(['systemctl','reload',service]).returncode:raise ValueError('Service reload failed during rollback')
    except Exception as e:
        errors=[]
        for kind,writer in (('files',write_file),('metadata',write_metadata)):
            for item in after[kind]:
                try:writer(item)
                except Exception as recovery:errors.append(str(recovery))
        if reload_attempted:
            try:
                validate(manager,site,after)
                for service in after['services']:
                    if manager.core.run(['systemctl','reload',service]).returncode:errors.append('Recovery reload failed: '+service)
            except Exception as recovery:errors.append(str(recovery))
        r['rollback_error']=str(e)+(' Recovery needs review: '+'; '.join(errors) if errors else ' The applied configuration was restored.');save(manager,r)
        raise ValueError(r['rollback_error'])
    r.update(status='reverted',reverted_at=manager.stamp(),reverted_by=req.get('admin','root'));r.setdefault('_rollback_events',[]).append({'time':manager.stamp(),'admin':req.get('admin'),'reason':req['reason']});save(manager,r)
    manager.audit(req,{'repair':r['id'],'domain':r['domain'],'operation':'revert'})
    try:report=wp.check(manager,{'domain':r['domain'],'mode':r['issue']})
    except Exception:report=None
    return {'ok':True,'message':'Repair reverted. Check the original issue again before trying another fix.','repair':public(r),'report':report}

def dispatch(manager,req):
    action=req['action'];domain=req['domain'];manager.get_site(domain)
    if action=='wp-diagnose-history':
        summaries=[]
        for ident in ids(manager,domain)[:100]:
            if not re.fullmatch(r'[a-f0-9]{32}',ident):continue
            path=folder(manager)/(ident+'.summary.json')
            item=json.loads(path.read_text()) if path.exists() else public(load(manager,domain,ident))
            if item.get('domain')==domain:summaries.append(item)
        return {'ok':True,'repairs':summaries,'limit':100}
    r=load(manager,domain,req['id'])
    if action=='wp-diagnose-history-item':return {'ok':True,'repair':public(r)}
    if action=='wp-diagnose-revert-preview':
        manager.helpers.reason(req);before,after=ensure_current(manager,r)
        return {'ok':True,'can_apply':True,'base_hash':hashlib.sha256(json.dumps(after,sort_keys=True).encode()).hexdigest(),'repair':public(r),'notes':['Restores only this repair’s saved configuration and permission metadata. Website content and database edits are not rolled back.','Any newer target changes or newer website repair will refuse rollback. Private state changes can require individual review.']+(['Reloads '+', '.join(before['services'])+'. PHP service reloads may interrupt in-flight requests in other pools; use a maintenance window.'] if before['services'] else [])}
    if action=='wp-diagnose-revert':return revert(manager,req)
    raise ValueError('Unknown repair history action')

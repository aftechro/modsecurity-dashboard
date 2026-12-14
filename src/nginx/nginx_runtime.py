"""Nginx/FPM profiles. Never change shared system session/tmp directories."""
import os,re,pwd,grp,stat,json,time,uuid,subprocess
from pathlib import Path
import website_security

def values(path):return {k.strip():v.strip() for k,v in re.findall(r'(?m)^\s*([^;\s][^=\n]*?)\s*=\s*([^;\n]+)',path.read_text())}

def runtime(site):
    import dashboard_ops as ops
    meta=ops.site_meta(site);owner=pwd.getpwnam(site['user']);root=Path(site['docroot']);rows=[]
    for path in Path('/etc/php').glob('*/fpm/pool.d/'+meta['id']+'.conf'):
        v=values(path);rows.append({'path':str(path),'version':path.parts[3],**{k:v.get(k,'') for k in ('user','group','listen')}})
    text,_=__import__('nginx_config').expand(site['config']);passes=[x.strip().removeprefix('unix:') for x in re.findall(r'(?m)^\s*fastcgi_pass\s+([^;]+);',text) if 'fcgiwrap' not in x]
    selected=[r for r in rows if r['listen'] in passes];pool=selected[0] if len(selected)==1 else None
    issues=[]
    if not pool:issues.append('No unique per-site PHP-FPM pool matches the Nginx fastcgi_pass configuration. Proxy, shared and ambiguous handlers require individual review.')
    if pool and pool['user']!=site['user']:issues.append('The configured PHP account differs from the Virtualmin owner. This may be intentional isolation; verify the affected operation before changing it.')
    info={'owner':site['user'],'uid':owner.pw_uid,'document_owner':pwd.getpwuid(root.stat().st_uid).pw_name,'document_mode':oct(stat.S_IMODE(root.stat().st_mode)),'configured_mode':'fpm','pools':rows,'selected_pool':pool,'rt_accounts':[p.pw_name for p in pwd.getpwall() if p.pw_name.startswith('rt_') and (p.pw_name=='rt_'+meta['id'] or any(p.pw_name==r['user'] for r in rows))],'private_directories':[],'issues':issues,'profile':'Repair only dedicated per-site FPM state; shared system paths are excluded.','pool_id':meta['id'],'can_repair_private':False,'can_native_owner':False,'private_repair_note':'No dedicated, safely repairable private PHP state identified.'}
    if pool:
        targets=state_targets(site,pool)
        for path in targets:
            if path.exists() and not path.is_symlink():
                s=path.stat();info['private_directories'].append({'path':str(path),'owner':pwd.getpwuid(s.st_uid).pw_name,'mode':oct(stat.S_IMODE(s.st_mode))})
        info['can_repair_private']=bool(targets)
        # Shared session files cannot be migrated safely by re-owning a pool.
        v=values(Path(pool['path']));session=v.get('php_admin_value[session.save_path]',v.get('php_value[session.save_path]','')).strip(chr(34)+chr(39))
        info['can_native_owner']=bool(session and Path(session).is_absolute() and Path(session).resolve() in targets) and not site.get('ambiguous_config')
        info['private_repair_note']='Dedicated paths can be reviewed and repaired; shared session/tmp/log folders remain unchanged.' if targets else 'This pool uses shared/default PHP state. Automatic ownership changes are disabled to protect other websites.'
    return info

def state_targets(site,pool):
    v=values(Path(pool['path']));home=Path(site['home']).resolve();root=Path(site['docroot']).resolve();out=[]
    for key in ('session.save_path','upload_tmp_dir','sys_temp_dir','error_log'):
        raw=v.get('php_admin_value['+key+']',v.get('php_value['+key+']','')).strip('"\x27')
        if not raw or '$' in raw or ';' in raw:continue
        p=Path(raw)
        if not p.is_absolute() or '..' in p.parts or p.is_symlink():continue
        q=p.resolve()
        if q==home or not q.is_relative_to(home) or q.is_relative_to(root):continue
        if q.exists():out.append(q)
    return list(dict.fromkeys(out))

def private_paths(site):
    info=runtime(site);pool=info['selected_pool'];out=[]
    if not pool:return []
    for base in state_targets(site,pool):
        out.append(str(base))
        if base.is_dir():
            for parent,dirs,files in os.walk(base,followlinks=False):
                for name in dirs+files:
                    p=Path(parent)/name
                    if p.is_symlink():raise ValueError('Dedicated PHP state contains a symlink; review it individually')
                    out.append(str(p))
                    if len(out)>20000:raise ValueError('Private-state repair exceeds its 20,000-entry safety limit')
    return out

def private_plan(site):
    import repair_history as journal
    info=runtime(site);pool=info['selected_pool']
    if not pool or not info['can_repair_private']:raise ValueError(info['private_repair_note'])
    account=pwd.getpwnam(pool['user']);eligible={account.pw_uid,info['uid']};changes=[]
    try:eligible.add(pwd.getpwnam('rt_'+info['pool_id']).pw_uid)
    except KeyError:pass
    for p in private_paths(site):
        item=journal.snapshot(p)
        if item['uid'] not in eligible:raise ValueError('A dedicated PHP state entry has an unexpected owner; no automatic change is allowed')
        desired=0o700 if item['directory'] else 0o600
        if (item['uid'],item['gid'],item['mode'])!=(account.pw_uid,account.pw_gid,desired):changes.append({**item,'new_uid':account.pw_uid,'new_gid':account.pw_gid,'new_mode':desired})
    return {'changes':changes,'owner':account.pw_name,'pool':pool['path']}

def private_fix(manager,site,req):
    import dashboard_ops as ops,repair_history as journal
    info=runtime(site);pool=info['selected_pool'];plan=private_plan(site)
    if ops.probe(site)['actual'].get('uid')!=pwd.getpwnam(pool['user']).pw_uid:raise ValueError('The actual HTTP user differs from the configured pool; review Nginx routing first')
    for item in plan['changes']:
        if journal.snapshot(item['path'])!= {k:v for k,v in item.items() if not k.startswith('new_')}:raise ValueError('Private state changed during review; rerun the check')
    backup=manager.D/'runtime-repairs'/uuid.uuid4().hex;backup.mkdir(parents=True,mode=0o700);manager.atom(backup/'metadata.json',json.dumps(plan))
    for item in plan['changes']:journal.write_metadata({**item,'uid':item['new_uid'],'gid':item['new_gid'],'mode':item['new_mode']})
    return {'ok':True,'message':str(len(plan['changes']))+' dedicated PHP state entries repaired. Shared state and other sites retained.'}

def native_owner(manager,site,req):
    info=runtime(site);pool=info['selected_pool']
    if not pool or not info['can_native_owner']:raise ValueError('An owner migration requires a unique pool and dedicated PHP state; shared/default state needs individual review')
    owner=pwd.getpwnam(site['user']);group=grp.getgrgid(owner.pw_gid).gr_name
    if owner.pw_uid in (0,33):raise ValueError('A dedicated Virtualmin owner is required')
    if not (Path(site['docroot'])/'wp-config.php').is_file():raise ValueError('This profile requires WordPress')
    for p in (Path(site['docroot']),Path(site['docroot'])/'wp-content',Path(site['docroot'])/'wp-config.php'):
        if p.is_symlink() or p.stat().st_uid!=owner.pw_uid:raise ValueError('Review WordPress deployment ownership first')
    p=Path(pool['path']);old=p.read_text();digest=manager.helpers.digest(old)
    if req['action'].endswith('-plan'):return {'ok':True,'hash':digest,'current':pool,'desired_user':owner.pw_name,'desired_group':group,'message':'Align this FPM pool and its dedicated state to the Virtualmin owner. Shared paths are excluded.'}
    if req.get('base_hash')!=digest:raise ValueError('Pool changed; review the plan again')
    import dashboard_ops as ops,repair_history as journal
    before=ops.probe(site)['actual']
    if before.get('uid')!=pwd.getpwnam(pool['user']).pw_uid:raise ValueError('Actual HTTP user differs from this pool')
    snapshots=[journal.snapshot(p) for p in private_paths(site)];new,n=re.subn(r'(?m)^\s*user\s*=\s*[^;\n]+','user = '+owner.pw_name,old);new,m=re.subn(r'(?m)^\s*group\s*=\s*[^;\n]+','group = '+group,new)
    if n!=1 or m!=1:raise ValueError('Expected exactly one pool user/group')
    if new==old:return {'ok':True,'message':'Pool already uses the Virtualmin owner.'}
    meta=p.stat();attempted=False
    try:
        website_security.atomic(p,new,stat.S_IMODE(meta.st_mode),meta.st_uid,meta.st_gid)
        if manager.core.run(['/usr/sbin/php-fpm'+pool['version'],'--test']).returncode:raise ValueError('FPM validation failed')
        for item in snapshots:
            if item['uid'] not in (owner.pw_uid,pwd.getpwnam(pool['user']).pw_uid):raise ValueError('Unexpected dedicated state owner')
            journal.write_metadata({**item,'uid':owner.pw_uid,'gid':owner.pw_gid})
        attempted=True
        if manager.core.run(['systemctl','reload','php'+pool['version']+'-fpm']).returncode:raise ValueError('FPM reload failed')
        if ops.probe(site)['actual'].get('uid')!=owner.pw_uid:raise ValueError('HTTP user did not switch')
    except Exception:
        website_security.atomic(p,old,stat.S_IMODE(meta.st_mode),meta.st_uid,meta.st_gid)
        for item in snapshots:journal.write_metadata(item)
        if attempted:manager.core.run(['systemctl','reload','php'+pool['version']+'-fpm'])
        raise
    return {'ok':True,'message':'Pool owner aligned and verified; PHP branch retained.'}

def handler_profile(manager,site,req):
    info=runtime(site);pool=info['selected_pool'];text=Path(site['config']).read_text()
    if not pool:raise ValueError('A unique per-site FPM listener is required. Review this Nginx server’s PHP locations, includes and proxy routing individually.')
    plan={'ok':True,'hash':manager.helpers.digest(text),'php':pool['version'],'user':pool['user'],'handler':'Nginx fastcgi_pass → '+pool['listen'],'draft':text,'shared_hosts':site['hosts'],'message':'This Nginx server already points to the identified pool. An actual HTTP mismatch can be caused by a more-specific location, included config, proxy or duplicate server name; changing the same listener would not repair it. Review those routes individually.','can_apply':False}
    if req['action'].endswith('-plan'):return plan
    raise ValueError(plan['message'])

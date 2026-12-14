"""Install signed, credential-free observers with private, reversible backups."""
import os,json,secrets,pwd,grp,hashlib,subprocess,stat
from pathlib import Path
import nginx_dashboard,nginx_runtime,website_security

def prepare(source,backup):
    keys=nginx_dashboard.read('authenticated-observers.json',{});plans=[];skips=[];seen=set()
    for ident,meta in nginx_dashboard.records():
        host=meta['dom']
        try:
            site=nginx_dashboard.get_site(host);root=Path(site['docroot'])
            if str(root) in seen:continue
            if not (root/'wp-load.php').is_file() or not (root/'wp-content').is_dir():continue
            seen.add(str(root));info=nginx_runtime.runtime(site);pool=info['selected_pool']
            if site['ambiguous_config'] or not pool:raise ValueError('A unique local Nginx/PHP-FPM route is required')
            if not Path('/usr/bin/php'+pool['version']).is_file():raise ValueError('Matching PHP CLI is not installed')
            owner=pwd.getpwnam(site['user']);runtime=pwd.getpwnam(pool['user'])
            if owner.pw_uid in (0,33) or runtime.pw_uid in (0,33):raise ValueError('Dedicated website/PHP users are required')
            mu=root/'wp-content/mu-plugins';target=mu/'dashboard-authenticated-activity.php'
            if mu.is_symlink() or target.is_symlink():raise ValueError('Symlinked MU-plugin paths require individual review')
            host=site['domain'];old=keys.get(host,{})
            key=old.get('key') if old.get('root')==str(root) and old.get('user')==site['user'] else None
            key=key or secrets.token_hex(32);text=Path(source).read_text().replace('__WAF_HOST__',host).replace('__WAF_KEY__',key)
            lint=backup/('observer-lint-'+str(len(plans))+'.php');lint.write_text(text);lint.chmod(0o600)
            r=subprocess.run(['/usr/bin/php'+pool['version'],'-n','-l',str(lint)],capture_output=True,timeout=10);lint.unlink()
            if r.returncode:raise ValueError('Observer PHP syntax validation failed')
            group=grp.getgrnam(pool['group']).gr_gid if pool.get('group') else runtime.pw_gid
            profile={'key':key,'root':str(root),'user':site['user'],'version':pool['version']};keys[host]=profile
            if 'www.'+host in site['hosts']:keys['www.'+host]=profile
            plans.append({'path':str(target),'text':text,'gid':group,'owner_uid':owner.pw_uid,'owner_gid':owner.pw_gid,'host':host,'before_hash':hashlib.sha256(target.read_bytes()).hexdigest() if target.exists() else None})
        except (OSError,ValueError,KeyError) as e:skips.append({'host':host,'reason':str(e)})
    return keys,plans,skips

def install(source,backup):
    backup=Path(backup);backup.mkdir(parents=True,mode=0o700,exist_ok=True);keys,plans,skips=prepare(source,backup);manifest=[];keypath=nginx_dashboard.D/'authenticated-observers.json';existed=keypath.exists()
    if existed:(backup/'keys-before.json').write_bytes(keypath.read_bytes())
    def save():nginx_dashboard.atom(backup/'manifest.json',json.dumps({'changes':manifest,'skips':skips,'keys_existed':existed}))
    save()
    try:
        for plan in plans:
            target=Path(plan['path']);mu=target.parent
            if target.is_symlink() or mu.is_symlink():raise ValueError('An observer path became a symlink during installation')
            current=hashlib.sha256(target.read_bytes()).hexdigest() if target.exists() else None
            if current!=plan['before_hash']:raise ValueError('An observer changed after review: '+plan['host'])
            if target.exists() and target.read_text()==plan['text']:
                current_meta=target.stat()
                if (current_meta.st_uid,current_meta.st_gid,stat.S_IMODE(current_meta.st_mode))==(0,plan['gid'],0o640):continue
            row={'path':str(target),'backup':None,'created_directory':not mu.exists()}
            if target.exists():
                s=target.stat();saved=str(len(manifest))+'.php';(backup/saved).write_bytes(target.read_bytes());row.update(backup=saved,uid=s.st_uid,gid=s.st_gid,mode=stat.S_IMODE(s.st_mode))
            manifest.append(row);save()
            if not mu.exists():mu.mkdir(mode=0o755);os.chown(mu,plan['owner_uid'],plan['owner_gid'])
            website_security.atomic(target,plan['text'],0o640,0,plan['gid'])
        nginx_dashboard.atom(keypath,json.dumps(keys))
    except Exception:restore(backup);raise
    return {'installed':len(plans),'skipped':skips,'manifest':str(backup/'manifest.json')}

def restore(backup):
    backup=Path(backup);manifest=json.loads((backup/'manifest.json').read_text())
    for row in reversed(manifest['changes']):
        p=Path(row['path'])
        if row['backup']:website_security.atomic(p,(backup/row['backup']).read_text(),row['mode'],row['uid'],row['gid'])
        else:p.unlink(missing_ok=True)
        if row.get('created_directory'):
            try:p.parent.rmdir()
            except OSError:pass
    keypath=nginx_dashboard.D/'authenticated-observers.json'
    if manifest['keys_existed']:nginx_dashboard.atom(keypath,(backup/'keys-before.json').read_text())
    else:keypath.unlink(missing_ok=True)

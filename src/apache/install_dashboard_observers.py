"""Install signed observation hooks; preserve files and record rollback metadata."""
import json,os,pwd,re,secrets,shutil,subprocess
from pathlib import Path
import site_facts

def install(backup):
    folder=Path('/etc/apache-waf');path=folder/'authenticated-observers.json'
    profiles=json.loads(path.read_text()) if path.exists() else {}
    source=Path('/usr/local/lib/apache-waf/authenticated-activity.php').read_text();manifest=[];skipped=[];seen=set()
    if path.exists():shutil.copy2(path,backup/'authenticated-observers-before.json')
    for config in Path('/etc/webmin/virtual-server/domains').glob('*'):
        if not config.is_file():continue
        data=dict(l.split('=',1) for l in config.read_text(errors='replace').splitlines() if '=' in l)
        if data.get('web')!='1' or not data.get('dom') or not data.get('user'):continue
        root=Path(data.get('public_html_dir','public_html'))
        if not root.is_absolute():root=Path(data.get('home','/'))/root
        if not (root/'wp-config.php').is_file():continue
        if root.resolve() in seen:continue
        seen.add(root.resolve());host=data['dom'];facts=site_facts.facts(host,str(root),'/etc/apache2/sites-available/'+host+'.conf','apache');version=facts.get('php_versions',[])
        if len(version)!=1 or not Path('/usr/bin/php'+version[0]).exists():skipped.append({'domain':host,'reason':'No unique installed PHP CLI version'});continue
        account=pwd.getpwnam(data['user']);mu=root/'wp-content/mu-plugins'
        if mu.is_symlink() or root.is_symlink():skipped.append({'domain':host,'reason':'Symlinked plugin/root path requires review'});continue
        if not mu.exists():mu.mkdir(mode=0o755);os.chown(mu,account.pw_uid,account.pw_gid)
        file=mu/'dashboard-authenticated-activity.php'
        if file.is_symlink():skipped.append({'domain':host,'reason':'Observer path is a symlink'});continue
        profile=profiles.get(host,{});key=profile.get('key') or secrets.token_hex(32)
        text=source.replace('__WAF_HOST__',host).replace('__WAF_KEY__',key)
        temp=file.with_name(file.name+'.new-'+secrets.token_hex(4));temp.write_text(text);os.chmod(temp,0o640);os.chown(temp,0,account.pw_gid)
        check=subprocess.run(['/usr/bin/php'+version[0],'-l',str(temp)],capture_output=True,timeout=10)
        if check.returncode:temp.unlink();skipped.append({'domain':host,'reason':'Observer syntax rejected by selected PHP'});continue
        old='observer-'+str(len(manifest))+'.php'
        if file.exists():shutil.copy2(file,backup/old)
        manifest.append({'domain':host,'path':str(file),'before':old if file.exists() else None})
        temp.replace(file);profiles[host]={'key':key,'root':str(root),'user':data['user'],'version':version[0]}
    temp=path.with_suffix('.new');temp.write_text(json.dumps(profiles,indent=2));temp.chmod(0o600);temp.replace(path)
    (backup/'observer-manifest.json').write_text(json.dumps(manifest,indent=2))
    print(json.dumps({'observers_installed':len(manifest),'skipped':skipped}))

if __name__=='__main__':
    import sys
    install(Path(sys.argv[1]))

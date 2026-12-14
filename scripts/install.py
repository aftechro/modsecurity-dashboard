#!/usr/bin/env python3
"""Install the dashboard host integration, never the WAF engine itself.

Without --apply this is a read-only preflight. Existing files are backed up.
No web-server restart/reload, firewall change or package update is performed.
"""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]

def command(args):
    p=subprocess.run(args,capture_output=True,text=True,timeout=60)
    if p.returncode: raise RuntimeError('Preflight failed: '+str(args[0])+': '+p.stderr[-1200:])
    return p.stdout+p.stderr

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--panel',choices=['virtualmin','cpanel'],required=True)
    p.add_argument('--server',choices=['apache','nginx'],default='apache')
    p.add_argument('--apply',action='store_true')
    p.add_argument('--enable-writes',action='store_true',help='Only after validating the integration on staging')
    p.add_argument('--allow-experimental-cpanel',action='store_true')
    p.add_argument('--address',default='127.0.0.1',help='Local origin address for diagnostics; never a remote target')
    p.add_argument('--health-host',action='append',default=[])
    args=p.parse_args()
    if sys.platform!='linux':p.error('The target must be Linux; run tests locally instead.')
    if sys.version_info<(3,11):p.error('Python 3.11+ is required')
    if os.geteuid()!=0:p.error('Run with sudo/root to inspect panel configuration')
    import ipaddress
    address=ipaddress.ip_address(args.address)
    local=json.loads(command(['ip','-j','address','show']))
    own={a['local'] for n in local for a in n.get('addr_info',[])}|{'127.0.0.1','::1'}
    if str(address) not in own:p.error('--address must belong to this server')
    import re
    if any(not re.fullmatch(r'[a-z0-9][a-z0-9.-]+\.[a-z]{2,63}',h) for h in args.health_host):p.error('Use DNS hostnames for health targets')
    files={};generated={}
    def add(source,target,mode=0o644):files[Path(target)]=(Path(source),mode)
    def text(target,value,mode=0o600):generated[Path(target)]=(value,mode)
    def new(target,value,mode=0o600):
        if not Path(target).exists():text(target,value,mode)
    if args.panel=='cpanel':
        if args.server!='apache':p.error('cPanel native Nginx writes are not supported. Use the Apache/EasyApache adapter only.')
        if not args.allow_experimental_cpanel:p.error('Pass --allow-experimental-cpanel after reviewing docs/CPANEL.md')
        if not Path('/usr/local/cpanel/version').is_file():p.error('cPanel/WHM was not detected')
        if not Path('/usr/local/cpanel/bin/whmapi1').is_file():p.error('WHM CLI API is required')
        from importlib.util import spec_from_file_location,module_from_spec
        spec=spec_from_file_location('cpanel_adapter',ROOT/'src/panels/cpanel.py');mod=module_from_spec(spec);spec.loader.exec_module(mod)
        adapter=mod.CPanel();adapter.api('listaccts')
        modules=command([adapter.paths['bin_apachectl'],'-M'])
        if not re.search(r'(?:security2|security3)_module',modules):p.error('Install and configure ModSecurity using EasyApache before installing this dashboard')
        target=Path('/usr/local/cpanel/whostmgr/docroot/cgi/modsecurity-dashboard')
        if target.is_symlink():p.error('Refusing symbolic-link plugin directory')
        for f in (ROOT/'hosts/whm').iterdir():
            if f.suffix in ('.cgi','.pl','.js','.css','.html'):add(f,target/f.name,0o755 if f.suffix=='.cgi' else 0o644)
        add(ROOT/'web/apache/app.css',target/'app.css')
        add(ROOT/'hosts/whm/modsecurity-dashboard.conf','/var/cpanel/apps/modsecurity-dashboard.conf')
        add(ROOT/'src/cpanel_rpc.py','/usr/local/lib/modsecurity-dashboard/cpanel_rpc.py',0o755)
        for f in (ROOT/'src/panels').glob('*.py'):add(f,Path('/usr/local/lib/modsecurity-dashboard/panels')/f.name)
        # Preserve an existing operator choice; enable/disable changes require explicit --enable-writes.
        cfg=mod.read('/etc/modsecurity-dashboard/config.json',{})
        cfg.update(panel='cpanel',experimental_writes=bool(args.enable_writes))
        text('/etc/modsecurity-dashboard/config.json',json.dumps(cfg,indent=2)+'\n')
        new('/etc/modsecurity-dashboard/csrf.key',secrets.token_hex(32)+'\n')
        state='/var/lib/modsecurity-dashboard/cpanel'
    else:
        if not Path('/etc/webmin/virtual-server').is_dir():p.error('Virtualmin/Webmin was not detected')
        for binary in ['openssl','curl','php','fail2ban-client']:
            if not shutil.which(binary):p.error('Required executable missing: '+binary+' (see requirements)')
        __import__('cryptography.hazmat.primitives.ciphers.aead',fromlist=['AESGCM'])
        if args.server=='apache':
            command(['apachectl','configtest'])
            if 'security2_module' not in command(['apachectl','-M']):p.error('The Apache profile requires a configured ModSecurity 2 module')
            lib=Path('/usr/local/lib/apache-waf');backend=str(lib/'manage.py');data=Path('/etc/apache-waf');rules=Path('/etc/modsecurity');audit='/var/log/apache2/modsec_audit.log'
            # This public release adopts a working WAF. Never add duplicate CRS includes.
            if not Path('/etc/modsecurity/modsecurity.conf').is_file():p.error('Expected Debian-style /etc/modsecurity/modsecurity.conf is missing')
            for name in ['custom-rules.conf','runtime.conf','rule-overrides.conf','manual-ip-blocks.conf','wp-protections.conf']:
                new(rules/'dashboard-global'/name,'# Dashboard-owned; no rules enabled by installation.\n')
            new('/etc/apache2/conf-available/modsecurity-dashboard.conf','<IfModule security2_module>\n IncludeOptional /etc/modsecurity/dashboard-global/*.conf\n</IfModule>\n',0o644)
        else:
            command(['nginx','-t'])
            lib=Path('/usr/local/lib/aftech-waf');backend='/usr/local/sbin/aftech-waf';data=Path('/etc/aftech-waf');rules=data;audit='/var/log/modsecurity/audit.jsonl'
            # Refuse to guess control order or replace an existing vendor engine/CRS setup.
            for f in [data/'settings.json',data/'runtime.conf',Path('/opt/aftech-waf/crs/current/rules')]:
                if not f.exists():p.error('Nginx adoption requires the documented managed layout: '+str(f)+'; see docs/INSTALL.md')
            add(ROOT/'src/nginx/main.py',backend,0o755)
        for f in (ROOT/'src'/args.server).iterdir():
            if f.suffix in ('.py','.php') and not f.name.startswith('test_') and f.name!='main.py':add(f,lib/f.name,0o755 if f.suffix=='.py' else 0o644)
        add(ROOT/'src'/args.server/'verify-cookie.php',Path('/usr/local/share')/('apache-waf' if args.server=='apache' else 'aftech-waf')/'verify-cookie.php')
        for f in (ROOT/'web'/args.server).iterdir():add(f,Path('/usr/share/webmin/modsecurity')/f.name,0o755 if f.suffix=='.cgi' else 0o644)
        for source,target in [('operations.py','operations.py'),('gateway.py','gateway.py')]:add(ROOT/'src/common'/source,Path('/usr/local/lib/modsecurity-operations')/target,0o755)
        add(ROOT/'src/common/updates.py','/usr/local/lib/modsecurity-updates/manager.py',0o755)
        new(data/'csrf.key',secrets.token_hex(32)+'\n')
        cfg={'server':args.server,'service':'apache2' if args.server=='apache' else 'nginx','policy':str(rules/'dashboard-global' if args.server=='apache' else data),'rules':str(rules),'backend':backend,'address':str(address),'health_hosts':args.health_host,'administrators':['root'],'audit':audit,'read_only':not args.enable_writes}
        path=Path('/etc/modsecurity-operations/config.json')
        if path.exists():
            existing=json.loads(path.read_text())
            if existing.get('server')!=args.server:raise RuntimeError('Existing Operations server profile differs; refusing cross-server overwrite')
            cfg={**existing,'read_only':not args.enable_writes}
        text(path,json.dumps(cfg,indent=2)+'\n')
        new('/etc/modsecurity-operations/access.json','{"users":{}}\n',0o644)
        state='/var/lib/modsecurity-operations'
        # No copying of production release manifests or source-builder configuration.
    print(json.dumps({'preflight':'passed','panel':args.panel,'server':args.server,'writes_enabled':args.enable_writes,'files':[str(x) for x in [*files,*generated]],'note':'No package installation, webserver reload or firewall changes.'},indent=2))
    if not args.apply:
        print('Preflight only. Review this plan, then repeat with --apply.');return
    backup=Path('/var/backups/modsecurity-dashboard')/datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S%f')
    backup.mkdir(parents=True,mode=0o700)
    before={}
    try:
        for dest in [*files,*generated]:
            if dest.is_symlink():raise RuntimeError('Refusing symbolic link: '+str(dest))
            for parent in dest.parents:
                if parent.is_symlink():raise RuntimeError('Refusing symbolic-link parent: '+str(parent))
            before[str(dest)]={'existed':dest.exists(),'mode':dest.stat().st_mode&0o777 if dest.exists() else None}
            if dest.exists():
                old=backup/str(dest).lstrip('/');old.parent.mkdir(parents=True,exist_ok=True,mode=0o700);shutil.copy2(dest,old)
        (backup/'manifest.json').write_text(json.dumps(before,indent=2));(backup/'manifest.json').chmod(0o600)
        for dest in [*files,*generated]:
            dest.parent.mkdir(parents=True,exist_ok=True,mode=0o755)
            if dest in files:shutil.copyfile(files[dest][0],dest);mode=files[dest][1]
            else:dest.write_text(generated[dest][0]);mode=generated[dest][1]
            dest.chmod(mode)
        Path(state).mkdir(parents=True,exist_ok=True,mode=0o700)
        # Restrict secrets/config containers, including newly created ones.
        for folder in ['/etc/modsecurity-dashboard'] if args.panel=='cpanel' else [str(data),'/etc/modsecurity-operations']:
            Path(folder).chmod(0o700)
        if args.panel=='cpanel':command(['/usr/local/cpanel/bin/register_appconfig','/var/cpanel/apps/modsecurity-dashboard.conf'])
        manifest={path:{**old,'installed_sha256':hashlib.sha256(Path(path).read_bytes()).hexdigest()} for path,old in before.items()}
        (backup/'manifest.json').write_text(json.dumps(manifest,indent=2))
    except Exception:
        for path,old in reversed(list(before.items())):
            dest=Path(path)
            if old['existed']:shutil.copy2(backup/path.lstrip('/'),dest)
            else:dest.unlink(missing_ok=True)
        raise
    print('Installed. Recovery manifest: '+str(backup/'manifest.json'))
    print('No website service was reloaded. Read docs/INSTALL.md for panel ACL registration and integration validation before enabling writes.')

if __name__=='__main__':
    try:main()
    except Exception as error:print('INSTALL FAILED: '+str(error),file=sys.stderr);sys.exit(1)

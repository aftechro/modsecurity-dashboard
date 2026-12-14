"""Experimental WHM/EasyApache adapter. No Virtualmin or Debian service commands.

All subprocesses are argument vectors. Changes are serialized, compare-and-swap
checked, checkpointed, configuration-tested and gracefully reloaded.
"""
import contextlib
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import uuid

API = '/usr/local/cpanel/bin/whmapi1'
SCRIPTS = '/usr/local/cpanel/scripts'
STATE = Path('/var/lib/modsecurity-dashboard/cpanel')
CONFIG = Path('/etc/modsecurity-dashboard/config.json')
PACKAGES = ('ea-apache24-mod_security2', 'ea-modsec2-rules-owasp-crs',
            'ea-modsec30', 'ea-modsec30-connector-apache24',
            'ea-modsec30-connector-nginx', 'ea-modsec30-rules-owasp-crs')
ISSUES = {
 'updates': 'WordPress dashboard updates ask for FTP or fail',
 'editor': 'Elementor or another editor cannot save',
 'sessions': 'PHP sessions or uploads fail',
 'blocked': 'A legitimate request is blocked',
 'php': 'Wrong PHP version or handler',
}

def now(): return datetime.datetime.now(datetime.timezone.utc).isoformat()
def digest(text): return hashlib.sha256(text.encode()).hexdigest()
def read(path, default=None):
    try: return json.loads(Path(path).read_text())
    except FileNotFoundError: return default

def atomic(path, text):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink() or any(parent.is_symlink() for parent in path.parents): raise ValueError('Refusing a symbolic-link destination or parent')
    tmp = path.with_name('.'+path.name+'.'+uuid.uuid4().hex)
    fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as stream: stream.write(text)
    os.replace(tmp, path)

def redact(text):
    text = re.sub(r'(?im)^(Cookie|Set-Cookie|Authorization):.*$', r'\1: [redacted]', text)
    text = re.sub(r'((?:GET|POST|PUT|PATCH|DELETE|HEAD) /[^?\s]*)\?[^\s]*', r'\1?[redacted]', text)
    return text[-65536:]

class CPanel:
    def __init__(self, config=None, runner=None, state=None):
        self.config = config if config is not None else read(CONFIG, {})
        self.runner = runner or subprocess.run
        self.state = Path(state or STATE)
        self.paths = {'file_conf': '/etc/apache2/conf/httpd.conf',
                      'dir_conf_userdata': '/etc/apache2/conf.d/userdata',
                      'bin_apachectl': '/usr/sbin/apachectl'}
        path = Path('/etc/cpanel/ea4/paths.conf')
        if path.exists():
            for line in path.read_text().splitlines():
                match = re.match(r'^\s*(\w+)\s*[:=]\s*[\"\x27]?(/[^\"\x27\s]+)', line)
                if match and match[1] in self.paths: self.paths[match[1]] = match[2]

    def run(self, args, timeout=90):
        result = self.runner(list(map(str, args)), capture_output=True, text=True, timeout=timeout)
        if result.returncode:
            raise ValueError('Native command failed: '+str(args[0])+' '+redact(result.stderr)[-1800:])
        return result.stdout

    def api(self, function, **params):
        allowed = {'listaccts','domainuserdata','php_get_vhost_versions',
                   'php_get_installed_versions','php_set_vhost_versions','modsec_get_settings'}
        if function not in allowed: raise ValueError('Unsupported native API operation')
        raw = json.loads(self.run([API, '--output=json', function, *[str(k)+'='+str(v) for k,v in params.items()]]))
        if raw.get('metadata',{}).get('result') != 1:
            raise ValueError('WHM rejected '+function+': '+str(raw.get('metadata',{}).get('reason','unknown error')))
        return raw.get('data', {})

    def inventory(self):
        versions = self.api('php_get_vhost_versions').get('versions', [])
        if not isinstance(versions, list): raise ValueError('Unexpected WHM PHP inventory schema')
        php = {v['vhost']: v for v in versions if isinstance(v,dict) and 'vhost' in v}
        sites = []
        for account in self.api('listaccts').get('acct', []):
            user = account.get('user','')
            if not re.fullmatch(r'[a-zA-Z0-9_]{1,32}',user): continue
            # PHP API includes addon and subdomains; the account primary is always included.
            domains = {account.get('domain','')} | {k for k,v in php.items() if v.get('account',v.get('user'))==user}
            # DomainInfo avoids relying on the optional account field in PHP metadata.
            raw=json.loads(self.run(['/usr/local/cpanel/bin/uapi','--output=json','--user='+user,'DomainInfo','list_domains']))
            result=raw.get('result',{})
            if result.get('status') != 1: raise ValueError('cPanel domain inventory failed for '+user)
            data=result.get('data',{})
            domains.add(data.get('main_domain',''))
            for key in ('addon_domains','parked_domains','sub_domains'): domains.update(data.get(key,[]) or [])
            for domain in sorted(domains):
                if not re.fullmatch(r'[a-z0-9][a-z0-9.-]{1,250}\.[a-z]{2,63}',domain): continue
                info=self.api('domainuserdata',domain=domain).get('userdata',{})
                if info.get('user') != user: raise ValueError('WHM domain owner could not be verified')
                root=Path(info.get('documentroot',''))
                if not root.is_absolute() or str(root)=='/': raise ValueError('Invalid cPanel document root')
                v=php.get(domain,{})
                sites.append({'domain':domain,'user':user,'root':str(root),
                              'php_version':v.get('version','unknown'), 'php_fpm':v.get('php_fpm',False),
                              'wordpress':(root/'wp-config.php').is_file(), 'panel':'cPanel/WHM',
                              'apache_config':self.paths['file_conf'],
                              'enforcement':'Apache/EasyApache; inspect ModSecurity module/settings for proxy layers'})
        return sorted(sites,key=lambda x:x['domain'])

    def site(self, domain):
        return next((s for s in self.inventory() if s['domain']==domain),None) or self.missing()
    def missing(self): raise ValueError('Choose a currently configured cPanel domain')

    def include_paths(self, site):
        base=Path(self.paths['dir_conf_userdata'])
        return [base/scheme/'2_4'/site['user']/site['domain']/'modsecurity-dashboard.conf' for scheme in ('std','ssl')]

    def history(self):
        rows=[]
        for p in sorted((self.state/'history').glob('*.json'),reverse=True)[:50]:
            j=read(p,{})
            rows.append({k:j.get(k) for k in ('id','time','admin','domain','kind','status','reason')})
        return rows

    def write_guard(self, req):
        if not self.config.get('experimental_writes'):
            raise ValueError('cPanel write actions are disabled. Validate on staging before enabling experimental_writes.')
        if not 8 <= len(str(req.get('reason','')).strip()) <= 200:
            raise ValueError('Give an 8–200 character reason for this change')

    def record(self, req, kind, before, after):
        row={'id':datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S')+'-'+uuid.uuid4().hex[:12],
             'time':now(),'admin':req.get('admin','root'),'domain':req.get('domain',''),
             'reason':req['reason'],'kind':kind,'before':before,'after':after,'status':'prepared'}
        self.save(row)
        return row
    def save(self,row): atomic(self.state/'history'/(row['id']+'.json'),json.dumps(row,indent=2))

    def validate(self, preview=False):
        args=[SCRIPTS+'/rebuildhttpdconf']
        if preview: args.append('--preview')
        self.run(args,timeout=180)
        conf=Path(self.paths['file_conf'])
        if preview: conf=conf.with_name('httpd-preview.conf')
        self.run([self.paths['bin_apachectl'],'-t','-f',str(conf)])

    def reload(self): self.run([SCRIPTS+'/restartsrv_httpd','--graceful'],timeout=120)

    def config_view(self, site):
        paths=self.include_paths(site)
        files=[{'path':str(p),'text':p.read_text() if p.exists() else ''} for p in paths]
        text=files[0]['text']
        same=all(x['text']==text for x in files)
        return {'files':files,'text':text,'hash':digest(json.dumps(files,sort_keys=True)),
                'matching':same,'generated_config':self.paths['file_conf'],
                'note':'Only these dashboard-owned userdata includes are editable. cPanel regenerates httpd.conf.'}

    def save_include(self,req):
        site=self.site(req['domain']);view=self.config_view(site)
        if req.get('base_hash') != view['hash']: raise ValueError('Configuration changed. Reload and review before applying.')
        text=str(req.get('text',''))
        if len(text)>65536: raise ValueError('Include exceeds 64 KiB')
        # Narrow WAF directives only. No Include, Lua, exec, PHP values, rewrite or arbitrary Apache directives.
        for line in text.splitlines():
            line=line.strip()
            if not line or line.startswith('#'): continue
            if not (re.fullmatch(r'SecRuleEngine (?:On|DetectionOnly)',line) or
                    re.fullmatch(r'SecRuleRemoveById [0-9 ]+',line)):
                raise ValueError('Use comments, SecRuleEngine On/DetectionOnly or SecRuleRemoveById with numeric rule IDs only.')
        before={x['path']:x['text'] if Path(x['path']).exists() else None for x in view['files']}
        after={p:text for p in before}
        row=self.record(req,'userdata-include',before,after)
        try:
            for p,value in after.items(): atomic(p,value)
            self.validate(preview=True);self.validate();self.reload()
            row['status']='applied';self.save(row)
        except Exception as error:
            for p,value in before.items():
                if value is None: Path(p).unlink(missing_ok=True)
                else: atomic(p,value)
            try:
                self.validate();self.reload();row['status']='rolled-back'
            except Exception as rollback:
                row['status']='rollback-needs-attention';row['rollback_error']=str(rollback)
            row['error']=str(error);self.save(row)
            raise ValueError('Include change failed. '+row['status']+': '+str(error))
        return {'ok':True,'message':'Both userdata includes saved; preview and active Apache configuration passed; graceful reload completed.','change':row['id']}

    def php_save(self,req):
        site=self.site(req['domain']);version=str(req.get('version',''))
        installed=self.api('php_get_installed_versions').get('versions',[])
        if version not in installed or not re.fullmatch(r'(?:ea|alt)-php[0-9]{2,3}',version):
            raise ValueError('Choose an explicit installed EasyApache/ALT PHP version')
        if str(req.get('php_fpm')) not in ('0','1'): raise ValueError('Choose PHP-FPM enabled or disabled')
        current={'version':site['php_version'],'php_fpm':int(str(site['php_fpm']).lower() in ('1','true','on'))}
        if req.get('base_hash') != digest(json.dumps(current,sort_keys=True)): raise ValueError('PHP settings changed. Refresh first.')
        after={'version':version,'php_fpm':int(req['php_fpm'])}
        # Cannot safely restore inherited versions + FPM without knowing the system fallback.
        if not re.fullmatch(r'(?:ea|alt)-php[0-9]{2,3}',current['version']):
            raise ValueError('Resolve inherited PHP in native MultiPHP Manager first, so rollback has an explicit version.')
        row=self.record(req,'multiphp',current,after)
        try:
            self.api('php_set_vhost_versions',**{'vhost-0':site['domain'],**after})
            self.validate(preview=True);self.validate();self.reload()
            row['status']='applied';self.save(row)
        except Exception as error:
            try:
                self.api('php_set_vhost_versions',**{'vhost-0':site['domain'],**current})
                self.validate();self.reload();row['status']='rolled-back'
            except Exception as rollback:
                row['status']='rollback-needs-attention';row['rollback_error']=str(rollback)
            row['error']=str(error);self.save(row);raise ValueError(str(error)+'; '+row['status'])
        return {'ok':True,'message':'Native WHM MultiPHP settings applied and Apache gracefully reloaded.','change':row['id']}

    def diagnostics(self,site,issue):
        if issue not in ISSUES: raise ValueError('Choose a supported issue')
        findings=[]
        def add(name,status,detail,recommendation=''): findings.append(dict(check=name,status=status,detail=detail,recommendation=recommendation))
        root=Path(site['root']);wp=root/'wp-config.php'
        if issue in ('updates','editor'):
            if not wp.is_file(): add('WordPress configuration','warning','wp-config.php is not in the document root; inspect custom layouts.')
            else:
                raw=wp.read_text(errors='replace')[:1024*1024]
                mods=bool(re.search(r"define\s*\(\s*['\"]DISALLOW_FILE_MODS['\"]\s*,\s*true\b",raw,re.I))
                add('DISALLOW_FILE_MODS','fail' if mods else 'pass','File modifications explicitly disabled' if mods else 'No literal true restriction detected; runtime overrides still need checking.', 'Review WordPress security policy before allowing updates.' if mods else '')
                if issue=='editor':
                    add('Code editor restriction','info','DISALLOW_FILE_EDIT does not prevent Elementor saves. Keep the built-in PHP editor disabled.')
                    add('REST / admin-ajax and WAF evidence','warning','Inspect the exact failed browser request and recent WAF log. A logged-in cookie alone does not prove a genuine user.','Use a specific observed rule ID and path; never disable the whole WAF as an editor fix.')
                else:
                    fs=re.search(r"define\s*\(\s*['\"]FS_METHOD['\"]\s*,\s*['\"]([^'\"]+)",raw)
                    add('WordPress filesystem method','info',fs[1] if fs else 'Automatic; do not force direct before checking effective PHP identity.')
                    add('Content folder owner','info',str((root/'wp-content').stat().st_uid) if (root/'wp-content').exists() else 'wp-content missing','Compare native cPanel account UID with the effective PHP worker; no recursive chown is offered.')
        if issue in ('php','sessions','updates'):
            add('Native PHP selection','pass' if site['php_version']!='unknown' else 'fail',site['php_version'])
            add('Native PHP handler','info','PHP-FPM '+str(site['php_fpm'])+'; actual request identity is not yet verified.','Use MultiPHP Manager controls here to select an installed PHP branch. Generated FPM pools are not edited.')
        if issue=='sessions':
            add('Session and upload locations','warning','Actual session.save_path, upload_tmp_dir and worker identity require an authenticated request probe on staging.','Inspect per-account EA PHP settings; never chmod a shared session directory to 777.')
        if issue=='blocked':
            add('Request correlation','warning','A log hit is evidence of a match, not necessarily a WAF block. Correlate request ID, rule ID and response status.','Review native ModSecurity Tools and the bounded log view before adding an exception.')
        return {'issue':issue,'title':ISSUES[issue],'findings':findings}

    def packages(self):
        import shutil
        if shutil.which('rpm'):
            raw=self.run(['rpm','-qa','--qf','%{NAME} %{VERSION}-%{RELEASE}\n'])
        elif shutil.which('dpkg-query'):
            raw=self.run(['dpkg-query','-W','-f=${Package} ${Version}\n'])
        else: return {'installed':[],'note':'No supported native package query found.'}
        rows=[line for line in raw.splitlines() if line.split(' ',1)[0] in PACKAGES]
        return {'installed':rows,'note':'Use EasyApache/cPanel package updates. Source-built updates and automatic rollback are disabled for EA-owned modules.','apply_supported':False}

    def dispatch(self,req):
        action=req.get('action','status')
        if action=='status':
            return {'ok':True,'panel':'cPanel/WHM','experimental':True,'writes':bool(self.config.get('experimental_writes')),'sites':self.inventory(),
                    'history':self.history(),'issues':ISSUES,'capabilities':{'multiphp':True,'owned_userdata':True,'diagnostics':True,'packages':'native-preview-only','delegation':'WHM root ACL only','verified_users':False,'nginx_writes':False}}
        if action=='packages': return {'ok':True,**self.packages()}
        if action=='history': return {'ok':True,'history':self.history()}
        if action=='config': return {'ok':True,**self.config_view(self.site(req['domain']))}
        if action=='diagnose': return {'ok':True,**self.diagnostics(self.site(req['domain']),req.get('issue',''))}
        if action=='php':
            s=self.site(req['domain']);v={'version':s['php_version'],'php_fpm':int(str(s['php_fpm']).lower() in ('1','true','on'))}
            return {'ok':True,'current':v,'hash':digest(json.dumps(v,sort_keys=True)),'versions':self.api('php_get_installed_versions').get('versions',[])}
        if action=='log':
            # No arbitrary file paths, request bodies, cookies or real-user claims.
            p=Path('/etc/apache2/logs/error_log')
            if not p.is_file(): return {'ok':True,'text':'No supported Apache error log found. Use WHM ModSecurity Tools for concurrent audit records.'}
            with p.open('rb') as f: f.seek(0,2);f.seek(max(0,f.tell()-65536));text=f.read(65536).decode(errors='replace')
            return {'ok':True,'text':redact(text),'note':'Bounded Apache error tail; sensitive application content may remain. Root administrators only.'}
        if action not in ('save-config','save-php','revert'): raise ValueError('Unsupported cPanel action; no Virtualmin fallback is allowed')
        self.write_guard(req)
        self.state.mkdir(parents=True,exist_ok=True,mode=0o700)
        with (self.state/'changes.lock').open('a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            if action=='save-config': return self.save_include(req)
            if action=='save-php': return self.php_save(req)
            key=str(req.get('id',''))
            if not re.fullmatch(r'[0-9]{8}T[0-9]{6}-[a-f0-9]{12}',key): raise ValueError('Invalid history identifier')
            row=read(self.state/'history'/(key+'.json'),{})
            if row.get('status')!='applied': raise ValueError('Only successfully applied changes can be reverted')
            domain=row['domain'];site=self.site(domain)
            if row['kind']=='multiphp':
                current={'version':site['php_version'],'php_fpm':int(str(site['php_fpm']).lower() in ('1','true','on'))}
                if current!=row['after']: raise ValueError('PHP changed since this action. Review a new plan.')
                result=self.php_save({**req,'domain':domain,**row['before'],'base_hash':digest(json.dumps(current,sort_keys=True))})
            elif row['kind']=='userdata-include':
                view=self.config_view(site)
                if {x['path']:x['text'] for x in view['files']}!=row['after']: raise ValueError('Includes changed since this action; refusing stale restore')
                values=list(row['before'].values())
                if len(set(values))!=1: raise ValueError('Original SSL/plain includes differed. Manual native recovery required.')
                # Restore absence accurately after a validated blank include transaction.
                result=self.save_include({**req,'domain':domain,'base_hash':view['hash'],'text':values[0] or ''})
                # Empty owned includes are harmless and preserve the validated effective configuration.
            else: raise ValueError('Unsupported checkpoint type')
            row['status']='reverted';self.save(row);return result

#!/usr/bin/python3
"""Root-only, signed-release ModSecurity updates for the Webmin adapters."""
import os,sys,json,re,time,uuid,hashlib,subprocess,pathlib,fcntl,shutil,tempfile,tarfile,urllib.request,datetime,concurrent.futures,signal,urllib.parse,urllib.error,shlex,contextlib
P=pathlib.Path
CFG=P('/etc/modsecurity-updates/config.json');STATE=P('/var/lib/modsecurity-maintenance');JOBS=STATE/'jobs'
ENGINE_KEY='0B2BA1924065B44691202A2AD286E022149F0F6E'
CRS_KEY='36006F0E0BA167832158821138EEACA1AB8A6E72'
def now():return datetime.datetime.now(datetime.timezone.utc).isoformat()
def read(p,default=None):
 try:return json.loads(P(p).read_text())
 except FileNotFoundError:return default
def atom(p,value):
 p=P(p);p.parent.mkdir(parents=True,exist_ok=True);tmp=p.with_name('.'+p.name+'.'+uuid.uuid4().hex);tmp.write_text(json.dumps(value,indent=2)+'\n');os.chmod(tmp,0o600);os.replace(tmp,p)
def text(p,value,mode=0o644):
 p=P(p);p.parent.mkdir(parents=True,exist_ok=True);tmp=p.with_name('.'+p.name+'.'+uuid.uuid4().hex);tmp.write_text(value);os.chmod(tmp,mode);os.replace(tmp,p)
def link(p,target):
 p=P(p);tmp=p.with_name('.'+p.name+'.'+uuid.uuid4().hex);tmp.symlink_to(target);os.replace(tmp,p)
def sha(p):return hashlib.sha256(P(p).read_bytes()).hexdigest()
def version(v):
 if not re.fullmatch(r'\d+\.\d+\.\d+',v or ''):raise ValueError('Invalid stable release version')
 return tuple(map(int,v.split('.')))
def conf():return read(CFG)
def active():return read(STATE/'active.json')
def command(args,cwd=None,env=None,timeout=120,job=None):
 if job:
  log=JOBS/(job['id']+'.log')
  with log.open('a') as f:
   f.write('\n$ '+' '.join(map(str,args))+'\n');f.flush()
   try:r=subprocess.run(list(map(str,args)),cwd=cwd,env=env,stdout=f,stderr=f,timeout=timeout)
   except subprocess.TimeoutExpired:raise RuntimeError('Timed out: '+str(args[0]))
  if r.returncode:raise RuntimeError('Command failed: '+str(args[0])+'. '+tail(log,3500))
  return ''
 r=subprocess.run(list(map(str,args)),cwd=cwd,env=env,capture_output=True,text=True,timeout=timeout)
 if r.returncode:raise RuntimeError('Command failed: '+str(args[0])+'. '+r.stderr[-2200:])
 return r.stdout+r.stderr
def tail(p,n=20000):
 try:
  with P(p).open('rb') as f:f.seek(0,2);f.seek(max(0,f.tell()-n));return f.read(n).decode(errors='replace')
 except OSError:return ''
def progress(job,label,callback):
 phase={'name':label,'status':'running','started_at':now()};job['checks'].append(phase);save(job)
 try:
  result=callback();phase.update(status='passed',finished_at=now());save(job);return result
 except Exception as e:phase.update(status='failed',finished_at=now(),error=str(e));save(job);raise
def save(job):job['updated_at']=now();atom(JOBS/(job['id']+'.json'),job)
def fetch(url,dest):
 req=urllib.request.Request(url,headers={'User-Agent':'Webmin-ModSecurity-Updater','Accept':'application/vnd.github+json'})
 with urllib.request.urlopen(req,timeout=60) as response:
  total=0
  with P(dest).open('wb') as f:
   while True:
    chunk=response.read(1024*1024)
    if not chunk:break
    total+=len(chunk)
    if total>180*1024*1024:raise RuntimeError('Release archive exceeds size limit')
    f.write(chunk)
def scan():
 c=conf();installed=active()['versions'];data={'checked_at':now(),'installed':installed,'latest':{},'sources':{},'errors':[]}
 for kind,repo,prefix in [('engine','owasp-modsecurity/ModSecurity','v2.' if c['server']=='apache' else 'v3.'),('crs','coreruleset/coreruleset','v')]:
  try:
   req=urllib.request.Request('https://api.github.com/repos/'+repo+'/releases?per_page=50',headers={'User-Agent':'Webmin-ModSecurity-Updater','Accept':'application/vnd.github+json'})
   with urllib.request.urlopen(req,timeout=30) as r:rows=json.load(r)
   releases=[r for r in rows if not r['draft'] and not r['prerelease'] and r['tag_name'].startswith(prefix) and re.fullmatch(r'v\d+\.\d+\.\d+',r['tag_name'])]
   if not releases:raise RuntimeError('No matching stable releases returned')
   release=max(releases,key=lambda r:version(r['tag_name'][1:]));v=release['tag_name'][1:]
   data['latest'][kind]=v;data['sources'][kind]={'url':release['html_url'],'published_at':release['published_at']}
  except Exception as e:data['errors'].append(kind+': '+str(e))
 if data['errors']:
  previous=read(STATE/'releases.json',{})
  for k,v in previous.get('latest',{}).items():
   if k not in data['latest']:data['latest'][k]=v;data.setdefault('stale_components',[]).append(k)
 atom(STATE/'releases.json',data)
 if data['errors']:raise RuntimeError('; '.join(data['errors']))
 return data
def statuses():
 c=conf();a=active();release=read(STATE/'releases.json',{});skips=read(STATE/'skipped.json',{});items=[]
 for kind in ['engine','crs']:
  installed=a['versions'][kind];latest=release.get('latest',{}).get(kind);new=bool(latest and version(latest)>version(installed));skip=skips.get(kind);skipped=bool(new and skip and version(latest)<=version(skip))
  items.append({'component':kind,'installed':installed,'latest':latest,'available':new,'skipped':skipped,'skipped_version':skip,'source':release.get('sources',{}).get(kind,{}),'stale':kind in release.get('stale_components',[])})
 history=sorted([read(p) for p in JOBS.glob('*.json')],key=lambda j:j['created_at'],reverse=True)[:30] if JOBS.exists() else []
 for j in history:
  if j['status'] in ('queued','running'):
   r=subprocess.run(['systemctl','is-active','waf-update-'+j['id']+'.service'],capture_output=True,text=True,timeout=5)
   if r.stdout.strip() not in ('active','activating') and time.time()-P(JOBS/(j['id']+'.json')).stat().st_mtime>45:
    j.update(status='failed',error='Update worker stopped unexpectedly; inspect journal and current release.');save(j)
 running=next((j for j in history if j['status'] in ('queued','running')),None)
 rollback=read(STATE/'ui-rollback.json',{})
 return {'ok':True,'server':c['server'],'components':items,'badge':sum(i['available'] and not i['skipped'] for i in items),'checked_at':release.get('checked_at'),'scan_errors':release.get('errors',[]),'history':history,'job':running,'active':a['versions'],'rollback_available':bool(rollback and rollback.get('after_versions')==a['versions']),'rollback_versions':rollback.get('manifest',{}).get('versions',{}),'rollback_requires_restart':bool(rollback.get('restart'))}
def newjob(req):
 action=req['action'];mode={'updates-scan':'scan','updates-apply':'apply','updates-rollback':'rollback'}[action];c=conf()
 JOBS.mkdir(parents=True,exist_ok=True,mode=0o700)
 with (STATE/'control.lock').open('a') as f:
  fcntl.flock(f,fcntl.LOCK_EX)
  if statuses()['job']:raise ValueError('Another update job is already running')
  kind=req.get('path','');v=req.get('text','');restart=req.get('enabled')=='restart-approved'
  if mode=='apply':
   if kind not in ('engine','crs'):raise ValueError('Choose engine or CRS')
   version(v);release=read(STATE/'releases.json',{})
   if release.get('latest',{}).get(kind)!=v or release.get('errors') or kind in release.get('stale_components',[]):raise ValueError('Scan stable releases successfully before applying this version')
   if version(v)<=version(active()['versions'][kind]):raise ValueError('This version is already installed or older')
   if c['server']=='nginx' and kind=='engine' and not restart:raise ValueError('Nginx engine activation needs an explicitly approved brief restart')
  if mode=='rollback':
   rollback=read(STATE/'ui-rollback.json')
   if not rollback:raise ValueError('No previous dashboard update is available to revert')
   if rollback['after_versions']!=active()['versions']:raise ValueError('Active release changed; rollback must be reviewed again')
   if rollback.get('restart') and not restart:raise ValueError('This engine rollback needs explicit Nginx restart approval')
  ident=datetime.datetime.now().strftime('%Y%m%d%H%M%S')+'-'+uuid.uuid4().hex[:8]
  job={'id':ident,'kind':mode,'component':kind,'version':v,'restart_approved':restart,'admin':req.get('admin','root'),'created_at':now(),'status':'queued','checks':[]};save(job)
  try:command(['systemd-run','--quiet','--collect','--unit=waf-update-'+ident,'--property=Nice=10','--property=IOSchedulingClass=idle','--property=TimeoutStartSec=3600','/usr/bin/python3',__file__,'--worker',ident])
  except Exception as e:job.update(status='failed',error=str(e));save(job);raise
 return {'ok':True,'message':'Update job started','job':job}
def dispatch(req):
 if os.geteuid()!=0:raise ValueError('Administrator privileges required')
 action=req['action'];STATE.mkdir(parents=True,exist_ok=True)
 if action=='updates-status':return statuses()
 if action=='updates-job':
  ident=req.get('id','')
  if not re.fullmatch(r'\d{14}-[a-f0-9]{8}',ident):raise ValueError('Invalid update job')
  j=read(JOBS/(ident+'.json'))
  if not j:raise ValueError('Job not found')
  return {'ok':True,'job':j,'log':tail(JOBS/(ident+'.log'))}
 if action in ('updates-scan','updates-apply','updates-rollback'):return newjob(req)
 if action in ('updates-skip','updates-unskip'):
  kind=req.get('path');v=req.get('text')
  if kind not in ('engine','crs'):raise ValueError('Unknown component')
  with (STATE/'control.lock').open('a') as f:
   fcntl.flock(f,fcntl.LOCK_EX);skips=read(STATE/'skipped.json',{})
   if action=='updates-skip':
    version(v)
    if read(STATE/'releases.json',{}).get('latest',{}).get(kind)!=v:raise ValueError('Release changed; refresh the update list')
    skips[kind]=v
   else:skips.pop(kind,None)
   atom(STATE/'skipped.json',skips)
  return statuses()
 raise ValueError('Unknown update operation')
def signed_source(kind,v,work,job):
 name=('modsecurity-v'+v+'.tar.gz') if kind=='engine' else ('coreruleset-'+v+'-minimal.tar.gz')
 repo='owasp-modsecurity/ModSecurity' if kind=='engine' else 'coreruleset/coreruleset';url='https://github.com/'+repo+'/releases/download/v'+v+'/'+name
 fetch(url,work/name);fetch(url+'.asc',work/(name+'.asc'));gnupg=work/'gnupg';gnupg.mkdir(mode=0o700)
 fingerprint=ENGINE_KEY if kind=='engine' else CRS_KEY
 keyurl='https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x'+fingerprint if kind=='engine' else 'https://coreruleset.org/security.asc'
 fetch(keyurl,work/'release-key.asc');command(['gpg','--homedir',gnupg,'--batch','--import',work/'release-key.asc'],job=job)
 result=command(['gpg','--homedir',gnupg,'--batch','--status-fd','1','--verify',work/(name+'.asc'),work/name])
 if not re.search(r'VALIDSIG '+fingerprint+r'\b',result):raise RuntimeError('Release signature did not match the pinned official signing fingerprint')
 job['archive_sha256']=sha(work/name);job['signing_fingerprint']=fingerprint;save(job)
 dest=work/'source';dest.mkdir()
 with tarfile.open(work/name) as archive:
  # Python 3.11 on older hosts lacks the modern extraction filter.
  for member in archive.getmembers():
   target=(dest/member.name).resolve()
   if not target.is_relative_to(dest.resolve()) or member.isdev() or member.isfifo():raise RuntimeError('Unsafe archive entry')
   if member.issym() and not (target.parent/member.linkname).resolve().is_relative_to(dest.resolve()):raise RuntimeError('Unsafe archive symlink')
   if member.islnk() and not (dest/member.linkname).resolve().is_relative_to(dest.resolve()):raise RuntimeError('Unsafe archive hardlink')
  archive.extractall(dest)
 folders=list(dest.iterdir())
 if len(folders)!=1 or not folders[0].is_dir():raise RuntimeError('Unexpected signed source layout')
 return folders[0]
def migrate_setup(value,v):
 def change(m):
  prefix,items=m.group(1),m.group(2)
  values=items.strip().split()
  if not values:raise RuntimeError('Empty allowed methods/protocols override')
  return prefix+' '.join('|'+x.strip('|')+'|' for x in values)
 value=re.sub(r'(setvar:\s*[\'\"]?tx\.(?:allowed_methods|allowed_http_versions)=)([^\'\"\r\n]+)',change,value)
 value=re.sub(r'(setvar:tx\.crs_setup_version=)\d+',lambda m:m[1]+str(version(v)[0]*1000+version(v)[1]*10+version(v)[2]),value)
 return value
def build(kind,v,source,work,job,c):
 old=active();target=json.loads(json.dumps(old));migrations={};target['versions'][kind]=v
 if kind=='crs':
  dest=P(c['crs_root'])/(v+'-'+job['id'])
  if dest.exists():raise RuntimeError('Version directory already exists; review the previous staging attempt')
  shutil.copytree(source,dest)
  previous=P(c['crs_current']).resolve()
  for p in (previous/'plugins').glob('*'):
   if p.is_file() and p.name.startswith('wordpress-'):shutil.copy2(p,dest/'plugins'/p.name)
  setup=P(c['setup']);oldtext=setup.read_text();newtext=migrate_setup(oldtext,v)
  if oldtext!=newtext:migrations[str(setup)]={'before':oldtext,'after':newtext}
  target['crs_path']=str(dest)
  if c['server']=='apache':
   release=P('/etc/modsecurity/releases')/('engine-'+target['versions']['engine']+'-crs-'+v+'-'+job['id']);release.mkdir(parents=True)
   text(release/'crs-setup.conf',migrate_setup(P(old['loader']).parent.joinpath('crs-setup.conf').read_text(),v))
   shutil.copy2(P(old['loader']).parent/'crs3-compat.conf',release/'crs3-compat.conf')
   loader=P(old['loader']).read_text().replace(str(P(old['loader']).parent),str(release)).replace(str(previous),str(dest))
   text(release/'crs.load',loader);target['loader']=str(release/'crs.load');migrations={}
 elif c['server']=='apache':
  prefix=P('/opt/modsecurity/apache')/(v+'-'+job['id'])
  if prefix.exists():raise RuntimeError('Engine version directory already exists')
  command(['./configure','--with-apxs=/usr/bin/apxs','--with-pcre2=/usr/bin/pcre2-config','--disable-mlogc'],cwd=source,timeout=240,job=job)
  command(['make','-j2'],cwd=source,timeout=1800,job=job);prefix.mkdir(parents=True);shutil.copy2(source/'apache2/.libs/mod_security2.so',prefix/'mod_security2.so');target['module']=str(prefix/'mod_security2.so')
 else:
  prefix=P('/opt/aftech-waf/modsecurity')/(v+'-'+job['id'])
  if prefix.exists():raise RuntimeError('Engine version directory already exists')
  command(['./configure','--prefix='+str(prefix),'--disable-doxygen-doc','--disable-examples'],cwd=source,timeout=240,job=job)
  command(['make','-j2'],cwd=source,timeout=1800,job=job);command(['make','install'],cwd=source,timeout=180,job=job)
  # nginx-dev supplies the installed Nginx headers/configuration for module-only builds.
  package=command(['dpkg-query','-W','-f=${Version}','nginx-dev']).strip();installed=command(['dpkg-query','-W','-f=${Version}','nginx']).strip()
  if package!=installed:raise RuntimeError('nginx-dev must match the installed Nginx package before rebuilding the connector')
  tree=work/'nginx';shutil.copytree('/usr/share/nginx/src',tree)
  connector=P(c['connector_source'])
  if not connector.is_dir():raise RuntimeError('The verified local connector source is missing')
  actual={str(p.relative_to(connector)):sha(p) for p in connector.rglob('*') if p.is_file() and '.git' not in p.parts}
  if actual!=c['connector_source_hashes']:raise RuntimeError('Pinned connector source changed; review it before building')
  env=dict(os.environ,MODSECURITY_INC=str(prefix/'include'),MODSECURITY_LIB=str(prefix/'lib'))
  command(['/bin/bash','-c','source ./conf_flags; ./configure "${NGX_CONF_FLAGS[@]}" --add-dynamic-module="$1" --with-ld-opt="-Wl,-rpath,$2"','--',str(connector),str(prefix/'lib')],cwd=tree,env=env,timeout=180,job=job)
  command(['make','-f','objs/Makefile','modules','-j2'],cwd=tree,env=env,timeout=300,job=job)
  module=P('/opt/aftech-waf/nginx')/('engine-'+v+'-'+job['id'])/'ngx_http_modsecurity_module.so';module.parent.mkdir();shutil.copy2(tree/'objs/ngx_http_modsecurity_module.so',module)
  target['module']=str(module);target['library']=str(prefix/'lib/libmodsecurity.so.3')
 return target,migrations
def manifest(target,c):
 t=json.loads(json.dumps(target));rules=P(t.get('crs_path',c['crs_current'])).resolve();t['crs_path']=str(rules);t['rules_marker']=str(rules/'rules/REQUEST-901-INITIALIZATION.conf')
 files=[P(t['module'])]+list(rules.rglob('*.conf'))
 if c['server']=='apache':files+=[P(t['loader']),P('/usr/share/modsecurity-crs/owasp-crs.load')]+list(P(t['loader']).parent.glob('*.conf'))
 else:files+=[P(t['library']).resolve()]
 t['files']={str(p):sha(p) for p in files if p.is_file()};return t
def policy(c):
 root=P(c.get('rules_config',c['policy']));paths=list(root.glob('*.conf'))
 if c['server']=='apache':
  for folder in ['dashboard-global','dashboard-sites','crs']:paths+=list((root/folder).rglob('*.conf'))
 return {str(p):sha(p) for p in paths if p.is_file()}
def canary(target,migrations,work,c,job):
 folder=work/'canary';folder.mkdir();os.chmod(work,0o755);os.chmod(folder,0o755);www=folder/'www';www.mkdir();text(www/'index.html','WAF maintenance canary\n')
 private=folder/'private';private.mkdir();shutil.chown(private,'www-data','www-data');os.chmod(private,0o700)
 cases=[('/','GET',None,{},False),('/wp-json/','GET',None,{},False),('/wp-admin/admin-ajax.php','POST',b'action=heartbeat&data=normal',{'Content-Type':'application/x-www-form-urlencoded'},False),('/wp-admin/update.php','POST',b'action=update-plugin&plugin=example%2Fexample.php',{'Content-Type':'application/x-www-form-urlencoded'},False),('/wp-json/wp/v2/posts/123','POST',b'{"title":"Canary","content":"<p>Normal article text</p>"}',{'Content-Type':'application/json'},False),('/','PROPFIND',None,{},False),('/?id='+urllib.parse.quote('1 UNION SELECT username,password FROM users --'),'GET',None,{},True),('/?page='+urllib.parse.quote('../../etc/passwd'),'GET',None,{},True),('/?xss='+urllib.parse.quote('<script>alert(1)</script>'),'GET',None,{},True),('/','GET',None,{'X-Waf-Canary-Block':'yes'},True)]
 for case in read('/var/lib/modsecurity-operations/regression.json',{'profiles':[]}).get('profiles',[])[:80]:
  cases.append((case['path'],case['method'],case.get('body','').encode() or None,{'Host':case['domain'],'Content-Type':case.get('content_type','application/x-www-form-urlencoded')},False,case.get('expected','baseline')))
 def request(case):
  path,method,data,headers,attack=case[:5];req=urllib.request.Request('http://127.0.0.1:19082'+path,method=method,data=data,headers={'Host':c['canary_host'],'User-Agent':'WAF-Maintenance-Canary','X-Maintenance-Client':'198.51.100.123',**headers})
  try:
   with urllib.request.urlopen(req,timeout=8) as r:return r.status
  except urllib.error.HTTPError as e:return e.code
 def run_release(selected,isnew):
  release=folder/('new' if isnew else 'old');release.mkdir()
  if c['server']=='nginx':
   main=P('/etc/aftech-waf/main.conf').read_text()
   if isnew:
    main=main.replace(str(P(c['crs_current']).resolve()),selected['crs_path']).replace(c['crs_current'],selected['crs_path'])
    for path,change in migrations.items():
     replacement=release/P(path).name;text(replacement,change['after']);main=main.replace(path,str(replacement))
   text(release/'main.conf',main+'\nSecRuleEngine On\nSecAuditEngine Off\nSecAuditLog '+str(private/'audit.log')+'\nSecTmpDir '+str(private)+'\nSecDataDir '+str(private)+'\nSecRule REQUEST_HEADERS:X-Waf-Canary-Block "@streq yes" "id:2999798,phase:1,deny,status:403,log"\n')
   cfg='load_module '+selected['module']+';\nuser www-data; worker_processes 1; pid '+str(release/'nginx.pid')+'; error_log '+str(private/'error.log')+'; events { worker_connections 32; } http { access_log off; client_max_body_size 100m; server { listen 127.0.0.1:19082; server_name _; root '+str(www)+'; set_real_ip_from 127.0.0.1; real_ip_header X-Maintenance-Client; modsecurity on; modsecurity_rules_file '+str(release/'main.conf')+'; } }\n'
   text(release/'nginx.conf',cfg);args=['/usr/sbin/nginx','-p',str(release)+'/', '-c',str(release/'nginx.conf')]
   command(args+['-t']);args+=['-g','daemon off;']
  else:
   module_root='/usr/lib/apache2/modules/';cfg='ServerRoot '+str(release)+'\nServerName modsecurity-maintenance.invalid\nListen 127.0.0.1:19082\nPidFile '+str(release/'httpd.pid')+'\n'
   for module,file in [('mpm_prefork','mod_mpm_prefork.so'),('authz_core','mod_authz_core.so'),('authz_host','mod_authz_host.so'),('unique_id','mod_unique_id.so'),('dir','mod_dir.so')]:cfg+='LoadModule '+module+'_module '+module_root+file+'\n'
   cfg+='LoadModule security2_module '+selected['module']+'\nUser www-data\nGroup www-data\nStartServers 1\nMaxRequestWorkers 2\nMinSpareServers 1\nMaxSpareServers 2\nErrorLog '+str(private/'error.log')+'\nDocumentRoot '+str(www)+'\nDirectoryIndex index.html\n<Directory '+str(www)+'>\nRequire all granted\n</Directory>\nIncludeOptional /etc/modsecurity/*.conf\nInclude '+selected['loader']+'\nSecRuleEngine On\nSecAuditEngine Off\nSecAuditLog '+str(private/'audit.log')+'\nSecTmpDir '+str(private)+'\nSecDataDir '+str(private)+'\nSecRule REQUEST_HEADERS:X-Waf-Canary-Block "@streq yes" "id:2999798,phase:1,deny,status:403,log"\n'
   text(release/'httpd.conf',cfg);args=['/usr/sbin/apache2','-f',str(release/'httpd.conf')];command(args+['-t']);args+=['-DFOREGROUND']
  with (release/'process.log').open('w') as log:
   # Apache's foreground shutdown can signal its process group. Give each
   # private server its own session so it cannot terminate the update worker.
   proc=subprocess.Popen(args,stdout=log,stderr=log,start_new_session=True)
   try:
    for _ in range(80):
     try:request(cases[0]);break
     except (OSError,urllib.error.URLError):time.sleep(.1)
    else:raise RuntimeError('Private WAF canary did not start: '+tail(private/'error.log',2000))
    return [request(case) for case in cases]
   finally:
    if proc.poll() is None:
     proc.terminate()
     try:proc.wait(timeout=12)
     except subprocess.TimeoutExpired:proc.kill();proc.wait()
 before=run_release(active(),False);after=run_release(target,True);results=[]
 for i,case in enumerate(cases):
  expected=case[5] if len(case)>5 else ('block' if case[4] else 'baseline')
  ok=after[i]==403 if expected=='block' else after[i] in (200,201,202,204,301,302,303,307,308,404,405,501) if expected=='allow' else after[i]==before[i]
  results.append({'domain':case[3].get('Host',c['canary_host']),'expected':expected,'method':case[1],'path':case[0].split('?')[0],'attack':case[4],'before':before[i],'after':after[i],'passed':ok})
 job['canary']=results;save(job)
 if not all(r['passed'] for r in results):raise RuntimeError('Private request checks failed; inspect the per-request results. No production changes were made.')
def fulltest(target,migrations,work,c):
 if c['server']=='apache':
  copy=work/'apache-config';shutil.copytree('/etc/apache2',copy,symlinks=False)
  text(copy/'mods-enabled/security2.load','LoadModule security2_module '+target['module']+'\n')
  security=copy/'mods-enabled/security2.conf';text(security,security.read_text().replace('/usr/share/modsecurity-crs/*.load',target['loader']))
  return command(['/bin/bash','-c','. /etc/apache2/envvars; export APACHE_CONFDIR="$1"; exec /usr/sbin/apache2 -d "$1" -f "$1/apache2.conf" -t','--',str(copy)])
 copy=work/'nginx-config';shutil.copytree('/etc/nginx',copy,symlinks=False)
 for p in copy.rglob('*'):
  if p.is_file():
   try:s=p.read_text()
   except UnicodeError:continue
   s=s.replace('/etc/nginx/',str(copy)+'/').replace(active()['module'],target['module']).replace('/etc/aftech-waf/main.conf',str(copy/'maintenance-main.conf'));text(p,s)
 main=P('/etc/aftech-waf/main.conf').read_text().replace(str(P(c['crs_current']).resolve()),target['crs_path']).replace(c['crs_current'],target['crs_path'])
 for path,change in migrations.items():
  p=copy/('maintenance-'+P(path).name);text(p,change['after']);main=main.replace(path,str(p))
 text(copy/'maintenance-main.conf',main)
 return command(['/usr/sbin/nginx','-t','-c',str(copy/'nginx.conf')])
def probes(c):
 def probe(host):
  r=subprocess.run(['curl','-k','-sS','-I','--max-time','20','--resolve',host+':443:'+c['address'],'-A','WAF-Maintenance-Healthcheck','-o','/dev/null','-w','%{http_code}','https://'+host+'/'],capture_output=True,text=True,timeout=25)
  return host,{'status':r.stdout.strip(),'exit':r.returncode}
 with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:return dict(pool.map(probe,c['health_hosts']))
def select(target,c):
 if c['server']=='apache':link('/usr/lib/apache2/modules/mod_security2.so',target['module']);link('/etc/modsecurity/managed-crs.load',target['loader'])
 else:text('/etc/nginx/modules-enabled/55-mod-http-modsecurity-aftech.conf','load_module '+target['module']+';\n')
 link(c['crs_current'],target['crs_path']);atom(STATE/'active.json',target)
def reload(c,restart,target):
 service='apache2' if c['server']=='apache' else 'nginx';pid=command(['systemctl','show',service,'--property=MainPID','--value']).strip();command(['systemctl','restart' if restart else 'reload',service]);time.sleep(2)
 for _ in range(60):
  current=command(['systemctl','show',service,'--property=MainPID','--value']).strip()
  if current!='0' and (restart or current==pid):
   if c['server']=='nginx' and not restart:time.sleep(3);return
   maps=P('/proc/'+current+'/maps').read_text()
   library_ok=c['server']!='nginx' or str(P(target['library']).resolve()) in maps
   if target['module'] in maps and library_ok:time.sleep(4);return
  time.sleep(1)
 raise RuntimeError('Updated running web-server process did not pass verification')
def activate(target,migrations,c,job,rollback=False,locked=False):
 with (contextlib.nullcontext() if locked else (P(c['policy'])/'management.lock').open('a')) as f:
  if f:fcntl.flock(f,fcntl.LOCK_EX)
  if job.get('tested_policy') and policy(c)!=job['tested_policy']:raise RuntimeError('Website WAF policies changed after testing; retry the update')
  old=active();before=probes(c)
  if not any(v['exit']==0 for v in before.values()):raise RuntimeError('No baseline website could be reached; activation stopped')
  original={p:P(p).read_text() for p in migrations}
  for path,change in migrations.items():
   if original[path]!=change['before']:raise RuntimeError('CRS setup changed during staging; run the update again')
  restart=c['server']=='nginx' and target['versions']['engine']!=old['versions']['engine']
  if restart and not job['restart_approved']:raise RuntimeError('Engine activation requires explicit Nginx restart approval')
  attempted=False
  try:
   for path,change in migrations.items():text(path,change['after'])
   select(target,c);command(['/usr/local/sbin/modsecurity-maintenance','--check']);attempted=True;reload(c,restart,target);after=probes(c)
   for host,value in before.items():
    if value['exit']==0 and (after[host]['exit']!=0 or after[host]['status']!=value['status']):raise RuntimeError('Website response changed for '+host+': '+str(after[host]))
   job['health']={'before':before,'after':after};job['active_versions']=target['versions'];save(job)
   atom(STATE/'ui-rollback.json',{'manifest':old,'after_versions':target['versions'],'migrations':{p:{'before':ch['after'],'after':ch['before']} for p,ch in migrations.items()},'restart':restart,'source_job':job['id']})
  except Exception as failure:
   for path,value in original.items():text(path,value)
   select(old,c);command(['/usr/local/sbin/modsecurity-maintenance','--check'])
   if attempted:reload(c,restart,old)
   job['automatic_rollback']=True;save(job);raise RuntimeError(str(failure)+'; previous release restored')
  for p in P(c['policy']).glob('view-cache-*.json'):p.unlink(missing_ok=True)
def worker(ident):
 job=read(JOBS/(ident+'.json'));c=conf();work=STATE/'staging'/ident;work.mkdir(parents=True,mode=0o700)
 with (STATE/'worker.lock').open('a') as lock:
  try:
   fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB);job['status']='running';save(job)
   if job['kind']=='scan':progress(job,'Scan official stable releases',scan)
   else:
    progress(job,'Verify current WAF integrity and live configuration',lambda:command(['/usr/local/sbin/modsecurity-maintenance','--check']))
    if job['kind']=='rollback':
     r=read(STATE/'ui-rollback.json')
     if r['after_versions']!=active()['versions']:raise RuntimeError('Rollback selection is stale')
     target=r['manifest'];migrations=r['migrations']
     for path,digest in target['files'].items():
      if sha(path)!=digest:raise RuntimeError('Rollback files changed: '+path)
    else:
     source=progress(job,'Download and verify the official release signature',lambda:signed_source(job['component'],job['version'],work,job))
     target,migrations=progress(job,'Prepare versioned rules or build the engine',lambda:build(job['component'],job['version'],source,work,job,c));target=manifest(target,c)
    # Keep dashboard writers/ban synchronisation out of the short validation and
    # activation window. Downloads and long builds happen before taking this lock.
    with (P(c['policy'])/'management.lock').open('a') as management:
     fcntl.flock(management,fcntl.LOCK_EX);snapshot=policy(c)
     progress(job,'Validate all existing website configurations',lambda:fulltest(target,migrations,work,c))
     progress(job,'Compare normal requests and verify attack blocking in isolation',lambda:canary(target,migrations,work,c,job))
     if policy(c)!=snapshot:raise RuntimeError('Website WAF policies changed outside the dashboard while testing; retry the update')
     job['tested_policy']=snapshot;save(job)
     progress(job,'Activate and verify website responses; automatically restore on failure',lambda:activate(target,migrations,c,job,job['kind']=='rollback',locked=True))
   job['status']='succeeded';job['finished_at']=now();save(job)
  except Exception as e:job.update(status='failed',error=str(e),finished_at=now());save(job)
 return 0 if job['status']=='succeeded' else 1
if __name__=='__main__':
 if os.geteuid()!=0:raise SystemExit('Root required')
 if len(sys.argv)>2 and sys.argv[1]=='--worker':raise SystemExit(worker(sys.argv[2]))
 if len(sys.argv)>1 and sys.argv[1]=='--scheduled-scan':
  command(['/usr/local/sbin/modsecurity-maintenance','--check']);scan();print('Release scan completed');raise SystemExit(0)
 try:print(json.dumps(dispatch(json.load(sys.stdin))))
 except Exception as e:print(json.dumps({'ok':False,'error':str(e)}));raise SystemExit(1)

"""Per-website protections, background checks and controlled maintenance."""
import os,re,json,time,uuid,hashlib,ipaddress,subprocess,sqlite3,ssl,socket,pwd,fcntl,shutil,tarfile
from pathlib import Path
from urllib.request import Request,build_opener,HTTPRedirectHandler,urlopen
from urllib.error import HTTPError
from urllib.parse import urlsplit,urljoin,urlencode
from concurrent.futures import ThreadPoolExecutor

DEFAULT={'monitor':False,'check_interval':900,'paths':['/'],'login_protection':False,'login_threshold':3,'login_window':600,'ban_seconds':0,'trusted_ips':[],'admin_restrict':False,'admin_ips':[],'admin_paths':['/admin','/login'],'sensitive_paths':False,'path_traversal':False,'directory_listing':False,'frame_protection':False,'content_type_protection':False,'csp_mode':'off','csp':"default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'self'",'file_editor':False,'pingbacks':False,'application_passwords':False}
SUPPORT={'8.2':'2026-12-31','8.3':'2027-12-31','8.4':'2028-12-31','8.5':'2029-12-31'}
SENSITIVE=r'(?:^|/)(?:\.env(?:\.[^/?]*)?|\.git(?:/|$)|\.svn(?:/|$)|wp-config\.php(?:[.~][^/?]*)?|debug\.log|[^/?]+\.(?:sql|sql\.gz|bak|backup|old))(?:/|$)'

def read(path,default):
 try:return json.loads(Path(path).read_text())
 except FileNotFoundError:return default
def write(path,value):
 path=Path(path);path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
 temp=path.with_name(path.name+'.tmp');temp.write_text(json.dumps(value,indent=2));temp.chmod(0o600);os.replace(temp,path)
def stamp():return time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())
def revision(value):return hashlib.sha256(json.dumps(value,sort_keys=True).encode()).hexdigest()
def canon(host):return str(host).lower().removeprefix('www.')
def profiles(folder):return read(folder/'website-security.json',{})
def merged(profile,wp=False):return {**DEFAULT,**({'admin_paths':['/wp-login.php','/wp-admin']} if wp else {}),**profile.get('settings',{})}
def ips(values):
 if not isinstance(values,list) or len(values)>100:raise ValueError('Use at most 100 IP addresses or CIDR networks')
 try:return list(dict.fromkeys(str(ipaddress.ip_network(v.strip(),strict=False)) for v in values if v.strip()))
 except ValueError:raise ValueError('Invalid IP address or CIDR network')
def contains(ip,networks):
 try:return any(ipaddress.ip_address(ip) in ipaddress.ip_network(n) for n in networks)
 except ValueError:return False

def ban_active(ban):return bool(ban.get('permanent') or ban.get('expires')==0 or ban.get('expires',0)>time.time())

def rule_ips(values):
 # ModSecurity 2 rejects some full-width CIDR masks; a bare IP is equivalent.
 return ','.join(str(ipaddress.ip_network(v).network_address) if ipaddress.ip_network(v).num_addresses==1 else v for v in values)

def render_trusted(rows):
 lines=['# Domain-scoped trusted IPs. This must load before request-blocking rules.']
 for index,(host,row) in enumerate(sorted(rows.items())):
  trusted=merged(row)['trusted_ips']
  if not trusted:continue
  rx=r'^(?:www\.)?'+re.escape(host)+r'(?::[0-9]+)?$'
  number=2750000+index*2;flag='dashtrust_'+str(number)
  lines.extend(['SecRule REQUEST_HEADERS:Host "@rx '+rx+'" "id:'+str(number)+',phase:1,pass,nolog,t:none,t:lowercase,chain"',' SecRule REMOTE_ADDR "@ipMatch '+rule_ips(trusted)+'" "t:none,setvar:tx.'+flag+'=1,ctl:ruleEngine=On"','SecRule TX:'+flag+' "@eq 1" "id:'+str(number+1)+',phase:1,allow,nolog,t:none"'])
 return '\n'.join(lines)+'\n'

def process_login_events(host,profile,events,state,bans):
 settings=merged(profile)
 for event in events:
  address=event.get('ip','')
  try:public=ipaddress.ip_address(address).is_global
  except ValueError:continue
  if not public or contains(address,settings['trusted_ips']+settings['admin_ips']):continue
  recent=state['clients'].setdefault(address,[]);recent[:]=[v for v in recent if v>time.time()-settings['login_window']];recent.append(int(event['time']))
  if len(recent)>=settings['login_threshold'] and not any(b['host']==host and b['ip']==address and ban_active(b) for b in bans):
   permanent=settings['ban_seconds']==0
   bans.append({'host':host,'ip':address,'created':stamp(),'expires':0 if permanent else int(time.time())+settings['ban_seconds'],'permanent':permanent,'reason':str(len(recent))+' failed WordPress logins in '+str(settings['login_window'])+' seconds'})
def validate(value,wp,client,require_current=True):
 if not isinstance(value,dict) or set(value)-set(DEFAULT):raise ValueError('Unknown website-security setting')
 result=merged({'settings':value},wp)
 for key,default in DEFAULT.items():
  if isinstance(default,bool) and not isinstance(result[key],bool):raise ValueError('Invalid on/off value')
 for key,low,high in [('check_interval',300,86400),('login_threshold',3,100),('login_window',60,3600),('ban_seconds',0,2592000)]:
  if not isinstance(result[key],int) or not low<=result[key]<=high:raise ValueError('Invalid '+key+' value')
 if 0<result['ban_seconds']<60:raise ValueError('Temporary blocks must last at least 60 seconds; choose 0 for permanent')
 for key in ('paths','admin_paths'):
  if not isinstance(result[key],list) or not 1<=len(result[key])<=10:raise ValueError('Choose 1–10 URL paths')
  if any(not isinstance(p,str) or not re.fullmatch(r'/[A-Za-z0-9_./%+@=-]{0,180}',p) or '..' in p or p.startswith('//') for p in result[key]):raise ValueError('Use local URL paths without a query or traversal')
 for key in ('trusted_ips','admin_ips'):result[key]=ips(result[key])
 if result['admin_restrict'] and (not result['admin_ips'] or (require_current and not contains(client,result['admin_ips']))):raise ValueError('Include your current dashboard client IP in the admin allowlist before enabling this protection')
 if result['csp_mode'] not in ('off','report','enforce'):raise ValueError('Choose a CSP mode')
 if not isinstance(result['csp'],str) or len(result['csp'])>3000 or any(ord(c)<32 for c in result['csp']) or any(c in result['csp'] for c in ('"','\\','$','{','}')):raise ValueError('Invalid CSP header value')
 if not wp and any(result[k] for k in ('file_editor','pingbacks','application_passwords','login_protection')):raise ValueError('These application controls require a detected WordPress site')
 return result

def context_clean(context):
 host=canon(context['host'])
 if not re.fullmatch(r'[a-z0-9][a-z0-9.-]+\.[a-z]{2,}',host):raise ValueError('Choose a configured website')
 root=Path(context.get('root') or '/nonexistent').resolve()
 if root==Path('/') or not root.is_dir():
  return {**context,'host':host,'root':'','user':'','uid':-1,'gid':-1,'home':'/','wordpress':False}
 owner=pwd.getpwuid(root.stat().st_uid)
 return {**context,'host':host,'root':str(root),'user':owner.pw_name,'uid':owner.pw_uid,'gid':owner.pw_gid,'home':owner.pw_dir,'wordpress':(root/'wp-config.php').is_file() or (root.parent/'wp-config.php').is_file()}

def nginx_waf_bypasses(context):
 rows=[]
 for raw in context.get('config_files',[]):
  path=Path(raw)
  try:text=path.read_text(errors='replace')
  except OSError:continue
  for match in re.finditer(r'(?ms)^\s*location\s+(.+?)\s*\{(.*?)^\s*\}',text):
   if not re.search(r'(?m)^\s*modsecurity\s+off\s*;',match.group(2)):continue
   rows.append({'location':match.group(1).strip()[:240],'source':path.name,'effect':'ModSecurity disabled for this Nginx location'})
 return rows[:50]

def local_waf_exceptions(context):
 source=Path('/etc/aftech-waf/custom-rules.conf')
 try:text=source.read_text(errors='replace')
 except OSError:return []
 marker=canon(context['host']).replace('.',r'\\.')
 rows=[]
 for block in re.split(r'(?m)(?=^SecRule REQUEST_HEADERS:Host)',text):
  if marker not in block:continue
  path=re.search(r'SecRule REQUEST_URI "([^"]+)"',block)
  if 'ctl:ruleRemoveTargetById=' in block:
   rule=re.search(r'ctl:ruleRemoveTargetById=([0-9]+);ARGS:([A-Za-z0-9_.:\[\]-]+)',block)
   effect=('Excludes rule '+rule.group(1)+' input '+rule.group(2)) if rule else 'Excludes one rule target'
  elif 'ctl:ruleEngine=DetectionOnly' in block:effect='CRS detection only for this path'
  else:continue
  rows.append({'path':path.group(1) if path else 'Host-scoped rule','effect':effect,'source':source.name})
 return rows[:50]

def status(folder,context,client=''):
 context=context_clean(context);host=context['host'];profile=profiles(folder).get(host,{})
 config=merged(profile,context['wordpress']);php=str(context.get('php_version',''))
 branch=next(iter(re.findall(r'\b[0-9]+\.[0-9]+\b',php)),'')
 end=SUPPORT.get(branch);unsupported=bool(branch and (tuple(map(int,branch.split('.')))<(8,2) or (end and end<time.strftime('%Y-%m-%d'))))
 bans=[b for b in read(folder/'security-bans.json',[]) if b['host']==host and ban_active(b)]
 inherited_editor=None
 if context['wordpress']:
  for wp_config in (Path(context['root'])/'wp-config.php',Path(context['root']).parent/'wp-config.php'):
   if wp_config.is_file():
    found=re.search(r"define\s*\(\s*['\"]DISALLOW_FILE_EDIT['\"]\s*,\s*(true|false)\s*\)",wp_config.read_text(errors='replace'),re.I)
    if found:inherited_editor=found.group(1).lower()=='true'
    break
 return {'ok':True,'host':host,'settings':config,'revision':revision(profile),'wordpress':context['wordpress'],'app_type':context.get('app_type','Other / undetermined'),'worker_status':read(folder/'security-worker-status.json',{}),'php':php,'php_support_end':end,'php_unsupported':unsupported,'inherited_file_editor_disabled':inherited_editor,'client_ip':client,'health':read(folder/'security-health.json',{}).get(host),'software':read(folder/'security-software.json',{}).get(host),'bans':bans,'jobs':job_list(folder,host),'changes':change_list(folder,host),'software_backups':software_backups(folder,host),'php_candidates':php_candidates(context),'nginx_waf_bypasses':nginx_waf_bypasses(context),'local_waf_exceptions':local_waf_exceptions(context),'scope':context.get('scope','This hostname and its www alias'),'notes':['Per-site login bans are independent of inherited Fail2ban/CrowdSec and existing global WAF bans.','CSP can affect scripts, fonts and payment integrations; start in report-only mode.','Application controls take effect when WordPress loads. Existing hardening from other plugins or wp-config.php is not disabled when a dashboard switch is off.','Managed controls shown off do not disable inherited CRS detections or other security plugins.']}

def render_waf(all_profiles,bans):
 lines=['# Host-scoped dashboard website protections.']
 for host,p in sorted(all_profiles.items()):
  s=merged(p);base=p['base'];rx=r'^(?:www\.)?'+re.escape(host)+r'(?::[0-9]+)?$';flag='dashsite_'+str(base)
  def guard(number,conditions,message):
   lines.append('SecRule REQUEST_HEADERS:Host "@rx '+rx+'" "id:'+str(number)+',phase:1,pass,nolog,t:none,t:lowercase,chain"')
   for variable,operator in conditions[:-1]:lines.append(' SecRule '+variable+' "'+operator+'" "t:none,chain"')
   variable,operator=conditions[-1];lines.append(' SecRule '+variable+' "'+operator+'" "t:none,t:urlDecodeUni,setvar:tx.'+flag+'=1,ctl:ruleEngine=On"')
   lines.append('SecRule TX:'+flag+' "@eq 1" "id:'+str(number+1)+",phase:1,deny,status:403,log,msg:'Website security: "+message+"',tag:'dashboard/site-security'\"")
  if s['sensitive_paths']:guard(base,[('REQUEST_FILENAME','@rx (?i)'+SENSITIVE)],'Sensitive file access')
  if s['path_traversal']:guard(base+4,[('REQUEST_URI',r'@rx ^[^?]*[.][.](?:/|\x5c)')],'Path traversal attempt')
  if s['admin_restrict']:
   paths=[]
   for path in s['admin_paths']:
    part=re.escape(path.rstrip('/'))
    paths.append(part+(r'(?:/(?!admin-ajax\.php(?:/|$)|admin-post\.php(?:/|$)).*)?' if path.rstrip('/')=='/wp-admin' else r'(?:/.*)?'))
   guard(base+2,[('REQUEST_FILENAME','@rx ^(?:'+'|'.join(paths)+')$'),('REMOTE_ADDR','!@ipMatch '+rule_ips(s['admin_ips']))],'Admin IP restriction')
 for index,ban in enumerate(b for b in bans if ban_active(b)):
  host=ban['host'];rx=r'^(?:www\.)?'+re.escape(host)+r'(?::[0-9]+)?$';number=2700000+index*2;flag='dashban_'+str(number)
  lines.append('SecRule REQUEST_HEADERS:Host "@rx '+rx+'" "id:'+str(number)+',phase:1,pass,nolog,t:none,t:lowercase,chain"')
  if ban.get('permanent') or ban.get('expires')==0:lines.append(' SecRule REMOTE_ADDR "@ipMatch '+ban['ip']+'" "t:none,setvar:tx.'+flag+'=1,ctl:ruleEngine=On"')
  else:lines.extend([' SecRule REMOTE_ADDR "@ipMatch '+ban['ip']+'" "t:none,chain"',' SecRule TIME_EPOCH "@lt '+str(int(ban['expires']))+'" "t:none,setvar:tx.'+flag+'=1,ctl:ruleEngine=On"'])
  lines.append('SecRule TX:'+flag+' "@eq 1" "id:'+str(number+1)+",phase:1,deny,status:403,log,msg:'Website security: Domain IP ban',tag:'dashboard/site-security'\"")
 return '\n'.join(lines)+'\n'

def mu_plugin(settings,host_settings=None):
 values={k:settings[k] for k in ('file_editor','pingbacks','application_passwords')}
 if host_settings:values={'__hosts':host_settings}
 payload=__import__('base64').b64encode(json.dumps(values).encode()).decode()
 return """<?php
/* Dashboard-managed controls. PHP 5.6 compatible. No credentials are recorded. */
if (!defined('ABSPATH')) { exit; }
$dashboard_controls = json_decode(base64_decode('"""+payload+"""'), true);
if (isset($dashboard_controls['__hosts'])) {
 $dashboard_host = isset($_SERVER['HTTP_HOST']) ? strtolower(preg_replace('/:[0-9]+$/', '', $_SERVER['HTTP_HOST'])) : '';
 $dashboard_host = preg_replace('/^www\\./', '', $dashboard_host);
 $dashboard_controls = isset($dashboard_controls['__hosts'][$dashboard_host]) ? $dashboard_controls['__hosts'][$dashboard_host] : array();
}
if (!function_exists('dashboard_site_ip_trusted')) {
 function dashboard_site_ip_trusted($ip, $networks) {
  $packed = @inet_pton($ip); if ($packed === false) { return false; }
  foreach ($networks as $network) {
   $parts = explode('/', $network, 2); $base = @inet_pton($parts[0]);
   if ($base === false || strlen($base) !== strlen($packed)) { continue; }
   $bits = isset($parts[1]) ? (int)$parts[1] : strlen($packed) * 8;
   $bytes = (int)floor($bits / 8); $rest = $bits % 8;
   if (substr($base, 0, $bytes) !== substr($packed, 0, $bytes)) { continue; }
   if (!$rest || ((ord($base[$bytes]) ^ ord($packed[$bytes])) & (255 << (8 - $rest))) === 0) { return true; }
  }
  return false;
 }
}
if (!empty($dashboard_controls['trusted_ips']) && dashboard_site_ip_trusted(isset($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : '', $dashboard_controls['trusted_ips'])) { $dashboard_controls = array(); }
if (!empty($dashboard_controls['file_editor'])) {
 if (!defined('DISALLOW_FILE_EDIT')) { define('DISALLOW_FILE_EDIT', true); }
 add_filter('map_meta_cap', function($caps, $cap) {
  if (in_array($cap, array('edit_themes','edit_plugins','edit_files'), true)) { return array('do_not_allow'); }
  return $caps;
 }, 100, 2);
}
if (!empty($dashboard_controls['pingbacks'])) {
 add_filter('xmlrpc_methods', function($methods) { unset($methods['pingback.ping']); unset($methods['pingback.extensions.getPingbacks']); return $methods; }, 100);
}
if (!empty($dashboard_controls['application_passwords'])) {
 add_filter('wp_is_application_passwords_available', '__return_false', 100);
}
if (!empty($dashboard_controls['login_protection']) && !empty($dashboard_controls['observer_key']) && function_exists('syslog')) {
 add_action('wp_login_failed', function($username) use ($dashboard_controls) {
  $ip = isset($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : '';
  if (!filter_var($ip, FILTER_VALIDATE_IP)) { return; }
  $host = isset($_SERVER['HTTP_HOST']) ? strtolower(preg_replace('/:[0-9]+$/', '', $_SERVER['HTTP_HOST'])) : '';
  $host = preg_replace('/^www\\./', '', $host);
  $event = array('host'=>$host, 'ip'=>$ip, 'time'=>time(), 'event'=>uniqid('',true), 'username'=>substr(preg_replace('/[\\x00-\\x1F]/', '', (string)$username),0,128), 'legacy'=>!empty($dashboard_controls['legacy_observer']));
  $encoded = base64_encode(json_encode($event)); $signature = hash_hmac('sha256',$encoded,$dashboard_controls['observer_key']);
  openlog('dashboard-site-login', LOG_PID, LOG_AUTHPRIV); syslog(LOG_WARNING,'failed '.$encoded.' '.$signature); closelog();
 }, 20, 1);
}
"""

def file_value(path):return path.read_text() if path.exists() else None
def atomic(path,text,mode=0o600,uid=0,gid=0):
 path=Path(path)
 if not path.is_absolute() or '..' in path.parts:raise ValueError('Use an absolute validated configuration path')
 parent=os.open('/',os.O_RDONLY|os.O_DIRECTORY)
 temp='.dashboard-'+uuid.uuid4().hex
 try:
  for part in path.parent.parts[1:]:
   try:child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent)
   except FileNotFoundError:
    os.mkdir(part,0o755 if path.suffix=='.php' else 0o700,dir_fd=parent)
    if path.suffix=='.php':os.chown(part,uid,gid,dir_fd=parent,follow_symlinks=False)
    child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent)
   os.close(parent);parent=child
  fd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode,dir_fd=parent)
  with os.fdopen(fd,'w') as stream:stream.write(text);stream.flush();os.fchmod(stream.fileno(),mode);os.fchown(stream.fileno(),uid,gid)
  os.replace(temp,path.name,src_dir_fd=parent,dst_dir_fd=parent)
 finally:
  try:os.unlink(temp,dir_fd=parent)
  except FileNotFoundError:pass
  os.close(parent)
def native_test(engine):
 return subprocess.run(['nginx','-t'] if engine=='nginx' else ['apache2ctl','configtest'],capture_output=True,text=True,timeout=60)
def transaction(folder,engine,files,req,context,extra=None):
 files={p:text for p,text in files.items() if file_value(p)!=text}
 contexts=[context,*[r['context'] for r in profiles(folder).values()]]
 def owner_for(path):
  return next((c for c in contexts if c.get('root') and path.is_relative_to(Path(c['root']))),context)
 before={str(p):{'text':file_value(p),'mode':p.stat().st_mode&0o777 if p.exists() else (0o644 if p.suffix=='.php' else 0o600),'uid':p.stat().st_uid if p.exists() else (context['uid'] if p.suffix=='.php' else 0),'gid':p.stat().st_gid if p.exists() else (context['gid'] if p.suffix=='.php' else 0)} for p in files}
 key=uuid.uuid4().hex;entry={'id':key,'host':context['host'],'time':stamp(),'action':req['action'],'admin':req.get('admin','root'),'before':before,'after':{str(p):v for p,v in files.items()},'extra':extra or {}}
 write(folder/'security-changes'/(key+'.json'),entry)
 def restore():
  for name,state in before.items():
   p=Path(name)
   if state['text'] is None:p.unlink(missing_ok=True)
   else:atomic(p,state['text'],state['mode'],state['uid'],state['gid'])
 try:
  for p,text in files.items():
   old=before[str(p)];mode=0o640 if p.suffix=='.php' else old['mode'];owner=owner_for(p);atomic(p,text,mode,owner['uid'] if p.suffix=='.php' else old['uid'],owner['gid'] if p.suffix=='.php' else old['gid'])
   if p.suffix=='.php':
    php='/usr/bin/php'+context.get('php_version','').split(',')[0]
    if not Path(php).is_file():php='/usr/bin/php'
    check=subprocess.run([php,'-l',str(p)],capture_output=True,text=True,timeout=20)
    if check.returncode:raise ValueError('PHP rejected the managed control; prior files restored')
  if extra and extra.get('fpm'):
   fpm=extra['fpm'];check=subprocess.run(['/usr/sbin/php-fpm'+fpm,'-t'],capture_output=True,text=True,timeout=30)
   if check.returncode:raise ValueError('Target PHP-FPM rejected its pool configuration')
   reload=subprocess.run(['systemctl','reload','php'+fpm+'-fpm'],capture_output=True,timeout=30)
   if reload.returncode:raise ValueError('Target PHP-FPM could not reload')
  check=native_test(engine)
  if check.returncode:raise ValueError('Web server rejected this change: '+check.stderr[-1500:])
  for version in {owner_for(p).get('php_version','').split(',')[0] for p in files if p.suffix=='.php'}:
   if re.fullmatch(r'[0-9]+\.[0-9]+',version):
    if subprocess.run(['systemctl','is-active','--quiet','php'+version+'-fpm'],capture_output=True,timeout=10).returncode==0:
     refreshed=subprocess.run(['systemctl','reload','php'+version+'-fpm'],capture_output=True,timeout=45)
     if refreshed.returncode:raise ValueError('PHP-FPM could not reload its managed application controls')
  reload=subprocess.run(['systemctl','reload','nginx' if engine=='nginx' else 'apache2'],capture_output=True,text=True,timeout=60)
  if reload.returncode:raise ValueError('Web server reload failed; prior files restored')
 except Exception:
  restore()
  for version in {owner_for(p).get('php_version','').split(',')[0] for p in files if p.suffix=='.php'}:
   if re.fullmatch(r'[0-9]+\.[0-9]+',version):subprocess.run(['systemctl','reload','php'+version+'-fpm'],capture_output=True,timeout=45)
  if extra and extra.get('fpm'):subprocess.run(['systemctl','reload','php'+extra['fpm']+'-fpm'],capture_output=True,timeout=30)
  native_test(engine);subprocess.run(['systemctl','reload','nginx' if engine=='nginx' else 'apache2'],capture_output=True,timeout=60)
  entry['failed']=True;write(folder/'security-changes'/(key+'.json'),entry);raise
 entry['revision']=revision({str(p):file_value(p) for p in files});write(folder/'security-changes'/(key+'.json'),entry)
 with (folder/'dashboard-history.jsonl').open('a') as audit:
  audit.write(json.dumps({'time':stamp(),'action':req['action'],'admin':req.get('admin','system'),'reason':req.get('reason',''),'details':{'domain':context['host'],'checkpoint':key,'files':[str(p) for p in files]}})+'\n')
 (folder/'dashboard-history.jsonl').chmod(0o600)
 return key

def change_list(folder,host):
 rows=[]
 for p in (folder/'security-changes').glob('*.json'):
  r=read(p,{})
  if r.get('host')==host and not r.get('failed'):rows.append({k:r[k] for k in ('id','host','time','action','admin')})
 return sorted(rows,key=lambda r:r['time'],reverse=True)[:30]
def software_backups(folder,host):
 rows=[]
 for p in (folder/'software-backups').glob('*/manifest.json'):
  r=read(p,{})
  if r.get('plan',{}).get('host')==host:rows.append({'id':p.parent.name,'time':r['time'],'kind':r['plan']['kind'],'name':r['plan']['name'],'version':r['plan']['version']})
 return sorted(rows,key=lambda r:r['time'],reverse=True)[:20]
def php_candidates(context):
 handler=context.get('php_handler','');current=context.get('php_version','').split(',')[0];source=None
 for path in Path('/etc/php').glob('*/fpm/pool.d/*.conf'):
  text=path.read_text(errors='replace');listen=re.search(r'(?m)^\s*listen\s*=\s*([^;\r\n]+)',text);user=re.search(r'(?m)^\s*user\s*=\s*([^;\r\n]+)',text)
  if listen and user and user.group(1).strip()==context['user'] and listen.group(1).strip() in handler:source=(path,text,listen.group(1).strip());break
 if not source:return []
 result=[];old,text,oldlisten=source
 for directory in sorted(Path('/etc/php').glob('*/fpm/pool.d')):
  version=directory.parts[3]
  if version==current or version not in SUPPORT:continue
  active=subprocess.run(['systemctl','is-active','--quiet','php'+version+'-fpm'],capture_output=True,timeout=5).returncode==0
  if Path('/usr/sbin/php-fpm'+version).exists():result.append({'version':version,'available':active,'pool_exists':(directory/old.name).exists(),'pool_name':old.name,'old_listen':oldlisten,'source_pool':str(old),'message':'Existing pool' if (directory/old.name).exists() else 'A matching pool will be created and validated'})
 return result

def php_compatibility(folder,context,version):
 candidate=next((r for r in php_candidates(context) if r['version']==version and r['available']),None)
 if not candidate:raise ValueError('Choose an active, supported PHP-FPM version')
 php=Path('/usr/bin/php'+version);root=Path(context['root']);count=0;errors=[];started=time.time()
 for path in root.rglob('*.php'):
  if path.is_symlink() or any(part in ('node_modules','uploads','cache','.git') for part in path.relative_to(root).parts):continue
  if count>=2500 or time.time()-started>180:raise ValueError('Syntax scan exceeded its bound; use a staging migration for this installation')
  check=subprocess.run(['/usr/sbin/runuser','-u',context['user'],'--',str(php),'-l',str(path)],capture_output=True,text=True,timeout=10);count+=1
  if check.returncode:errors.append({'file':str(path.relative_to(root)),'error':(check.stdout+check.stderr)[-700:]})
  if len(errors)>=20:break
 plan={'id':uuid.uuid4().hex,'host':context['host'],'created':time.time(),'version':version,'candidate':candidate,'checked_files':count,'errors':errors,'context':context,'note':'Syntax compatibility is not a complete application/plugin runtime test. A post-change public health check and rollback remain necessary.'}
 write(folder/'php-plans'/(plan['id']+'.json'),plan)
 return {k:v for k,v in plan.items() if k not in ('candidate','context')}

def php_switch(folder,engine,context,plan):
 candidate=next((r for r in php_candidates(context) if r['version']==plan['version'] and r['available']),None)
 if not candidate or plan.get('errors') or time.time()-plan['created']>900:raise ValueError('Run a fresh successful PHP compatibility scan')
 old=candidate['old_listen'];newpool=Path('/etc/php')/plan['version']/'fpm/pool.d'/candidate['pool_name'];files={}
 if newpool.exists():
  target_text=newpool.read_text();target_user=re.search(r'(?m)^\s*user\s*=\s*([^;\r\n]+)',target_text)
  if not target_user or target_user.group(1).strip()!=context['user']:raise ValueError('The target PHP pool belongs to a different website user')
  found=re.search(r'(?m)^\s*listen\s*=\s*([^;\r\n]+)',target_text);new=found.group(1).strip() if found else ''
 else:
  new='/run/php/dashboard-'+plan['version']+'-'+hashlib.sha256(context['host'].encode()).hexdigest()[:12]+'.sock'
  text=Path(candidate['source_pool']).read_text();text=re.sub(r'(?m)^(\s*listen\s*=)[^;\r\n]+',r'\g<1> '+new,text);files[newpool]=text
 if not new or not re.fullmatch(r'[A-Za-z0-9_./:@-]+',new):raise ValueError('Unsupported target PHP listener')
 for name in context.get('config_files',[]):
  path=Path(name);text=path.read_text()
  if engine=='nginx':
   for start,end in reversed(list(nginx_blocks(text))):
    block=text[start:end]
    if re.search(r'\bserver_name\s+[^;]*\b'+re.escape(context['host'])+r'\b',block):text=text[:start]+block.replace(old,new)+text[end:]
  else:text=text.replace(old,new)
  if text!=path.read_text():files[path]=text
 if not any(p!=newpool for p in files):raise ValueError('This site inherits its PHP handler from another file. Review its server configuration before switching.')
 with (folder/'management.lock').open('a') as lock:
  fcntl.flock(lock,fcntl.LOCK_EX)
  change=transaction(folder,engine,files,{'action':'security-php-switch','admin':'dashboard'},context,{'fpm':plan['version']})
 return {'message':'PHP handler changed after pool/server validation','change_id':change,'health':health(folder,context)}

def headers(settings):
 values={}
 if settings['frame_protection']:values['X-Frame-Options']='SAMEORIGIN'
 if settings['content_type_protection']:values['X-Content-Type-Options']='nosniff'
 if settings['csp_mode']!='off':values['Content-Security-Policy'+('-Report-Only' if settings['csp_mode']=='report' else '')]=settings['csp']
 return values

def nginx_blocks(text):
 """Locate balanced server blocks, ignoring quoted strings and comments."""
 token=re.compile(r'#[^\n]*|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[{}]|[A-Za-z_][A-Za-z0-9_]*')
 stack=[];last=''
 for match in token.finditer(text):
  value=match.group()
  if value.startswith(('#','"',"'")):continue
  if value=='{':stack.append((last,match.start()))
  elif value=='}' and stack:
   kind,start=stack.pop()
   if kind=='server':yield start,match.end()
  else:last=value

def nginx_header_directives(text,target_depth=None,name='add_header'):
 result=[];depth=0;quote=None;escape=False;comment=False;statement=''
 for c in text:
  if comment:
   if c=='\n':comment=False
   continue
  if escape:statement+=c;escape=False;continue
  if quote:
   statement+=c
   if c=='\\':escape=True
   elif c==quote:quote=None
   continue
  if c=='#':comment=True;continue
  if c in ('"',"'"):quote=c;statement+=c;continue
  if c=='{':depth+=1;statement='';continue
  if c=='}':depth-=1;statement='';continue
  if c==';':
   if re.match(r'^\s*'+re.escape(name)+r'\s',statement) and (target_depth is None or depth==target_depth):result.append(statement.strip()+';')
   statement='';continue
  statement+=c
 return result

def nginx_parent_headers():
 seen=set();result=[]
 def visit(path):
  path=path.resolve()
  if path in seen or not path.is_file():return
  seen.add(path);text=path.read_text()
  for start,end in reversed(list(nginx_blocks(text))):text=text[:start]+text[end:]
  result.extend(nginx_header_directives(text))
  for pattern in re.findall(r'\binclude\s+([^;\s]+)\s*;',text):
   import glob
   value=pattern if pattern.startswith('/') else '/etc/nginx/'+pattern
   for name in glob.glob(value):
    if '/site-security/' not in name:visit(Path(name))
 visit(Path('/etc/nginx/nginx.conf'));return list(dict.fromkeys(result))

def nginx_files(folder,all_profiles):
 result={};inherited_headers=nginx_parent_headers();maps=['# Host-scoped dashboard response headers. Empty values are not sent.']
 for p in Path('/etc/nginx/sites-enabled').glob('*'):
  if not p.is_file():continue
  real=p.resolve();text=result.get(real,p.read_text())
  for start,end in reversed(list(nginx_blocks(text))):
   block=text[start:end];names={h for v in re.findall(r'\bserver_name\s+([^;]+);',block) for h in v.split()}
   matched=[(host,row) for host,row in all_profiles.items() if host in names or 'www.'+host in names]
   if not matched:continue
   # Remove the previous generated includes, including location copies.
   block=re.sub(r'\n[ \t]*include [^;\n]+; # dashboard-(?:security-|site-headers-)[^\n]+\n','\n',block)
   for host,row in matched:
    auto_marker='# dashboard-security-original-autoindex-on-'+host
    block=re.sub(re.escape(auto_marker)+r'\n[ \t]*autoindex off;', 'autoindex on;',block)
    block=re.sub(r'\n[ \t]*autoindex off; # dashboard-security-index-'+re.escape(host)+r'\n','\n',block)
   existing=nginx_header_directives(block,1)
   values={host:headers(merged(row)) for host,row in matched}
   keys=sorted({key for headers_ in values.values() for key in headers_})
   token=hashlib.sha256((str(real)+'|'+','.join(sorted(names))).encode()).hexdigest()[:18]
   marker='# dashboard-site-headers-'+token
   snippet=folder/'site-security'/('headers-block-'+token+'.conf')
   additions={};location_additions={}
   for key in keys:
    native=[line for line in (existing or inherited_headers) if re.match(r'add_header\s+'+re.escape(key)+r'\b',line,re.I)]
    if native:
     if key.startswith('Content-Security-Policy'):raise ValueError('This website already defines a native CSP. Review that policy before replacing it.')
    variable='$dsh_'+hashlib.sha256((token+'|'+key).encode()).hexdigest()[:16]
    maps.append('map $host '+variable+' {\n default "";')
    for host,row in matched:
     if key in values[host]:
      for name in (host,'www.'+host):
       if name in names:maps.append(' "'+name+'" "'+values[host][key]+'";')
    maps.append('}')
    location_additions[key]='add_header '+key+' '+variable+' always;'
    if not native:additions[key]=location_additions[key]
   lines=['# Managed hostname-specific security headers']
   if location_additions:
    # A new server-level add_header cancels HTTP inheritance on Nginx 1.24.
    if additions and not existing:lines.extend(line for line in inherited_headers if not any(re.match(r'add_header\s+'+re.escape(k)+r'\b',line,re.I) for k in additions))
    lines.extend(additions.values())
    result[snippet]='\n'.join(lines)+'\n'
    # Locations that already define headers need only the additional keys.
    for location in reversed(list(re.finditer(r'\blocation\b[^{}]*\{',block))):
     loc_start=location.end();depth=1;loc_end=loc_start;quote=None;escape=False;comment=False
     while loc_end<len(block) and depth:
      char=block[loc_end]
      if comment:
       if char=='\n':comment=False
      elif escape:escape=False
      elif quote:
       if ord(char)==92:escape=True
       elif char==quote:quote=None
      elif char=='#':comment=True
      elif char in ('"',"'"):quote=char
      elif char=='{':depth+=1
      elif char=='}':depth-=1
      loc_end+=1
     body=block[loc_start:loc_end-1];own=nginx_header_directives(body,0)
     if own:
      extras=[line for key,line in location_additions.items() if not any(re.match(r'add_header\s+'+re.escape(key)+r'\b',original,re.I) for original in own)]
      if extras:
       loc_snippet=folder/'site-security'/('headers-location-'+token+'-'+str(loc_start)+'.conf');result[loc_snippet]='\n'.join(extras)+'\n'
       block=block[:loc_start]+'\n include '+str(loc_snippet)+'; '+marker+'\n'+block[loc_start:]
    if additions:block=block[0]+'\n include '+str(snippet)+'; '+marker+'\n'+block[1:]
   else:result[snippet]='# No additional response headers enabled\n'
   listing=[(host,row) for host,row in matched if merged(row)['directory_listing']]
   if listing:
    # Shared HTTP redirect blocks never produce a directory listing; leave them intact.
    redirects=nginx_header_directives(block,1,'return')
    redirect_only=any(re.match(r'return\s+(?:301|302|307|308)\b',line) for line in redirects)
    aliases={prefix+'.'+host:host for host,row in matched for prefix in ('mail','webmail','admin','autoconfig','autodiscover')}
    other={aliases.get(n,canon(n)) for n in names if re.fullmatch(r'[a-z0-9][a-z0-9.-]+\.[a-z]{2,}',n)}
    enabled={host for host,row in listing}
    if not redirect_only:
     if other-enabled:raise ValueError('Directory listings share a serving block with other websites. Enable this control for all its hostnames together; response headers and other protections can be changed independently.')
     host=listing[0][0];auto_marker='# dashboard-security-original-autoindex-on-'+host
     block=re.sub(r'\bautoindex\s+on;',auto_marker+'\n autoindex off;',block)
     if not nginx_header_directives(block,1,'autoindex'):block=block[0]+'\n autoindex off; # dashboard-security-index-'+host+'\n'+block[1:]
   text=text[:start]+block+text[end:]
  if text!=p.read_text():result[real]=text
 result[Path('/etc/nginx/conf.d/00-dashboard-security-maps.conf')]='\n'.join(maps)+'\n'
 return result


def inject_nginx_header_locations(block,snippet,marker):
 # Work on balanced location blocks; only locations defining their own headers need a copy.
 matches=list(re.finditer(r'\blocation\b[^{}]*\{',block))
 for m in reversed(matches):
  start=m.end();depth=1;end=start;quoted=None;escape=False
  while end<len(block) and depth:
   c=block[end]
   if escape:escape=False
   elif c=='\\':escape=True
   elif quoted:
    if c==quoted:quoted=None
   elif c in ('"',"'"):quoted=c
   elif c=='{':depth+=1
   elif c=='}':depth-=1
   end+=1
  body=block[start:end-1]
  if re.search(r'(?m)^\s*add_header\s',body):block=block[:start]+'\n include '+snippet+'; '+marker+'\n'+block[start:]
 return block

def apache_files(all_profiles):
 lines=['# Dashboard-managed website headers and directory listing controls']
 for host,row in sorted(all_profiles.items()):
  s=merged(row);condition=r"(?:www\.)?"+re.escape(host)+r"(?::[0-9]+)?"
  values=headers(s)
  if values:
   lines.append('<If "%{HTTP_HOST} =~ m#^'+condition+'$#i">')
   for key,value in values.items():
    escaped=value.replace('%','%%')
    lines.extend([' Header onsuccess unset '+key,' Header always set '+key+' "'+escaped+'"'])
   lines.append('</If>')
  if s['directory_listing']:
   root=row['context']['root']
   if any(c in root for c in '"\r\n'):raise ValueError('Unsupported document-root path')
   lines.extend(['<DirectoryMatch "^'+re.escape(root)+r'(?:/|$)">',' Options -Indexes','</DirectoryMatch>'])
 return {Path('/etc/apache2/conf-available/zz-dashboard-site-security.conf'):'\n'.join(lines)+'\n'}

def all_files(folder,engine,rows,bans):
 files={folder/'website-security.json':json.dumps(rows,indent=2),folder/'security-bans.json':json.dumps(bans,indent=2),folder/'website-security.conf':render_waf(rows,bans)}
 files[folder/'site-trusted-ips.conf' if engine=='nginx' else Path('/etc/modsecurity/000-dashboard-trusted-ips.conf')]=render_trusted(rows)
 files.update(nginx_files(folder,rows) if engine=='nginx' else apache_files(rows))
 roots={}
 for host,row in rows.items():
  ctx=row['context']
  if ctx.get('wordpress') and Path(ctx['root']).is_dir():
   target=Path(ctx['root'])/'wp-content/mu-plugins/dashboard-site-controls.php'
   if not target.resolve().is_relative_to(Path(ctx['root']).resolve()):raise ValueError('The WordPress control directory points outside this document root')
   config={k:merged(row)[k] for k in ('file_editor','pingbacks','application_passwords','login_protection','trusted_ips')}
   config['observer_key']=row.get('observer_key','')
   config['legacy_observer']=any('wp_login_failed' in p.read_text(errors='replace') and any(tag in p.read_text(errors='replace') for tag in ('aftech-wordpress','apache-wordpress')) for p in (Path(ctx['root'])/'wp-content/mu-plugins').glob('*.php') if p.name!='dashboard-site-controls.php' and p.stat().st_size<100000)
   roots.setdefault(target,{})[host]=config
 for target,configs in roots.items():files[target]=mu_plugin(DEFAULT,configs)
 return files

def save(folder,engine,context,req):
 context=context_clean(context);host=context['host'];rows=profiles(folder);old=rows.get(host,{})
 if req.get('base_hash')!=revision(old):raise ValueError('Website controls changed. Reload this protection panel.')
 requested=json.loads(req.get('text','{}'));prior=old.get('settings',{})
 value=validate(requested,context['wordpress'],req.get('client_ip',''),not prior.get('admin_restrict') or requested.get('admin_ips')!=prior.get('admin_ips'))
 if value['directory_listing'] and not context['root']:raise ValueError('Directory-listing controls require a local document root; this site appears to proxy an application')
 if value['login_protection'] and not old.get('settings',{}).get('login_protection'):
  cursor=0
  if (folder/'activity.sqlite').exists():
   with sqlite3.connect(folder/'activity.sqlite') as db:cursor=db.execute('SELECT COALESCE(MAX(rowid),0) FROM events').fetchone()[0]
 else:cursor=old.get('login_cursor',0)
 base=old.get('base') or 2450000+32*len(rows)
 if base>=2490000:raise ValueError('Website policy capacity reached')
 if value['login_protection'] and not Path('/var/log/auth.log').is_file():raise ValueError('The failed-login observer requires the server auth log; configure that log before enabling this control')
 rows[host]={'settings':value,'context':context,'base':base,'updated':stamp(),'login_cursor':cursor,'enabled_epoch':old.get('enabled_epoch',int(time.time())) if old.get('settings',{}).get('login_protection') else int(time.time()),'observer_key':old.get('observer_key') or uuid.uuid4().hex+uuid.uuid4().hex}
 bans=read(folder/'security-bans.json',[])
 if not value['login_protection']:bans=[b for b in bans if b['host']!=host or b.get('manual')]
 bans=[b for b in bans if b['host']!=host or not contains(b['ip'],value['trusted_ips'])]
 files=all_files(folder,engine,rows,bans)
 windows=read(folder/'security-login-windows.json',{})
 if host in windows:
  windows[host]['clients']={ip:v for ip,v in windows[host].get('clients',{}).items() if not contains(ip,value['trusted_ips'])}
  files[folder/'security-login-windows.json']=json.dumps(windows,indent=2)
 if value['login_protection'] and not old.get('settings',{}).get('login_protection'):
  windows=read(folder/'security-login-windows.json',{});windows[host]={'cursor':cursor,'clients':{}};files[folder/'security-login-windows.json']=json.dumps(windows,indent=2)
 key=transaction(folder,engine,files,req,context)
 job=enqueue(folder,'health',context,{'change':key})
 return {'ok':True,'message':'Website controls saved; configuration validated and health verification queued','change_id':key,'job_id':job['id']}

def job_list(folder,host):
 rows=[read(p,{}) for p in (folder/'security-jobs').glob('*.json')]
 return sorted(({k:r.get(k) for k in ('id','host','kind','status','time','message')} for r in rows if r.get('host')==host),key=lambda r:r['time'],reverse=True)[:12]
def enqueue(folder,kind,context,options=None):
 job={'id':uuid.uuid4().hex,'host':context['host'],'context':context,'kind':kind,'status':'queued','time':stamp(),'options':options or {}}
 write(folder/'security-jobs'/(job['id']+'.json'),job)
 start_worker(folder);return job
def start_worker(folder):
 log=folder/'security-worker.log'
 with log.open('ab') as stream:
  log.chmod(0o600)
  subprocess.Popen(['/usr/bin/python3',str(Path(__file__).with_name('security_worker.py')),str(folder)],stdin=subprocess.DEVNULL,stdout=stream,stderr=stream,start_new_session=True)

class NoRedirect(HTTPRedirectHandler):
 def redirect_request(self,*args,**kwargs):return None
def probe_token(folder,host):
 from wp_exposure import local_addresses
 with (folder/'management.lock').open('a') as lock:
  fcntl.flock(lock,fcntl.LOCK_EX)
  p=folder/'wp-exposure-check-tokens.json';values=read(p,{})
  values={k:v for k,v in values.items() if time.time()-v.get('time',0)<900};token=uuid.uuid4().hex;values[token]={'host':host,'time':time.time()};write(p,values)
 return token
def public_probe(folder,host,path,token):
 url='https://'+host+path+('?_waf_dashboard_check='+token)
 started=time.time();opener=build_opener(NoRedirect())
 try:
  for _ in range(4):
   try:response=opener.open(Request(url,headers={'User-Agent':'WebsiteSecurityDashboard/1.0','Accept':'text/html'}),timeout=8)
   except HTTPError as error:response=error
   with response:
    code=response.code;head={k.lower():v for k,v in response.headers.items()};body=response.read(32768).decode('utf-8','replace')
   if code in (301,302,303,307,308):
    target=urljoin(url,head.get('location',''));parsed=urlsplit(target)
    if parsed.scheme=='https' and canon(parsed.hostname or '')==host:
     url=target
     if '_waf_dashboard_check=' not in url:url+=('&' if parsed.query else '?')+'_waf_dashboard_check='+token
     continue
   break
  return {'path':path,'status':code,'elapsed_ms':int((time.time()-started)*1000),'index_listing':bool(re.search(r'<title>\s*Index of|<h1>\s*Index of',body,re.I)),'php_error':bool(re.search(r'(?:Fatal|Parse) error:',body,re.I)),'headers':{k:head.get(k.lower(),'') for k in ('X-Frame-Options','X-Content-Type-Options','Content-Security-Policy','Content-Security-Policy-Report-Only')}}
 except Exception as error:return {'path':path,'status':0,'error':str(error)[:300],'elapsed_ms':int((time.time()-started)*1000)}
def health(folder,context):
 host=context['host'];s=merged(profiles(folder).get(host,{}),context['wordpress']);token=probe_token(folder,host)
 with ThreadPoolExecutor(max_workers=3) as pool:checks=list(pool.map(lambda p:public_probe(folder,host,p,token),s['paths']))
 cert={}
 try:
  with socket.create_connection((host,443),timeout=6) as sock:
   with ssl.create_default_context().wrap_socket(sock,server_hostname=host) as secure:
    value=secure.getpeercert();expiry=ssl.cert_time_to_seconds(value['notAfter']);cert={'expires':value['notAfter'],'days_left':int((expiry-time.time())/86400),'valid':True}
 except Exception as error:cert={'valid':False,'error':str(error)[:300]}
 correlated=[]
 if (folder/'activity.sqlite').exists():
  with sqlite3.connect(folder/'activity.sqlite') as db:
   for (data,) in db.execute('SELECT data FROM events WHERE site=? ORDER BY rowid DESC LIMIT 30',(host,)):
    e=json.loads(data);correlated.append({k:e.get(k) for k in ('id','time','path','category','blocked','status','kind')})
 for c in checks:c['expected_access_restriction']=bool(s['admin_restrict'] and c['status'] in (401,403) and any(c['path'].startswith(p.rstrip('/')) for p in s['admin_paths']))
 bad=any(c['status']==0 or (c['status']>=400 and not c['expected_access_restriction']) or c.get('php_error') or c.get('index_listing') for c in checks) or not cert['valid'] or cert.get('days_left',999)<30
 result={'time':stamp(),'checks':checks,'certificate':cert,'related_events':correlated,'healthy':not bad,'note':'Public anonymous checks; redirects are followed only within this domain family. HTTP 401/403 may reflect intentional access restrictions. Event correlation is observational, not proof of cause.'}
 with (folder/'management.lock').open('a') as lock:
  fcntl.flock(lock,fcntl.LOCK_EX);all_health=read(folder/'security-health.json',{});all_health[host]=result;write(folder/'security-health.json',all_health)
  update_health_issue(folder,host,result)
 return result
def update_health_issue(folder,host,result):
 rows=read(folder/'incidents.json',[]);key='dashboard-health:'+host
 old=next((r for r in rows if r.get('id')==key),None)
 if not result['healthy']:
  item={'id':key,'site':host,'title':'Website health check needs attention','detail':'; '.join(c['path']+': '+str(c['status'])+(' '+c.get('error','') if not c['status'] else '') for c in result['checks'])+('; TLS verification failed' if not result['certificate']['valid'] else '; TLS certificate: '+str(result['certificate']['days_left'])+' days left'),'next_step':'Review the domain Health tab, related security events and PHP/application logs.','status':'open','severity':'critical' if not result['certificate']['valid'] or any(c['status']==0 or c['status']>=500 for c in result['checks']) else 'warning','time':old.get('time',stamp()) if old else stamp()}
  rows=[r for r in rows if r.get('id')!=key]+[item]
 elif old:old['status']='resolved';old['resolved_at']=stamp()
 write(folder/'incidents.json',rows)

def command(context,args,timeout=90,stdout=None):
 if context['uid']==0:raise ValueError('Maintenance cannot execute WordPress as root; assign the document root to its site user first')
 version=context.get('php_version','').split(',')[0]
 if not re.fullmatch(r'[0-9]+\.[0-9]+',version) or tuple(map(int,version.split('.')))<(7,2):raise ValueError('This PHP branch is too old for the current WP-CLI. Upgrade planning is available, but WordPress maintenance is blocked until a compatible runtime is selected.')
 php=Path('/usr/bin/php'+version);cli=Path('/usr/local/bin/wp')
 if not php.is_file() or not cli.is_file():raise ValueError('The matching PHP CLI or verified WP-CLI is unavailable')
 env={**os.environ,'HOME':context['home'],'WP_CLI_CONFIG_PATH':'/dev/null'}
 result=subprocess.run(['/usr/sbin/runuser','-u',context['user'],'--',str(php),str(cli),'--path='+context['root'],'--skip-plugins','--skip-themes','--no-color',*args],capture_output=stdout is None,stdout=stdout,text=stdout is None,timeout=timeout,env=env)
 if result.returncode:
  text=(result.stderr or '') if stdout is None else ''
  raise ValueError('WordPress maintenance command failed (exit '+str(result.returncode)+'). Check runtime compatibility and the website PHP/application logs.')
 return result.stdout if stdout is None else None
def software_scan(folder,context):
 if not context['wordpress']:
  dependencies={};root=Path(context['root']) if context.get('root') else None
  if root:
   for candidate in (root/'package.json',root.parent/'package.json',root/'composer.json',root.parent/'composer.json'):
    if candidate.is_file() and candidate.stat().st_size<200000:
     data=read(candidate,{});dependencies.update(data.get('dependencies',{}));dependencies.update(data.get('require',{}))
  result={'time':stamp(),'available':False,'application':context.get('app_type','Undetermined'),'dependencies':dependencies,'message':'Framework inventory only. Application package upgrades require their project build/deployment workflow.'}
  with (folder/'management.lock').open('a') as lock:
   fcntl.flock(lock,fcntl.LOCK_EX);values=read(folder/'security-software.json',{});values[context['host']]=result;write(folder/'security-software.json',values)
  return result
 version_file=Path(context['root'])/'wp-includes/version.php'
 found=re.search(r"\$wp_version\s*=\s*['\"]([^'\"]+)",version_file.read_text(errors='replace')) if version_file.exists() else None
 result={'time':stamp(),'current_core':found.group(1) if found else 'Unknown','available':True,'plugins':[],'themes':[],'core_updates':[]}
 try:
  for kind in ('plugin','theme'):
   result[kind+'s']=json.loads(command(context,[kind,'list','--format=json','--fields=name,status,version,update,update_version']))
  result['core_updates']=json.loads(command(context,['core','check-update','--format=json']))
 except Exception as error:
  result.update(available=False,message=str(error))
  for kind,directory,headerfile in [('plugins','plugins',None),('themes','themes','style.css')]:
   entries=[]
   base=Path(context['root'])/'wp-content'/directory
   for component in list(base.iterdir())[:100] if base.is_dir() else []:
    if component.is_symlink():continue
    files=[component/headerfile] if headerfile else list(component.glob('*.php'))[:15] if component.is_dir() else [component]
    for file in files:
     if not file.is_file() or file.stat().st_size>1000000:continue
     text=file.read_text(errors='replace')[:16384];version=re.search(r'(?mi)^\s*(?:\*\s*)?Version:\s*([^\r\n]+)',text)
     name=re.search(r'(?mi)^\s*(?:\*\s*)?(?:Plugin Name|Theme Name):',text)
     if version and name:entries.append({'name':component.stem,'version':version.group(1).strip(),'update':'Remote status not checked','update_version':'','status':'Static file inventory'});break
   result[kind]=entries
  # Legacy PHP can still receive read-only upstream version information.
  # Only public component slugs/versions are sent to WordPress.org.
  def metadata(url):
   with urlopen(Request(url,headers={'User-Agent':'WebsiteSecurityDashboard/1.0'}),timeout=8) as response:return json.loads(response.read(2000000))
  def newer(a,b):
   return tuple(int(v) for v in re.findall(r'\d+',a)[:4])>tuple(int(v) for v in re.findall(r'\d+',b)[:4])
  try:
   offers=metadata('https://api.wordpress.org/core/version-check/1.7/').get('offers',[])
   latest=next((v.get('version') for v in offers if v.get('response')=='upgrade'),None)
   if latest and newer(latest,result['current_core']):result['core_updates']=[{'version':latest}]
  except Exception:result['upstream_note']='WordPress.org core metadata could not be retrieved.'
  def component_info(item):
   kind,row=item;slug=row['name']
   if not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,100}',slug):return
   try:
    value=metadata('https://api.wordpress.org/'+kind+'/info/1.2/?'+urlencode({'action':'plugin_information' if kind=='plugins' else 'theme_information','request[slug]':slug}))
    latest=value.get('version','')
    row['update']='Available' if latest and newer(latest,row['version']) else 'No newer public version found' if latest else 'Unknown/private component'
    if latest and newer(latest,row['version']):row['update_version']=latest
   except Exception:row['update']='Upstream metadata unavailable'
  items=[(kind,row) for kind in ('plugins','themes') for row in result[kind]][:30]
  with ThreadPoolExecutor(max_workers=4) as pool:list(pool.map(component_info,items))
 with (folder/'management.lock').open('a') as lock:
  fcntl.flock(lock,fcntl.LOCK_EX);values=read(folder/'security-software.json',{});values[context['host']]=result;write(folder/'security-software.json',values)
 return result

def plan_update(folder,context,req):
 scan=read(folder/'security-software.json',{}).get(context['host'],{})
 if not scan.get('available') or time.time()-__import__('calendar').timegm(time.strptime(scan['time'],'%Y-%m-%dT%H:%M:%SZ'))>3600:raise ValueError('Run a fresh software scan before planning an update')
 selection=json.loads(req.get('text','{}'));kind=selection.get('kind');name=selection.get('name','')
 if kind not in ('core','plugin','theme'):raise ValueError('Choose WordPress core, one plugin or one theme')
 if kind=='core':
  item=next(iter(scan.get('core_updates',[])),None);target=item.get('version') if item else None;name='core'
 else:
  item=next((r for r in scan[kind+'s'] if r['name']==name),None);target=item.get('update_version') if item else None
 if not target or not re.fullmatch(r'[A-Za-z0-9_.-]{1,100}',str(target)) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,100}',name):raise ValueError('No validated update is available for this selection')
 plan={'id':uuid.uuid4().hex,'host':context['host'],'kind':kind,'name':name,'version':str(target),'created':time.time(),'root':context['root'],'uid':context['uid']}
 write(folder/'security-plans'/(plan['id']+'.json'),plan)
 return {'ok':True,'plan':plan,'summary':'A selected-component file backup and a full database export are required before update. Database migrations may affect other components. Health checks run afterward; restoring the database can discard later content changes.'}

def apply_update(folder,context,plan):
 backup=folder/'software-backups'/plan['id'];backup.mkdir(parents=True,mode=0o700)
 root=Path(context['root'])
 selected=[root/'wp-admin',root/'wp-includes',*[p for p in root.iterdir() if p.is_file()]] if plan['kind']=='core' else [root/'wp-content'/('plugins' if plan['kind']=='plugin' else 'themes')/plan['name']]
 if plan['kind']=='plugin' and not selected[0].exists() and selected[0].with_suffix('.php').exists():selected=[selected[0].with_suffix('.php')]
 if any(not p.exists() for p in selected):raise ValueError('The selected component could not be identified for a safe backup')
 for p in selected:
  if p.is_symlink() or not p.resolve().is_relative_to(root.resolve()):raise ValueError('Component symlinks are not updated through this dashboard')
 with tarfile.open(backup/'files.tgz','w:gz',dereference=False) as tar:
  for p in selected:
   if p.exists():tar.add(p,arcname=str(p.relative_to(root)))
 (backup/'files.tgz').chmod(0o600)
 with tarfile.open(backup/'files.tgz','r:gz') as archive:
  if any(m.issym() or m.islnk() or m.isdev() for m in archive.getmembers()):raise ValueError('This component contains links/devices. Use a staging/manual update so its backup can be restored safely.')
 with (backup/'database.sql').open('wb') as output:
  (backup/'database.sql').chmod(0o600);command(context,['db','export','-','--add-drop-table','--quiet'],timeout=180,stdout=output)
 manifest={'plan':plan,'selected':[str(p.relative_to(root)) for p in selected],'time':stamp(),'root':str(root),'uid':context['uid'],'gid':context['gid'],'database':True}
 write(backup/'manifest.json',manifest)
 if plan['kind']=='core':
  output=command(context,['core','update','--version='+plan['version']],timeout=240);command(context,['core','update-db'],timeout=180)
 else:output=command(context,[plan['kind'],'update',plan['name'],'--version='+plan['version']],timeout=240)
 installed=command(context,['core','version'] if plan['kind']=='core' else [plan['kind'],'get',plan['name'],'--field=version']).strip()
 if installed!=plan['version']:raise ValueError('The expected target version was not installed. The backup is retained for review.')
 manifest['introduced_files']={str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in root.iterdir() if p.is_file() and str(p.relative_to(root)) not in manifest['selected']} if plan['kind']=='core' else {}
 write(backup/'manifest.json',manifest)
 return {'message':output[-1500:],'backup_id':plan['id'],'health':health(folder,context)}

def restore_software(folder,context,key):
 if not re.fullmatch('[a-f0-9]{32}',str(key)):raise ValueError('Choose a software backup')
 backup=folder/'software-backups'/key;manifest=read(backup/'manifest.json',None)
 if not manifest or manifest['root']!=context['root'] or manifest['plan']['host']!=context['host']:raise ValueError('Backup is not available for this website')
 if manifest.get('uid')!=context['uid']:raise ValueError('Website ownership differs from this software backup; review its restore manually')
 root=Path(context['root']).resolve()
 # Preserve the current component before restoring. SQL restore is explicit and can overwrite later content.
 recovery=backup/('before-restore-'+uuid.uuid4().hex[:8]);recovery.mkdir(mode=0o700)
 with tarfile.open(recovery/'files.tgz','w:gz',dereference=False) as archive:
  for name in manifest['selected']:
   target=root/name
   if target.exists():archive.add(target,arcname=name)
 (recovery/'files.tgz').chmod(0o600)
 with (recovery/'database.sql').open('wb') as output:
  (recovery/'database.sql').chmod(0o600);command(context,['db','export','-','--add-drop-table','--quiet'],timeout=180,stdout=output)
 with tarfile.open(backup/'files.tgz','r:gz') as archive:
  members=archive.getmembers()
  for member in members:
   target=(root/member.name).resolve()
   if not target.is_relative_to(root) or member.issym() or member.islnk() or member.isdev():raise ValueError('Unsafe member in component backup')
  for name in manifest['selected']:
   target=root/name
   if not target.resolve().is_relative_to(root) or target.resolve()==root or target.is_symlink():raise ValueError('Unsafe component restore target')
  for name,expected in manifest.get('introduced_files',{}).items():
   target=root/name
   if not target.resolve().is_relative_to(root) or target.is_symlink():raise ValueError('Unsafe introduced-file restore target')
   if target.is_file():
    if hashlib.sha256(target.read_bytes()).hexdigest()!=expected:raise ValueError('A file introduced by the update was edited afterward; review it before restoring')
 # Website-owned paths can change concurrently. Perform deletion/extraction as
 # the site user, so a symlink race cannot turn a restore into a root write.
 if context['uid']==0:raise ValueError('Software restore cannot run as root')
 cleanup="""import sys,json,shutil,hashlib
from pathlib import Path
root=Path(sys.argv[1]).resolve();m=json.loads(sys.argv[2])
for name in m['selected']:
 p=root/name
 if not p.resolve().is_relative_to(root) or p.resolve()==root or p.is_symlink():raise ValueError('Unsafe restore target')
for name,digest in m.get('introduced_files',{}).items():
 p=root/name
 if not p.resolve().is_relative_to(root) or p.is_symlink():raise ValueError('Unsafe introduced file')
 if p.is_file() and hashlib.sha256(p.read_bytes()).hexdigest()!=digest:raise ValueError('Introduced file changed')
for name in m['selected']:
 p=root/name
 if p.is_dir():shutil.rmtree(p)
for name in m.get('introduced_files',{}):(root/name).unlink(missing_ok=True)
"""
 clean=subprocess.run(['/usr/sbin/runuser','-u',context['user'],'--','/usr/bin/python3','-c',cleanup,str(root),json.dumps({'selected':manifest['selected'],'introduced_files':manifest.get('introduced_files',{})})],capture_output=True,timeout=120)
 if clean.returncode:raise ValueError('The website user could not prepare the restore; before-restore backups are retained')
 with (backup/'files.tgz').open('rb') as source:
  restored=subprocess.run(['/usr/sbin/runuser','-u',context['user'],'--','tar','--extract','--gzip','--file=-','--no-same-owner','--no-same-permissions','--directory='+str(root)],stdin=source,capture_output=True,timeout=180)
  if restored.returncode:raise ValueError('The website user could not restore the component archive; backups are retained')
 # mysql reads stdin via WP-CLI, without putting credentials on the command line.
 with (backup/'database.sql').open('rb') as source:
  version=context['php_version'].split(',')[0];php='/usr/bin/php'+version
  result=subprocess.run(['/usr/sbin/runuser','-u',context['user'],'--',php,'/usr/local/bin/wp','--path='+context['root'],'--skip-plugins','--skip-themes','db','import','-','--quiet'],stdin=source,capture_output=True,timeout=180,env={**os.environ,'HOME':context['home'],'WP_CLI_CONFIG_PATH':'/dev/null'})
  if result.returncode:raise ValueError('Database restore failed; before-restore backups are retained')
 return {'message':'Selected component and database restored; before-restore backup retained','health':health(folder,context)}

def job_status(folder,key,host=None):
 if not re.fullmatch('[a-f0-9]{32}',str(key)):raise ValueError('Choose a dashboard job')
 job=read(folder/'security-jobs'/(key+'.json'),None)
 if not job or (host and job['host']!=host):raise ValueError('This job is not available for the website')
 public={k:v for k,v in job.items() if k not in ('context','options')}
 if job.get('options',{}).get('change'):public['change_id']=job['options']['change']
 return {'ok':True,'job':public}
def restore_change(folder,engine,context,req):
 key=str(req.get('id',''))
 if not re.fullmatch('[a-f0-9]{32}',key):raise ValueError('Choose a security change')
 change=read(folder/'security-changes'/(key+'.json'),None)
 if not change or change['host']!=context['host']:raise ValueError('This change belongs to another website')
 current={p:file_value(Path(p)) for p in change['after']}
 if req.get('base_hash')!=revision(current):raise ValueError('Configuration changed after the restore preview')
 files={}
 for p,old in change['before'].items():
  if old['text'] is not None:files[Path(p)]=old['text']
  elif p.endswith('.php'):files[Path(p)]="<?php\nif (!defined('ABSPATH')) { exit; }\n/* Restored inactive dashboard controls. */\n"
  else:files[Path(p)]='{}\n' if p.endswith('.json') else '# Restored empty dashboard policy\n'
 # A checkpoint also contains shared generated configuration. Refuse a rollback
 # if any of those files changed since this checkpoint, including another site.
 if any(file_value(Path(p))!=text for p,text in change['after'].items()):
  raise ValueError('A later configuration change affects this checkpoint. Review and change this website’s controls individually to preserve newer settings.')
 result=transaction(folder,engine,files,req,context,change.get('extra'))
 return {'ok':True,'message':'Previous security state restored and validated','change_id':result}

def dispatch(req,folder,engine,context):
 action=req['action']
 if action=='security-job':return job_status(folder,req.get('id'))
 context=context_clean(context)
 if action=='security-status':return status(folder,context,req.get('client_ip',''))
 if action=='security-save':return save(folder,engine,context,req)
 if action in ('security-check','security-software-scan'):
  job=enqueue(folder,'health' if action=='security-check' else 'software',context)
  return {'ok':True,'job_id':job['id'],'message':'Background check queued'}
 if action=='security-update-plan':return plan_update(folder,context,req)
 if action=='security-php-plan':
  version=req.get('mode','')
  if version not in SUPPORT:raise ValueError('Choose a supported PHP target')
  job=enqueue(folder,'php-compatibility',context,{'version':version});return {'ok':True,'job_id':job['id'],'message':'PHP syntax compatibility check queued'}
 if action=='security-php-switch':
  key=str(req.get('id',''))
  plan=read(folder/'php-plans'/(key+'.json'),None) if re.fullmatch('[a-f0-9]{32}',key) else None
  if not plan or plan['host']!=context['host'] or plan.get('errors') or time.time()-plan['created']>900:raise ValueError('Choose a fresh successful PHP compatibility plan')
  job=enqueue(folder,'php-switch',context,{'plan':plan});return {'ok':True,'job_id':job['id'],'message':'PHP switch queued with configuration backup and validation'}
 if action=='security-update':
  key=str(req.get('id',''))
  if not re.fullmatch('[a-f0-9]{32}',key):raise ValueError('Choose a fresh update plan')
  plan=read(folder/'security-plans'/(key+'.json'),None)
  if not plan or plan['host']!=context['host'] or plan['root']!=context['root'] or time.time()-plan['created']>900:raise ValueError('This update plan expired or belongs to another website')
  if plan.get('queued'):raise ValueError('This update plan has already been queued')
  plan['queued']=True;write(folder/'security-plans'/(key+'.json'),plan)
  job=enqueue(folder,'update',context,{'plan':plan})
  return {'ok':True,'job_id':job['id'],'message':'Selected update queued with required backups'}
 if action=='security-software-restore':
  key=str(req.get('id',''));manifest=read(folder/'software-backups'/key/'manifest.json',{}) if re.fullmatch('[a-f0-9]{32}',key) else {}
  if manifest.get('plan',{}).get('host')!=context['host']:raise ValueError('Choose a software backup for this website')
  job=enqueue(folder,'software-restore',context,{'backup_id':key});return {'ok':True,'job_id':job['id'],'message':'Software and database restore queued'}
 if action=='security-ban':
  address=str(ipaddress.ip_address(req.get('ip','')));duration=int(req.get('duration','0') or '0')
  if duration!=0 and not 60<=duration<=2592000:raise ValueError('Choose permanent or a duration from 60 seconds to 30 days')
  settings=merged(profiles(folder).get(context['host'],{}),context['wordpress'])
  if address==req.get('client_ip') or ipaddress.ip_address(address).is_loopback:raise ValueError('The current administrator and loopback addresses cannot be blocked')
  if contains(address,settings['trusted_ips']+settings['admin_ips']):raise ValueError('Remove this address from the domain trusted/admin list before blocking it')
  rows=profiles(folder)
  if context['host'] not in rows and 2450000+32*len(rows)>=2490000:raise ValueError('Website policy capacity reached')
  if context['host'] not in rows:rows[context['host']]={'settings':settings,'context':context,'base':2450000+32*len(rows),'updated':stamp(),'observer_key':uuid.uuid4().hex+uuid.uuid4().hex}
  bans=[b for b in read(folder/'security-bans.json',[]) if not (b['host']==context['host'] and b['ip']==address)]
  bans.append({'host':context['host'],'ip':address,'manual':True,'created':stamp(),'expires':0 if duration==0 else int(time.time())+duration,'permanent':duration==0,'reason':'Manually blocked for this domain'})
  transaction(folder,engine,all_files(folder,engine,rows,bans),req,context)
  return {'ok':True,'message':'IP blocked for this domain only'}
 if action=='security-unban':
  address=str(ipaddress.ip_address(req.get('ip','')));rows=read(folder/'security-bans.json',[]);rows=[b for b in rows if not (b['host']==context['host'] and b['ip']==address)]
  files=all_files(folder,engine,profiles(folder),rows);windows=read(folder/'security-login-windows.json',{})
  if context['host'] in windows:windows[context['host']].get('clients',{}).pop(address,None);files[folder/'security-login-windows.json']=json.dumps(windows,indent=2)
  transaction(folder,engine,files,req,context)
  return {'ok':True,'message':'This website’s managed login ban was removed. Other WAF/Fail2ban/CrowdSec controls remain independent.'}
 if action in ('security-change-preview','security-change-restore'):
  if action=='security-change-restore':return restore_change(folder,engine,context,req)
  key=str(req.get('id',''))
  if not re.fullmatch('[a-f0-9]{32}',key):raise ValueError('Choose a security change')
  row=read(folder/'security-changes'/(key+'.json'),None)
  if not row or row['host']!=context['host']:raise ValueError('Choose a change for this website')
  import difflib
  current={p:file_value(Path(p)) for p in row['after']}
  return {'ok':True,'revision':revision(current),'files':[{'path':p,'diff':''.join(difflib.unified_diff((current[p] or '').splitlines(True),(v['text'] or '').splitlines(True),fromfile='Current',tofile='Restore'))[:100000]} for p,v in row['before'].items()]}
 raise ValueError('Unknown website security action')

# Root-private metadata index avoids parsing full before/after snapshots on reads.
def change_list(folder,host):
 import dashboard_ops
 dashboard_ops.index_changes(folder,budget=0.15)
 return dashboard_ops.change_list(folder,host)

"""Install a username-only failure hook in existing WordPress document roots."""
import os,subprocess,shutil,hashlib,re
from pathlib import Path

def install(backup):
 roots=set();changed=0
 for p in Path('/etc/webmin/virtual-server/domains').glob('*'):
  if not p.is_file():continue
  d=dict(l.split('=',1) for l in p.read_text().splitlines() if '=' in l)
  if d.get('web')!='1':continue
  root=Path(d.get('public_html_dir','public_html'))
  if not root.is_absolute():root=Path(d.get('home','/'))/root
  if not root.is_dir():continue
  for base,dirs,files in os.walk(root):
   dirs[:]=[x for x in dirs if x not in ('wp-content','wp-includes','wp-admin','node_modules','.git') and len(Path(base).relative_to(root).parts)<2]
   if 'wp-config.php' not in files:continue
   wp=Path(base)
   if wp in roots:continue
   roots.add(wp);mu=wp/'wp-content/mu-plugins'
   if not (wp/'wp-content').is_dir():continue
   stat=(wp/'wp-content').stat()
   if not mu.exists():mu.mkdir(mode=0o755);os.chown(mu,stat.st_uid,stat.st_gid)
   f=mu/'apache-dashboard-auth-evidence.php'
   host=d.get('dom','')
   if not re.fullmatch(r'[a-zA-Z0-9.-]+',host):continue
   code='''<?php
/** Plugin Name: Apache dashboard login evidence
 * Records rejected usernames only; passwords and cookies are never recorded.
 */
if (!defined('ABSPATH')) { exit; }
function apache_dashboard_login_failure($username = null, $error = null) {
    $ip = (isset($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : '');
    if (!filter_var($ip, FILTER_VALIDATE_IP)) { return; }
    $host = '__HOST__';
    $safe_username = substr(preg_replace('/[\\x00-\\x1f\\x7f]/', '', (string) $username), 0, 200);
    openlog('apache-wordpress', LOG_PID, LOG_AUTHPRIV);
    syslog(LOG_WARNING, 'auth_failed host=' . $host . ' client=' . $ip . ' event=' . uniqid() . ' username64=' . base64_encode($safe_username));
    closelog();
}
add_action('wp_login_failed', 'apache_dashboard_login_failure', 10, 2);
'''.replace('__HOST__',host)
   if f.exists() and f.read_text()==code:continue
   if f.exists():shutil.copy2(f,backup/(hashlib.sha256(str(f).encode()).hexdigest()[:16]+'-'+f.name))
   temp=f.with_name(f.name+'.new');temp.write_text(code)
   php='/usr/bin/php';lint=subprocess.run([php,'-l',str(temp)],capture_output=True,text=True)
   if lint.returncode:temp.unlink();raise RuntimeError('WordPress hook validation failed')
   temp.chmod(0o644);os.chown(temp,stat.st_uid,stat.st_gid);temp.replace(f);changed+=1
 print('WordPress username-only hooks installed:',changed)

if __name__=='__main__':
 import sys
 install(Path(sys.argv[1]))

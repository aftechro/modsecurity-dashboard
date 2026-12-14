#!/usr/bin/env python3
"""Remove installed dashboard code using a verified installation manifest.

Keeps WAF policies, bans, secrets, logs and history. Never reloads a web server.
Changed files are refused; review them manually. Default is dry-run.
"""
import argparse,hashlib,json,os,pathlib,shutil,subprocess
p=argparse.ArgumentParser(description=__doc__);p.add_argument('manifest');p.add_argument('--apply',action='store_true');args=p.parse_args()
if os.geteuid()!=0:raise SystemExit('Root required')
manifest=pathlib.Path(args.manifest).resolve();base=pathlib.Path('/var/backups/modsecurity-dashboard').resolve()
if not manifest.is_relative_to(base) or manifest.name!='manifest.json':raise SystemExit('Use an installation manifest under /var/backups/modsecurity-dashboard')
items=json.loads(manifest.read_text());allowed=('/usr/local/share/apache-waf/','/usr/local/share/aftech-waf/','/usr/local/lib/apache-waf/','/usr/local/lib/aftech-waf/','/usr/local/lib/modsecurity-operations/','/usr/local/lib/modsecurity-updates/','/usr/share/webmin/modsecurity/','/usr/local/lib/modsecurity-dashboard/','/usr/local/cpanel/whostmgr/docroot/cgi/modsecurity-dashboard/')
plan=[]
for path,row in items.items():
 if not path.startswith(allowed) and path not in ('/usr/local/sbin/aftech-waf','/var/cpanel/apps/modsecurity-dashboard.conf'):continue
 dest=pathlib.Path(path)
 if dest.is_symlink() or any(x.is_symlink() for x in dest.parents):raise SystemExit('Refusing symlink '+path)
 if dest.exists() and hashlib.sha256(dest.read_bytes()).hexdigest()!=row.get('installed_sha256'):raise SystemExit('File changed after installation: '+path)
 plan.append((dest,row))
print('\n'.join(str(x[0]) for x in plan))
if args.apply:
 if '/var/cpanel/apps/modsecurity-dashboard.conf' in items:subprocess.run(['/usr/local/cpanel/bin/unregister_appconfig','modsecurity-dashboard'],check=True)
 for dest,row in reversed(plan):
  if row['existed']:shutil.copy2(manifest.parent/str(dest).lstrip('/'),dest)
  else:dest.unlink(missing_ok=True)
 print('Dashboard code removed/restored. WAF policies and all runtime state retained. No website service reloaded.')
else:print('Dry-run only. Repeat with --apply after reviewing the plan.')

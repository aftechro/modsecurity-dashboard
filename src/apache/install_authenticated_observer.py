import os,subprocess,shutil,hashlib,json
from pathlib import Path

def install(source,backup):
 roots=set();manifest=[]
 for p in Path('/etc/webmin/virtual-server/domains').glob('*'):
  if not p.is_file():continue
  d=dict(l.split('=',1) for l in p.read_text().splitlines() if '=' in l)
  root=Path(d.get('public_html_dir','public_html'))
  if not root.is_absolute():root=Path(d.get('home','/'))/root
  if not root.is_dir():continue
  for base,dirs,files in os.walk(root):
   dirs[:]=[x for x in dirs if x not in ('wp-content','wp-includes','wp-admin','node_modules','.git') and len(Path(base).relative_to(root).parts)<2]
   if 'wp-config.php' not in files:continue
   wp=Path(base)
   if wp in roots or not (wp/'wp-content').is_dir():continue
   roots.add(wp);stat=(wp/'wp-content').stat();mu=wp/'wp-content/mu-plugins'
   if not mu.exists():mu.mkdir(mode=0o755);os.chown(mu,stat.st_uid,stat.st_gid)
   f=mu/'dashboard-authenticated-activity.php';text=source.read_text()
   if f.exists() and f.read_text()==text:continue
   old=hashlib.sha256(str(f).encode()).hexdigest()[:16]+'-'+f.name
   if f.exists():shutil.copy2(f,backup/old)
   manifest.append({'path':str(f),'backup':old if f.exists() else None})
   temp=f.with_name(f.name+'.new');temp.write_text(text)
   result=subprocess.run(['php','-l',str(temp)],capture_output=True,text=True)
   if result.returncode:temp.unlink();raise RuntimeError('Observer PHP syntax check failed')
   temp.chmod(0o644);os.chown(temp,stat.st_uid,stat.st_gid);temp.replace(f)
 (backup/'observer-manifest.json').write_text(json.dumps(manifest,indent=2))
 print('Authenticated WordPress failure observers installed:',len(manifest))

if __name__=='__main__':
 import sys
 install(Path(sys.argv[1]),Path(sys.argv[2]))


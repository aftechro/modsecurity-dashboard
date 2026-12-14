"""Identify actual configured PHP handlers and application markers without exposing configs."""
import re,json
from pathlib import Path
from functools import lru_cache

@lru_cache(maxsize=1)
def pool_index():
 listeners={};ids={};available=set()
 for p in Path('/etc/php').glob('*/fpm/pool.d/*.conf'):
  version=p.parts[3];available.add(version);ids.setdefault(p.stem,set()).add(version)
  try:text=p.read_text(errors='replace')
  except OSError:continue
  m=re.search(r'(?m)^\s*listen\s*=\s*([^;\r\n]+)',text)
  if m:listeners.setdefault(normalize(m[1]),set()).add(version)
 for p in Path('/usr/bin').glob('php[0-9].[0-9]'):
  available.add(p.name[3:])
 return listeners,ids,sorted(available,key=lambda v:tuple(int(n) for n in v.split('.') if n.isdigit()))

def normalize(value):
 value=value.strip().strip('"\x27').removeprefix('unix:').rstrip(';')
 value=re.sub(r'^(?:localhost|127\.0\.0\.1|\[::1\]):','loopback:',value)
 return value

def primary_fcgid(config):
 # Versioned compatibility extensions (.php5.6 etc.) do not select normal .php requests.
 paths=list(dict.fromkeys(re.findall(r'(?im)^\s*(?:FCGIWrapper|FcgidWrapper)\s+["\x27]?([^"\x27\s]+)["\x27]?\s+\.php(?:\s|$)',config)))
 versions=set()
 for path in paths:
  match=re.search(r'php(?:-cgi)?([0-9]+\.[0-9]+)',path)
  if match:versions.add(match[1])
  elif Path(path).is_file() and Path(path).stat().st_size<16384:
   versions.update(re.findall(r'php(?:-cgi)?([0-9]+\.[0-9]+)',Path(path).read_text(errors='replace')))
 return paths,versions

@lru_cache(maxsize=1)
def virtualmin():
 result={}
 for p in Path('/etc/webmin/virtual-server/domains').glob('*'):
  if not p.is_file():continue
  try:d=dict(l.split('=',1) for l in p.read_text(errors='replace').splitlines() if '=' in l)
  except OSError:continue
  if not d.get('dom'):continue
  root=Path(d.get('public_html_dir','public_html'))
  if not root.is_absolute():root=Path(d.get('home','/'))/root
  result[d['dom']]={'id':p.name,'root':str(root),'home':d.get('home',''),'php_mode':d.get('php_mode','')}
 return result

@lru_cache(maxsize=1)
def nginx_sites():
 result={}
 for p in Path('/etc/nginx/sites-enabled').glob('*'):
  if not p.is_file():continue
  try:text=p.read_text(errors='replace')
  except OSError:continue
  roots=re.findall(r'(?m)^\s*root\s+([^;]+);',text)
  for line in re.findall(r'(?m)^\s*server_name\s+([^;]+);',text):
   for host in line.split():
    if re.fullmatch(r'[a-zA-Z0-9.-]+',host):result[host.lower()]={'config':text,'root':roots[0].strip('"\x27 ') if roots else ''}
 return result

def application(root,config=''):
 root=Path(root or '/nonexistent');parents=[root,root.parent]
 if any((p/'wp-config.php').is_file() for p in parents):return 'WordPress'
 for p in parents:
  if (p/'.next').is_dir() or any((p/n).is_file() for n in ('next.config.js','next.config.mjs','next.config.ts')):return 'Next.js'
  try:
   package=json.loads((p/'package.json').read_text());deps={**package.get('dependencies',{}),**package.get('devDependencies',{})}
   if 'next' in deps or (p/'.next').is_dir():return 'Next.js'
   if any(x in deps for x in ('nuxt','@nuxt/core')):return 'Nuxt / Vue'
   if any(x in deps for x in ('express','fastify','@nestjs/core')):return 'Node.js'
   if 'react' in deps:return 'React'
  except (OSError,ValueError,TypeError):pass
  if (p/'artisan').is_file():return 'Laravel'
 if (root/'core/lib/Drupal.php').is_file():return 'Drupal'
 if (root/'administrator').is_dir() and (root/'configuration.php').is_file():return 'Joomla'
 if re.search(r'(?m)^\s*(?:proxy_pass\s+https?://|ProxyPass\s+\S+\s+[\"\x27]?https?://)',config):return 'Reverse proxy / app'
 if any(root.glob('*.php')):return 'Other PHP'
 if (root/'index.html').is_file() or (root/'index.htm').is_file():return 'Static / HTML'
 return 'Other / undetermined'

@lru_cache(maxsize=1024)
def facts(host,root='',config='',server='nginx'):
 canonical=host.removeprefix('www.');meta=virtualmin().get(host,virtualmin().get(canonical,{}));vmid=meta.get('id','')
 if server=='nginx':
  entry=nginx_sites().get(host,nginx_sites().get(canonical,{}));config=entry.get('config',config);root=entry.get('root') or root or meta.get('root','')
 elif config:
  try:config=Path(config).read_text(errors='replace')
  except OSError:config=''
 listeners,ids,available=pool_index();versions=set()
 addresses=re.findall(r'fastcgi_pass\s+([^;]+);',config)
 addresses+=re.findall(r'proxy:unix:([^|"\s]+)',config)
 addresses+=re.findall(r'(?:proxy:)?fcgi://([^/"\s]+)',config)
 for addr in addresses:versions|=listeners.get(normalize(addr),set())
 wrappers,wrapper_versions=primary_fcgid(config) if server=='apache' else ([],set())
 if not versions and wrappers:versions|=wrapper_versions
 if not versions and vmid:versions|=ids.get(vmid,set())
 if not versions:
  for v in available:
   if re.search(r'php'+re.escape(v)+r'(?:[-/]|$)',config):versions.add(v)
 if not versions:
  m=re.search(r'php([0-9]\.[0-9])',config)
  if m:versions.add(m[1])
 app=application(root or meta.get('root',''),config)
 if not versions and app in ('WordPress','Laravel','Other PHP','Drupal','Joomla'):
  label='PHP undetermined'
 else:label=', '.join(sorted(versions)) if versions else 'No PHP handler'
 return {'php_version':label,'php_versions':sorted(versions),'app_type':app,'php_handler':', '.join(dict.fromkeys(addresses)) or ('fcgid: '+', '.join(wrappers)+' (.php)' if wrappers else '')}

def enrich(rows,server):
 for row in rows:row.update(facts(row['host'],row.get('root',''),row.get('config',''),server))
 return pool_index()[2]

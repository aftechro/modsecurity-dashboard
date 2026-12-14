"""Read domain-associated hosting facts; never execute website PHP or refresh APT."""
import re,subprocess
from pathlib import Path

def text(value,limit=180):return ''.join(c for c in str(value) if ord(c)>=32)[:limit]

def command(args,timeout=8):
 try:
  p=subprocess.run(args,capture_output=True,text=True,timeout=timeout)
  return (p.stdout+'\n'+p.stderr)[:160000] if p.returncode in (0,1) else ''
 except (OSError,subprocess.TimeoutExpired):return ''

def package_inventory(branches):
 if not branches:return {},{}
 fmt='${db:Status-Abbrev}\t${binary:Package}\t${Version}\n'
 raw=command(['/usr/bin/dpkg-query','-W','-f='+fmt,*['php'+v+'-*' for v in branches]])
 installed={}
 for line in raw.splitlines():
  parts=line.split('\t')
  if len(parts)==3 and parts[0].startswith('ii'):
   name=parts[1].split(':')[0]
   if any(name.startswith('php'+v+'-') for v in branches):installed[name]=parts[2]
 candidates={};current=None
 if installed:
  policy=command(['/usr/bin/apt-cache','policy',*list(installed)[:100]],12)
  for line in policy.splitlines():
   if line and not line[0].isspace() and line.endswith(':'):current=line[:-1].split(':')[0]
   elif current and line.strip().startswith('Candidate:'):
    value=line.split('Candidate:',1)[1].strip()
    if value!='(none)':candidates[current]=value
 return installed,candidates

def is_newer(candidate,installed):
 if not candidate or not installed or candidate==installed:return False
 try:return subprocess.run(['/usr/bin/dpkg','--compare-versions',candidate,'gt',installed],capture_output=True,timeout=4).returncode==0
 except (OSError,subprocess.TimeoutExpired):return False

def cgi_context(context):
 """Resolve the default .php CGI wrapper; never run an application-owned script."""
 if context.get('php_handler'):return None
 host=context.get('host','').lower().removeprefix('www.');choices=[]
 for path in Path('/etc/apache2/sites-enabled').glob('*'):
  try:source=path.read_text(errors='replace')
  except OSError:continue
  for binding,body in re.findall(r'(?is)<VirtualHost\s+([^>]+)>(.*?)</VirtualHost>',source):
   names=[name.lower() for value in re.findall(r'(?mi)^\s*Server(?:Name|Alias)\s+([^\r\n#]+)',body) for name in value.split()]
   if host not in names and 'www.'+host not in names:continue
   for wrapper,extension in re.findall(r'(?mi)^\s*(?:FCGIWrapper|FcgidWrapper)\s+(\S+)\s+(\.\S+)\s*$',body):
    if extension.lower()=='.php':choices.append((443 in [int(v) for v in re.findall(r':(\d+)',binding)],wrapper.strip('"\x27')))
 if not choices:return None
 wrapper=Path(sorted(choices,reverse=True)[0][1])
 try:
  if wrapper.stat().st_size>65536:return {'branch':'','binary':None,'ini':None}
  content=wrapper.read_text(errors='replace')
 except OSError:return {'branch':'','binary':None,'ini':None}
 executable=re.search(r'(?m)^\s*exec\s+(/(?:usr/)?(?:s?bin|lib/cgi-bin)/php(?:-cgi)?(\d+\.\d+))(?=\s|$)',content)
 binary=Path(executable[1]) if executable else None
 if binary:
  try:
   if binary.stat().st_uid!=0:binary=None
  except OSError:binary=None
 ini=None;config=re.search(r'(?m)^\s*(?:export\s+)?PHPRC\s*=\s*([^\r\n;]+)',content)
 if config:
  value=config[1].strip().strip('"\x27').replace('${PWD}',str(wrapper.parent)).replace('$PWD',str(wrapper.parent)).replace('${HOME}',context.get('home','')).replace('$HOME',context.get('home',''))
  if '$' not in value:
   candidate=Path(value).resolve();ini=candidate/'php.ini' if candidate.is_dir() else candidate
 return {'branch':executable[2] if executable and binary else '', 'binary':binary,'ini':ini}

def cgi_limits(branch,ini):
 content=''
 for path in (Path('/etc/php',branch,'cgi/php.ini'),ini):
  if path:
   try:content+='\n'+path.read_text(errors='replace')
   except OSError:pass
 result={}
 for label,key in [('Memory limit','memory_limit'),('Upload file limit','upload_max_filesize'),('POST size limit','post_max_size'),('Execution timeout (seconds)','max_execution_time')]:
  found=re.findall(r'(?m)^\s*'+key+r'\s*=\s*([^;\r\n]+)',content)
  value=found[-1].strip().strip('"\x27') if found else ''
  if re.fullmatch(r'-?\d+(?:\.\d+)?[KMGkmg]?',value):result[label]=value
 return result

def pool_limits(context,branches):
 import site_facts
 wanted={site_facts.normalize(v) for v in context.get('php_handler','').split(',') if v.strip()}
 result={}
 for branch in branches:
  matches=[]
  for path in Path('/etc/php',branch,'fpm/pool.d').glob('*.conf'):
   try:content=path.read_text(errors='replace')
   except OSError:continue
   match=re.search(r'(?m)^\s*listen\s*=\s*([^;\r\n]+)',content)
   if match and site_facts.normalize(match[1]) in wanted:matches.append(content)
  if not matches:continue
  try:ini=Path('/etc/php',branch,'fpm/php.ini').read_text(errors='replace')
  except OSError:ini=''
  limits={}
  for label,key in [('Memory limit','memory_limit'),('Upload file limit','upload_max_filesize'),('POST size limit','post_max_size'),('Execution timeout (seconds)','max_execution_time')]:
   values=set()
   for content in matches:
    found=re.findall(r'(?m)^\s*php_(?:admin_)?value\['+key+r'\]\s*=\s*([^;\r\n]+)',content)
    if not found:found=re.findall(r'(?m)^\s*'+key+r'\s*=\s*([^;\r\n]+)',ini)
    value=found[-1].strip().strip('"\x27') if found else ''
    if re.fullmatch(r'-?\d+(?:\.\d+)?[KMGkmg]?',value):values.add(value)
   if values:limits[label]=', '.join(sorted(values))
  for label,key,pattern in [('FPM process mode','pm',r'(?:dynamic|ondemand|static)'),('FPM worker limit','pm.max_children',r'\d+')]:
   values=set()
   for content in matches:
    found=re.findall(r'(?m)^\s*'+re.escape(key)+r'\s*=\s*([^;\r\n]+)',content)
    if found and re.fullmatch(pattern,found[-1].strip()):values.add(found[-1].strip())
   if values:limits[label]=', '.join(sorted(values))
  result[branch]=limits
 return result

def facts(context,folder):
 nginx=folder.name=='aftech-waf';server='Nginx' if nginx else 'Apache'
 version=command(['/usr/sbin/nginx','-v'] if nginx else ['/usr/sbin/apache2ctl','-v'])
 version=next((line.strip().removeprefix('nginx version: ').removeprefix('Server version: ') for line in version.splitlines() if ('nginx/' in line or 'Server version:' in line)),server+' (version not determined)')
 rows=[['Web server',text(version)]]
 try:
  release=dict(line.split('=',1) for line in Path('/etc/os-release').read_text().splitlines() if '=' in line)
  rows.append(['Hosting operating system',text(release.get('PRETTY_NAME','Not determined').strip('"'))])
 except OSError:rows.append(['Hosting operating system','Not determined'])
 cgi=cgi_context(context) if not nginx else None
 branches=([cgi['branch']] if cgi.get('branch') else []) if cgi is not None else sorted(set(re.findall(r'\b\d+\.\d+\b',context.get('php_version',''))))[:6]
 if not branches:
  rows.append(['PHP handler','CGI wrapper (PHP executable not determined)' if cgi is not None else text(context.get('php_version') or 'Not detected')]);return {'rows':rows,'php_versions':[],'package_updates':[],'configured_branches':[],'runtime_undetermined':cgi is not None}
 limits={cgi['branch']:cgi_limits(cgi['branch'],cgi['ini'])} if cgi else pool_limits(context,branches)
 installed,candidates=package_inventory(branches)
 rows.append(['Configured PHP branches',', '.join(branches)])
 php_versions=[];updates=[]
 for branch in branches:
  binary=cgi['binary'] if cgi else Path('/usr/sbin/php-fpm'+branch)
  fpm=bool(context.get('php_handler')) or branch in limits
  kind='CGI' if cgi else 'FPM'
  rows.append(['PHP '+branch+' handler','CGI / FastCGI (default .php wrapper)' if cgi else 'PHP-FPM (configured website handler)' if fpm else 'Handler not fully determined'])
  output=command([str(binary),'-n','-v']) if binary and binary.is_file() else ''
  found=re.search(r'(?m)^PHP\s+(\d+\.\d+\.\d+(?:(?:alpha|beta|RC)\d+|-dev)?)',output)
  if found:
   php_versions.append(found[1]);rows.append(['PHP '+branch+' installed '+kind+' version',text(found[1],80)])
  else:rows.append(['PHP '+branch+' installed '+kind+' version','Not determined; no version is inferred from the system default CLI'])
  name='php'+branch+('-cgi' if cgi else '-fpm');present=installed.get(name);candidate=candidates.get(name)
  if present:rows.append(['PHP '+branch+' '+kind+' package',text(present)])
  rows.append(['PHP '+branch+' available package',text(candidate) if candidate else 'Not available in cached package metadata'])
  branch_updates=[]
  for package,value in installed.items():
   if package in ('php'+branch+'-cli','php'+branch+('-fpm' if cgi else '-cgi')):continue
   if package.startswith('php'+branch+'-') and is_newer(candidates.get(package),value):
    item={'package':package,'installed':text(value),'candidate':text(candidates[package])};branch_updates.append(item);updates.append(item)
  rows.append(['PHP '+branch+' package patch check',str(len(branch_updates))+' package update(s) available' if branch_updates else 'No newer candidate in cached package metadata' if candidate and present else 'Not determined'])
  for label,value in limits.get(branch,{}).items():rows.append(['PHP '+branch+' '+label.lower(),value])
 for update in updates[:12]:rows.append(['Available update: '+update['package'],update['installed']+' → '+update['candidate']])
 if len(updates)>12:rows.append(['Other PHP package updates',str(len(updates)-12)+' additional package(s)'])
 rows.append(['Patch-check scope','Installed versions and cached APT candidates; repositories were not refreshed. This is not a full vulnerability scan.'])
 rows.append(['PHP-version source','Configured website handler and its installed '+('CGI' if cgi else 'FPM')+' executable. Reported limits are configuration values; request-level overrides may apply.'])
 return {'rows':rows,'php_versions':php_versions,'package_updates':updates,'configured_branches':branches}

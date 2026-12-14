"""Anonymous public-author exposure checks; never read private WordPress users."""
import json,re,time,uuid,html,subprocess,ipaddress
from pathlib import Path
from urllib.request import Request,build_opener,HTTPRedirectHandler
from urllib.error import HTTPError
from urllib.parse import urlsplit,urljoin,unquote
from xml.etree import ElementTree
from functools import lru_cache

class NoRedirect(HTTPRedirectHandler):
 def redirect_request(self,*args,**kwargs):return None

def read(folder):
 try:return json.loads((folder/'wp-exposure-checks.json').read_text())
 except FileNotFoundError:return {}
def clean(value):return ''.join(c for c in str(value) if ord(c)>=32)[:120]
@lru_cache(maxsize=1)
def local_addresses():
 try:
  result=subprocess.run(['ip','-j','address'],capture_output=True,text=True,timeout=5)
  return {a['local'] for interface in json.loads(result.stdout) for a in interface.get('addr_info',[])}
 except (OSError,ValueError):return set()
def is_admin_probe(uri,host,client,folder=None):
 match=re.search(r'(?:[?&])_waf_dashboard_check=([a-f0-9]{32})(?:&|$)',str(uri))
 if not match:return False
 try:
  ip=ipaddress.ip_address(client)
  if not ip.is_loopback and str(ip) not in local_addresses():return False
 except ValueError:return False
 folder=folder or Path('/etc/apache-waf' if Path(__file__).parent.name=='apache-waf' else '/etc/aftech-waf')
 try:tokens=json.loads((folder/'wp-exposure-check-tokens.json').read_text())
 except (OSError,ValueError):return False
 record=tokens.get(match[1],{})
 return record.get('host')==str(host).split(':',1)[0].lower().removeprefix('www.') and time.time()-record.get('time',0)<900
def check(host,folder):
 if not re.fullmatch(r'[a-zA-Z0-9.-]+',host):raise ValueError('Choose a configured hostname')
 canonical=host.removeprefix('www.');allowed={host,canonical,'www.'+canonical};token=uuid.uuid4().hex
 p=folder/'wp-exposure-check-tokens.json'
 try:tokens=json.loads(p.read_text())
 except (OSError,ValueError):tokens={}
 tokens={k:v for k,v in tokens.items() if time.time()-v.get('time',0)<900};tokens[token]={'host':canonical,'time':time.time()}
 tmp=p.with_name(p.name+'.tmp');tmp.write_text(json.dumps(tokens));tmp.chmod(0o600);tmp.replace(p)
 opener=build_opener(NoRedirect);users={};checks=[]
 def add(value,kind,source,ident=None):
  value=clean(unquote(value))
  if not value:return
  key=value.casefold();entry=users.setdefault(key,{'value':value,'kind':kind,'sources':[],'public_id':ident})
  if source not in entry['sources']:entry['sources'].append(source)
 def fetch(path,follow=False):
  url='https://'+host+path;result=None
  for _ in range(3 if follow else 1):
   parts=urlsplit(url)
   if parts.scheme!='https' or parts.hostname not in allowed or parts.port not in (None,443):return {'path':path,'status':'Restricted redirect','detail':'Redirect left the selected website'}
   if '_waf_dashboard_check=' not in url:url+=('&' if '?' in url else '?')+'_waf_dashboard_check='+token
   try:
    response=opener.open(Request(url,headers={'User-Agent':'Mozilla/5.0 ModSecurityDashboard/1.0','Accept':'application/json,application/xml,text/xml,*/*'}),timeout=5)
   except HTTPError as e:response=e
   except Exception as e:return {'path':path,'status':'Check failed','detail':clean(str(e))}
   with response:
    result={'path':path,'status':response.code,'body':response.read(131072).decode('utf8','replace'),'location':response.headers.get('Location','')}
   if follow and result['status'] in (301,302,307,308) and result['location']:
    url=urljoin(url,result['location']);continue
   break
  return result
 rest=fetch('/wp-json/wp/v2/users?per_page=100',True)
 if rest.get('status')==200:
  try:
   rows=json.loads(rest.get('body',''))
   if isinstance(rows,list):
    for row in rows[:100]:
     if not isinstance(row,dict):continue
     actual=row.get('user_login') or row.get('username')
     if actual:add(actual,'Login name returned publicly','Anonymous REST users response',row.get('id'))
     elif row.get('slug'):add(row['slug'],'Public author slug','Anonymous REST users response',row.get('id'))
  except (ValueError,TypeError):pass
 checks.append({k:v for k,v in rest.items() if k not in ('body','location')})
 sitemap=fetch('/wp-sitemap-users-1.xml',True)
 if sitemap.get('status')==200:
  try:
   root=ElementTree.fromstring(sitemap.get('body',''))
   for node in root.iter():
    if node.tag.rsplit('}',1)[-1]=='loc' and node.text:
     found=re.search(r'/author/([^/?#]+)',urlsplit(node.text).path)
     if found:add(found[1],'Public author slug','WordPress user sitemap')
  except (ElementTree.ParseError,ValueError):pass
 checks.append({k:v for k,v in sitemap.items() if k not in ('body','location')})
 for ident in (1,2,3):
  author=fetch('/?author='+str(ident));location=author.get('location','')
  try:target=urlsplit(urljoin('https://'+host,location))
  except ValueError:target=None
  if target and target.hostname in allowed and author.get('status') in (301,302,307,308):
   found=re.search(r'/author/([^/?#]+)',target.path)
   if found:add(found[1],'Public author slug','Anonymous author-ID redirect',ident)
  checks.append({k:v for k,v in author.items() if k not in ('body','location')})
 stored=read(folder);old=stored.get(canonical,{})
 historical={u['value'].casefold():u for u in old.get('historical_users',[])+old.get('users',[])}
 historical.update(users)
 report={'time':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),'host':canonical,'users':sorted(users.values(),key=lambda u:u['value'].casefold()),'historical_users':sorted(historical.values(),key=lambda u:u['value'].casefold())[:200],'checks':checks,'note':'Anonymous checks cover the REST users endpoint, user sitemap and author IDs 1–3. Only values actually returned publicly are listed. Public author slugs are not proof that private login names or passwords leaked. HTTP 403 alone does not identify which protection blocked access.'}
 stored[canonical]=report;p=folder/'wp-exposure-checks.json';tmp=p.with_name(p.name+'.tmp');tmp.write_text(json.dumps(stored,indent=2));tmp.chmod(0o600);tmp.replace(p)
 return {'ok':True,'exposure':report}

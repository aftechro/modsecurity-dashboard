"""Idempotent, hostname-scoped WordPress protections for Apache or Nginx."""
import re,json,hashlib,time
from pathlib import Path

CONTROLS=[
 {'id':'enumeration','name':'Prevent user enumeration','description':'Block numeric author lookups, REST user listings and WordPress user sitemaps.','caution':'REST user-list requests, including logged-in editor integrations, and user sitemaps will be blocked. Review needed exceptions before enabling.','related':r'user enumeration|wp/v2/users|author enumeration'},
 {'id':'xmlrpc','name':'Disable XML-RPC','description':'Block requests to xmlrpc.php for this website.','caution':'Jetpack, mobile publishing and XML-RPC integrations may need this endpoint.','related':r'xml.?rpc'},
 {'id':'uploads_php','name':'Prevent PHP execution in uploads','description':'Block PHP, PHTML and PHAR requests under wp-content/uploads.','caution':'Review any legacy plugin that intentionally executes PHP from uploads.','related':r'uploads.*php|php.*uploads'},
 {'id':'sensitive_files','name':'Protect sensitive WordPress files','description':'Block public requests for wp-config.php, .env, .git, debug.log and database dumps.','caution':'This controls web access; it does not change files or permissions.','related':r'restricted file|sensitive file|configuration file|backup file'},
]
def load(folder):
 try:return json.loads((folder/'wp-protections.json').read_text())
 except FileNotFoundError:return {}
def canonical(host):return host.lower().removeprefix('www.')
def revision(profile):return hashlib.sha256(json.dumps(profile,sort_keys=True).encode()).hexdigest()
def status(host,folder,rules,mode):
 from wp_exposure import read as read_exposure
 profile=load(folder).get(canonical(host),{});exposure=read_exposure(folder).get(canonical(host));base=profile.get('base_id');controls=[]
 for index,control in enumerate(CONTROLS):
  related=[r['id'] for r in rules if re.search(control['related'],str(r.get('message',''))+' '+str(r.get('source','')),re.I)][:8]
  slots=([0,1,2,3,7] if control['id']=='enumeration' else [0,7])
  controls.append({**{k:v for k,v in control.items() if k!='related'},'enabled':bool(profile.get(control['id'])),'rule_ids':[str(base+index*8+n) for n in slots] if base and profile.get(control['id']) else [],'related_rules':list(dict.fromkeys(related))})
 return {'ok':True,'host':canonical(host),'scope':canonical(host)+' and its www alias','mode':mode,'revision':revision(profile),'controls':controls,'exposure':exposure}

def render(profiles):
 lines=['# Hostname-scoped WordPress controls managed by the dashboard.']
 for host,profile in sorted(profiles.items()):
  base=profile['base_id'];hostrx=re.escape(host)+r'(?::[0-9]+)?'
  if not host.startswith('www.'):hostrx=r'(?:www\.)?'+hostrx
  for index,control in enumerate(CONTROLS):
   key=control['id']
   if not profile.get(key):continue
   start=base+index*8;flag='wpdash_'+key+'_'+str(base);conditions=[]
   if key=='enumeration':conditions=[('ARGS_GET:author','@rx ^[0-9]+$'),('REQUEST_URI','@rx ^/wp-json/wp/v2/users(?:/|\\?|$)'),('ARGS_GET:rest_route','@rx ^/wp/v2/users(?:/|$)'),('REQUEST_URI','@rx ^/wp-sitemap-users-[^/?]+\\.xml(?:\\?|$)')]
   elif key=='xmlrpc':conditions=[('REQUEST_URI','@rx ^/(?:[^?]*/)?xmlrpc\\.php(?:\\?|$)')]
   elif key=='uploads_php':conditions=[('REQUEST_URI','@rx ^/(?:[^?]*/)?wp-content/uploads/[^?]*\\.(?:php[0-9]*|phtml|phar)(?:/|\\?|$)')]
   elif key=='sensitive_files':conditions=[('REQUEST_URI','@rx (?:^|/)(?:wp-config\\.php(?:[.~][^/?]*)?|\\.env(?:\\.[^/?]+)?|\\.git(?:/[^?]*)?|debug\\.log|[^/?]+\\.(?:sql|sql\\.gz))(?:/|\\?|$)')]
   lines.append('# '+host+' — '+control['name'])
   for n,(variable,operator) in enumerate(conditions):
    lines.append('SecRule REQUEST_HEADERS:Host "@rx ^'+hostrx+'$" "id:'+str(start+n)+',phase:1,pass,nolog,t:none,t:lowercase,chain"')
    lines.append(' SecRule '+variable+' "'+operator+'" "t:none,t:urlDecodeUni,t:normalizePath,t:lowercase,setvar:tx.'+flag+'=1,ctl:ruleEngine=On"')
   lines.append('SecRule TX:'+flag+' "@eq 1" "id:'+str(start+7)+",phase:1,deny,status:403,log,msg:'WordPress security: "+control['name']+"',tag:'dashboard/wordpress',severity:'CRITICAL'\"")
 return '\n'.join(lines)+'\n'

def change(req,folder,conf,rules,commit):
 host=canonical(req['domain']);key=req.get('id');enabled=req.get('enabled')=='1'
 if key not in {c['id'] for c in CONTROLS}:raise ValueError('Choose an available WordPress protection')
 profiles=load(folder);profile=profiles.get(host,{})
 if req.get('base_hash')!=revision(profile):raise ValueError('WordPress settings changed. Refresh this website before applying another change.')
 if bool(profile.get(key))==enabled:return {'ok':True,'message':'This protection is already '+('enabled' if enabled else 'disabled')}
 if not profile.get('base_id'):
  occupied={int(r['id']) for r in rules if str(r['id']).isdigit()};used={p['base_id'] for p in profiles.values()}
  base=2350000
  while base in used or any(n in occupied for n in range(base,base+32)):base+=32
  if base>=2390000:raise ValueError('WordPress policy ID range is full')
  profile['base_id']=base
 profile[key]=enabled;profile['updated']=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime());profiles[host]=profile
 return commit({folder/'wp-protections.json':json.dumps(profiles,indent=2),conf:render(profiles)},req)

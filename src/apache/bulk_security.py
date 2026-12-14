"""Reviewed, resumable bulk protection changes scoped to configured application types."""
import json,time,uuid,re,subprocess
from pathlib import Path
import website_security as security

WP={'enumeration','xmlrpc','uploads_php','sensitive_files'}
SITE={'sensitive_paths','path_traversal','directory_listing','frame_protection','content_type_protection','login_protection','file_editor','pingbacks','application_passwords','monitor'}

def plan(req,folder,contexts):
 value=json.loads(req.get('text','{}'));app=value.get('app_type');selected=value.get('domains',[]);changes=value.get('changes',{})
 if not isinstance(selected,list) or not 1<=len(selected)<=200:raise ValueError('Select 1–200 websites')
 if not isinstance(changes,dict) or not 1<=len(changes)<=16:raise ValueError('Select at least one protection')
 for name,enabled in changes.items():
  prefix,_,key=name.partition(':')
  if not isinstance(enabled,bool) or (prefix=='wp' and key not in WP) or (prefix=='site' and key not in SITE) or prefix not in ('wp','site'):raise ValueError('Unsupported bulk protection control')
  if app!='WordPress' and (prefix=='wp' or key in ('login_protection','file_editor','pingbacks','application_passwords')):raise ValueError('WordPress-only controls require WordPress targets')
 available={security.canon(c['host']):c for c in contexts if c.get('app_type')==app}
 targets=[]
 from wp_security import revision as wp_revision
 wp_profiles=security.read(folder/'wp-protections.json',{});site_profiles=security.profiles(folder)
 for host in dict.fromkeys(security.canon(h) for h in selected):
  if host not in available:raise ValueError('A selected website no longer matches the requested application type')
  context=security.context_clean(available[host]);targets.append({'host':host,'context':context,'wp_revision':wp_revision(wp_profiles.get(host,{})),'site_revision':security.revision(site_profiles.get(host,{}))})
 item={'id':uuid.uuid4().hex,'created':time.time(),'admin':req.get('admin','root'),'client_ip':req.get('client_ip',''),'app_type':app,'changes':changes,'targets':targets}
 security.write(folder/'bulk-plans'/(item['id']+'.json'),item)
 return {'ok':True,'plan':{k:v for k,v in item.items() if k not in ('client_ip','targets')},'targets':[{'host':t['host'],'app_type':app} for t in targets],'message':'Each site is revalidated before applying. Concurrently changed sites are skipped; successful changes retain their checkpoints and get health verification.'}

def queue(req,folder):
 key=str(req.get('id',''))
 item=security.read(folder/'bulk-plans'/(key+'.json'),None) if re.fullmatch('[a-f0-9]{32}',key) else None
 if not item or time.time()-item['created']>900:raise ValueError('This bulk plan expired. Review the targets again.')
 if item['admin']!=req.get('admin','root'):raise ValueError('This bulk plan belongs to another administrator')
 if item.get('queued'):raise ValueError('This bulk plan has already been queued')
 item['queued']=True;security.write(folder/'bulk-plans'/(key+'.json'),item)
 job=security.enqueue(folder,'bulk',{'host':'Bulk '+item['app_type']},{'plan':item})
 return {'ok':True,'job_id':job['id'],'message':'Reviewed bulk operation queued'}

def history(folder):
 rows=[]
 for path in (folder/'security-jobs').glob('*.json'):
  job=security.read(path,{})
  if job.get('kind')=='bulk':rows.append({k:job.get(k) for k in ('id','time','status','progress','result','message')})
 return {'ok':True,'jobs':sorted(rows,key=lambda r:r['time'],reverse=True)[:30]}

def execute(folder,engine,job,path):
 plan=job['options']['plan'];launcher='/usr/local/sbin/aftech-waf' if engine=='nginx' else str(Path(__file__).with_name('manage.py'))
 results=[]
 def call(action,host,**fields):
  request={'action':action,'domain':host,'admin':plan['admin'],'client_ip':plan.get('client_ip',''),'reason':'Reviewed bulk website protection change',**fields}
  result=subprocess.run([launcher],input=json.dumps(request),capture_output=True,text=True,timeout=120)
  try:value=json.loads(result.stdout)
  except ValueError:raise ValueError('The server did not return a valid change response')
  if not value.get('ok'):raise ValueError(value.get('error','Change failed'))
  return value
 for index,target in enumerate(plan['targets']):
  host=target['host'];changed=False;site_applied=False
  try:
   current=call('security-status',host)
   if current.get('app_type')!=plan['app_type']:raise ValueError('Application type changed; target skipped')
   wp_changes={k.split(':',1)[1]:v for k,v in plan['changes'].items() if k.startswith('wp:')}
   site_changes={k.split(':',1)[1]:v for k,v in plan['changes'].items() if k.startswith('site:')}
   if wp_changes:
    profile=call('wp-protection-status',host)
    if profile['revision']!=target['wp_revision']:raise ValueError('WordPress protection changed after review; target skipped')
    for name,enabled in wp_changes.items():
     control=next(c for c in profile['controls'] if c['id']==name)
     if control['enabled']==enabled:continue
     call('set-wp-protection',host,id=name,enabled='1' if enabled else '0',base_hash=profile['revision']);changed=True
     profile=call('wp-protection-status',host)
   if site_changes:
    if current['revision']!=target['site_revision']:raise ValueError('Website controls changed after review; remaining changes skipped')
    settings={**current['settings'],**site_changes}
    if settings!=current['settings']:call('security-save',host,text=json.dumps(settings),base_hash=current['revision']);changed=True;site_applied=True
   if changed and not site_applied:security.enqueue(folder,'health',target['context'])
   results.append({'host':host,'ok':True,'status':'Applied' if changed else 'Already configured'})
  except Exception as error:results.append({'host':host,'ok':False,'status':str(error),'partial_change':changed})
  job['progress']={'done':index+1,'total':len(plan['targets']),'results':results};security.write(path,job)
 return {'message':str(sum(r['ok'] for r in results))+' sites completed; '+str(sum(not r['ok'] for r in results))+' need review','results':results}

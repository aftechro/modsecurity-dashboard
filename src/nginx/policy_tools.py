"""Private configuration checkpoints, expiring exceptions and remediation records."""
import json,time,uuid,hashlib,difflib,re
from pathlib import Path

def read(path,default):
 try:return json.loads(path.read_text())
 except FileNotFoundError:return default

def write(path,obj):
 path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
 temp=path.with_name(path.name+'.tmp');temp.write_text(json.dumps(obj,indent=2));temp.chmod(0o600);temp.replace(path)

def stamp():return time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())
def digest(value):return hashlib.sha256(json.dumps(value,sort_keys=True).encode()).hexdigest()

def expiry(req):
 duration=str(req.get('duration') or '0')
 if duration not in ('0','3600','86400','604800','2592000'):raise ValueError('Choose an available exception lifetime')
 return int(time.time())+int(duration) if duration!='0' else 0

def expiry_chain(expires):
 return ' SecRule TIME_EPOCH "@lt '+str(int(expires))+'" "t:none,chain"' if expires else ''

def allowed_files(folder,engine):
 names=['rule-overrides.json','wp-protections.json']
 if engine=='nginx':names+=['custom-rules.conf','rule-overrides.conf','wp-protections.conf','settings.json','runtime.conf']
 files={str(folder/n):folder/n for n in names}
 if engine=='apache':
  for n in ('custom-rules.conf','rule-overrides.conf','wp-protections.conf','runtime.conf'):
   p=Path('/etc/modsecurity/dashboard-global')/n;files[str(p)]=p
  files[str(folder/'exclusions.json')]=folder/'exclusions.json'
 return files

def capture(files):return {str(p):p.read_text() if p.exists() else None for p in files}

def checkpoint(folder,engine,before,req,baseline=False):
 before={str(p):v for p,v in before.items()}
 allowed=allowed_files(folder,engine);after=capture(allowed.values())
 values={p:{'before':v,'after':after.get(p)} for p,v in before.items() if p in allowed and (baseline or v!=after.get(p))}
 if not values:return
 entry={'id':uuid.uuid4().hex,'time':stamp(),'action':req.get('action','baseline'),'admin':req.get('admin','system'),'domain':req.get('domain',''),'baseline':baseline,'files':values}
 write(folder/'policy-checkpoints'/(entry['id']+'.json'),entry)
 return entry

def history(folder,engine):
 target=folder/'policy-checkpoints'
 if not target.exists():
  values=capture(allowed_files(folder,engine).values());checkpoint(folder,engine,values,{'action':'Initial managed-policy baseline'},True)
 rows=[read(p,{}) for p in target.glob('*.json')]
 return sorted((r for r in rows if r),key=lambda r:(r['time'],r['id']),reverse=True)

def preview(folder,engine,key):
 if not re.fullmatch('[a-f0-9]{32}',str(key)):raise ValueError('Choose a recorded checkpoint')
 entry=read(folder/'policy-checkpoints'/(key+'.json'),None)
 if not entry:raise ValueError('Checkpoint unavailable')
 allowed=allowed_files(folder,engine);targets={}
 for p,values in entry['files'].items():
  if p not in allowed:raise ValueError('Checkpoint contains an unsupported configuration path')
  # New managed files are reset to an empty policy rather than unlinked.
  value=values['before']
  if value is None and not allowed[p].exists():continue
  if value is None:value='{}' if p.endswith('.json') and not p.endswith('exclusions.json') else '[]' if p.endswith('exclusions.json') else '# Restored empty managed policy\n'
  targets[p]=value
 current=capture(allowed[p] for p in targets)
 diffs=[{'path':p,'diff':''.join(difflib.unified_diff((current[p] or '').splitlines(True),text.splitlines(True),fromfile='Current '+p,tofile='Restore '+p))[:200000]} for p,text in targets.items()]
 return {'ok':True,'checkpoint':{k:v for k,v in entry.items() if k!='files'},'revision':digest(current),'files':diffs},targets

def issues(folder):
 return read(folder/'incidents.json',[])

def issue_id(issue):return digest({k:issue.get(k) for k in ('id','site','title','detail','time')})[:32]

def dispatch(req,folder,engine,commit):
 action=req['action']
 if action=='policy-history':
  return {'ok':True,'checkpoints':[{**{k:v for k,v in r.items() if k!='files'},'paths':list(r['files'])} for r in history(folder,engine)[:200]]}
 if action in ('policy-compare','policy-restore'):
  result,targets=preview(folder,engine,req.get('id'))
  if action=='policy-compare':return result
  if req.get('base_hash')!=result['revision']:raise ValueError('Configuration changed after this comparison. Compare again before restoring.')
  outcome=commit({Path(p):text for p,text in targets.items()},req)
  return {'ok':True,'message':'Checkpoint restored after configuration validation and graceful reload','result':outcome}
 if action=='remediation-history':
  host=str(req.get('domain','')).lower().removeprefix('www.')
  rows=read(folder/'remediations.json',[])
  return {'ok':True,'remediations':[r for r in rows if not host or r.get('domain','').lower().removeprefix('www.')==host]}
 if action=='sort-issue':
  issue=next((r for r in issues(folder) if issue_id(r)==req.get('id')),None)
  if not issue:raise ValueError('This overview issue is no longer available')
  rows=read(folder/'remediations.json',[])
  if not any(r['id']==req['id'] for r in rows):
   rows.append({'id':req['id'],'domain':issue.get('site',''),'title':issue.get('title',''),'detail':issue.get('detail',''),'next_step':issue.get('next_step',''),'reported':issue.get('time',''),'time':stamp(),'admin':req.get('admin','root'),'status':'Sorted by administrator'})
   write(folder/'remediations.json',rows)
  return {'ok':True,'message':'Marked sorted and kept in domain remediation history'}
 raise ValueError('Unknown policy action')

def overview_issues(folder):
 sorted_ids={r['id'] for r in read(folder/'remediations.json',[])}
 return [{**r,'remediation_id':issue_id(r)} for r in issues(folder) if issue_id(r) not in sorted_ids and not re.match('resolved|closed|sorted',r.get('status',''),re.I)]

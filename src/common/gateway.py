#!/usr/bin/python3
"""All Webmin RPC requests pass the same server-side role/scope checks."""
import sys,os,json
import operations as ops
def main(req):
 r=ops.allowed(req);a=req.get('action','')
 if ops.cfg().get('read_only',False) and a not in ops.READS|ops.LEGACY_READS|ops.CHECKS:
  raise ValueError('This installation is read-only. Complete the staging validation checklist before enabling writes.')
 if a.startswith('ops-'):return ops.dispatch(req)
 if a.startswith('updates-'):
  if not os.path.isfile('/etc/modsecurity-updates/config.json') or not os.path.isfile('/var/lib/modsecurity-maintenance/active.json'):
   if a=='updates-status':return {'ok':True,'server':ops.cfg()['server'],'components':[],'badge':0,'history':[],'scan_errors':['Managed release updater is not configured. Use your OS/panel package manager; see docs/UPDATES.md.'],'active':{},'rollback_available':False}
   raise ValueError('Managed updater is not configured; source updates are disabled for this adoption installation.')
  manager='/usr/local/lib/modsecurity-updates/manager.py'
  response=ops.run([manager],input=json.dumps(req),timeout=120)
  return json.loads(response.stdout)
 if a in ops.LEGACY_READS:result=ops.legacy(req)
 else:
  with ops.lock('changes'):
   result=ops.legacy(req);ops.audit('legacy-dashboard-action',req,{'action':a,'domain':req.get('domain',''),'ok':result.get('ok',False)})
 return ops.filter_result(req,result,r)
if __name__=='__main__':
 try:
  if os.geteuid()!=0:raise ValueError('Root management service required')
  raw=sys.stdin.buffer.read(18*1024*1024+1)
  if len(raw)>18*1024*1024:raise ValueError('Request exceeds the management size limit')
  print(json.dumps(main(json.loads(raw))))
 except Exception as e:print(json.dumps({'ok':False,'error':ops.clean(e,4000)}));raise SystemExit(1)

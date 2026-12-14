"""Incremental reader of signed, credential-free WordPress activity evidence."""
import re,json,base64,hmac,hashlib,time,ipaddress
from pathlib import Path
import dashboard_ops
AUTH_LOG=Path('/var/log/auth.log')

def read_failures(folder=Path('/etc/aftech-waf')):
    p=AUTH_LOG;cursor=folder/'authenticated-cursor.json'
    try:keys=json.loads((folder/'authenticated-observers.json').read_text())
    except (OSError,ValueError):return []
    try:
        old=json.loads(cursor.read_text()) if cursor.exists() else {}
        with p.open('rb') as f:
            s=p.stat();offset=old.get('offset',max(0,s.st_size-1024*1024))
            if old.get('inode',s.st_ino)!=s.st_ino or offset>s.st_size:offset=0
            f.seek(offset);raw=f.read(1024*1024);end=raw.rfind(b'\n')+1;lines=raw[:end].splitlines()
    except OSError:return []
    result=[]
    for line in lines:
        m=re.search(rb'waf-user-activity(?:\[\d+\])?: authenticated_v2 ([A-Za-z0-9+/=]+) ([a-f0-9]{64})\s*$',line)
        if not m:continue
        try:
            x=json.loads(base64.b64decode(m[1],validate=True));host=x['host'].lower();profile=keys.get(host)
            if not profile or not hmac.compare_digest(hmac.new(profile['key'].encode(),m[1],hashlib.sha256).hexdigest(),m[2].decode()):continue
            if not re.fullmatch(r'[a-z0-9.-]+',host) or abs(time.time()-int(x['time']))>86400:continue
            import nginx_dashboard
            site=nginx_dashboard.get_site(host)
            if profile.get('root')!=site['docroot'] or profile.get('user')!=site['user']:continue
            ip=str(ipaddress.ip_address(x['ip']));user=str(x['verified_user'])[:200];path=str(x['path']).split('?',1)[0][:500];status=int(x['status']);failed=status>=400
            event={'id':'user:'+str(x['event']),'kind':'application' if failed else 'user','time':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime(int(x['time']))),'host':host,'ip':ip,'path':path,'status':status,'blocked':False,'category':'Verified user action failed' if failed else 'Verified WordPress request','rules':[], 'verified_user':user,'identity_verified':True,'user_id':int(x['user_id']),'application_action':str(x.get('action',''))[:80], 'evidence':{'verified_user':user,'user_id':int(x['user_id']),'method':str(x.get('method',''))[:12],'url':path,'action':str(x.get('action',''))[:80],'application_reason':str(x.get('reason',''))[:160],'request_id':str(x.get('request_id',''))[:120],'parameters':[],'matches':[],'identity_verification':'WordPress authenticated this request; observer signature verified','note':'WordPress authenticated this exact request. No submitted contents, passwords or session cookies are retained in dashboard events. Application errors alone are not WAF blocks.'}}
            result.append(event)
        except (ValueError,TypeError,KeyError):continue
    dashboard_ops.PENDING_CURSORS[cursor]={'inode':s.st_ino,'offset':offset+end}
    return result

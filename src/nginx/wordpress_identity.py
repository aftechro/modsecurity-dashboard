"""Verify a blocked request's WP session in memory as the native website user."""
import re,json,subprocess,time
from datetime import datetime
from pathlib import Path
CHECKS=0

def verify_audit_identity(host,header,blocked,when,folder):
    global CHECKS
    if not blocked or CHECKS>=3:return None
    cookies=re.findall(r'^Cookie:\s*([^\r\n]+)',header,re.M|re.I)
    if not cookies or not any('wordpress_logged_in_' in c for c in cookies):return None
    try:
        timestamp=None
        for fmt in ('%d/%b/%Y:%H:%M:%S.%f %z','%d/%b/%Y:%H:%M:%S %z','%a %b %d %H:%M:%S %Y','%a %b %d %H:%M:%S.%f %Y'):
            try:timestamp=datetime.strptime(when,fmt).timestamp();break
            except ValueError:pass
        if timestamp is None or abs(time.time()-timestamp)>900:return None
        profiles=json.loads((folder/'authenticated-observers.json').read_text());profile=profiles.get(host) or profiles.get(host.removeprefix('www.'))
        if not profile:return None
        import nginx_dashboard,nginx_runtime
        site=nginx_dashboard.get_site(host)
        if profile.get('root')!=site['docroot'] or profile.get('user')!=site['user']:return None
        pool=nginx_runtime.runtime(site)['selected_pool']
        if not pool:return None
        profile={**profile,'version':pool['version']}
        CHECKS+=1
        payload=json.dumps({'cookie':'; '.join(cookies),'host':host,'root':profile['root']})
        r=subprocess.run(['/usr/sbin/runuser','-u',profile['user'],'--','/usr/bin/php'+profile['version'],'/usr/local/share/aftech-waf/verify-cookie.php'],input=payload,capture_output=True,text=True,timeout=5)
        match=re.search(r'WAF_IDENTITY:(\{[^\r\n]+\})',r.stdout)
        if not match:return None
        result=json.loads(match[1])
        if not result.get('user_id'):return None
        return {'verified_user':str(result['user'])[:200],'user_id':int(result['user_id']),'identity_verification':'WordPress validated the logged-in cookie signature and active session token for this exact blocked request'}
    except (OSError,ValueError,KeyError,subprocess.TimeoutExpired):return None

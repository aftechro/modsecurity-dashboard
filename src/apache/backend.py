#!/usr/bin/python3
"""Live Apache/ModSecurity inventory and validated changes for Webmin."""
import sys, os, re, json, subprocess, hashlib, time, shutil, stat, fcntl
from pathlib import Path

ROOT = Path('/etc/webmin/modsecurity')
AUDIT = Path('/var/log/webmin/modsecurity-dashboard-changes.jsonl')
def run(args):
    return subprocess.run(args, capture_output=True, text=True, timeout=45)
def loaded():
    r = run(['apachectl','-t','-D','DUMP_INCLUDES'])
    if r.returncode: raise ValueError('Apache configuration is invalid: '+r.stderr)
    return list(dict.fromkeys(str(Path(x).resolve()) for x in re.findall(r'^\s*\([^)]*\)\s+(/[^\n]+)',r.stdout+r.stderr,re.M)))
def config_files():
    return [p for p in loaded() if Path(p).is_file() and not p.endswith('.load')]
def allowed(p):
    p=Path(p).resolve()
    if not any(p.is_relative_to(Path(b)) for b in ['/etc/apache2','/etc/modsecurity','/usr/share/modsecurity-crs','/opt/modsecurity/crs']):
        raise ValueError('Path is outside Apache and ModSecurity configuration directories')
    if str(p) not in config_files() or not p.is_file(): raise ValueError('Select an existing, loaded configuration file')
    if p.stat().st_size > 2*1024*1024: raise ValueError('Configuration file is too large')
    return p
def readfile(p):
    p=allowed(p); s=p.read_text(); return {'path':str(p),'text':s,'hash':hashlib.sha256(s.encode()).hexdigest()}
def sites():
    out=[]
    for p in Path('/etc/webmin/virtual-server/domains').glob('*'):
        if not p.is_file() or not p.name.isdigit(): continue
        c=dict(l.split('=',1) for l in p.read_text(errors='replace').splitlines() if '=' in l)
        if c.get('web')=='1' and c.get('dom'):
            out.append({'domain':c['dom'],'user':c.get('user',''),'home':c.get('home','')})
    return sorted(out,key=lambda x:x['domain'])
def logical(s):
    pending=''; start=0
    for n,l in enumerate(s.splitlines(),1):
        if not pending: start=n
        if l.rstrip().endswith('\\'):
            pending+=l.rstrip()[:-1]+' ';continue
        yield start,pending+l;pending=''
def inventory():
    rules=[];directives=[];files=[]
    for f in config_files():
        s=Path(f).read_text(errors='replace')
        relevant=bool(re.search(r'^\s*(?:Sec\w+|Include.*(?:modsec|crs))',s,re.M|re.I))
        files.append({'path':f,'relevant':relevant})
        for n,l in logical(s):
            if l.lstrip().startswith('#'):continue
            if re.match(r'^\s*Sec(?:Rule|Action)\b',l,re.I):
                m=re.search(r'\bid\s*:\s*[\x27\x22]?(\d+)',l)
                if m:
                    msg=re.search(r"\bmsg\s*:\s*'([^']*)'",l)
                    rules.append({'id':m[1],'message':msg[1] if msg else '', 'file':f,'line':n,'text':l.strip()})
            if re.match(r'^\s*Sec(?:RuleEngine|RuleRemove\w*|RuleUpdate\w*|Audit\w*|Debug\w*)\b',l,re.I):
                directives.append({'file':f,'line':n,'text':l.strip()})
    return {'rules':rules,'directives':directives,'files':files,'sites':sites()}
def tail(p,limit):
    try:
        with open(p,'rb') as f:
            f.seek(0,2); size=f.tell();f.seek(max(0,size-limit));return f.read().decode(errors='replace')
    except OSError:return ''
def events(q):
    # A bounded tail prevents rereading a multi-GB audit file on every visit.
    paths={'/var/log/apache2/modsec_audit.log'}
    for f in config_files():
        s=Path(f).read_text(errors='replace')
        paths.update(m.group(1).strip('"').replace('${APACHE_LOG_DIR}','/var/log/apache2') for m in re.finditer(r'^\s*SecAuditLog\s+(\S+)',s,re.M))
    result=[]
    for path in sorted(paths):
        if not Path(path).is_absolute() or not Path(path).resolve().is_relative_to('/var/log'):continue
        text=tail(path,16*1024*1024)
        for block in re.split(r'(?=^--[\w]+-A--\s*$)',text,flags=re.M):
            if not re.match(r'^--[\w]+-A--',block):continue
            a=re.search(r'^\[([^\]]+)\].*$',block,re.M)
            req=re.search(r'^((?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) \S+ HTTP/[^\r\n]+)',block,re.M)
            host=re.search(r'^Host:\s*([^\r\n]+)',block,re.M|re.I)
            status=re.search(r'^HTTP/\S+\s+(\d+)',block,re.M)
            messages=[l for l in block.splitlines() if l.startswith('Message:') or l.startswith('Apache-Error:') or l.startswith('Action:')]
            ids=list(dict.fromkeys(re.findall(r'\[id "(\d+)"\]','\n'.join(messages))))
            hostname=re.search(r'\[hostname "([^"]+)"\]',block)
            h=host[1] if host else (hostname[1] if hostname else '')
            hay=' '.join([h,req[1] if req else '',*messages])
            if q.get('domain') and q['domain'].lower().removeprefix('www.') != h.lower().split(':',1)[0].removeprefix('www.'):continue
            if q.get('search') and q['search'].lower() not in hay.lower():continue
            if not messages:continue
            confirmed=bool(re.search(r'(?:Message:\s*(?:Warning\.\s*)?Access denied with code\s+\d+|ModSecurity:\s*Access denied|Action:\s*Intercepted)', '\n'.join(messages),re.I))
            result.append({'time':a[1] if a else '', 'domain':h,'request':req[1] if req else '', 'status':status[1] if status else '', 'ids':', '.join(ids),'blocked':confirmed, 'messages':'\n'.join(messages),'source':path})
    result=result[-400:][::-1]
    domain=q.get('domain',''); logs=[]
    if domain:
        if domain not in {x['domain'] for x in sites()}:raise ValueError('Unknown domain')
        log_domain=q.get('log_domain',domain)
        if log_domain not in {x['domain'] for x in sites()}:raise ValueError('Unknown website log owner')
        for p in [Path('/var/log/virtualmin')/(log_domain+'_error_log'),Path('/var/log/virtualmin')/(log_domain+'_access_log')]:
            text=tail(p,128*1024)
            if q.get('search'):text='\n'.join(l for l in text.splitlines() if q['search'].lower() in l.lower())
            logs.append({'path':str(p),'text':'\n'.join(text.splitlines()[-150:])})
    return {'events':result,'logs':logs,'note':'Newest matching events within the last 16 MiB of each audit log; up to 400 events. Select a domain for its recent Apache access/error logs. DetectionOnly matches are not necessarily blocks.'}
def commit(p,new,expected,user):
    old=p.read_text()
    if expected and hashlib.sha256(old.encode()).hexdigest()!=expected:raise ValueError('This file changed since you opened it. Reload it before saving.')
    if '\x00' in new or len(new.encode())>2*1024*1024:raise ValueError('Invalid or oversized configuration')
    backup=ROOT/'backups'/str(time.time_ns());backup.mkdir(parents=True,mode=0o700)
    shutil.copy2(p,backup/p.name)
    meta=p.stat()
    def write(s):
        tmp=p.with_name(p.name+'.dashboard-tmp')
        fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL,stat.S_IMODE(meta.st_mode))
        try:
            with os.fdopen(fd,'w') as f:f.write(s);f.flush();os.fsync(f.fileno())
            shutil.copystat(p,tmp)
            os.chown(tmp,meta.st_uid,meta.st_gid);os.replace(tmp,p)
        finally:
            if tmp.exists():tmp.unlink()
    write(new if new.endswith('\n') else new+'\n')
    try:
        check=run(['apachectl','configtest']);ok=check.returncode==0;message=check.stdout+check.stderr
        if ok:
            r=run(['systemctl','reload','apache2']);ok=r.returncode==0;message+=r.stdout+r.stderr
    except Exception as e:
        ok=False;message=str(e)
    if not ok:
        write(old)
        try:
            if run(['apachectl','configtest']).returncode==0:
                run(['systemctl','reload','apache2'])
        except Exception as e:
            message+='; rollback restored the file but reload verification failed: '+str(e)
    AUDIT.parent.mkdir(exist_ok=True)
    with AUDIT.open('a') as f:f.write(json.dumps({'time':time.strftime('%Y-%m-%dT%H:%M:%S%z'),'user':user,'file':str(p),'backup':str(backup/p.name),'success':ok,'result':message})+'\n')
    os.chmod(AUDIT,0o600)
    if not ok:raise ValueError('Change rejected; original configuration restored. '+message)
    return {'message':'Saved, Apache configuration validated and reloaded. Backup: '+str(backup/p.name)}
def change(q):
    ROOT.mkdir(exist_ok=True,mode=0o700)
    with (ROOT/'change.lock').open('w') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        action=q['action'];user=q.get('user','unknown')
        if action=='save':return commit(allowed(q['path']),q['text'],q.get('hash'),user)
        if action=='engine':
            mode=q['mode']
            if mode not in ['On','Off','DetectionOnly']:raise ValueError('Invalid engine mode')
            p=allowed('/etc/modsecurity/modsecurity.conf');s=p.read_text();s,n=re.subn(r'^\s*SecRuleEngine\s+\S+.*$', 'SecRuleEngine '+mode,s,flags=re.M)
            if n!=1:raise ValueError('Expected one global SecRuleEngine directive; use the configuration editor')
            return commit(p,s,None,user)
        if action=='exclude':
            rule=q['rule']
            if not re.fullmatch(r'\d{3,9}',rule):raise ValueError('Enter one numeric rule ID')
            if rule not in {r['id'] for r in inventory()['rules']}:raise ValueError('Rule ID is not in the loaded rule inventory')
            domain=q.get('domain','')
            if domain:
                if domain not in {s['domain'] for s in sites()}:raise ValueError('Unknown domain')
                p=allowed('/etc/apache2/sites-available/'+domain+'.conf');s=p.read_text()
                s,n=re.subn(r'</VirtualHost>', '    # ModSecurity Dashboard: site exception\n    SecRuleRemoveById '+rule+'\n</VirtualHost>',s,flags=re.I)
                if not n:raise ValueError('No virtual host found in this site file; use the configuration editor')
            else:
                p=allowed('/etc/modsecurity/crs/RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf');s=p.read_text()+'\n# ModSecurity Dashboard: global exception\nSecRuleRemoveById '+rule+'\n'
            return commit(p,s,None,user)
        raise ValueError('Unknown action')
def main():
    q=json.load(sys.stdin);op=q.get('op','inventory')
    if op=='inventory':return inventory()
    if op=='events':return events(q)
    if op=='file':return readfile(q['path'])
    if op=='change':return change(q)
    if op=='history':return {'text':tail(AUDIT,128*1024)}
    raise ValueError('Unknown operation')
if __name__=='__main__':
    try:print(json.dumps({'ok':True,'data':main()}))
    except Exception as e:print(json.dumps({'ok':False,'error':str(e)}));sys.exit(1)

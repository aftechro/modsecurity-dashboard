#!/usr/bin/python3
"""Website-oriented views over live Apache configuration; no copied rule database."""
import sys, json, re, os, glob, shlex, hashlib, fcntl, time, fnmatch
from pathlib import Path
from functools import lru_cache
from datetime import datetime
import backend as core

core.loaded=lru_cache(maxsize=1)(core.loaded)
core.config_files=lru_cache(maxsize=1)(core.config_files)
core.sites=lru_cache(maxsize=1)(core.sites)
POLICIES=Path('/etc/modsecurity/dashboard-sites')
SETTINGS=re.compile(r'# BEGIN DASHBOARD SETTINGS\n.*?# END DASHBOARD SETTINGS\n?',re.S)
CUSTOM=re.compile(r'# BEGIN DASHBOARD CUSTOM RULE (\d+)\n(.*?)# END DASHBOARD CUSTOM RULE \1\n?',re.S)
MODE_RX=re.compile(r'SecRuleEngine\b',re.I)
EXCEPTION_RX=re.compile(r'SecRule(?:Remove|Update)\w*\b',re.I)
REMOVE_ID_RX=re.compile(r'SecRuleRemoveById\s+(.+)',re.I)
REMOVE_TAG_RX=re.compile(r'SecRuleRemoveByTag\s+[\x27\x22]?(.*?)[\x27\x22]?$',re.I)
REMOVE_MSG_RX=re.compile(r'SecRuleRemoveByMsg\s+[\x27\x22]?(.*?)[\x27\x22]?$',re.I)

@lru_cache(maxsize=1)
def vhost_map():
    result={}
    for name in core.config_files():
        if '/etc/apache2/sites-' not in name:continue
        raw=Path(name).read_text(errors='replace')
        names=[h.lower() for line in re.findall(r'^\s*Server(?:Name|Alias)\s+([^\n]+)',raw,re.M|re.I) for h in line.split()]
        for host in names:result[host]=name
    return result

@lru_cache(maxsize=256)
def site(domain):
    s=next((x.copy() for x in core.sites() if x['domain']==domain),None)
    if not s or not re.fullmatch(r'[a-zA-Z0-9.-]+',domain):raise ValueError('Choose an existing website')
    s['config']='/etc/apache2/sites-available/'+domain+'.conf'
    p=Path(s['config'])
    if not p.exists() and domain.lower() in vhost_map():
        s['config']=vhost_map()[domain.lower()];p=Path(s['config'])
        s['shared_with']=p.name.removesuffix('.conf')
    raw=p.read_text() if p.exists() else ''
    roots=re.findall(r'^\s*DocumentRoot\s+"?([^"\n]+?)"?\s*$',raw,re.M|re.I)
    s['docroot']=roots[0].strip() if roots else s['home']+'/public_html'
    s['aliases']=sorted(set(re.findall(r'^\s*Server(?:Name|Alias)\s+([^\n]+)',raw,re.M|re.I)))
    s['hosts']=list(set(h.strip('"').lower() for a in s['aliases'] for h in a.split()))
    return s

@lru_cache(maxsize=1)
def scoped():
    """Expand loaded Includes with their enclosing Apache section context."""
    included=set(core.loaded());records=[];order=0
    def walk(file,stack,ancestors):
        nonlocal order
        p=str(Path(file).resolve())
        if p not in included or p in ancestors or not Path(p).is_file():return
        text=Path(p).read_text(errors='replace');local=list(stack)
        # Get host names for this file's vhosts before reading their directives.
        vh={}
        for m in re.finditer(r'<VirtualHost\b[^>]*>(.*?)</VirtualHost>',text,re.S|re.I):
            names=re.findall(r'^\s*Server(?:Name|Alias)\s+([^\n]+)',m[1],re.M|re.I)
            vh[text[:m.start()].count('\n')+1]=[h.lower() for line in names for h in line.split()]
        for n,l in core.logical(text):
            stripped=l.strip()
            if not stripped or stripped.startswith('#'):continue
            close=re.match(r'</([\w]+)\s*>',stripped)
            if close:
                if local and local[-1]['kind'].lower()==close[1].lower():local.pop()
                continue
            opening=re.match(r'<([\w]+)\b(.*?)>\s*$',stripped)
            if opening:
                local.append({'kind':opening[1],'arg':opening[2].strip().strip('"'),'hosts':vh.get(n,[]),'file':p,'line':n})
                continue
            inc=re.match(r'Include(?:Optional)?\s+(.+)',stripped,re.I)
            if inc:
                try:patterns=shlex.split(inc[1],comments=True)
                except ValueError:patterns=[]
                for pattern in patterns:
                    if '${' in pattern:continue
                    if not pattern.startswith('/'):pattern='/etc/apache2/'+pattern
                    for child in sorted(glob.glob(pattern)):
                        walk(child,list(local),ancestors+[p])
                continue
            if not re.match(r'Sec\w+\b',stripped,re.I):continue
            order+=1
            r={'text':stripped,'file':p,'line':n,'scopes':list(local),'order':order}
            if re.match(r'Sec(?:Rule|Action)\b',stripped,re.I):
                ident=re.search(r'\bid\s*:\s*[\x27\x22]?(\d+)',stripped)
                if ident:
                    r['id']=ident[1]
                    msg=re.search(r"\bmsg\s*:\s*'([^']*)'",stripped)
                    r['message']=msg[1] if msg else 'Configuration / supporting rule'
                    r['tags']=re.findall(r"\btag\s*:\s*'([^']*)'",stripped)
                elif records and 'id' in records[-1] and re.search(r'\bchain\b',records[-1]['text']):
                    records[-1]['text']+='\n'+stripped
            records.append(r)
    walk('/etc/apache2/apache2.conf',[],[])
    return records

def applies(record,s):
    for c in record['scopes']:
        k=c['kind'].lower();arg=c['arg']
        if k=='virtualhost' and c['hosts'] and not any(fnmatch.fnmatch(h,x) for h in [s['domain'],*s['hosts']] for x in c['hosts']):return False
        if k=='directory':
            d=arg.rstrip('/') or '/';root=s['docroot'].rstrip('/')
            if '*' in d or '?' in d:
                if not fnmatch.fnmatch(root,d) and not fnmatch.fnmatch(root+'/',d):return False
            elif not (root==d or root.startswith(d.rstrip('/')+'/') or d.startswith(root+'/')):return False
        if k=='directorymatch':
            literal=re.search(r'/home/[A-Za-z0-9_.-]+',arg)
            if literal and not s['docroot'].startswith(literal[0]+'/'):return False
            # A regex for other paths cannot be reduced to a universal site mode.
    return True

def scope_label(record,s):
    labels=[]
    for c in record['scopes']:
        if c['kind'].lower() in ['ifmodule','virtualhost']:continue
        if c['kind'].lower()=='directory':
            directory=c['arg'].rstrip('/') or '/'
            if not any(x in directory for x in '*?') and (s['docroot']==directory or s['docroot'].startswith(directory.rstrip('/')+'/')):continue
        labels.append(c['kind']+' '+c['arg'])
    return '; '.join(labels) or 'Whole website / inherited configuration'

def policy_path(s):return POLICIES/(s.get('shared_with',s['domain'])+'.conf')
def policy(s):
    p=policy_path(s);text=p.read_text() if p.exists() else ''
    block=SETTINGS.search(text);body=block[0] if block else ''
    mode=re.search(r'^SecRuleEngine\s+(On|Off|DetectionOnly)\s*$',body,re.M)
    disabled=re.findall(r'^SecRuleRemoveById\s+(\d+)\s*$',body,re.M)
    custom=[{'id':m[1],'text':m[2].strip()} for m in CUSTOM.finditer(text)]
    for c in custom:
        msg=re.search(r"msg:'([^']*)'",c['text']);c['message']=msg[1] if msg else 'Custom website rule'
        form=re.search(r'^# DASHBOARD FORM (.+)$',c['text'],re.M)
        if form:
            try:c['form']=json.loads(form[1])
            except ValueError:c['form']={}
    raw=Path(s['config']).read_text() if Path(s['config']).exists() else ''
    return {'mode':mode[1] if mode else 'inherit','disabled':disabled,'custom':custom,'text':text,'path':str(p),'revision':hashlib.sha256((raw+'\x00'+text).encode()).hexdigest()}

def id_match(rule,value):
    for v in value.replace(',',' ').split():
        if v==rule:return True
        if re.fullmatch(r'\d+-\d+',v):
            a,b=map(int,v.split('-'))
            if a<=int(rule)<=b:return True
    return False

def describe(s):
    relevant=[r for r in scoped() if applies(r,s)]
    pol=policy(s);modes=[];exceptions=[];rules={};directives=[]
    for r in relevant:
        label=scope_label(r,s)
        if 'id' in r:
            x=dict(r);x['scope']=label;rules.setdefault(r['id'],x)
        else:
            if MODE_RX.match(r['text']):modes.append({'mode':r['text'].split()[1],'scope':label,'file':r['file'],'line':r['line']})
        if EXCEPTION_RX.match(r['text']) or 'ctl:ruleRemove' in r['text']:
            x=dict(r);x['scope']=label;exceptions.append(x)
        if not 'id' in r:directives.append({**r,'scope':label})
    global_modes=[m for m in modes if m['scope']=='Whole website / inherited configuration']
    mode=pol['mode'] if pol['mode']!='inherit' else (global_modes[-1]['mode'] if global_modes else 'Unknown')
    labels={'On':'Blocking','DetectionOnly':'Log only','Off':'Off','Unknown':'Needs review'}
    overrides=[m for m in modes if m['scope']!='Whole website / inherited configuration']
    title=labels.get(mode,mode)
    if any(m['mode']!=mode for m in overrides):title+=' + path overrides'
    prepared=[]
    for e in exceptions:
        m=REMOVE_ID_RX.match(e['text']);tag=REMOVE_TAG_RX.match(e['text']);msg=REMOVE_MSG_RX.match(e['text'])
        tag_value=tag[1] if tag else None;msg_value=msg[1] if msg else None
        try:tag_rx=re.compile(tag_value) if tag_value is not None else None
        except re.error:tag_rx=None
        try:msg_rx=re.compile(msg_value) if msg_value is not None else None
        except re.error:msg_rx=None
        prepared.append((e,m[1] if m else None,tag_value,tag_rx,msg_rx))
    for r in rules.values():
        r['status']='available';r['status_label']='Included';r['notes']=[]
        for e,id_value,tag_value,tag_rx,msg_rx in prepared:
            matches=bool(id_value and id_match(r['id'],id_value))
            if tag_rx is not None:matches|=any(tag_rx.search(t) is not None for t in r.get('tags',[]))
            if msg_rx is not None:matches|=msg_rx.search(r['message']) is not None
            if matches:
                r['status']='disabled' if e['scope']=='Whole website / inherited configuration' else 'conditional'
                r['status_label']='Turned off' if r['status']=='disabled' else 'Off on matching paths'
                r['notes'].append(e['text']+' — '+e['scope'])
            elif r['id'] in e['text'] or (tag_value is not None and any(tag_value in t for t in r.get('tags',[]))):
                if r['status']=='available':r['status']='adjusted';r['status_label']='Has exceptions'
                r['notes'].append(e['text']+' — '+e['scope'])
        r['own_disabled']=r['id'] in pol['disabled']
        r['own_custom']=r['id'] in {x['id'] for x in pol['custom']}
        r['family']='Website custom rule' if r['own_custom'] else ('Shared OWASP rule' if '/modsecurity-crs/' in r['file'] else 'Existing custom / configuration rule')
    return {'site':s,'mode':mode,'mode_label':title,'modes':modes,'rules':list(rules.values()),'exceptions':exceptions,'directives':directives,'policy':pol,
            'counts':{'rules':len(rules),'exceptions':sum('/usr/share/modsecurity-crs/' not in x['file'] for x in exceptions),'custom':len(pol['custom'])}}

def summary(s):
    # The website chooser needs counts and modes, not every expanded rule/state.
    relevant=[r for r in scoped() if applies(r,s)]
    pol=policy(s);modes=[]
    for r in relevant:
        if MODE_RX.match(r['text']):
            modes.append({'mode':r['text'].split()[1],'scope':scope_label(r,s)})
    base=[m for m in modes if m['scope']=='Whole website / inherited configuration']
    mode=pol['mode'] if pol['mode']!='inherit' else (base[-1]['mode'] if base else 'Unknown')
    title={'On':'Blocking','DetectionOnly':'Log only','Off':'Off','Unknown':'Needs review'}.get(mode,mode)
    if any(m['mode']!=mode and m['scope']!='Whole website / inherited configuration' for m in modes):title+=' + path overrides'
    return {'mode':mode,'mode_label':title,'counts':{'rules':len({r['id'] for r in relevant if 'id' in r}),'exceptions':sum(bool(EXCEPTION_RX.match(r['text']) or 'ctl:ruleRemove' in r['text']) and '/usr/share/modsecurity-crs/' not in r['file'] for r in relevant),'custom':len(pol['custom'])}}

def activity(domain='',search='',kind='all'):
    s=site(domain) if domain else None
    data=core.events({'domain':domain,'search':search,'log_domain':s.get('shared_with',domain) if s else ''})
    out=[]
    for e in data['events']:
        msgs=list(dict.fromkeys(re.findall(r'\[msg "((?:\\.|[^"])*)"\]',e['messages'])))
        if e['blocked']: outcome='blocked';title='Blocked by ModSecurity';hint='The audit record reports a WAF intervention. Review the matched rules before allowing it.'
        elif e['status'].startswith('5'): outcome='application';title='Server error with rule warnings';hint='The request failed, but this record does not confirm a ModSecurity block. Check the website error log below.'
        elif e['status'] in ['401','403','404']:outcome='review';title='Request failed; block not confirmed';hint='A rule matched, but a WAF block is not confirmed. Apache or the application may have rejected the request.'
        else:outcome='observed';title='Rule warning; no WAF block confirmed';hint='This is a detection or diagnostic event. A warning alone does not mean the website was blocked.'
        if not e['blocked'] and 'Dashboard isolated logging test' in msgs and '/__waf_dashboard_check_' in e['request']:
            outcome='test';title='Dashboard verification request';hint='A temporary log-only test of the dashboard. This was not a visitor-facing failure.'
        if e['blocked'] and 'Dashboard isolated blocking test' in msgs and '/__waf_dashboard_block_' in e['request']:
            title='Confirmed WAF block — dashboard verification';hint='This was a controlled test against a unique unused URL, not a visitor-facing failure.'
        e.update({'outcome':outcome,'title':title,'reason':'; '.join(msgs[:4]) or 'Open the technical details for the recorded message.','hint':hint})
        if kind=='blocked' and outcome!='blocked':continue
        if kind=='errors' and outcome not in ['blocked','application','review']:continue
        out.append(e)
    data['events']=out
    for log in data['logs']:log['kind']='error' if log['path'].endswith('_error_log') else 'access'
    if domain:
        s=site(domain);home=Path(s['home']).resolve()
        candidates=[home/'logs/php_log']
        for p in candidates:
            if p.exists() and p.resolve().is_relative_to(home):
                text=core.tail(p,128*1024)
                if search:text='\n'.join(l for l in text.splitlines() if search.lower() in l.lower())
                data['logs'].append({'path':str(p),'kind':'application','text':'\n'.join(text.splitlines()[-150:])})
    diagnoses=[]
    for log in data['logs']:
        if log.get('kind')=='access':continue
        for line in log['text'].splitlines():
            if re.search(r'ModSecurity: Access denied',line,re.I):title='ModSecurity blocked a request'
            elif re.search(r'PHP Fatal error|Uncaught (?:Error|Exception|TypeError)',line,re.I):title='Website / PHP code error'
            elif re.search(r'Permission denied|AH00035',line,re.I):title='File access or permissions problem'
            elif re.search(r'Primary script unknown|failed to make connection to backend|AH01079',line,re.I):title='PHP handler or backend connection problem'
            else:continue
            diagnoses.append({'title':title,'text':line,'source':log['path']})
    data['diagnoses']=diagnoses[-10:][::-1]
    return data

def policy_commit(s,pol,text,user):
    p=policy_path(s);vhost=core.allowed(s['config']);old=p.read_text() if p.exists() else None
    POLICIES.mkdir(exist_ok=True,mode=0o750)
    raw=vhost.read_text();include='IncludeOptional '+str(p)
    if include in raw and old is not None:
        return core.commit(p,text,None,user)
    # One transaction: create the policy then attach it to this site's vhosts.
    p.write_text(text);p.chmod(0o640)
    snippet='    # ModSecurity Dashboard website policy\n    '+include+'\n'
    new,n=re.subn(r'</VirtualHost>',snippet+'</VirtualHost>',raw,flags=re.I)
    if not n:
        if old is None:p.unlink()
        else:p.write_text(old)
        raise ValueError('No virtual host found; use Advanced configuration to inspect this site.')
    try:
        return core.commit(vhost,new,hashlib.sha256(raw.encode()).hexdigest(),user)
    except Exception:
        if old is None:p.unlink(missing_ok=True)
        else:p.write_text(old)
        raise

def custom_rule(q,ids):
    rid=(q.get('rule') or '').strip()
    if not rid:rid=str(next(i for i in range(1500000,1600000) if str(i) not in ids))
    if not re.fullmatch(r'\d{3,9}',rid) or rid in ids:raise ValueError('Choose an unused numeric rule ID, or leave it blank for an automatic ID.')
    variables={'url':'REQUEST_URI','inputs':'REQUEST_URI|ARGS','ip':'REMOTE_ADDR','agent':'REQUEST_HEADERS:User-Agent','method':'REQUEST_METHOD'}
    operators={'contains':'@contains','equals':'@streq','regex':'@rx','ipmatch':'@ipMatch'}
    target=q.get('target');op=q.get('operator');value=q.get('value','').strip();message=q.get('message','').strip()
    if target not in variables or op not in operators or not value or len(value)>2000:raise ValueError('Choose a request field, comparison, and matching value.')
    if any(c in value+message for c in '\r\n\x00'):raise ValueError('Values and descriptions must be on one line.')
    if not message or len(message)>120 or not re.fullmatch(r"[A-Za-z0-9 .,:_()/+-]+",message):raise ValueError('Use a short description with letters, numbers and simple punctuation (no quotes).')
    action=q.get('rule_action','block')
    if action not in ['block','log']:raise ValueError('Choose block or log')
    operator=(operators[op]+' '+value).replace('\\','\\\\').replace('"','\\"')
    actions='deny,status:403,log' if action=='block' else 'pass,log'
    text='SecRule '+variables[target]+' "'+operator+'" "id:'+rid+",phase:2,"+actions+",msg:'"+message+"',tag:'dashboard-site-rule'\""
    return rid,text

def change(q):
    if q.get('action') in ['save','engine','exclude']:return core.change(q)
    s=site(q.get('domain',''))
    if s.get('shared_with'):raise ValueError('This hostname shares Apache protection with '+s['shared_with']+'. Open that website to change the shared rules.')
    core.ROOT.mkdir(exist_ok=True,mode=0o700)
    with (core.ROOT/'change.lock').open('w') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX);pol=policy(s)
        if q.get('revision')!=pol['revision']:raise ValueError('This website configuration changed. Refresh the website page before making this change.')
        text=pol['text'];mode=pol['mode'];disabled=list(pol['disabled']);action=q.get('action');rid=q.get('rule','')
        before=text
        if action=='site_mode':
            mode=q.get('mode')
            if mode not in ['inherit','On','Off','DetectionOnly']:raise ValueError('Unknown protection mode')
        elif action=='site_disable':
            if rid not in {r['id'] for r in describe(s)['rules']}:raise ValueError('This rule is not configured for this website')
            if rid not in disabled:disabled.append(rid)
        elif action=='site_enable':
            if rid not in disabled:raise ValueError('This exception is not managed by this website policy. Inspect its source under Setup.')
            disabled.remove(rid)
        elif action in ['custom_add','custom_save']:
            ids={r.get('id') for r in scoped() if 'id' in r}
            if action=='custom_save':
                if rid not in {r['id'] for r in pol['custom']}:raise ValueError('Only a custom rule created for this website can be edited with this form')
                ids.discard(rid)
                text=CUSTOM.sub(lambda m:'' if m[1]==rid else m[0],text)
            rid,rule=custom_rule(q,ids)
            values={k:q.get(k,'') for k in ['target','operator','value','message','rule_action']}
            text+='\n# BEGIN DASHBOARD CUSTOM RULE '+rid+'\n# DASHBOARD FORM '+json.dumps(values)+'\n'+rule+'\n# END DASHBOARD CUSTOM RULE '+rid+'\n'
        elif action=='custom_delete':
            if rid not in {r['id'] for r in pol['custom']}:raise ValueError('Only a custom rule created for this website can be deleted here')
            text=CUSTOM.sub(lambda m:'' if m[1]==rid else m[0],text)
            disabled=[r for r in disabled if r!=rid]
        else:raise ValueError('Unknown website action')
        settings='# BEGIN DASHBOARD SETTINGS\n'
        if mode!='inherit':settings+='SecRuleEngine '+mode+'\n'
        settings+=''.join('SecRuleRemoveById '+r+'\n' for r in disabled)
        if mode!='inherit' or disabled:
            settings+='<Directory "'+s['docroot']+'">\n'
            if mode!='inherit':settings+='    SecRuleEngine '+mode+'\n'
            settings+=''.join('    SecRuleRemoveById '+r+'\n' for r in disabled)
            settings+='</Directory>\n'
        settings+='# END DASHBOARD SETTINGS\n'
        if SETTINGS.search(text):text=SETTINGS.sub(settings,text)
        else:text='# Website policy: '+s['domain']+'\n'+settings+text
        result=policy_commit(s,pol,text,q.get('user','unknown'))
        with core.AUDIT.open('a') as f:f.write(json.dumps({'time':time.strftime('%Y-%m-%dT%H:%M:%S%z'),'user':q.get('user'),'domain':s['domain'],'action':action,'rule':rid,'success':True,'before':before,'after':text})+'\n')
        return {'message':'Updated '+s['domain']+'. Apache checked the configuration and reloaded successfully.','domain':s['domain']}

def main(q):
    op=q.get('op','home')
    if op=='home':
        ev=activity()['events'];counts={}
        for e in ev:
            d=e['domain'].lower().split(':')[0].removeprefix('www.');c=counts.setdefault(d,{'blocked':0,'warnings':0});c['blocked' if e['outcome']=='blocked' else 'warnings']+=1
        out=[]
        for item in core.sites():
            s=site(item['domain']);d=summary(s);out.append({**item,**d,'activity':counts.get(s['domain'],{'blocked':0,'warnings':0})})
        return {'sites':out,'events_sample':len(ev),'note':'Activity counts cover the latest sampled audit events, not the complete log history. Open a website to search its recent logs.'}
    if op=='site':return describe(site(q['domain']))
    if op=='activity':
        s=site(q['domain']);d=activity(s['domain'],q.get('search',''),q.get('kind','all'));d['site']=s;return d
    if op=='change':return change(q)
    if op=='history':
        rows=[]
        relevant_files=set()
        if q.get('domain'):
            s=site(q['domain']);relevant_files={r['file'] for r in scoped() if applies(r,s)}
            relevant_files.add(str(Path(s['config']).resolve()))
        for line in core.tail(core.AUDIT,512*1024).splitlines():
            try:r=json.loads(line)
            except ValueError:continue
            if q.get('domain') and q['domain'] not in json.dumps(r) and r.get('file') not in relevant_files:continue
            rows.append(r)
        return {'rows':rows[-100:][::-1]}
    if op=='inventory':return core.inventory()
    if op=='file':return core.readfile(q['path'])
    raise ValueError('Unknown operation')
if __name__=='__main__':
    try:print(json.dumps({'ok':True,'data':main(json.load(sys.stdin))}))
    except Exception as e:print(json.dumps({'ok':False,'error':str(e)}));sys.exit(1)

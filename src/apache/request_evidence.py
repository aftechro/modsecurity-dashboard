"""Bounded, redacted audit evidence for administrator-only event dialogs."""
import json,re
from urllib.parse import urlsplit,parse_qsl,urlencode

SECRET=re.compile(r'(?:pass(?:word|wd)?|pwd|secret|token|nonce|authorization|cookie|session|api.?key|credential|credit|card|cvv|otp|pin|saml|assertion|code|signature)',re.I)
USER=re.compile(r'^(?:log|login|user|username|user_login|email|login_username)$',re.I)
def clean(value,limit=3000):
    value=str(value)
    value=re.sub(r'(?i)(bearer\s+)[\w.+/=-]+',r'\1[REDACTED]',value)
    value=re.sub(r'(?i)((?:password|passwd|pwd|secret|token|nonce|authorization|cookie|session|api[_-]?key)[\w.-]*["\x27]?\s*[:=]\s*["\x27]?)[^&\s"\x27<>]+',r'\1[REDACTED]',value)
    return value[:limit]+('… [truncated]' if len(value)>limit else '')

def sensitive(name):
    return bool(SECRET.search(str(name)))

def readable(value):
    def decode(m):
        return bytes(int(x,16) for x in re.findall(r'x([0-9a-fA-F]{2})',m[0])).decode('utf8','replace')
    value=re.sub(r'(?:\\+x[0-9a-fA-F]{2})+',decode,str(value))
    return ''.join(c if ord(c)>=32 or c in '\n\t' else '\ufffd' for c in value)

def normalize(item):
    item=dict(item);seen=set();matches=[]
    for m in item.get('matches',[]):
        variable=m.get('variable','')
        if variable in ('','Not recorded'):continue
        key=(str(m.get('rule','')),variable)
        if key in seen:continue
        seen.add(key)
        matches.append({**m,'value':'[REDACTED]' if sensitive(variable) else clean(readable(m.get('value','')))})
    item['matches']=matches
    return item

def uri_evidence(uri):
    uri=str(uri)[:16384];parts=urlsplit(uri);params=[]
    for k,v in parse_qsl(parts.query,keep_blank_values=True,max_num_fields=200):
        params.append({'name':clean(k,120),'value':'[REDACTED]' if sensitive(k) else clean(v)})
    query=urlencode([(p['name'],p['value']) for p in params])
    path=clean(parts.path,2000)
    return path+('?' + query if query else ''),params

def transaction(t):
    req=t.get('request',{});uri,params=uri_evidence(req.get('uri',''))
    matches=[]
    for msg in t.get('messages',[])[:30]:
        d=msg.get('details',{});match=str(d.get('match',''))
        m=re.search(r'against variable [`"\x27]?([^`"\x27 ]+)',match)
        variable=m.group(1) if m else ''
        raw=str(d.get('data',''))
        if not raw:
            v=re.search(r'\(Value:\s*(.*?)\)\s*$',match,re.S);raw=v.group(1) if v else ''
        # Entire body/header/collection matches cannot be safely field-redacted.
        hidden=sensitive(variable) or not variable or bool(re.match(r'^(?:REQUEST_BODY|REQUEST_HEADERS|RESPONSE_BODY|RESPONSE_HEADERS|ARGS|ARGS_POST|ARGS_GET|MATCHED_VARS)$',variable))
        matches.append({'rule':str(d.get('ruleId','')),'variable':variable or 'Not recorded','value':'[REDACTED: sensitive or unscoped input]' if hidden else clean(raw),'message':clean(msg.get('message',''),240)})
    username=next((p['value'] for p in params if USER.fullmatch(p['name'])),None)
    # Only inspect selected username fields; never return or retain the body.
    body=req.get('body','')
    if isinstance(body,dict):
        username=next((clean(v,200) for k,v in body.items() if USER.fullmatch(str(k))),username)
    elif isinstance(body,str) and len(body)<131072:
        try:username=next((clean(v,200) for k,v in parse_qsl(body,max_num_fields=300) if USER.fullmatch(k)),username)
        except ValueError:pass
    return normalize({'method':clean(req.get('method',''),16),'url':uri,'parameters':params,'matches':matches,'username':username,'note':'Values are shown as plain text, with sensitive fields redacted. Evidence may be truncated by ModSecurity. Missing input was not retained in the audit log.'})

def find_json_event(path,event_id,limit=24*1024*1024):
    try:
        with path.open('rb') as f:
            f.seek(max(0,path.stat().st_size-limit));lines=f.read().splitlines()
        for line in reversed(lines):
            try:
                t=json.loads(line).get('transaction',{})
                if str(t.get('unique_id',''))==event_id:return transaction(t)
            except (ValueError,TypeError,AttributeError):continue
    except OSError:pass
    return {'note':'The original request is outside the recent audit window or has rotated away. Its recorded summary is still available.','parameters':[],'matches':[]}

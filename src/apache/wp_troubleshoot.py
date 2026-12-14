"""Issue-oriented WordPress checks and explicit, revision-checked repair plans."""
import os,re,json,time,uuid,hashlib,pwd,stat,subprocess,base64
from pathlib import Path
import dashboard_ops as ops

PRESETS={'updates':'Updates fail or ask for FTP/SFTP','elementor':'Elementor / page builder will not open or save','block-editor':'WordPress block editor cannot save','uploads':'Media uploads or image processing fail','login':'Login, sessions or unexpected 403 errors','fatal':'Blank page, HTTP 500 or PHP errors'}
PRESETS.update({'slow':'Slow pages, timeouts or high resource usage','redirects':'Redirect loops, HTTPS or mixed-content problems','permalinks':'Pages return 404 / broken permalinks','rest-api':'REST API, AJAX or integration failures','cron':'Scheduled posts or background tasks do not run','email':'Contact forms or WordPress email not delivered','database':'Database connection or query failures','maintenance':'Website stuck in maintenance mode','plugins':'Plugin or theme activation problems'})
FLAGS=('DISALLOW_FILE_MODS','DISALLOW_FILE_EDIT','FS_METHOD','AUTOMATIC_UPDATER_DISABLED','WP_AUTO_UPDATE_CORE','WP_MEMORY_LIMIT','WP_MAX_MEMORY_LIMIT','WP_HTTP_BLOCK_EXTERNAL')
FLAGS+=('DISABLE_WP_CRON','ALTERNATE_WP_CRON')
COMMENT=re.compile(r'''("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|//[^\n]*|\#[^\n]*|/\*.*?\*/''',re.S)

def definitions(text):
    code=COMMENT.sub(lambda m:m[1] if m[1] else ''.join('\n' if c=='\n' else ' ' for c in m[0]),text)
    found={}
    for name in FLAGS:
        rows=list(re.finditer(r'''\bdefine\s*\(\s*['"]'''+name+r'''['"]\s*,\s*(?P<value>true|false|\d+|'[^'\n]*'|"[^"\n]*")\s*\)''',code,re.I))
        if len(rows)==1:
            m=rows[0];value=m['value']
            parsed=value.lower()=='true' if value.lower() in ('true','false') else int(value) if value.isdigit() else value[1:-1]
            found[name]={'value':parsed,'span':m.span('value'),'start':m.start()}
        elif re.search(r'''\b(?:define\s*\(\s*['"]|const\s+)'''+name+r'''\b''',code,re.I):found[name]={'dynamic':True}
    return found

def wp_config(site):
    root=Path(site['docroot'])
    for p in (root/'wp-config.php',root.parent/'wp-config.php'):
        if p.is_file():
            if p.is_symlink():raise ValueError('Symlinked wp-config.php requires an individual review')
            return p
    raise ValueError('WordPress configuration was not found for this website')

def public(report):return {k:v for k,v in report.items() if not k.startswith('_')}
def site_identity(site):return {key:str(site.get(key,'')) for key in ('user','docroot','home','config')}
def php_bool(value):return value not in (False,None,0,'','0',[])
def size(value):
    value=str(value).strip().upper()
    if value=='-1':return float('inf')
    match=re.fullmatch(r'(\d+)([KMG]?)',value)
    return int(match[1])*({'':1,'K':1024,'M':1048576,'G':1073741824}[match[2]]) if match else 0

def ownership_plan(site,info,actual,issue='updates'):
    if actual.get('uid')!=info['uid']:return [],False
    root=Path(site['docroot']);uid=info['uid'];eligible={0,uid}
    try:eligible.add(pwd.getpwnam('rt_'+info['pool_id']).pw_uid)
    except KeyError:pass
    entries=[];paths=[root] if issue=='updates' else []
    if (root/'wp-content').is_dir() and not (root/'wp-content').is_symlink():paths.append(root/'wp-content')
    names=('wp-admin','wp-includes','wp-content/plugins','wp-content/themes','wp-content/uploads','wp-content/languages','wp-content/upgrade') if issue=='updates' else ('wp-content/uploads',) if issue=='uploads' else ('wp-content/uploads/elementor','wp-content/cache')
    for name in names:
        base=root/name
        if not base.exists() or base.is_symlink():continue
        paths.append(base)
        for parent,dirs,files in os.walk(base,followlinks=False):
            dirs[:]=[d for d in dirs if d.lower() not in ('backup','backups','updraft','ai1wm-backups','wpvividbackups','private','.git','.svn','.ssh') and not (Path(parent)/d).is_symlink()]
            paths.extend(Path(parent)/n for n in dirs+files)
            if len(paths)>20000:break
        if len(paths)>20000:break
    if issue=='updates':paths.extend(root/name for name in ('index.php','xmlrpc.php','wp-activate.php','wp-blog-header.php','wp-comments-post.php','wp-cron.php','wp-links-opml.php','wp-load.php','wp-login.php','wp-mail.php','wp-settings.php','wp-signup.php','wp-trackback.php','wp-config-sample.php','readme.html','license.txt') if (root/name).exists())
    for p in dict.fromkeys(paths[:20000]):
        if p.name in ('wp-config.php','.env','.htpasswd','.htaccess','.user.ini','php.ini') or re.search(r'\.(?:sql(?:\.gz)?|zip|tar(?:\.gz)?|tgz|bak|old|key|pem|p12)$',p.name,re.I):continue
        try:s=p.lstat()
        except FileNotFoundError:continue
        if stat.S_IMODE(s.st_mode)&0o6000:continue
        if stat.S_ISLNK(s.st_mode) or not (stat.S_ISDIR(s.st_mode) or stat.S_ISREG(s.st_mode)) or s.st_uid not in eligible:continue
        mode=stat.S_IMODE(s.st_mode);desired=mode | (0o700 if stat.S_ISDIR(s.st_mode) else 0o600)
        if s.st_uid!=uid or mode!=desired:entries.append({'path':str(p),'uid':s.st_uid,'gid':s.st_gid,'mode':mode,'inode':s.st_ino,'device':s.st_dev,'new_mode':desired})
    return entries,len(paths)>20000

def http_check(site,host,scheme,path,verify=False):
    result=subprocess.run(['ip','-j','address'],capture_output=True,text=True,timeout=3)
    local={a['local'] for i in json.loads(result.stdout) for a in i.get('addr_info',[])} if result.returncode==0 else set()
    bindings=[v.rsplit(':',1)[0].strip('[]') for block in re.findall(r'<VirtualHost\s+([^>]+)>',Path(site['config']).read_text(),re.I) for v in block.split()]
    target=next((v for v in bindings if v in local),'127.0.0.1');target='['+target+']' if ':' in target else target;port='443' if scheme=='https' else '80'
    start=time.monotonic()
    r=subprocess.run(['curl','--noproxy','*','--silent',* ([] if verify else ['--insecure']),'--max-time','4','--max-filesize','262144','--resolve',host+':'+port+':'+target,'--dump-header','-','--output','/dev/null',scheme+'://'+host+path],capture_output=True,text=True,timeout=6)
    codes=re.findall(r'^HTTP/\S+\s+(\d+)',r.stdout,re.M);headers={k.lower():v.strip() for k,v in re.findall(r'^([A-Za-z-]+):\s*([^\r\n]*)',r.stdout,re.M)}
    return {'path':path,'status':int(codes[-1]) if codes else 0,'elapsed_ms':int((time.monotonic()-start)*1000),'curl_exit':r.returncode,'headers':{k:headers[k] for k in ('x-frame-options','content-security-policy','location','access-control-allow-origin') if k in headers}}

def extra_checks(manager,site,issue,defs,actual,result,add):
    root=Path(site['docroot']);host=result.get('host_checked',site['domain']);scheme=result.get('scheme_checked','https')
    if issue in ('slow','database'):
        db=actual.get('database');error=actual.get('wordpress_error','')
        status='pass' if db and db.get('read_ok') else 'problem' if db or 'database' in error.lower() else 'unknown'
        add('database-read','WordPress database connection and basic read',status,('Read-only SELECT 1: '+str(db.get('read_ms'))+' ms; server '+str(db.get('version'))+'. This does not verify every table or query.') if db else error or 'WordPress did not reach its database check.',tab='logs')
        if db and db.get('read_ms',0)>250:add('database-latency','Basic database read was slow','warning',str(db['read_ms'])+' ms for one read. Repeat before attributing a persistent performance issue.',tab='logs')
    if issue=='slow':
        elapsed=actual.get('bootstrap_ms');add('bootstrap-timing','WordPress bootstrap timing','warning' if elapsed is not None and elapsed>2000 else 'pass' if elapsed is not None else 'unknown',str(elapsed)+' ms; '+str(round(actual.get('peak_memory_bytes',0)/1048576,1))+' MiB peak in the diagnostic request. This is a single sample, not a load test.')
        add('php-opcache','PHP opcode cache','pass' if actual.get('opcache_enabled') else 'warning' if actual else 'unknown','OPcache enabled: '+str(actual.get('opcache_enabled'))+'. Check the effective PHP configuration before changing cache settings.',tab='runtime-permissions')
        add('object-cache','Persistent WordPress object cache','info','Reported enabled: '+str(actual.get('object_cache'))+'. Absence alone does not establish a performance fault.')
    if issue=='email':
        mail=actual.get('mail',{});plugins=[p for p in actual.get('active_plugins',[]) if any(x in p.lower() for x in ('smtp','postman','fluentmail','sendgrid','mailgun','ses/'))]
        bad=bool(actual) and not mail.get('php_mail_available') and not plugins and not mail.get('custom_mail_hook')
        add('mail-transport','WordPress email transport configuration','warning' if bad else 'info' if actual else 'unknown','PHP mail available: '+str(mail.get('php_mail_available'))+'; sendmail configured: '+str(mail.get('sendmail_configured'))+'; custom mail hook: '+str(mail.get('custom_mail_hook'))+'; mail plugins: '+(', '.join(plugins) or 'none recognised')+'. A plugin can supply a separate SMTP/API transport.',tab='software')
        add('mail-delivery','End-to-end mail delivery is not tested','unknown','No email was sent. SMTP credentials, provider policy, SPF/DKIM/DMARC, queue delivery and the form’s recipient configuration need a separately authorised delivery test.')
    if issue=='cron':
        cron=actual.get('cron');flag=defs.get('DISABLE_WP_CRON',{});disabled=flag.get('value')
        candidates=[Path('/etc/crontab'),Path('/var/spool/cron/crontabs/root'),Path('/var/spool/cron/crontabs')/site['user']]
        candidates += [p for p in Path('/etc/cron.d').glob('*') if re.fullmatch(r'[A-Za-z0-9_-]+',p.name)]
        matches=[]
        for path in candidates:
            if not path.is_file():continue
            for line in path.read_text(errors='replace').splitlines():
                if line.strip() and not line.lstrip().startswith('#') and (site['domain'] in line or str(root) in line) and ('cron' in line.lower()):matches.append(str(path))
        add('cron-scheduler','WordPress scheduling configuration','warning' if disabled and not matches else 'info','DISABLE_WP_CRON declared in wp-config.php: '+('dynamic / not evaluated' if flag.get('dynamic') else str(disabled) if disabled is not None else 'not defined')+'; matching native scheduler files: '+str(len(set(matches)))+'. An external or central scheduler can exist even when no matching entry is found.')
        add('cron-overdue','Scheduled events overdue by at least 15 minutes','warning' if cron and cron.get('overdue') else 'pass' if cron else 'unknown',(str(cron.get('overdue',0))+' overdue events among '+str(cron.get('scanned',0))+' checked. '+('Oldest is approximately '+str(round((time.time()-cron['oldest_due'])/3600,1))+' hours late. ' if cron.get('oldest_due') else '')+'Hooks: '+(', '.join(cron.get('hooks',[])) or 'none overdue')+'. No event was executed.') if cron else 'WordPress scheduling data was unavailable. No event was executed.',wordpress_path='/wp-admin/tools.php')
    if issue=='maintenance':
        path=root/'.maintenance';timestamp=None
        if path.is_file() and path.stat().st_size<32768:
            match=re.search(r'\$upgrading\s*=\s*(\d+)',path.read_text(errors='replace'));timestamp=int(match[1]) if match else None
        active=timestamp is not None and time.time()-timestamp<600
        add('maintenance-file','WordPress maintenance marker','warning' if active else 'info','Marker exists: '+str(path.exists())+'; '+('its timestamp is within WordPress’s active maintenance window. Check whether an update is still running before changing it.' if active else 'an old marker alone normally does not keep WordPress in maintenance mode.' if timestamp else 'no readable literal update timestamp was found.'))
        plugins=[p for p in actual.get('active_plugins',[]) if any(x in p.lower() for x in ('maintenance','coming-soon','comingsoon'))]
        add('maintenance-plugins','Maintenance / coming-soon plugins','info',', '.join(plugins) if plugins else 'No recognised active maintenance plugin was reported. Theme settings and custom plugins can implement their own maintenance page.',tab='software')
    if issue=='plugins':
        rows=actual.get('all_plugin_requirements',[])
        add('activation-php','Installed plugin PHP requirements','warning' if rows else 'pass' if actual.get('wordpress_loaded') else 'unknown',json.dumps(rows) if rows else 'No installed plugin reported a PHP requirement above this request’s runtime. This does not prove compatibility of all plugin/theme code.',tab='software')
        add('activation-evidence','Activation failure evidence','unknown','Compare the failure timestamp with PHP logs and the affected user’s capability checks. A plugin conflict or licence restriction is not repaired by disabling the firewall.',tab='logs')
        theme=actual.get('theme',{});required=tuple(int(x) for x in re.findall(r'\d+',str(theme.get('requires_php',''))));running=tuple(int(x) for x in re.findall(r'\d+',str(actual.get('php',''))))
        add('theme-php','Active theme PHP requirement','problem' if required and running<required else 'info',json.dumps(theme) if theme else 'Theme metadata was unavailable.',tab='software')
    if issue=='permalinks':
        rewrite=actual.get('rewrite',{});pretty=bool(rewrite.get('structure'));count=rewrite.get('rule_count')
        add('rewrite-rules','WordPress permalink and rewrite data','problem' if pretty and count==0 else 'info','Structure: '+str(rewrite.get('structure','not available'))+'; saved rewrite rules: '+str(count)+'. Review WordPress permalink settings before regenerating rules.',wordpress_path='/wp-admin/options-permalink.php')
        path=root/'.htaccess';add('htaccess','Apache .htaccess file','info','Exists: '+str(path.is_file())+'. Nginx/proxy routing and Apache AllowOverride can affect whether this file is used.',tab='apache-config')
        normal=http_check(site,host,scheme,'/wp-json/');query=http_check(site,host,scheme,'/?rest_route=/')
        add('rewrite-comparison','Pretty URL versus query-style REST route','problem' if pretty and normal['status']==404 and query['status']==200 else 'info','/wp-json/: '+str(normal['status'])+'; /?rest_route=/: '+str(query['status'])+'. A working query route with a failing pretty route suggests the rewrite layer needs review.',tab='apache-config')
    if issue=='rest-api':
        add('rest-policy','WordPress REST authentication filters','info','A REST authentication filter is registered: '+str(actual.get('rest_hooks'))+'. Filters and security plugins can intentionally restrict anonymous calls. Use verified user-request evidence for the failing authenticated action.',tab='verified-users')
        add('integration-context','Integration-specific authentication','unknown','Application passwords, API keys, nonces, CORS and the exact route/method depend on the integration. No credential or authenticated action is replayed.',tab='protection')
    if issue=='redirects':
        from urllib.parse import urlsplit,urljoin
        allowed={site['domain'],*site.get('hosts',[])};url=scheme+'://'+host+'/';seen=set();chain=[];loop=False;external=False
        for _ in range(5):
            if url in seen:loop=True;break
            seen.add(url);parts=urlsplit(url)
            if parts.hostname not in allowed or parts.scheme not in ('http','https') or parts.port not in (None,80,443):external=True;break
            response=http_check(site,parts.hostname,parts.scheme,parts.path or '/');chain.append({'url':parts.scheme+'://'+parts.netloc+parts.path,'status':response['status']})
            location=response.get('headers',{}).get('location')
            if response['status'] not in (301,302,303,307,308) or not location:break
            url=urljoin(url,location)
        add('redirect-chain','Public redirect chain','problem' if loop else 'warning' if len(chain)>=5 else 'info',json.dumps(chain)+(' — repeated URL detected.' if loop else ' — redirect leaves the configured website; it was not followed.' if external else ''))
        tls=http_check(site,host,'https','/',verify=True)
        add('https-verification','HTTPS certificate verification','pass' if tls.get('curl_exit') in (0,63) and tls['status'] else 'warning','TLS check exit '+str(tls.get('curl_exit'))+'; HTTP '+str(tls['status'])+'. A failed check can indicate a certificate, TLS listener or connection problem; review the site certificate configuration.',tab='logs')
        urls=actual.get('urls',{});add('wordpress-https-urls','WordPress URL schemes','warning' if any(str(v).startswith('http://') for v in urls.values()) else 'info',json.dumps(urls)+'. HTTP URLs on an HTTPS site can contribute to mixed content; inspecting browser asset requests is still required.',wordpress_path='/wp-admin/options-general.php')


# Evidence belongs to the chosen workflow, not merely the same domain.
EVENT_PATTERNS={
 'updates':r'update|upgrade|install|plugin-install|theme-install',
 'elementor':r'elementor|builder|vc_|brizy|divi|beaver',
 'block-editor':r'/wp-json/wp/v2/|rest_route.*wp/v2|autosave|editpost',
 'uploads':r'upload|async-upload|/wp/v2/media|image-editor',
 'login':r'wp-login|login|logout|lostpassword|session',
 'rest-api':r'wp-json|rest_route|admin-ajax',
 'plugins':r'plugin|theme|activate'}
LOG_PATTERNS={
 'updates':r'upgrade|update|filesystem|Permission denied',
 'elementor':r'elementor|builder|Allowed memory|Maximum execution|max_input',
 'block-editor':r'REST|nonce|rest_cookie|Allowed memory',
 'uploads':r'upload|image|gd|imagick|temporary|Permission denied',
 'login':r'session_start|session|cookie|login',
 'fatal':r'PHP Fatal|Uncaught |Parse error|Allowed memory|Maximum execution',
 'slow':r'Maximum execution|timeout|slow|Allowed memory',
 'redirects':r'redirect|rewrite|SSL|TLS',
 'permalinks':r'rewrite|File does not exist|not found',
 'rest-api':r'REST|nonce|CORS|admin-ajax',
 'cron':r'cron|schedule|spawn', 'email':r'mail|smtp|sendmail',
 'database':r'database|mysqli|SQL|deadlock|connection',
 'maintenance':r'maintenance|upgrade', 'plugins':r'PHP Fatal|Uncaught |activate|plugin|theme'}

def relevant_event(issue,event):
    # Do not match the broad human explanation: paths/actions/rules are evidence.
    text=json.dumps({**{k:event.get(k,'') for k in ('path','action','wp_action','rules')},'recorded_action':event.get('evidence',{}).get('action','')})
    return bool(re.search(EVENT_PATTERNS.get(issue,r'(?!)'),text,re.I))

def exclusion_active(manager,event,rule):
    for row in manager.read('exclusions.json',[]):
        if row.get('expires_at') and float(row['expires_at'])<=time.time():continue
        if manager.canon(row.get('domain',''))!=manager.canon(event.get('host','')):continue
        if all(str(row.get(k,''))==str(v) for k,v in {'path':event.get('path',''),'method':event.get('evidence',{}).get('method',''),'action':event.get('evidence',{}).get('action',''),'rule':rule.get('id',''),'arg':rule.get('argument','')}.items()):return True
    return False

def apply(manager,req):
    import repair_history
    return repair_history.apply(manager,req)

def check(manager,req):
    issue=req.get('mode','updates')
    if issue not in PRESETS:raise ValueError('Choose a supported WordPress issue')
    site=manager.get_site(req['domain']);config=wp_config(site);text=config.read_text();defs=definitions(text);info=ops.runtime(site)
    login=req.get('arg','').strip()
    if len(login)>128 or any(ord(c)<32 for c in login):raise ValueError('Invalid affected WordPress username')
    source=Path(__file__).with_name('wordpress-diagnostic.php').read_text().removeprefix('<?php')
    source=source.replace('__WAF_LOGIN__',base64.b64encode(json.dumps(login).encode()).decode()).replace('__WAF_NETWORK__','true' if issue=='updates' else 'false')
    findings=[]
    def add(key,title,status,detail,fix=None,**extra):
        findings.append({'id':key,'title':title,'status':status,'detail':detail,**({'fix':fix} if fix else {}),**extra})
    probe_error=None
    try:result=ops.probe(site,source);actual=result['actual'];manager.atom(manager.D/('runtime-probe-'+hashlib.sha256(site['domain'].encode()).hexdigest()+'.json'),json.dumps(result))
    except Exception as e:actual={};result={};probe_error=str(e)
    configured=info['selected_pool']
    if issue in ('updates','uploads','login','fatal','plugins','elementor','block-editor','rest-api'):
        if issue in ('updates','uploads','login','fatal','plugins'):add('http-runtime','Actual PHP request', 'pass' if actual else 'unknown',actual.get('php','')+' · '+actual.get('sapi','')+' · UID '+str(actual.get('uid')) if actual else probe_error,tab='runtime-permissions')
        configured=info['selected_pool']
        if actual and configured:
            mismatch=actual.get('user')!=configured['user'] or not actual.get('php','').startswith(configured['version']+'.') or actual.get('sapi')!='fpm-fcgi'
            if mismatch or issue in ('updates','uploads','login','fatal','plugins'):add('handler','Apache handler matches the configured pool','problem' if mismatch else 'pass','Actual '+actual.get('sapi','')+' / '+actual.get('user','unknown')+'; configured '+configured['version']+' / '+configured['user'],{'id':'configured-handler','label':'Review configured-handler fix'} if mismatch else None)
        elif actual and info['configured_mode']=='fcgid':
            _,versions=manager.site_facts.primary_fcgid(Path(site['config']).read_text())
            mismatch=len(versions)==1 and (not actual.get('php','').startswith(next(iter(versions))+'.') or actual.get('sapi')!='cgi-fcgi')
            if mismatch or issue in ('updates','uploads','login','fatal','plugins'):add('handler','Primary fcgid handler and actual PHP request','problem' if mismatch else 'info','Configured primary .php versions: '+', '.join(sorted(versions))+'; actual '+actual.get('php','')+' / '+actual.get('sapi','')+'. Compatibility aliases for other extensions do not select normal .php requests.',{'id':'configured-handler','label':'Review configured-handler fix'} if mismatch else None,tab='runtime-permissions')
        mismatch=bool((configured and configured['user']!=info['owner']) or (actual.get('uid') is not None and actual['uid']!=info['uid']))
        owner_fix={'id':'native-owner','label':'Review Virtualmin-owner profile'} if configured and configured['user']!=info['owner'] else {'id':'configured-handler','label':'Review configured-handler fix'} if info['configured_mode']=='fcgid' else None
        ownership_relevant=issue=='updates' or issue in ('uploads','elementor') and actual and not actual.get('paths',{}).get('wp-content/uploads',{}).get('writable',True)
        if ownership_relevant or mismatch:add('runtime-owner','PHP runtime and Virtualmin owner','problem' if mismatch and ownership_relevant else 'info' if mismatch else 'pass' if actual.get('uid') is not None else 'unknown','Virtualmin: '+info['owner']+'; selected pool: '+(configured['user'] if configured else actual.get('user','not verified'))+'. A separate runtime identity can prevent self-updates or generated content writes when those paths are not writable; it can also be deliberate isolation. An owner difference alone does not establish the cause of this symptom.',owner_fix if mismatch and ownership_relevant else None,tab='runtime-permissions')
    constants=actual.get('constants',{});mods=constants.get('DISALLOW_FILE_MODS',defs.get('DISALLOW_FILE_MODS',{}).get('value'))
    if mods is None and actual.get('wordpress_loaded'):mods=False
    editable='span' in defs.get('DISALLOW_FILE_MODS',{}) and php_bool(defs['DISALLOW_FILE_MODS'].get('value'))
    if issue=='updates':
        add('file-mods','DISALLOW_FILE_MODS='+str(mods).lower()+' detected'+(' in wp-config.php' if 'DISALLOW_FILE_MODS' in defs else ''),'unknown' if mods is None else 'problem' if php_bool(mods) else 'pass','True blocks dashboard installation/updates. The proposed repair enables updates and keeps the built-in PHP file editor disabled.',{'id':'enable-updates','label':'Enable dashboard updates; retain editor protection'} if php_bool(mods) and editable else None)
        if actual.get('file_modifications_allowed') is False and not mods:add('file-mod-filter','WordPress rejects file modifications','problem','A plugin/filter or multisite policy may be preventing modifications. Changing an already-false wp-config flag will not resolve this.',tab='protection')
    if issue=='updates':add('file-edit','Built-in code editor policy','info','DISALLOW_FILE_EDIT='+str(constants.get('DISALLOW_FILE_EDIT',defs.get('DISALLOW_FILE_EDIT',{}).get('value')))+'. This is the plugin/theme source-code editor, not Elementor or the block editor. It is not disabled by these repair plans.')
    if issue=='updates':add('automatic-policy','Automatic update policy','info','AUTOMATIC_UPDATER_DISABLED='+str(constants.get('AUTOMATIC_UPDATER_DISABLED',defs.get('AUTOMATIC_UPDATER_DISABLED',{}).get('value')))+'; WP_AUTO_UPDATE_CORE='+str(constants.get('WP_AUTO_UPDATE_CORE',defs.get('WP_AUTO_UPDATE_CORE',{}).get('value')))+'. These policies concern automatic updates; they are separate from a dashboard FTP prompt.')
    method=actual.get('filesystem_method',constants.get('FS_METHOD',defs.get('FS_METHOD',{}).get('value','Unknown')))
    if issue=='updates':
        forced=defs.get('FS_METHOD',{}).get('value');safe=actual.get('uid')==info['uid'] and actual.get('document_writable') and actual.get('wp_content_writable')
        add('filesystem','WordPress filesystem method: '+str(method),'problem' if method not in ('direct','Unknown') else 'pass' if method=='direct' else 'unknown','FTP/SSH methods can cause the credentials prompt. Direct writes require a dedicated matching PHP/file owner and writable WordPress directories.',{'id':'direct-filesystem','label':'Use direct filesystem method'} if forced in ('ftpext','ftpsockets','ssh2') and safe else None)
        connect=actual.get('update_connectivity')
        add('wordpress-network','WordPress.org update connectivity','pass' if connect and connect.get('ok') else 'problem' if connect else 'unknown',json.dumps(connect) if connect else 'WordPress bootstrap did not complete; network request was not checked.')
        if actual.get('package_unavailable'):add('licence','Updates without an installable package','warning','Check vendor licences/subscriptions for: '+', '.join(actual['package_unavailable'])+'. No premium plugin version is changed by this check.',tab='software')
    ownership=[];partial=False
    if issue in ('updates','uploads','elementor'):
        paths=actual.get('paths',{});needed=('root','wp-admin','wp-includes','wp-content','wp-content/plugins','wp-content/themes') if issue=='updates' else ('wp-content','wp-content/uploads') if issue in ('uploads','elementor') else ('wp-content',)
        bad=[p for p in needed if p in paths and not paths[p]['writable']]
        ownership,partial=ownership_plan(site,info,actual,issue)
        add('writable','Required WordPress paths are writable','problem' if bad else 'pass' if all(p in paths for p in needed) else 'unknown',', '.join(bad) if bad else 'Checked '+', '.join(p for p in needed if p in paths) if paths else 'Actual WordPress filesystem checks were unavailable.',{'id':'wordpress-ownership','label':'Review WordPress ownership / owner-write repair'} if ownership else None)
        if ownership and not bad:add('file-owners','WordPress code/content ownership drift','warning',str(len(ownership))+' files/directories in the checked WordPress paths have another eligible owner or lack owner read/write access. wp-config.php, server backups, symlinks and unrelated application folders are excluded.',{'id':'wordpress-ownership','label':'Review ownership repair'},examples=[str(Path(x['path']).relative_to(site['docroot'])) or '.' for x in ownership[:20]])
        if partial:add('ownership-coverage','Ownership scan reached its safety limit','unknown','Only the first 20,000 WordPress entries were checked. Recheck after a repair; this is not an all-files pass.')
    if issue in ('login','uploads','fatal'):
        if actual:
            for name,key in (('Session directory','session_writable'),('Temporary directory','tmp_writable')):
                add(key,name+' writable','pass' if actual.get(key) else 'problem',actual.get('sessions' if key=='session_writable' else 'tmp','Not reported'),{'id':'private-permissions','label':'Repair private FPM state permissions'} if not actual.get(key) and configured else None)
            if not actual.get('wordpress_loaded'):add('wp-bootstrap','WordPress could not complete its bootstrap','problem',actual.get('wordpress_error','WordPress stopped before returning diagnostic data.'),tab='logs')
            else:add('wp-bootstrap','WordPress loaded successfully','pass','WordPress '+actual.get('wordpress_version','')+' completed a protected diagnostic request.')
        else:add('wp-bootstrap','WordPress runtime checks unavailable','unknown','The protected request was not reachable through the existing website routing/access policy. No access restriction was removed.',tab='logs')
    memory=size(actual.get('php_settings',{}).get('memory_limit','0'))
    if issue in ('elementor','block-editor','fatal','uploads'):
        low=bool(memory and memory<256*1048576);exhausted='memory' in actual.get('wordpress_error','').lower()
        add('php-memory','PHP memory limit','problem' if exhausted else 'warning' if issue=='elementor' and low else 'pass' if issue=='elementor' and memory else 'info' if memory else 'unknown',str(actual.get('php_settings',{}).get('memory_limit','Not checked'))+('. Elementor recommends at least 256 MB; additional plugins can need more.' if issue=='elementor' else '. A limit alone does not demonstrate exhaustion. Compare the failing request with PHP memory errors.'),{'id':'editor-php-limits','label':'Review per-pool editor PHP limits'} if low and configured and issue=='elementor' else {'id':'php-memory-limit','label':'Review per-pool memory increase'} if low and configured and exhausted else None)
    if issue=='elementor':
        for key,floor in (('max_input_vars',3000),('max_execution_time',120)):
            value=actual.get('php_settings',{}).get(key);unlimited=key=='max_execution_time' and str(value)=='0'
            enough=unlimited or value is not None and size(value)>=floor
            add('builder-'+key,'Page-builder PHP setting: '+key,'pass' if enough else 'warning' if value is not None else 'unknown',str(value) if value is not None else 'Effective setting unavailable.',{'id':'editor-php-limits','label':'Review per-pool editor PHP limits'} if value is not None and not enough and configured else None,tab='runtime-permissions')
    if issue in ('fatal','plugins') and actual.get('plugin_requirements'):add('plugin-php','Active plugins require a newer PHP version','problem',json.dumps(actual['plugin_requirements']),tab='software')
    if issue=='uploads' and actual:
        extensions=actual.get('extensions',{})
        add('image-engine','PHP image processing extensions','pass' if extensions.get('gd') or extensions.get('imagick') else 'problem','GD: '+str(extensions.get('gd'))+'; Imagick: '+str(extensions.get('imagick'))+'. Image processing needs an available supported engine.',tab='software')
        add('upload-limits','PHP upload limits','info','upload_max_filesize='+str(actual.get('php_settings',{}).get('upload_max_filesize'))+'; post_max_size='+str(actual.get('php_settings',{}).get('post_max_size'))+'. Compare with the affected file size.',tab='runtime-permissions')
    if issue=='updates' and constants.get('WP_HTTP_BLOCK_EXTERNAL'):add('outbound-policy','WP_HTTP_BLOCK_EXTERNAL is enabled','warning','WordPress has an application-level outbound HTTP restriction. Check allowed hosts for WordPress.org and vendor updates; a successful basic network connection does not bypass this policy.',tab='logs')
    if issue in ('elementor','block-editor'):add('browser-coverage','Browser state and plugin/theme conflicts','unknown','Expired nonces, a browser JavaScript error, editor role restrictions and plugin/theme conflicts require the affected user action to be reproduced. Review its signed user-request evidence; use the builder’s own Safe Mode when appropriate.',tab='verified-users')
    if issue in ('elementor','block-editor','rest-api','slow'):
        host=result.get('host_checked',site['domain']);scheme=result.get('scheme_checked','https')
        endpoints=[]
        for path in ('/wp-json/','/wp-admin/admin-ajax.php','/'):
            try:endpoints.append(http_check(site,host,scheme,path))
            except Exception:endpoints.append({'path':path,'status':0,'headers':{}})
        for endpoint in endpoints:
            code=endpoint['status'];expected=code==200 if endpoint['path'] in ('/wp-json/','/') else code in (200,400)
            add('endpoint-'+endpoint['path'],endpoint['path']+' reachability','pass' if expected else 'warning',str(code)+(' — endpoint reached; admin-ajax without an action commonly returns 400.' if expected else ' — an anonymous check cannot determine whether an authenticated action works. Review request evidence, access policies and REST/AJAX restrictions.'),tab='protection')
            headers=endpoint.get('headers',{})
            if headers.get('x-frame-options','').upper()=='DENY' or "frame-ancestors 'none'" in headers.get('content-security-policy',''):add('editor-frames','Response headers prohibit embedding','warning','X-Frame-Options DENY or frame-ancestors none can prevent an iframe-based editor. Review the current header policy instead of disabling all protection.',tab='protection')
        if issue=='elementor':add('builder-active','Active page-builder plugins','info',', '.join(p for p in actual.get('active_plugins',[]) if any(x in p.lower() for x in ('elementor','composer','beaver','brizy','divi','builder'))) or 'No recognised active builder was reported. Custom builders may use other names.',tab='software')
    if issue in ('updates','elementor','block-editor','uploads','login','plugins') and login:
        user=actual.get('wp_user');cap={'updates':'update_plugins','uploads':'upload_files','elementor':'edit_posts','block-editor':'edit_posts','plugins':'activate_plugins'}.get(issue,'read')
        add('user-capability','Affected WordPress user capability: '+cap,'pass' if user and user.get('capabilities',{}).get(cap) else 'problem' if user else 'unknown',json.dumps(user) if user else 'The user check was unavailable. No user role or capability was changed.',tab='verified-users')
    elif issue in ('updates','elementor','block-editor','uploads','login','plugins'):add('user-capability','Affected WordPress user not selected','unknown','Enter the affected WordPress login to check its role capabilities. A server check does not impersonate a logged-in editor.')
    extra_checks(manager,site,issue,defs,actual,result,add)
    if issue in ('elementor','block-editor','login','redirects','rest-api') and actual.get('urls'):
        from urllib.parse import urlsplit
        urls=actual['urls'];home=urlsplit(urls.get('home',''));siteurl=urlsplit(urls.get('site',''))
        if (home.scheme,home.hostname,home.port)!=(siteurl.scheme,siteurl.hostname,siteurl.port):add('url-origins','WordPress Home and Site URLs have different origins','warning',json.dumps(urls)+'. Differences in scheme or hostname can affect iframe editors, AJAX, cookies and nonces. Review the intended domain setup before changing URLs.',tab='logs')
    if issue in ('elementor','block-editor','uploads'):
        limits=[row['text'] for row in manager.sites.scoped() if re.match(r'SecRequestBody(?:NoFiles)?Limit\s',row['text'],re.I)]
        add('waf-body-limits','Configured WAF request-body limits','info','; '.join(dict.fromkeys(limits)) if limits else 'No explicit loaded body-limit directive was found. Large editor submissions/uploads may still be limited by PHP or inherited WAF defaults.',tab='apache-config')
    candidates=[];request_fixes={}
    if issue in ('updates','elementor','block-editor','uploads','login','rest-api','plugins'):
        verified=ops.events(manager,req['domain'],kind='verified')['events'];failures=[e for e in verified if e.get('status',0)>=400 and relevant_event(issue,e)]
        candidates=[e for e in failures if e.get('identity_verified') and e.get('blocked') and any(r.get('argument') and not str(r.get('id','')).startswith(('901','949','959','980')) and not exclusion_active(manager,e,r) for r in e.get('rules',[]))]
        add('waf-evidence','Verified WordPress failures and WAF evidence','problem' if candidates else 'warning' if failures else 'info',str(len(failures))+' failures in the latest verified-request window; '+str(len(candidates))+' have a confirmed WAF block with an argument-specific candidate. Existing exact exclusions are not proposed again. Retained failures can predate a repair; reproduce the user action to confirm the outcome.',tab='verified-users')
    for event in candidates[:10]:
        for rule in event.get('rules',[]):
            if not rule.get('argument') or str(rule.get('id','')).startswith(('901','949','959','980')) or exclusion_active(manager,event,rule):continue
            fixid='verified-request-'+hashlib.sha256((str(event['id'])+'|'+str(rule['id'])).encode()).hexdigest()[:16]
            request_fixes[fixid]={'event_id':event['id'],'rule':str(rule['id']),'argument':rule['argument'],'path':event.get('path'),'method':event.get('evidence',{}).get('method'),'action':event.get('evidence',{}).get('action'),'user':event.get('verified_user')}
            add(fixid,'Verified user request blocked: '+event.get('path',''),'problem','Verified user '+str(event.get('verified_user'))+'; rule '+str(rule['id'])+'; argument '+rule['argument']+'. Review the recorded request before allowing this exact action.',{'id':fixid,'label':'Review and allow this request'},tab='verified-users')
    if req.get('ip') and issue in ('login','rest-api','elementor','block-editor','updates'):
        import ipaddress
        ip=str(ipaddress.ip_address(req['ip']));bans=[b for b in manager.blocks() if b['ip']==ip]
        add('affected-ip','Affected IP protection status','problem' if bans else 'pass',ip+(': current global/service bans detected; review their reasons before unblocking.' if bans else ': no current global/service IP ban reported.'),tab='ips')
    if issue in ('updates','uploads','database','fatal','slow'):
        filesystem=os.statvfs(site['docroot']);free=filesystem.f_bavail*filesystem.f_frsize;inodes=filesystem.f_favail
        add('disk','Filesystem capacity and inodes','problem' if free<512*1048576 or inodes==0 else 'pass',str(round(free/1073741824,2))+' GiB available; '+str(inodes)+' free inodes. Per-user quota and external database capacity are not proven by this check.')
    errors=[]
    for p in (Path(site['home'])/'logs/error_log',Path(site['home'])/'logs/php_log',Path('/var/lib/site-runtime')/info['pool_id']/'logs/php-error.log'):
        if not p.is_file():continue
        for line in manager.core.tail(p,32768).splitlines():
            if re.search(LOG_PATTERNS.get(issue,r'(?!)'),line,re.I):errors.append({'file':str(p),'message':manager.evidence.clean(line,800)})
    if errors:add('error-log','Relevant recent PHP / permission log messages','warning','Recent log evidence is shown below. It may predate the selected user failure; compare timestamps.',tab='logs',log_evidence=errors[-8:])
    run=uuid.uuid4().hex;report={'ok':True,'id':run,'domain':req['domain'],'issue':issue,'title':PRESETS[issue],'time':manager.stamp(),'findings':findings,'requests':[{**e,'evidence':manager.evidence.normalize(e.get('evidence',{}))} for e in candidates[:10]],'schema_version':2,'environment':{'configured_mode':info['configured_mode'],'configured_owner':info['owner'],'actual_php':actual.get('php'),'actual_sapi':actual.get('sapi'),'actual_user':actual.get('user'),'runtime_available':bool(actual)},'coverage':[f['title'] for f in findings],'limitations':['A browser-only JavaScript error, expired nonce, plugin conflict or vendor licence may need the affected user to reproduce the failure. No authenticated edit/save is replayed.','A passing server check does not prove every plugin workflow works. Unknown findings are kept separate from passes.'],'_revisions':{str(p):manager.helpers.digest(p.read_text()) for p in [config,Path(site['config']),*[Path(x['path']) for x in info['pools']]]},'_request_fixes':request_fixes,'_ownership':ownership,'_actual':actual,'_user':login,'_ip':req.get('ip','')}
    report['_site_identity']=site_identity(site)
    folder=manager.D/'troubleshooting';folder.mkdir(mode=0o700,exist_ok=True);manager.atom(folder/(run+'.json'),json.dumps(report));manager.atom(folder/('last-'+hashlib.sha256((req['domain']+'|'+issue).encode()).hexdigest()+'.json'),json.dumps({'id':run}))
    return public(report)

def patch_flag(manager,site,report,fix,backup):
    import website_security
    p=wp_config(site);old=p.read_text();defs=definitions(old);new=old
    name='DISALLOW_FILE_MODS' if fix=='enable-updates' else 'FS_METHOD';desired='false' if fix=='enable-updates' else "'direct'"
    value=defs.get(name,{})
    if 'span' not in value:raise ValueError('This setting is dynamic or ambiguous. Review it manually.')
    if fix=='enable-updates':
        editor=defs.get('DISALLOW_FILE_EDIT')
        if editor and editor.get('dynamic'):raise ValueError('The code-editor policy is dynamic; review it before enabling file modifications')
        replacements=[(*value['span'],desired)]
        if editor and editor.get('value') is False:replacements.append((*editor['span'],'true'))
        if not editor:replacements.append((value['start'],value['start'],"define('DISALLOW_FILE_EDIT', true);\n"))
        for start,end,text in sorted(replacements,reverse=True):new=new[:start]+text+new[end:]
    else:
        actual=ops.probe(site)['actual'];owner=pwd.getpwnam(site['user'])
        if actual.get('uid')!=owner.pw_uid or not actual.get('document_writable') or not actual.get('wp_content_writable'):raise ValueError('Direct writes require a matching dedicated runtime and writable WordPress paths. Rerun checks after repairing ownership.')
        start,end=value['span'];new=old[:start]+desired+old[end:]
    version=ops.probe(site)['actual']['php'];branch='.'.join(version.split('.')[:2])
    manager.atom(backup/'wp-config-before.php',old);s=p.stat();website_security.atomic(p,new,stat.S_IMODE(s.st_mode),s.st_uid,s.st_gid)
    try:
        r=subprocess.run(['/usr/sbin/runuser','-u',site['user'],'--','/usr/bin/php'+branch,'-l',str(p)],capture_output=True,timeout=10)
        if r.returncode:raise ValueError('WordPress configuration syntax check failed')
    except Exception:website_security.atomic(p,old,stat.S_IMODE(s.st_mode),s.st_uid,s.st_gid);raise
    return {'ok':True,'message':'WordPress configuration updated; built-in code-editor protection retained.'}

def apply_core(manager,req):
    ident=req.get('id','');fix=req.get('rule','')
    if not re.fullmatch(r'[a-f0-9]{32}',ident):raise ValueError('Choose a saved diagnostic report')
    p=manager.D/'troubleshooting'/(ident+'.json');report=json.loads(p.read_text())
    if report['domain']!=req['domain'] or time.time()-p.stat().st_mtime>86400:raise ValueError('Rerun the diagnostics before applying this repair')
    if fix not in {f.get('fix',{}).get('id') for f in report['findings']}:raise ValueError('This repair was not proposed by the selected diagnostic report')
    for name,digest in report['_revisions'].items():
        if not Path(name).is_file() or manager.helpers.digest(Path(name).read_text())!=digest:raise ValueError('Relevant website configuration changed. Run checks again before applying a fix.')
    if report.get('schema_version')!=2:raise ValueError('Rerun the issue-specific diagnostics before applying a repair')
    site=manager.get_site(req['domain']);backup=manager.D/'troubleshooting'/('repair-'+uuid.uuid4().hex);backup.mkdir(mode=0o700)
    if report.get('_site_identity')!=site_identity(site):raise ValueError('Website ownership or document root changed. Rerun the diagnostics before applying a repair.')
    if fix in ('enable-updates','direct-filesystem'):result=patch_flag(manager,site,report,fix,backup)
    elif fix=='configured-handler':
        plan=ops.handler_profile(manager,site,{**req,'action':'site-handler-plan'});result=ops.handler_profile(manager,site,{**req,'action':'site-handler-apply','base_hash':plan['hash']})
    elif fix=='native-owner':
        plan=ops.native_owner(manager,site,{**req,'action':'site-runtime-owner-plan'});result=ops.native_owner(manager,site,{**req,'action':'site-runtime-owner-apply','base_hash':plan['hash']})
    elif fix=='private-permissions':result=ops.dispatch(manager,{**req,'action':'site-runtime-fix'})
    elif fix=='wordpress-ownership':result=repair_ownership(manager,site,report,backup)
    elif fix=='editor-php-limits':result=repair_php_limits(manager,site,backup)
    elif fix=='php-memory-limit':result=repair_php_limits(manager,site,backup,only_memory=True)
    elif fix in report.get('_request_fixes',{}):
        event=report['_request_fixes'][fix];result=ops.dispatch(manager,{**req,'action':'allow-verified-request','id':event['event_id'],'rule':event['rule']})
    else:raise ValueError('Unsupported repair')
    manager.audit(req,{'domain':req['domain'],'diagnostic':ident,'fix':fix,'backup':str(backup)})
    return {'ok':True,'message':result.get('message','Repair applied. Run checks again to verify all findings.'),'result':result}

def preview(manager,req):
    ident=req.get('id','');fix=req.get('rule','')
    if not re.fullmatch(r'[a-f0-9]{32}',ident):raise ValueError('Choose a saved diagnostic report')
    path=manager.D/'troubleshooting'/(ident+'.json');report=json.loads(path.read_text())
    if report['domain']!=req['domain'] or time.time()-path.stat().st_mtime>86400:raise ValueError('Run the checks again before reviewing a repair')
    if fix not in {f.get('fix',{}).get('id') for f in report['findings']}:raise ValueError('This repair was not proposed by the diagnostic report')
    for name,digest in report['_revisions'].items():
        if not Path(name).is_file() or manager.helpers.digest(Path(name).read_text())!=digest:raise ValueError('Website configuration changed. Run checks again.')
    if report.get('schema_version')!=2:raise ValueError('Rerun the issue-specific diagnostics before reviewing a repair')
    site=manager.get_site(req['domain']);info=ops.runtime(site);actual=report.get('_actual',{})
    if report.get('_site_identity')!=site_identity(site):raise ValueError('Website ownership or document root changed. Rerun the diagnostics before reviewing a repair.')
    result={'ok':True,'fix':fix,'can_apply':True,'scope':site['domain'],'current':{},'proposed':{},'notes':[]}
    if fix in ('enable-updates','direct-filesystem'):
        defs=definitions(wp_config(site).read_text())
        if fix=='enable-updates':
            result.update(current={key:defs.get(key,{}).get('value','not defined / dynamic') for key in ('DISALLOW_FILE_MODS','DISALLOW_FILE_EDIT')},proposed={'DISALLOW_FILE_MODS':False,'DISALLOW_FILE_EDIT':True},notes=['Authorised WordPress administrators can install/update site code. The built-in theme/plugin source editor stays disabled.','Only the reviewed constants in this site’s wp-config.php are edited; a private backup and syntax check are retained.'])
            if defs.get('DISALLOW_FILE_EDIT',{}).get('dynamic'):result.update(can_apply=False,error='The source-editor policy is dynamic; review it individually first.')
        else:result.update(current={'FS_METHOD':defs.get('FS_METHOD',{}).get('value')},proposed={'FS_METHOD':'direct'},notes=['Apply is refused unless a fresh HTTP check matches the dedicated Virtualmin owner and the required paths are writable.'])
    elif fix=='configured-handler':
        plan=ops.handler_profile(manager,site,{**req,'action':'site-handler-plan'});result.update(proposed={'PHP':plan['php'],'runtime_user':plan['user'],'handler':plan['handler']},notes=[plan['message'],'Apache is gracefully reloaded; the original vhost is restored if the HTTP check fails.'],draft=plan['draft'])
    elif fix=='native-owner':
        plan=ops.native_owner(manager,site,{**req,'action':'site-runtime-owner-plan'});result.update(current=plan['current'],proposed={'user':plan['desired_user'],'group':plan['desired_group']},notes=[plan['message'],'Reloads the PHP-FPM service for this version. In-flight requests in other pools sharing that service can be interrupted; apply during a maintenance window.'])
    elif fix=='wordpress-ownership':
        result.update(current={'entries':len(report.get('_ownership',[]))},proposed={'user':info['owner'],'uid':info['uid'],'permissions':'Retain existing group/other bits; add required owner read/write (and directory traversal).'},examples=[str(Path(x['path']).relative_to(site['docroot'])) or '.' for x in report.get('_ownership',[])[:60]],notes=['Only the reviewed WordPress entries are changed. wp-config.php, symlinks, backup folders and unrelated apps are excluded.','This allows the verified PHP/Virtualmin owner to modify these WordPress files. A metadata backup is kept.'])
    elif fix=='private-permissions':
        r=subprocess.run(['/usr/local/sbin/site-runtime-permission-guard','--pool',info['pool_id']],capture_output=True,text=True,timeout=35)
        try:current=json.loads(r.stdout)
        except ValueError:current={'message':'Permission guard did not return valid diagnostics'}
        result.update(current=current,proposed={'private_directories':'sessions, tmp and logs for pool '+info['pool_id'],'owner':(info['selected_pool'] or {}).get('user'),'directory_mode':'0700','file_mode':'0600'},can_apply=r.returncode in (0,1),notes=['The effective HTTP user must match the configured pool. Other sites and application files are outside this repair.'])
    elif fix=='editor-php-limits':result.update(current=actual.get('php_settings',{}),proposed={'memory_limit':'at least 256M','max_execution_time':'at least 120 seconds, retain unlimited','max_input_vars':'at least 3000'},notes=['Only this site’s FPM pool settings are raised; higher/unlimited values are retained.','Reloads the PHP-FPM service for this version. In-flight requests in other pools sharing the service can be interrupted; apply during a maintenance window.'])
    elif fix=='php-memory-limit':result.update(current={'memory_limit':actual.get('php_settings',{}).get('memory_limit')},proposed={'memory_limit':'at least 256M; retain higher/unlimited'},notes=['Only this site’s FPM memory limit is raised after observed memory exhaustion. A memory leak or unusually large workload may still need investigation.','Reloads the PHP-FPM service for this version. In-flight requests in other pools sharing the service can be interrupted; apply during a maintenance window.'])
    elif fix in report.get('_request_fixes',{}):
        event=report['_request_fixes'][fix];result.update(current=event,proposed={'exclusion':'Only the recorded host, path, method, action, detection rule and argument'},notes=['The original retained event, verified identity, loaded rule and scope are validated again when applying.','No whole-rule or whole-site bypass is added. Apache configuration is tested before a graceful reload.'])
    else:raise ValueError('Unsupported diagnostic repair')
    return result

def repair_ownership(manager,site,report,backup):
    actual=ops.probe(site)['actual'];owner=pwd.getpwnam(site['user'])
    if actual.get('uid')!=owner.pw_uid:raise ValueError('Repair the runtime/handler first; ownership must match the actual PHP user')
    changes=report.get('_ownership',[]);manager.atom(backup/'ownership-before.json',json.dumps(changes));done=0
    root=Path(site['docroot'])
    for item in changes:
        path=Path(item['path'])
        if not path.is_relative_to(root) or path.name=='wp-config.php':raise ValueError('Unexpected ownership repair scope')
        parent=os.open('/',os.O_RDONLY|os.O_DIRECTORY)
        try:
            for component in path.parent.parts[1:]:
                nxt=os.open(component,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent);os.close(parent);parent=nxt
            fd=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
        finally:os.close(parent)
        try:
            s=os.fstat(fd)
            if (s.st_dev,s.st_ino,s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode))!=(item['device'],item['inode'],item['uid'],item['gid'],item['mode']):raise ValueError('A WordPress file changed since the scan. Rerun checks; '+str(done)+' entries were already repaired.')
            os.fchown(fd,owner.pw_uid,owner.pw_gid);os.fchmod(fd,item['new_mode']);done+=1
        finally:os.close(fd)
    return {'ok':True,'message':str(done)+' reviewed WordPress entries aligned to the verified Virtualmin/PHP owner. File contents, wp-config.php and unrelated folders retained.'}

def repair_php_limits(manager,site,backup,only_memory=False):
    info=ops.runtime(site);pool=info['selected_pool']
    if not pool:raise ValueError('The automated limits profile requires a unique per-site FPM pool; review fcgid PHP settings manually')
    import website_security
    path=Path(pool['path']);old=path.read_text();new=old
    values={'memory_limit':'256M'} if only_memory else {'memory_limit':'256M','max_execution_time':'120','max_input_vars':'3000'}
    actual=ops.probe(site,Path(__file__).with_name('wordpress-diagnostic.php').read_text().removeprefix('<?php').replace('__WAF_LOGIN__','IiI=').replace('__WAF_NETWORK__','false'))['actual']
    for key,want in values.items():
        current=actual.get('php_settings',{}).get(key,'0')
        if current=='0' and key=='max_execution_time':continue
        if size(current)>=size(want):continue
        pattern=r'(?m)^\s*php_(?:admin_)?value\['+key+r'\]\s*=.*$';line='php_admin_value['+key+'] = '+want
        new,n=re.subn(pattern,line,new)
        if not n:new+='\n'+line+'\n'
    if new==old:return {'ok':True,'message':'PHP settings already meet this profile; no reload needed.'}
    manager.atom(backup/'pool-before.conf',old);s=path.stat();website_security.atomic(path,new,stat.S_IMODE(s.st_mode),s.st_uid,s.st_gid);reload_attempted=False
    try:
        if manager.core.run(['/usr/sbin/php-fpm'+pool['version'],'--test']).returncode:raise ValueError('PHP-FPM rejected the limits profile')
        reload_attempted=True
        if manager.core.run(['systemctl','reload','php'+pool['version']+'-fpm']).returncode:raise ValueError('PHP-FPM reload failed')
        ops.probe(site)
    except Exception:
        website_security.atomic(path,old,stat.S_IMODE(s.st_mode),s.st_uid,s.st_gid)
        if reload_attempted:manager.core.run(['systemctl','reload','php'+pool['version']+'-fpm'])
        raise
    return {'ok':True,'message':('Per-pool memory raised to 256M where lower.' if only_memory else 'Per-pool limits raised where lower: memory 256M, execution time 120s, input variables 3000.')+' Existing higher/unlimited values retained. PHP branch and other pool configurations retained.'}

def dispatch(manager,req):
    action=req['action']
    if action=='wp-diagnose-presets':return {'ok':True,'presets':PRESETS}
    if action in ('wp-diagnose-history','wp-diagnose-history-item','wp-diagnose-revert-preview','wp-diagnose-revert'):
        import repair_history
        return repair_history.dispatch(manager,req)
    if action=='wp-diagnose-last':
        path=manager.D/'troubleshooting'/('last-'+hashlib.sha256((req['domain']+'|'+req.get('mode','updates')).encode()).hexdigest()+'.json')
        if not path.exists():return {'ok':True,'report':None}
        ident=json.loads(path.read_text())['id'];report=json.loads((path.parent/(ident+'.json')).read_text());return {'ok':True,'report':public(report) if report.get('schema_version')==2 else None}
    manager.helpers.reason(req)
    if action=='wp-diagnose-check':return check(manager,req)
    if action=='wp-diagnose-preview':return preview(manager,req)
    if action=='wp-diagnose-apply':return apply(manager,req)
    raise ValueError('Unknown WordPress diagnostic action')

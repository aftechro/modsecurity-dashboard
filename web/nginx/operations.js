'use strict';
/* v4.6: bounded server queries, explicit telemetry cleanup and per-domain tools. */
const ops={};
function opsData(key,action,fields){
 if(!ops[key]){ops[key]={loading:true};api(action,fields).then(r=>{ops[key]=r;render();}).catch(e=>{ops[key]={error:e.message};render();});}
 return ops[key];
}
function opsPending(data){return el('p',{class:data.error?'notice warn':'loading'},data.error||'Loading…');}
function actionSummary(e){
 const method=e.evidence?.method||'',action=e.application_action||e.evidence?.action||'';
 const known={'update-plugin':'Update a plugin','update-theme':'Update a theme','upload-plugin':'Upload a plugin','upload-theme':'Upload a theme','editpost':'Save a post or page','heartbeat':'WordPress background heartbeat','save-widget':'Save a widget','elementor_ajax':'Save or edit Elementor content','vc_save':'Save page-builder content'};
 const explanation=known[action]||(action?'Call WordPress action “'+action+'”':/update-core\.php$/.test(e.path)?'Open WordPress updates':/post\.php$/.test(e.path)?'Edit or save a post/page':/async-upload\.php$/.test(e.path)?'Upload media':'Request '+e.path);
 return method+' · '+explanation;
}
async function allowGenuine(e){
 const rules=(e.rules||[]).filter(r=>r.argument&&/^\d+$/.test(r.id)&&!/^(901|949|959|980)/.test(r.id));
 if(!rules.length){toast('No recorded argument-specific rule is available. Review request evidence for a manual scoped exception.',true);return;}
 const ev=e.evidence||{};
 tabbedModal('Allow this request',e.host+' · '+e.verified_user,[{label:'Review exclusion',nodes:[
  el('p',{class:'notice'},'Applies only to this hostname, HTTP method, exact path, recorded WordPress action (when present), detection rule and input argument. Other protection stays active. The exception also applies to future matching requests, including unauthenticated ones; confirm that this input is safe.'),
  table(['Scope','Value'],[['Website',e.host],['Method',ev.method||'Not retained'],['Path',e.path],['Action',ev.action||'No action field recorded'],['User evidence',e.verified_user+' · '+(ev.identity_verification||'WordPress verified')]]),
  form('allow-verified-request',[field('Detection rule / affected input','rule',{options:rules.map(r=>[r.id,r.id+' · '+r.argument+' · '+r.message])}),field('Reason for confirmed legitimate action','reason',{wide:true})],'Allow this request',{id:e.id,domain:e.host})
 ]}]);
}
function genuineView(host){
 const key='users:'+host,data=opsData(key,'events-page',{domain:host,mode:'verified'});
 if(!data.ok)return [opsPending(data)];
 const c=data.counts;
 return [el('div',{class:'split'},el('h2',{},'Genuine WordPress requests'),btn('Refresh requests',()=>{delete ops[key];render();})),
  el('div',{class:'chip-list'},pill(c.genuine+' authenticated requests','good'),pill(c.failed+' errors','warn'),pill(c.blocked+' WAF blocks','bad')),
  el('p',{class:'hint'},'Counts cover retained verified events since the observer was installed. WordPress identity is validated for the exact request. Pre-WordPress blocks require a valid session cookie in the private audit record; missing or unverifiable sessions remain unverified. Requests may appear after the next collector run.'),
  table(['When / user','Action attempted','Outcome',''],data.events.map(e=>[el('div',{},readableTime(e.time),el('strong',{},e.verified_user),el('small',{},e.ip)),el('div',{},actionSummary(e),el('small',{},e.path)),el('div',{},pill(e.blocked?'WAF blocked':e.status>=400?'HTTP '+e.status:'HTTP '+e.status,e.status>=400?'warn':'good'),el('small',{},e.evidence?.application_reason||e.category)),el('div',{},btn('Evidence',()=>attackDetail(e)),e.blocked?btn('Allow this request',()=>allowGenuine(e)):null)])),
  data.next?btn('Older verified requests',async()=>{try{ops[key]=await api('events-page',{domain:host,mode:'verified',id:data.next});render();}catch(e){toast(e.message,true);}}):null,
  el('p',{class:'hint'},'Application/PHP failures have no Allow button unless a ModSecurity interruption was confirmed. A firewall exception cannot repair a WordPress fatal error or filesystem permissions.')].filter(Boolean);
}
function runtimeView(host){
 const key='runtime:'+host,data=opsData(key,'site-runtime',{domain:host});if(!data.ok)return [opsPending(data)];
 const r=data.runtime,a=data.last_probe?.actual,wordpress=state.data.sites.find(s=>s.host===host)?.wordpress;
 const check=btn('Check actual HTTP request',async()=>{const reason=await askReason('Reason for a protected, temporary PHP runtime check on '+host);if(!reason)return;try{await api('site-runtime-probe',{domain:host,reason},true);delete ops[key];render();}catch(e){toast(e.message,true);}},'');
 const handler=btn('Preview configured PHP handler',()=>previewHandler(host));
 const owner=btn('Preview Virtualmin owner profile',()=>previewNativeOwner(host));owner.disabled=!(r.can_native_owner&&wordpress);if(owner.disabled)owner.title=r.private_repair_note||'Requires a unique FPM pool and dedicated private state';
 const repair=btn('Apply private permissions fix',async()=>{const reason=await askReason('Repair only this website’s private sessions/tmp/log ownership and modes? A live HTTP check must match the configured pool. Explain the issue.');if(!reason)return;try{const result=await api('site-runtime-fix',{domain:host,reason},true);toast(result.message);delete ops[key];render();}catch(e){toast(e.message,true);}},'warning');repair.disabled=!r.can_repair_private;if(repair.disabled)repair.title=r.private_repair_note||'No dedicated, safely repairable private state was identified';if(repair.disabled)repair.title='This repair requires a unique FPM pool; fcgid state needs individual review';
 const action=(title,description,button)=>el('section',{class:'card runtime-action-card'},el('h3',{},title),el('p',{},description),el('div',{class:'form-actions'},button));
 const rows=[['Virtualmin owner',r.owner+' (UID '+r.uid+')'],['Document root owner / mode',r.document_owner+' · '+r.document_mode],['Virtualmin PHP mode',r.configured_mode],['FPM handler selected by vhost',r.selected_pool?r.selected_pool.version+' · '+r.selected_pool.user+' · '+r.selected_pool.listen:'No unique FPM pool — compare with the actual HTTP handler'],['Actual HTTP PHP',a?a.php+' · '+a.sapi+' · '+(a.user||'UID unavailable'):'Not checked yet'],['HTTP hostname checked',data.last_probe?.host_checked||'Not checked'],['Last HTTP check',data.last_probe?.time?readableTime(data.last_probe.time):'Run the request check'],['Runtime accounts',r.rt_accounts.join(', ')||'No matching rt_ accounts']];
 return [el('div',{class:'runtime-heading'},el('div',{},el('h2',{},'PHP handler, ownership & permissions'),el('p',{class:'hint'},'Compare the configured runtime with a real request, then review the appropriate repair.')),check),
  el('div',{class:'runtime-action-grid'},action('Configured PHP handler','Preview the per-site Nginx handler. The existing PHP branch and runtime account are retained.',handler),action('Virtualmin owner profile','Review PHP ownership against the Virtualmin user '+r.owner+'. Available for WordPress FPM pools.',owner),action('Private directory permissions',r.profile,repair)),
  data.last_probe?.error?el('p',{class:'notice warn'},data.last_probe.error):null,
  el('section',{class:'card runtime-card'},el('h3',{},'Configured and actual runtime'),table(['Setting','Configured / observed'],rows)),
  a?el('section',{class:'card runtime-card'},el('h3',{},'Actual request file access'),table(['Actual request check','Result'],[['Document root writable',String(a.document_writable)],['wp-content writable',String(a.wp_content_writable)],['Session path',a.sessions+' · writable: '+a.session_writable],['Temporary path',a.tmp+' · writable: '+a.tmp_writable]])):null,
  el('div',{class:'runtime-details-grid'},el('section',{class:'card runtime-card'},el('h3',{},'Configured pools'),table(['PHP','User / group','Socket'],r.pools.map(p=>[p.version,p.user+' / '+p.group,p.listen]))),el('section',{class:'card runtime-card'},el('h3',{},'Private PHP directories'),table(['Directory','Owner','Mode'],r.private_directories.map(p=>[p.path,p.owner,p.mode])))),
  el('section',{class:'card runtime-card'},el('h3',{},'Ownership notes and findings'),...r.issues.map(x=>el('p',{class:'notice warn'},x)),r.rt_accounts.length?el('p',{class:'hint'},'An existing rt_ account alone is not an active fault. Compare the selected pool, actual HTTP user and private-directory owners; inactive accounts are retained for review.'):null,el('p',{class:'hint'},'A global Nginx mod_php handler can override the configured per-site fcgid handler. Private sessions/tmp/log owners must match the effective PHP user. Changing application owners or PHP versions requires reviewing that site’s deployment policy.'))
 ].filter(Boolean);
}
function nginxView(host){
 const key='nginx:'+host,data=opsData(key,'site-nginx',{domain:host});if(!data.ok)return [opsPending(data)];
 const draft=el('textarea',{class:'field code',rows:'24','aria-label':'Nginx virtual host configuration',oninput:e=>data.draft=e.target.value});draft.value=data.draft??data.text;
 return [el('h2',{},'Nginx virtual host configuration'),el('p',{class:'mono'},data.path),el('p',{class:'notice'},'This file covers: '+data.shared_hosts.join(', ')+'. Saving validates the complete Nginx configuration, keeps a rollback copy, then performs a graceful reload.'),...((data.warnings||[]).map(x=>el('p',{class:'notice warn'},x))),draft,...((data.includes||[]).map(x=>el('details',{class:'card spacer'},el('summary',{},'Included configuration: '+x.path),el('pre',{class:'code'},x.text)))),
  el('div',{class:'form-actions'},btn('Test current Nginx configuration',async()=>{try{const r=await api('site-nginx-test',{domain:host,reason:'Administrator requested Nginx configuration validation'},true);toast(r.message);}catch(e){toast(e.message,true);}}),
   btn('Validate, save & reload',async()=>{const reason=await askReason('Save this virtual host file and gracefully reload Nginx? Describe the change.');if(!reason)return;try{const r=await api('site-nginx-save',{domain:host,text:draft.value,base_hash:data.hash,reason},true);toast(r.message||'Nginx configuration saved and reloaded');delete ops[key];await openWebsite(host);}catch(e){toast(e.message,true);}}),
   btn('Reload file',()=>{delete ops[key];render();}))];
}
const opsDomainTabs=domainTabs;
domainTabs=function(host,tabs){
 const logs=tabs.find(t=>t.id==='logs');if(logs){const previous=logs.load;logs.load=()=>{const data=opsData('logs:'+host,'site-logs',{domain:host});return [...previous(),...(data.ok?data.logs.map(l=>el('section',{class:'card'},el('h3',{},l.path||l.name||'Website log'),el('pre',{class:'code'},l.text))):[opsPending(data)])];};}
 tabs.splice(1,0,{id:'verified-users',label:'WordPress user requests',load:()=>genuineView(host)});
 tabs.push({id:'nginx-config',label:'Nginx configuration',load:()=>nginxView(host)},{id:'runtime-permissions',label:'PHP & permissions',load:()=>runtimeView(host)});
 return typeof groupedDomainTabs==='function'?groupedDomainTabs(host,tabs):opsDomainTabs(host,tabs);
};
const opsDomainActivity=domainActivity;
domainActivity=function(site,host){return [...opsDomainActivity(site,host),btn('Browse retained history',()=>browseEvents(host))];};
async function browseEvents(host='',before=''){
 try{const r=await api('events-page',{domain:host,id:before});tabbedModal('Retained security events',host||'All websites',[{label:'Events',nodes:[el('p',{class:'hint'},'At most 100 records are fetched per page. Older data stays on the server until you clear it.'),table(['Detection / time','Website / path','Client IP','Result','Rules',''],attackRows(r.events)),r.next?btn('Older events',()=>browseEvents(host,r.next)):el('p',{},'End of retained history')].filter(Boolean)}]);}catch(e){toast(e.message,true);}
}
function storageSize(value){
 const bytes=Math.max(0,Number(value)||0),mb=bytes/1000000,gb=bytes/1000000000;
 const primary=bytes>=1000000000?gb.toLocaleString(undefined,{minimumFractionDigits:2,maximumFractionDigits:2})+' GB':mb.toLocaleString(undefined,{minimumFractionDigits:1,maximumFractionDigits:1})+' MB';
 const secondary=bytes>=1000000000?mb.toLocaleString(undefined,{maximumFractionDigits:0})+' MB':gb.toLocaleString(undefined,{minimumFractionDigits:2,maximumFractionDigits:2})+' GB';
 return el('div',{title:bytes.toLocaleString()+' bytes'},el('strong',{},primary),el('small',{},secondary));
}
function logTools(){
 const data=opsData('storage','log-storage',{});if(!data.ok)return [opsPending(data)];
 const raw=el('input',{type:'checkbox'}),confirm=el('input',{class:'field',placeholder:'CLEAR EVENT HISTORY','aria-label':'Deletion confirmation'});
 return [el('h2',{},'Log storage & cleanup'),table(['Storage','Size'],[['Indexed events',storageSize(data.database_bytes)],['Current ModSecurity audit log',storageSize(data.audit_bytes)],['Last background index run',data.updated?.time?readableTime(data.updated.time):'Collector not run yet']]),el('p',{class:'hint'},'Storage uses decimal units: 1 GB = 1,000 MB. Exact byte counts are available by hovering over each size.'),
  el('p',{class:'notice'},'Cleanup removes event history only. Manual and automatic IP blocks, exclusions, website policies and administrator change history remain. Archived Nginx logs and application logs are outside this action.'),
  el('label',{class:'alias-toggle'},raw,' Also clear the current raw ModSecurity audit log (all sites)'),
  el('p',{},'Type CLEAR EVENT HISTORY to permanently delete the indexed event history across all websites.'),confirm,
  btn('Clear event history; keep block rules',async()=>{if(confirm.value!=='CLEAR EVENT HISTORY'){toast('Enter the exact confirmation text.',true);return;}const reason=await askReason('Reason for permanently clearing event telemetry across all websites while preserving all block rules and exclusions');if(!reason)return;try{const r=await api('clear-event-history',{text:confirm.value,enabled:raw.checked?'1':'0',reason},true);toast(r.message);delete ops.storage;await refresh();}catch(e){toast(e.message,true);}}),btn('Browse retained events',()=>browseEvents())];
}
names.logtools='Log management';
$('#navigation').append(el('button',{'data-view':'logtools'},'▤ ',el('span',{},'Log management')));
const opsRender=render;
render=function(){if(state.view==='logtools'&&state.data){$('#page-title').textContent=names.logtools;$('#content').replaceChildren(...logTools());return;}opsRender();};
const opsAttacks=attacks;
attacks=function(){return [el('p',{class:'notice'},'Recent indexed requests are shown below. Request details show observed attack payloads and methods, the WAF outcome, current IP ban status, and permanent IP blocking controls. Payloads show attempted input; execution on the server is not implied.'),...opsAttacks(),btn('Browse older events',()=>browseEvents())];};
// Ensure new identity-aware exclusions replace the older broad recommendation form.
const opsFinishEvent=finishEventModal;
finishEventModal=function(tabs,box,x){
 opsFinishEvent(tabs,box,x);
 tabs.summary.append(el('p',{class:'hint'},x.identity_verification||'Identity not verified for this request.'));
 const event=opsCurrentEvent;
 if(event?.verified_user&&event.blocked){tabs.recommendation.replaceChildren(el('p',{},actionSummary({...event,evidence:x})),btn('Allow this request',()=>allowGenuine({...event,evidence:x})));}
};
let opsCurrentEvent=null;
const opsAttackDetail=attackDetail;
attackDetail=async function(e){opsCurrentEvent=e;return opsAttackDetail(e);};
if(location.hash==='#logtools'){state.view='logtools';render();}
const opsRefresh=refresh;
refresh=function(options){delete ops.storage;if(state.siteHost)delete ops['users:'+state.siteHost];return opsRefresh(options);};

async function previewNativeOwner(host){
 try{
  const p=await api('site-runtime-owner-plan',{domain:host,reason:'Preview the native Virtualmin PHP owner profile'},true);
  tabbedModal('Virtualmin owner profile',host,[{label:'Review configuration',nodes:[el('p',{},p.message),table(['Setting','Current','Proposed'],[['PHP user',p.current.user,p.desired_user],['PHP group',p.current.group,p.desired_group],['PHP version',p.current.version,p.current.version]]),el('p',{class:'notice warn'},'Applying this profile reloads the affected PHP-FPM service. In-flight requests can be interrupted. Review this site’s deployment isolation policy and apply during an appropriate maintenance window. Application files and WordPress update/editor policy are preserved.'),btn('Apply reviewed owner profile',async()=>{const reason=await askReason('Apply the reviewed Virtualmin owner profile to '+host+'? Explain the ownership issue.');if(!reason)return;try{const r=await api('site-runtime-owner-apply',{domain:host,base_hash:p.hash,reason},true);toast(r.message);delete ops['runtime:'+host];$('#detail').close();render();}catch(e){toast(e.message,true);}})]}]);
 }catch(e){toast(e.message,true);}
}

const opsAttackRows=attackRows;
attackRows=function(events){
 const rows=opsAttackRows(events);
 events.forEach((e,i)=>{
  const global=(state.data?.blocks||[]).find(b=>b.ip===e.ip),local=(state.securitySite?.data?.bans||[]).find(b=>b.ip===e.ip);
  rows[i][1].append(el('small',{},'Method: '+(e.method||e.evidence?.method||'not retained')));
  rows[i][3]=el('div',{},rows[i][3],el('small',{},global?'IP currently banned: '+(global.manual?'permanent manual block':global.jails?.join(', ')||'security service'):local?'IP currently banned for this domain':'No current IP ban reported'));
  rows[i][5]=el('div',{},rows[i][5],!global?.manual?btn('Permanently block IP',async()=>{const reason=await askReason('Permanently block '+e.ip+' across all websites? Explain the observed abuse.');if(reason)mutate('ban-ip',{ip:e.ip,reason}).catch(()=>{});}):pill('Permanently blocked','bad'));
 });
 return rows;
};

async function previewHandler(host){
 try{
  const p=await api('site-handler-plan',{domain:host,reason:'Preview the existing configured PHP handler profile'},true);
  tabbedModal('Configured PHP handler profile',host,[{label:'Review',nodes:[el('p',{},p.message),table(['Setting','Proposed'],[['PHP branch',p.php],['Runtime user',p.user],['Handler',p.handler],['Shared hostnames',p.shared_hosts.join(', ')]]),el('p',{class:'notice'},'An existing access restriction can prevent the HTTP check. The original vhost is restored if verification fails. This profile retains the configured PHP version and account.'),el('details',{},el('summary',{},'Preview complete Nginx draft'),el('pre',{class:'code'},p.draft)),btn('Apply reviewed handler',async()=>{const reason=await askReason('Apply the reviewed PHP handler for '+host+' with a graceful Nginx reload? Describe the handler mismatch.');if(!reason)return;try{const r=await api('site-handler-apply',{domain:host,base_hash:p.hash,reason},true);toast(r.message);delete ops['runtime:'+host];delete ops['nginx:'+host];$('#detail').close();render();}catch(e){toast(e.message,true);}})]}]);
  if(p.can_apply===false){for(const b of $('#detail-content').querySelectorAll('button'))if(b.textContent==='Apply reviewed handler')b.disabled=true;}
 }catch(e){toast(e.message,true);}
}

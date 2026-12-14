
'use strict';
/* Preserve each IPv4/IPv6 address as one readable, copyable unit. */
function ipText(value){
 const fragment=document.createDocumentFragment();
 const candidates=/\[[\da-fA-F:.]+(?:%[\w.-]+)?\](?::\d{1,5})?(?:\/\d{1,3})?|[\da-fA-F]*:[\da-fA-F:.]+(?:%[\w.-]+)?(?:\/\d{1,3})?|(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?:\/\d{1,3})?/g;
 let previous=0;
 for(const match of value.matchAll(candidates)){
  const original=match[0],token=original.replace(/\.+$/,''),parts=token.split('/');let address=parts[0],valid=false;
  if(address.startsWith('['))address=address.replace(/^\[([^\]]+)\](?::\d{1,5})?$/,'$1');
  else if(/^(?:\d{1,3}\.){3}\d{1,3}:\d{1,5}$/.test(address))address=address.slice(0,address.lastIndexOf(':'));
  address=address.replace(/%[\w.-]+$/,'');
  if(/^(?:\d{1,3}\.){3}\d{1,3}$/.test(address))valid=address.split('.').every(n=>Number(n)<=255)&&(!parts[1]||Number(parts[1])<=32);
  else if(address.includes(':')){
   try{valid=new URL('http://['+address+']/').hostname.startsWith('[')&&(!parts[1]||Number(parts[1])<=128);}catch{}
  }
  if(!valid)continue;
  fragment.append(document.createTextNode(value.slice(previous,match.index)));
  const span=document.createElement('span');span.className='ip-address';span.textContent=token;fragment.append(span);
  previous=match.index+token.length;
 }
 fragment.append(document.createTextNode(value.slice(previous)));return fragment;
}

const $=s=>document.querySelector(s),state={view:'overview',data:null,rules:null,custom:'',hash:'',search:{},page:{},prefill:{}};
const names={overview:'Overview',sites:'Websites',attacks:'Attacks',blocks:'IP blocks',rules:'Rules',exceptions:'Exceptions'};
function el(tag,attrs={},...children){const n=document.createElement(tag);for(const[k,v]of Object.entries(attrs)){if(k==='class')n.className=v;else if(k==='text')n.textContent=v;else if(k.startsWith('on'))n.addEventListener(k.slice(2),v);else if(k==='value')n.value=v;else n.setAttribute(k,v);}for(const c of children.flat()){if(c===null||c===undefined)continue;n.append(c instanceof Node?c:tag==='option'?document.createTextNode(String(c)):ipText(String(c)));}return n;}
const pill=(text,type='')=>el('span',{class:'pill '+type},text),btn=(text,fn,type='secondary small')=>el('button',{type:'button',class:'button '+type,onclick:fn},text);
function toast(text,error=false){const n=$('#toast');n.textContent=text;n.className=error?'error':'';n.hidden=false;clearTimeout(toast.timer);toast.timer=setTimeout(()=>n.hidden=true,9000);}
async function api(action,fields={},mutation=false){const data=new URLSearchParams({action,...fields});if(mutation)data.set('csrf',$('meta[name=csrf-token]').content);const r=await fetch('api.cgi'+(mutation?'':'?'+data),mutation?{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:data}:{cache:'no-store'});let result;try{result=await r.json();}catch{throw Error('Your Webmin session may have expired. Reload and sign in again.');}if(!result.ok)throw Error(result.error||'The operation failed');return result;}
async function mutate(action,fields){$('#health').textContent='Applying…';try{const r=await api(action,fields,true);toast(r.message||'Saved successfully');state.rules=null;state.savedCustom=undefined;await refresh();return r;}catch(e){toast(e.message,true);$('#health').textContent='Needs attention';throw e;}}
function navigate(view){state.view=view;location.hash=view;render();}
async function refresh(){try{state.data=await api('dashboard-status');$('#health').textContent=state.data.settings.default_mode==='On'?'Protection active':'Detection only';$('#health').className='pill '+(state.data.settings.default_mode==='On'?'good':'warn');$('#version').textContent=`ModSecurity ${state.data.versions.engine} · OWASP CRS ${state.data.versions.crs} · Nginx`;$('#updated').textContent='Updated '+state.data.updated;render();}catch(e){toast(e.message,true);$('#content').replaceChildren(el('div',{class:'notice warn'},e.message));}}
function table(head,rows){return el('div',{class:'table-wrap'},el('table',{},el('thead',{},el('tr',{},head.map(x=>el('th',{},x)))),el('tbody',{},rows.length?rows.map(row=>el('tr',{},row.map(x=>el('td',{},x)))):el('tr',{},el('td',{colspan:head.length},el('div',{class:'empty'},'No matching records'))))));}
function paged(head,rows,key){
 const count=key==='recentActivity'?8:25,pages=Math.max(1,Math.ceil(rows.length/count));
 const actual=Math.max(0,Math.min(state.page[key]||0,pages-1));state.page[key]=actual;
 const previous=btn('Previous',()=>{state.page[key]=actual-1;render();});previous.disabled=actual===0;
 const next=btn('Next',()=>{state.page[key]=actual+1;render();});next.disabled=actual>=pages-1;
 const wrapper=el('div',{'data-pagination':key},table(head,rows.slice(actual*count,(actual+1)*count)),el('div',{class:'pager'},`${rows.length} records · Page ${actual+1} of ${pages}`,el('div',{},previous,next)));
 return wrapper;
}

function search(key,placeholder){const n=el('input',{type:'search',class:'search',placeholder,value:state.search[key]||'','aria-label':placeholder,oninput:e=>{state.search[key]=e.target.value;state.page[key]=0;const start=e.target.selectionStart;render();const f=$('#content input[type=search]');if(f){f.focus();f.setSelectionRange(start,start);}}});return n;}
function match(row,key){return JSON.stringify(row).toLowerCase().includes((state.search[key]||'').toLowerCase());}
let fieldSerial=0;
function field(label,name,options={}){const input=options.options?el('select',{class:'field',name},options.options.map(([v,t])=>el('option',{value:v},t))):el(options.multiline?'textarea':'input',{class:'field',name,type:options.type||'text',placeholder:options.placeholder||'',required:'required',...options.attrs});if(!options.optional)input.required=true;if(options.value!==undefined)input.value=options.value;if(options.optional)input.required=false;input.id='waf-field-'+name+'-'+(++fieldSerial);return el('div',{class:options.wide?'wide':''},el('label',{for:input.id},label),input,options.hint?el('p',{class:'hint'},options.hint):null);}
function form(action,fields,label,extra={}){const f=el('form',{},el('div',{class:'form-grid'},fields),el('div',{class:'form-actions'},el('button',{class:'button',type:'submit'},label)));f.addEventListener('submit',async e=>{e.preventDefault();const values=Object.fromEntries(new FormData(f));try{await mutate(action,{...values,...extra});state.prefill={};if($('#detail').open)$('#detail').close();}catch{}});return f;}
function dialog(...nodes){$('#detail-content').replaceChildren(...nodes);$('#detail').showModal();}
function attackRows(events){return events.map(x=>[el('div',{},el('strong',{},x.category),el('small',{},readableTime(x.time))),el('div',{},el('strong',{},x.host||'Unknown host'),el('small',{class:'mono'},x.path)),el('span',{class:'mono'},x.ip),pill(x.kind==='application'?'Application failed':x.kind==='auth'?'Login failed':x.blocked?'Blocked':'Detected',x.blocked?'bad':'warn'),el('div',{class:'mono'},[...new Set(x.rules.map(r=>r.id).filter(Boolean))].join(', ')),btn('Details',()=>attackDetail(x))]);}
function overview(){const d=state.data,blocking=d.sites.filter(x=>x.mode==='On').length;const metric=(label,value,hint)=>el('div',{class:'card metric'},el('small',{},label),el('strong',{},value.toLocaleString()),el('p',{},hint));const categories=Object.entries(d.metrics.categories).sort((a,b)=>b[1]-a[1]).slice(0,6),max=Math.max(1,...categories.map(x=>x[1]));const chart=el('div',{class:'card'},el('h2',{},'What is being detected'),el('p',{class:'subtle'},'Plain-language categories from matched rules'),categories.map(([name,value])=>{const bar=el('div',{class:'bar'});bar.style.width=(value/max*100)+'%';return el('div',{class:'bar-row'},el('span',{},name),el('div',{class:'bar-track'},bar),el('strong',{},value));}));const modes=el('div',{class:'card'},el('h2',{},'Your protection at a glance'),el('p',{class:'lead'},`${blocking} public hostnames block matching attacks. ${d.sites.length-blocking} public hostnames record rule matches without CRS blocking.`),el('div',{class:'chip-list'},Object.entries(d.settings.sites).map(([host,mode])=>pill(host+' · '+(mode==='On'?'Blocking':'Detection only'),'warn'))),el('p',{class:'hint'},'Manual client-IP blocks are global and enforced independently. Application updates and account security remain important.'),btn('Manage website protection',()=>navigate('sites')));const hist=el('div',{class:'card spacer'},el('h2',{},'Recent administrator changes'),el('ul',{class:'timeline'},d.history.slice(0,6).map(x=>el('li',{},el('strong',{},x.action),': ',x.reason||Object.values(x.details||{}).filter(v=>typeof v!=='object').join(' · '),el('small',{},x.time+' · '+x.admin)))));return [el('p',{class:'lead'},'Understand attack traffic across all hosted websites, then make precise changes when something needs attention.'),el('div',{class:'cards'},metric('HOSTNAMES COVERED',d.sites.length,`${blocking} blocking · ${d.sites.length-blocking} detection only`),metric('MATCHED REQUESTS',d.metrics.matched,'Across indexed Nginx audit records'),metric('WAF-BLOCKED REQUESTS',d.metrics.blocked,'Requests explicitly interrupted with HTTP 403'),metric('BLOCKED CLIENT IPS',d.blocks.length,'Manual WAF pins and automatic web bans')),el('div',{class:'grid'},chart,modes),el('div',{class:'split'},el('h2',{},'Latest security events'),btn('Explore attacks',()=>navigate('attacks'))),table(['Detection / time','Website / path','Client IP','Result','Rules',''],attackRows(d.events.slice(0,7))),el('p',{class:'hint'},d.window+'. Verified WordPress failures are shown separately from WAF detections. These are observed detections, not a count of every possible attack.'),hist];}
function sites(){const d=state.data;const rows=d.sites.filter(x=>match(x,'sites')).map(x=>{const sel=el('select',{'aria-label':'Protection for '+x.host},[['Inherit','Inherit global'],['On','Blocking'],['DetectionOnly','Detection only']].map(([v,t])=>el('option',{value:v},t)));sel.value=x.override;return [el('div',{},el('strong',{},x.host),el('small',{},(x.app_type||(x.wordpress?'WordPress':'Other website'))+' · '+(x.php_version||'PHP not detected'))),pill(x.mode==='On'?'Blocking':'Detection only',x.mode==='On'?'good':'warn'),el('div',{class:'row-actions'},sel,btn('Apply',()=>mutate('set-mode',{domain:x.host,mode:sel.value,reason:'Website protection changed in dashboard'}).catch(()=>{}))),btn('View attacks',()=>{state.search.attacks=x.host;navigate('attacks');})];});const global=el('select',{'aria-label':'Global protection'},el('option',{value:'On'},'Blocking'),el('option',{value:'DetectionOnly'},'Detection only'));global.value=d.settings.default_mode;return [el('p',{class:'lead'},'Every configured Nginx hostname is protected by the global default. Set a per-hostname override only when needed; aliases are listed separately.'),el('div',{class:'card split'},el('div',{},el('h3',{},'Global default'),el('span',{class:'subtle'},'New websites inherit this setting immediately')),el('div',{class:'row-actions'},global,btn('Apply default',async()=>{if(await askConfirm('Change the global default to '+global.value+' for all hostnames without an override?'))mutate('set-mode',{domain:'',mode:global.value,reason:'Global default changed in dashboard'}).catch(()=>{});}))),el('div',{class:'toolbar'},search('sites','Search all hostnames'),btn('Refresh Nginx inventory',()=>mutate('refresh-inventory',{}).catch(()=>{}))),paged(['Hostname','Effective protection','Change override',''],rows,'sites')];}
function attacks(){let rows=state.data.events.filter(x=>match(x,'attacks'));if(state.result)rows=rows.filter(x=>state.result==='blocked'?x.blocked:!x.blocked);const result=el('select',{'aria-label':'Filter results',onchange:e=>{state.result=e.target.value;state.page.attacks=0;render();}},el('option',{value:''},'All results'),el('option',{value:'blocked'},'Blocked by WAF'),el('option',{value:'detected'},'Detected / not interrupted'));result.value=state.result||'';return [el('p',{class:'lead'},'See what happened, which website was targeted and the rule that matched. Open Details for the attempted URL and recorded attack input. Passwords, cookies and tokens are redacted.'),el('div',{class:'toolbar'},search('attacks','Search IP, website, user, action, path or rule'),result),paged(['Detection / time','Website / path','Client IP','Result','Rules',''],attackRows(rows),'attacks'),el('p',{class:'hint'},state.data.window)];}
function attackDetail(x){const field=(key,value)=>el('div',{},el('span',{},key),el('strong',{},value));dialog(el('h2',{},x.category),el('p',{class:'subtle'},readableTime(x.time)),el('div',{class:'detail-grid'},field('Website',x.host),field('Path',x.path),field('Client IP',x.ip),field('HTTP result',x.status+(x.blocked?' · WAF blocked':' · matched only'))),el('h3',{},'Why this request matched'),...x.rules.map(r=>el('p',{},el('span',{class:'mono'},r.id+' · '),r.message,r.variable?el('small',{class:'matched-input'},'Matched input: '+r.variable):null)),el('div',{class:'notice'},'Unbanning an IP removes an address block. It does not change a detection rule, so the same request may be blocked again. For a false positive, allow only the affected hostname, path and input.'),el('div',{class:'form-actions'},btn('Block this IP',()=>{$('#detail').close();state.prefill.ip=x.ip;navigate('blocks');},'danger'),btn('Allow a specific request',()=>{$('#detail').close();const rule=x.rules.find(r=>!r.id.startsWith('949')&&!r.id.startsWith('959')&&!r.id.startsWith('901'));state.prefill={domain:x.host,path:x.path,rule:rule?.id||'',arg:rule?.argument||''};navigate('exceptions');})));}
function blocks(){const d=state.data;const rows=d.blocks.filter(x=>match(x,'blocks')).map(x=>[el('span',{class:'mono'},x.ip),el('div',{class:'chip-list'},x.manual?pill('Manual · WAF','bad'):null,x.automatic?pill('Automatic · '+Object.keys(x.automatic_sources||{}).join(', ')+' WAF','warn'):null,x.jails.map(j=>pill('Network · '+j))),el('div',{},x.reason,el('small',{},x.created?readableTime(x.created):'Automatic jail event')),el('span',{class:'subtle'},x.manual?('Manual: until unblocked'+(x.expires?' · Automatic: '+x.expires:'')):x.expires||'Web-jail duration'),btn('Unban IP',async()=>{const reason=await askReason('Reason for unblocking '+x.ip+' (at least 8 characters)');if(reason)mutate('unban-ip',{ip:x.ip,reason}).catch(()=>{});})]);return [el('p',{class:'lead'},'Client-IP blocks apply across the shared hosting service. WAF blocks follow the real client address behind trusted proxies; network bans add protection for direct traffic.'),el('div',{class:'notice warn'},'Unban IP removes dashboard WAF pins, CrowdSec decisions and this IP’s active Fail2ban bans. Individual jails may protect SSH or mail rather than website traffic. It does not allow a request that still matches a WAF rule. Use Exceptions for a mistaken rule match. Protected administrator, server and trusted-proxy addresses cannot be manually blocked.'),el('div',{class:'card'},el('h2',{},'Block a client IP'),form('ban-ip',[field('IPv4 or IPv6 address','ip',{value:state.prefill.ip||'',placeholder:'203.0.113.42'}),field('Reason','reason',{placeholder:'Explain the abuse or link an incident'})],'Block across websites')),el('div',{class:'toolbar spacer'},search('blocks','Search blocked IP, source or reason')),paged(['Client IP','Block sources','Reason / time','Expiry',''],rows,'blocks')];}
async function loadRules(){if(state.rules!==null)return;try{const r=await api('list-rules',{domain:state.ruleDomain||''});state.rules=r.rules;state.custom=r.custom_text;state.savedCustom=r.custom_text;state.hash=r.custom_hash;if(state.view==='rules')render();}catch(e){toast(e.message,true);}}
function ruleDetail(r){const controls=[];if(r.origin==='vendor'&&!r.protected){controls.push(el('div',{class:'notice warn'},state.ruleDomain?'This override applies to this website and any hostnames sharing its Nginx virtual host.':'A global disable affects every website. Prefer a scoped exception for an individual legitimate request.'),form('set-rule-state',[field('Rule state','enabled',{options:[['1','Enabled — vendor default'],['0','Disabled globally']],value:r.disabled?'0':'1'})],'Validate and apply override',{rule:r.id,domain:state.ruleDomain||'',reason:'Rule state changed in dashboard'}));}else controls.push(el('p',{class:'hint'},r.origin==='custom'?'Edit this rule in Local rules below.':'This control/evaluation rule is protected from global disabling.'));dialog(el('h2',{},'Rule '+r.id),el('p',{class:'lead'},r.message),el('p',{class:'subtle'},r.file+':'+r.line+' · Phase '+r.phase+' · '+r.origin),el('div',{class:'chip-list'},r.tags.map(x=>pill(x))),el('pre',{class:'code'},r.source),...controls,btn('Create scoped request exception',()=>{$('#detail').close();state.prefill.rule=r.id;navigate('exceptions');}));}
function rules(){if(state.rules===null){loadRules();return [el('div',{class:'loading'},'Loading all configured rule definitions…')];}let rs=state.rules.filter(x=>match(x,'rules'));if(state.origin)rs=rs.filter(x=>x.origin===state.origin);const origin=el('select',{'aria-label':'Filter rule source',onchange:e=>{state.origin=e.target.value;state.page.rules=0;render();}},[['','All configured rules'],['vendor','Vendor CRS / plugins'],['managed','Managed controls'],['custom','Local custom rules']].map(([v,t])=>el('option',{value:v},t)));origin.value=state.origin||'';const rows=rs.map(r=>[el('strong',{class:'mono'},r.id),el('div',{},r.message,el('small',{},r.file.split('/').pop())),pill(r.origin,r.origin==='custom'?'info':''),pill(r.disabled?'Globally disabled':'Configured',r.disabled?'warn':'good'),btn('View / tune',()=>ruleDetail(r))]);const editor=el('textarea',{class:'editor','aria-label':'Local ModSecurity rules',spellcheck:'false'});editor.value=state.custom;editor.addEventListener('input',()=>state.custom=editor.value);return [el('p',{class:'lead'},'Search every loaded vendor, plugin, managed and local rule. Configured rules may run conditionally by phase, paranoia level or website. Vendor files stay untouched when you tune detection.'),el('div',{class:'toolbar'},search('rules','Search all rule IDs, messages, tags or source files'),origin),paged(['Rule ID','Detection','Source','Global state',''],rows,'rules'),el('section',{class:'card spacer'},el('h2',{},'Local rules — editable'),el('p',{class:'hint'},'Add or edit your own blocking detections here. Use IDs 2100000–2199999, phase 1 or 2, deny,status:403,log. Execution, bypass controls and payload logging are refused. Vendor-rule false positives belong in scoped Exceptions.'),editor,el('div',{class:'form-actions'},btn('Validate and apply local rules',async()=>{const reason=await askReason('Describe this local-rule change (at least 8 characters)');if(reason){try{await mutate('save-custom',{text:editor.value,base_hash:state.hash,reason});}catch{}}},''),btn('Insert example',()=>{editor.value+='\nSecRule REQUEST_URI "@streq /restricted-example" "id:2100000,phase:1,deny,status:403,log,msg:\'Restricted example path\'"\n';})),el('p',{class:'hint'},'Nginx syntax is checked before a graceful reload. Invalid drafts are rolled back automatically. A valid broad rule can affect many sites: review its target carefully.'))];}
function exceptions(){const s=state.data.settings,p=state.prefill;const hostOptions=[['','Choose a website domain…'],...state.data.sites.map(x=>[x.host,x.host])];const rows=s.exclusions.map(x=>[el('strong',{},x.domain),el('div',{class:'mono'},x.path,el('small',{},x.arg?'Input: '+x.arg:'Whole underlying rule at this exact path')),el('span',{class:'mono'},x.rule),x.reason,btn('Remove',async()=>{if(await askConfirm('Remove the exception for '+x.domain+' '+x.path+' (rule '+x.rule+') and restore normal evaluation?'))mutate('delete-exclusion',{id:x.id,reason:'Scoped exception removed in dashboard'}).catch(()=>{});},'danger small')]);return [el('p',{class:'lead'},'Allow a legitimate request without weakening the rest of your website. Exceptions are limited to an exact hostname and URL path; specifying the affected input is recommended.'),el('div',{class:'notice'},'This is different from Unban IP. Removing an IP ban does not stop a false-positive rule from matching again. Keep the detection rule active and exempt only the affected request input. Final anomaly/evaluation rules cannot be exempted.'),el('div',{class:'card'},el('h2',{},'Add a scoped request exception'),form('add-exclusion',[field('Hostname','domain',{options:hostOptions,value:p.domain||hostOptions[0]?.[0]}),field('Exact URL path','path',{value:p.path||'',placeholder:'/wp-admin/admin-ajax.php'}),field('Underlying rule ID','rule',{value:p.rule||'',placeholder:'942100'}),field('Request argument name (optional, recommended)','arg',{optional:true,value:p.arg||'',placeholder:'content',hint:'Leave blank only when exempting this whole rule at this exact path is necessary.'}),field('Reason / incident reference','reason',{wide:true,placeholder:'Explain the legitimate request and why this exception is needed'})],'Validate and add exception')),el('div',{class:'split spacer'},el('h2',{},'Active scoped exceptions'),pill(s.exclusions.length+' exceptions')),table(['Hostname','Path / input','Rule','Reason',''],rows)];}
function render(){if(!state.data)return;$('#page-title').textContent=names[state.view]||'Overview';for(const n of document.querySelectorAll('[data-view]'))n.classList.toggle('active',n.dataset.view===state.view);const views={overview,sites,attacks,blocks,rules,exceptions};$('#content').replaceChildren(...(views[state.view]||overview)());}
$('#navigation').addEventListener('click',e=>{const b=e.target.closest('[data-view]');if(b)navigate(b.dataset.view);});$('#refresh').addEventListener('click',e=>{e.preventDefault();refresh({manual:true});});$('#close-dialog').addEventListener('click',()=>$('#detail').close());$('#detail').addEventListener('click',e=>{if(e.target===$('#detail'))$('#detail').close();});window.addEventListener('hashchange',()=>{const v=location.hash.slice(1);if(names[v]&&state.view!==v){state.view=v;render();}});if(names[location.hash.slice(1)])state.view=location.hash.slice(1);

/* Website counts distinguish genuine public domains from management aliases. */
names.activity='Activity & alerts';
const friendlyActions={'ban-ip':'IP blocked by administrator','unban-ip':'IP unblocked','auto-ban':'Automatic IP ban','auto-unban':'Automatic ban expired','save-custom':'Local rules updated','set-rule-state':'Rule override applied','add-exclusion':'Scoped exception added','delete-exclusion':'Scoped exception removed','set-mode':'Protection mode changed','sync-ip-blocks':'IP protection synchronized','auto-ban-protected':'Protected infrastructure address skipped','refresh-inventory':'Website inventory refreshed'};
function eventTimestamp(value){let t=Date.parse(value);if(!Number.isFinite(t)){const m=String(value).match(/^(\d{2})\/(\w{3})\/(\d{4}):(\d{2}:\d{2}:\d{2})(?:\.\d+)? ([+-]\d{4})$/);if(m){const months=['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];const month=String(months.indexOf(m[2])+1).padStart(2,'0');t=Date.parse(m[3]+'-'+month+'-'+m[1]+'T'+m[4]+m[5].slice(0,3)+':'+m[5].slice(3));}}return t;}
function readableTime(value){const t=eventTimestamp(value);return Number.isFinite(t)?new Date(t).toLocaleString():value;}
function incidentCards(){return (state.data.incidents||[]).map(x=>el('div',{class:'notice incident '+(x.severity==='critical'?'critical':'warn')},el('div',{class:'split'},el('strong',{},x.title),pill(x.status,'warn')),el('p',{},el('strong',{},x.site),' · ',x.detail),el('p',{class:'hint'},x.next_step||''),el('small',{},'Recorded '+readableTime(x.time))));}
function activityRecords(){const d=state.data;const records=d.events.map(x=>({kind:'attack',time:x.time,site:x.host||'',title:x.kind==='application'?'Verified user action failed':x.kind==='auth'?'WordPress login rejected':x.blocked?'Request blocked':'Rule match recorded',detail:x.category+' · '+x.path+' · '+x.ip,status:x.kind==='application'?'Application failed':x.kind==='auth'?'Login failed':x.blocked?'Blocked':'Detected',type:x.blocked?'bad':'warn',event:x}));for(const x of d.history){const info=x.details||{};records.push({kind:'change',time:x.time,site:info.domain||'',title:friendlyActions[x.action]||x.action,detail:x.reason||Object.values(info).filter(v=>typeof v!=='object').join(' · '),status:x.admin||'System',type:'info',action:x.action});}for(const x of d.incidents||[])records.push({kind:'incident',time:x.time,site:x.site,title:x.title,detail:x.detail,status:x.status,type:'warn'});return records.sort((a,b)=>(eventTimestamp(b.time)||0)-(eventTimestamp(a.time)||0));}
function activityTable(records,key){return paged(['Time / category','Website / event','Result',''],records.map(x=>[el('div',{},el('strong',{},readableTime(x.time)),el('small',{},x.kind==='attack'?'Security detection':x.kind==='incident'?'Recorded incident':'Protection change')),el('div',{},el('strong',{},x.site||'Shared hosting'),el('small',{},x.title),el('span',{},x.detail)),pill(x.status,x.type),x.event?btn('Details',()=>attackDetail(x.event)):el('span',{})]),key);}
function activity(){let rs=activityRecords().filter(x=>match(x,'activity'));if(state.activityKind)rs=rs.filter(x=>x.kind===state.activityKind);const filter=el('select',{'aria-label':'Activity category',onchange:e=>{state.activityKind=e.target.value;state.page.activity=0;render();}},[['','All activity'],['attack','Attacks and request blocks'],['change','Bans, fixes and rule changes'],['incident','Recorded incidents']].map(([v,t])=>el('option',{value:v},t)));filter.value=state.activityKind||'';return [el('p',{class:'lead'},'Review observed attacks, IP blocks and administrator changes. A rule match is not proof that a website was compromised; confirmed incidents are recorded separately.'),...incidentCards(),el('div',{class:'toolbar'},search('activity','Search activity, website, IP or fix'),filter),activityTable(rs,'activity'),el('p',{class:'hint'},'The visible audit window and recent administrator history are shown. Use Refresh to fetch the latest data. Pages do not refresh automatically.')];}
const originalOverview=overview;
overview=function(){const d=state.data,c=d.site_counts||{},nodes=originalOverview();const metric=nodes[1]?.querySelector('.metric');if(metric){metric.querySelector('small').textContent='HOSTED WEBSITES';metric.querySelector('strong').textContent=(c.websites||d.sites.length).toLocaleString();metric.querySelector('p').textContent=`${c.public_domains||d.sites.length} public domain names · ${c.hidden_management_aliases||0} management aliases hidden`;}
 nodes.pop();const records=activityRecords().filter(x=>x.action!=='sync-ip-blocks');const recent=el('section',{class:'card spacer'},el('div',{class:'split'},el('h2',{},'Recent attacks, blocks & changes'),btn('View all activity',()=>navigate('activity'))),activityTable(records,'recentActivity'));return [nodes[0],...incidentCards(),...nodes.slice(1),recent];};
const originalSites=sites;
sites=function(){const all=state.data,publicSites=all.sites;const shown=state.showAliases?publicSites:publicSites.filter(x=>!x.alias);state.data={...all,sites:shown};let nodes;try{nodes=originalSites();}finally{state.data=all;}const c=all.site_counts||{};nodes[0]=el('p',{class:'lead'},`${c.websites||shown.length} hosted websites use ${c.public_domains||publicSites.length} public domain names. Generated admin, webmail and mail aliases remain protected but are hidden from this list and website selectors. Protection modes follow the Nginx virtual host and its aliases. Exact host/path exceptions are configured under Exceptions.`);const toolbar=nodes.find(n=>n.classList?.contains('toolbar'));if(toolbar){const check=el('input',{type:'checkbox','aria-label':'Show public www aliases',onchange:e=>{state.showAliases=e.target.checked;state.page.sites=0;render();}});check.checked=!!state.showAliases;toolbar.append(el('label',{class:'alias-toggle'},check,' Show public www aliases'));const searchField=toolbar.querySelector('input[type=search]');if(searchField){searchField.placeholder='Search website domains';searchField.setAttribute('aria-label','Search website domains');}}return nodes;};
const originalRender=render;
render=function(){if(!state.data)return;if(state.view==='activity'){$('#page-title').textContent=names.activity;for(const n of document.querySelectorAll('[data-view]'))n.classList.toggle('active',n.dataset.view==='activity');$('#content').replaceChildren(...activity());}else originalRender();const count=state.data.site_counts?.websites||state.data.sites.length;const websiteNav=document.querySelector('[data-view=sites]');let badge=websiteNav.querySelector('.site-count');if(!badge){badge=el('span',{class:'site-count'});websiteNav.append(badge);}badge.textContent=count;const incidents=(state.data.incidents||[]).filter(x=>!/^resolved|^closed/i.test(x.status||''));const alerts=$('#alerts-button');if(alerts){alerts.textContent=`Alerts (${incidents.length})`;alerts.classList.toggle('attention',incidents.length>0);}$('#updated').textContent='Updated '+readableTime(state.data.updated);};
$('#alerts-button')?.addEventListener('click',()=>navigate('activity'));
if(location.hash==='#activity')state.view='activity';

/* Page updates are explicit. An idle timer must never rebuild an open form or change the current route. */

const previousNavigate=navigate;
navigate=function(view){previousNavigate(view);const heading=$("#page-title");heading.tabIndex=-1;heading.focus({preventScroll:true});window.scrollTo({top:0,behavior:"auto"});};

/* v2.3: exact website drill-down and cumulative indexed security counters. */
names.site='Website details';
async function openWebsite(host){state.siteHost=host;state.siteData=null;state.view='site';location.hash='website='+encodeURIComponent(host);render();window.scrollTo({top:0,behavior:'auto'});try{const data=await api('site-status',{domain:host});if(state.siteHost===host){state.siteData=data;render();}}catch(e){toast(e.message,true);}}
function websiteDetail(){const x=state.siteData,host=state.siteHost;const back=el('div',{class:'toolbar'},btn('← All websites',()=>navigate('sites')),btn('Refresh website details',()=>openWebsite(host)));if(!x)return [back,el('div',{class:'loading'},'Loading '+host+'…')];const site=state.data.sites.find(s=>s.host===host)||{},sys=x.system,t=x.totals;const metric=(label,n,hint)=>el('div',{class:'card metric'},el('small',{},label),el('strong',{},Number(n||0).toLocaleString()),el('p',{},hint));const info=Object.entries({'Website':host,'Application':sys.application||'Unmanaged Nginx host','PHP version':sys.php||'Not configured','PHP mode':sys.php_mode||'—','Nginx PHP upstream':sys.nginx_php_upstreams||'No direct PHP upstream detected','Unix owner':sys.owner||'—','Document root':sys.root||'See Nginx configuration','Root exists':sys.root_exists===undefined?'—':sys.root_exists?'Yes':'No','FPM process mode':sys.fpm_process_mode||'—','FPM max children':sys.max_children||'—','PHP memory limit':sys.memory_limit||'Runtime default','Backup jobs':sys.backup_jobs?.join(', ')||'Not directly selected','Account status':sys.disabled?'Disabled':'Enabled','WAF mode':site.mode==='On'?'Blocking':'Detection only'}).map(([k,v])=>[el('strong',{},k),el('span',{class:'mono'},v)]);const observed=new Set(x.events.map(e=>e.ip)),bs=state.onlySiteBans?x.blocks.filter(b=>b.observed_here):x.blocks;const blockRows=bs.map(b=>[el('span',{class:'mono'},b.ip),pill(b.observed_here?'Observed targeting this site':'Global protection',b.observed_here?'bad':'info'),b.manual?'Manual — until unblocked':b.expires||'Network jail',b.reason,btn('Unban IP',async()=>{const reason=await askReason('Reason for unblocking '+b.ip+' across all websites (at least 8 characters)');if(reason)mutate('unban-ip',{ip:b.ip,reason}).then(()=>openWebsite(host)).catch(()=>{});})]);const only=el('input',{type:'checkbox','aria-label':'Only IPs observed targeting this website',onchange:e=>{state.onlySiteBans=e.target.checked;render();}});only.checked=!!state.onlySiteBans;return [back,el('div',{class:'split'},el('h2',{},host),pill(site.mode==='On'?'Blocking':'Detection only',site.mode==='On'?'good':'warn')),el('div',{class:'cards'},metric('SECURITY EVENTS',t.matched,'WAF matches, rejected logins and verified user failures for this website and www alias'),metric('BLOCKED REQUESTS',t.blocked,'Actual WAF interruptions'),metric('ATTACKING / MATCHING IPS',t.clients,'Distinct clients in indexed records'),metric('OBSERVED IP BANS',x.blocks.length,'WAF, CrowdSec and service-specific Fail2ban bans')),el('p',{class:'hint'},t.scope+'. First indexed event: '+readableTime(t.first_event||'Not yet observed')),el('section',{class:'card spacer'},el('h2',{},'Website system information'),table(['Setting','Value'],info)),el('h2',{class:'spacer'},'Website security activity'),el('p',{class:'hint'},'Most recent 100 indexed events for this exact website and its www alias. Counts describe this recent window; older history is available on demand.'),paged(['Detection / time','Website / path','Client IP','Result','Rules',''],attackRows(x.events),'siteEvents'),el('h2',{class:'spacer'},'IP bans and service protections'),el('label',{class:'alias-toggle'},only,' Only IPs observed targeting this website'),paged(['Client IP','Relationship','Expiry','Reason',''],blockRows,'siteBlocks'),el('h2',{class:'spacer'},'Related administrator changes'),activityTable(x.history.map(h=>({kind:'change',time:h.time,site:host,title:friendlyActions[h.action]||h.action,detail:h.reason,status:h.admin,type:'info'})),'siteChanges'),el('h2',{class:'spacer'},'Scoped exceptions'),table(['Hostname','Path','Rule','Reason'],state.data.settings.exclusions.filter(e=>e.domain===host||e.domain==='www.'+host).map(e=>[e.domain,e.path,e.rule,e.reason]))];}
const v23Render=render;
render=function(){if(state.view==='site'&&state.data){$('#page-title').textContent='Website · '+state.siteHost;for(const n of document.querySelectorAll('[data-view]'))n.classList.toggle('active',n.dataset.view==='sites');$('#content').replaceChildren(...websiteDetail());return;}v23Render();if(state.view==='sites'){for(const row of $('#content').querySelectorAll('tbody tr')){const strong=row.querySelector('td strong');if(!strong)continue;const host=strong.textContent;if(!state.data.sites.some(s=>s.host===host))continue;strong.replaceWith(btn(host,()=>openWebsite(host),'site-link'));const last=row.lastElementChild;last.replaceChildren(btn('Open website',()=>openWebsite(host)));}}};
const v23Overview=overview;
overview=function(){const nodes=v23Overview(),t=state.data.totals;if(t){const metrics=nodes.find(n=>n.classList?.contains('cards'));if(metrics){const cards=metrics.querySelectorAll('.metric');cards[1].querySelector('strong').textContent=t.matched.toLocaleString();cards[1].querySelector('p').textContent='Latest 100 indexed security events';cards[2].querySelector('strong').textContent=t.blocked.toLocaleString();cards[2].querySelector('p').textContent='WAF blocks in the recent window';}nodes.splice(2,0,el('div',{class:'notice'},'Automatic protection: '+state.data.ban_policy.description+'. Detection-only sites record matches; blocking sites can interrupt matching attacks. Existing ban services keep their own thresholds.'));}return nodes;};
window.addEventListener('hashchange',()=>{const value=location.hash.slice(1);if(value.startsWith('website=')){const host=decodeURIComponent(value.slice(8));if(state.siteHost!==host||state.view!=='site')openWebsite(host);}});


const v24AttackDetail=attackDetail;
attackDetail=function(x){if(x.kind!=='auth')return v24AttackDetail(x);dialog(el('h2',{},'WordPress authentication rejected'),el('p',{},x.host+' · '+x.ip+' · '+readableTime(x.time)),el('div',{class:'notice'},'WordPress rejected a login. Passwords, cookies and request bodies are not retained by the login hook. Attempted usernames are shown below when available. See the current CrowdSec and Fail2ban policies for automated bans on this server. A single failed password is not proof of compromise.'),btn('Manage this IP',()=>{$('#detail').close();state.prefill.ip=x.ip;navigate('blocks');}));};
const v24Overview=overview;
overview=function(){const nodes=v24Overview();const cards=nodes.find(n=>n.classList?.contains('cards'))?.querySelectorAll('.metric');if(cards){cards[1].querySelector('small').textContent='SECURITY EVENTS';cards[1].querySelector('p').textContent='WAF matches, rejected logins and verified user failures';}return nodes;};

/* One refresh transaction serves the button, automatic updates and saved changes. */
let refreshPending=null;
refresh=function({manual=false}={}){
  if(refreshPending)return refreshPending;
  const button=$('#refresh');
  button.disabled=true;button.textContent='↻ Refreshing…';button.setAttribute('aria-busy','true');
  refreshPending=(async()=>{
    try{
      const initialLoad=!state.data;
      const host=state.view==='site'?state.siteHost:null;
      const [data,detail]=await Promise.all([api('dashboard-status'),host?api('site-status',{domain:host}):Promise.resolve(null)]);
      const dirty=state.savedCustom!==undefined&&state.custom!==state.savedCustom;
      if(manual&&state.view==='rules'){
        const rules=await api('list-rules',{domain:state.ruleDomain||''});
        state.rules=rules.rules;
        if(!dirty){state.custom=rules.custom_text;state.savedCustom=rules.custom_text;state.hash=rules.custom_hash;}
      }else if(manual&&!dirty)state.rules=null;
      state.data=data;
      if(host&&state.view==='site'&&state.siteHost===host)state.siteData=detail;
      $('#health').textContent=data.settings.default_mode==='On'?'Protection active':'Detection only';
      $('#health').className='pill '+(data.settings.default_mode==='On'?'good':'warn');
      $('#version').textContent=`ModSecurity ${data.versions.engine} · OWASP CRS ${data.versions.crs} · Nginx`;
      render();
      if(initialLoad&&location.hash.startsWith('#website=')&&state.view!=='site')await openWebsite(decodeURIComponent(location.hash.slice(9)));
      if(manual)toast(dirty?'Dashboard refreshed. Your unsaved local-rule draft has been kept.':'Dashboard refreshed');
      return true;
    }catch(e){
      toast('Refresh failed: '+e.message,true);
      $('#health').textContent='Refresh failed';$('#health').className='pill warn';
      if(!state.data)$('#content').replaceChildren(el('div',{class:'notice warn'},e.message));
      return false;
    }finally{
      button.disabled=false;button.textContent='↻ Refresh';button.removeAttribute('aria-busy');refreshPending=null;
    }
  })();
  return refreshPending;
};
refresh();


/* Request evidence is fetched only when an administrator opens an event. */
const summaryAttackDetail=attackDetail;
let evidenceSequence=0;
attackDetail=async function(event){
 if(event.kind==='application')dialog(el('h2',{},'Verified user action failed'),el('p',{},event.host+' · '+event.path),el('div',{class:'notice warn'},'WordPress verified this user and returned an application error. A ModSecurity block has not been confirmed.'));
 else summaryAttackDetail(event);
 const sequence=++evidenceSequence;
 const box=el('section',{class:'evidence-content'},el('h3',{},'Attempted request / login input'),el('p',{class:'hint'},'Loading recorded evidence…'));
 const eventTabs=prepareEventModal(event,box);
 try{
  const result=await api('event-detail',{id:event.id});
  if(sequence!==evidenceSequence||!box.isConnected)return;
  const x=result.evidence;
  box.replaceChildren(el('h3',{},'Attempted request / login input'));
  if(x.method||x.url)box.append(el('h4',{},'Requested URL'),el('pre',{class:'code'},(x.method||'')+' '+(x.url||event.path)));
  if(event.kind==='auth'||x.username)box.append(el('h4',{},'Attempted username'),el('pre',{class:'code'},x.username||'Not recorded for this event'),el('p',{class:'hint'},'Password: [never displayed or recorded by the login hook]'));
  if(x.parameters?.length)box.append(el('h4',{},'Decoded URL parameters'),table(['Parameter','Attempted value'],x.parameters.map(p=>[p.name,el('pre',{class:'code'},p.value)])));
  if(x.matches?.length)box.append(el('h4',{},'Input captured by matching rules'),...x.matches.map(m=>el('div',{},el('strong',{},'Rule '+m.rule+' · '+m.variable),el('pre',{class:'code'},m.value||'No matched value retained'))));
  if(x.verified_user)box.append(el('h4',{},'Verified WordPress user'),el('p',{},x.verified_user+' · user ID '+x.user_id),el('p',{},'Action: '+(x.action||'Page / endpoint request')),el('p',{},x.application_reason||''));
  else if(event.kind!=='auth')box.append(el('p',{class:'hint'},'Login status: unverified for this request. A matching IP or cookie name alone does not prove an authenticated session.'));
  box.append(el('p',{class:'hint'},x.note));
  const candidates=(event.rules||[]).filter(r=>/^\d+$/.test(r.id)&&!r.id.startsWith('901')&&!r.id.startsWith('949')&&!r.id.startsWith('959')&&!r.id.startsWith('980'));
  const hostname=event.host,path=event.path;
  box.append(el('h3',{},'Recommended next action'));
  if(event.blocked&&candidates.length&&state.data.sites.some(s=>s.host===hostname)&&/^\/[A-Za-z0-9_./%+@=-]{0,220}$/.test(path)&&!path.includes('..')){
   const rule=candidates.find(r=>r.argument)||candidates[0];
   box.append(el('div',{class:'notice'},'If you have confirmed this is a legitimate action, exempt only its exact website, path and affected input from the underlying detection rule. Other requests keep their existing protection.'),
    form('add-exclusion',[
     field('Website','domain',{value:hostname,attrs:{readonly:'readonly'}}),
     field('Exact request path','path',{value:path,attrs:{readonly:'readonly'}}),
     field('Underlying detection rule','rule',{options:candidates.map(r=>[r.id,r.id+' · '+r.message]),value:rule.id}),
     field('Affected request input (recommended)','arg',{optional:true,value:rule.argument||'',hint:'Keep this as narrow as possible. Leave blank only to exempt this rule at this exact path.'}),
     field('Reason / legitimate action confirmed','reason',{wide:true,placeholder:'Describe the user action and why this match is a false positive'})
    ],'Validate and allow this specific action'));
  }else if(event.kind==='application')box.append(el('p',{class:'notice'},'Check the website/PHP error log and application permissions for this user action. No WAF block is confirmed, so a rule exception is not recommended. Look for a matching ModSecurity event at the same time and path before changing protection.'));
  else if(event.kind==='auth')box.append(el('p',{class:'notice'},'Check the attempted username, account state and login rate limits. A rejected password is an application authentication failure; changing a ModSecurity detection rule will not make it valid.'));
  else box.append(el('p',{class:'notice'},'No WAF interruption is confirmed for this event, or no safe underlying rule/path was recorded. Inspect the matched rules and website error log before changing protection.'));
  finishEventModal(eventTabs,box,x);

 }catch(e){if(box.isConnected){box.replaceChildren(el('h3',{},'Request evidence unavailable'),el('p',{class:'notice warn'},e.message));eventTabs.recommendation.replaceChildren(el('p',{class:'notice warn'},'Request evidence could not be loaded. Refresh before changing a rule.'));}}
};


/* Nginx setup and website rules use the same dashboard controls and styling. */
const nginxNavigate=navigate;
navigate=function(view){if(view==='rules'){state.ruleDomain='';state.rules=null;}nginxNavigate(view);};
const nginxRules=rules;
rules=function(){
 const nodes=nginxRules();
 if(state.ruleDomain){
  nodes.unshift(el('div',{class:'notice'},'Rules configured for '+state.ruleDomain+' and its shared Nginx aliases. Vendor files remain untouched.'));
  const editorSection=nodes.find(n=>n.tagName==='SECTION');if(editorSection)editorSection.remove();
  return nodes.filter(n=>n!==editorSection);
 }
 nodes.unshift(el('div',{class:'toolbar'},btn('Current global setup / configuration files',()=>showNginxSetup(''))));
 return nodes;
};
async function showWebsiteRules(host){
 state.ruleDomain=host;state.rules=null;state.view='rules';location.hash='rules';render();
}
async function editNginxConfig(path){
 try{
  const data=await api('read-config',{path});
  const editor=el('textarea',{class:'editor','aria-label':'Nginx configuration file',spellcheck:'false'});editor.value=data.text;
  const save=btn('Validate and save configuration',async()=>{
   const reason=await askReason('Reason for this configuration change (at least 8 characters)');if(!reason)return;
   save.disabled=true;
   try{await mutate('save-config',{path,text:editor.value,base_hash:data.hash,reason});$('#detail').close();}
   catch{}finally{save.disabled=false;}
  },'');
  dialog(el('h2',{},'Edit Nginx / ModSecurity configuration'),el('p',{class:'mono'},path),el('p',{class:'notice warn'},'This is the active server configuration. Nginx validates changes before reload. A backup is kept and rejected changes are restored.'),editor,save);
 }catch(e){toast(e.message,true);}
}
async function showNginxSetup(host){
 try{
  const data=await api('configuration',{domain:host});
  const setup=data.setup;
  const records=[...(setup.modes||[]),...(setup.exceptions||[])];
  const select=el('select',{class:'field','aria-label':'Active configuration file'},data.files.map(p=>el('option',{value:p},p)));
  dialog(el('h2',{},host?'Current setup · '+host:'Current Nginx / ModSecurity setup'),
   el('p',{class:'hint'},'Read directly from loaded Nginx includes. SSH and Virtualmin changes appear on refresh. Conditional and path-specific directives are shown with their scope.'),
   table(['Directive / mode','Scope','Source'],(records.length?records:setup.directives||[]).map(r=>[el('pre',{class:'code'},r.text||r.mode),r.scope||r.scopes?.map(c=>c.kind+' '+c.arg).join('; ')||'Global',btn(r.file+':'+r.line,()=>editNginxConfig(r.file))])),
   el('h3',{},'All loaded ModSecurity configuration files'),select,btn('Open selected file',()=>editNginxConfig(select.value)));
 }catch(e){toast(e.message,true);}
}
const nginxWebsiteDetail=websiteDetail;
websiteDetail=function(){
 const nodes=nginxWebsiteDetail(),x=state.siteData,host=state.siteHost;
 if(!x)return nodes;
 nodes.splice(2,0,el('div',{class:'toolbar'},btn('Review website rules',()=>showWebsiteRules(host)),btn('Current setup / existing exceptions',()=>showNginxSetup(host))));
 if(x.setup)nodes.push(el('h2',{class:'spacer'},'Current protection and path overrides'),table(['Mode','Scope','Source'],x.setup.modes.map(r=>[r.mode,r.scope,btn(r.file+':'+r.line,()=>editNginxConfig(r.file))])));
 nodes.push(el('h2',{class:'spacer'},'Website error and access logs'),el('p',{class:'hint'},'Recent Nginx and PHP logs help distinguish a WAF block from an application or backend failure. Sensitive values are redacted.'));
 for(const d of x.diagnoses||[])nodes.push(el('div',{class:'notice warn'},el('strong',{},d.title),el('pre',{class:'code'},d.text)));
 for(const log of x.logs||[])nodes.push(el('details',{class:'card spacer'},el('summary',{},log.kind==='application'?'PHP application errors':log.kind==='access'?'Website requests / HTTP results':'Nginx website errors'),el('small',{class:'mono'},log.path),el('pre',{class:'code'},log.text||'No recent records')));
 return nodes;
};




/* Live PHP/application filters and counts share the website search and pagination. */
const unfilteredWebsiteView=sites;
sites=function(){
 const all=state.data,visible=all.sites.filter(s=>state.showAliases||!s.alias);
 const searched=visible.filter(s=>match(s,'sites'));
 const selectedPHP=state.phpFilter||'',selectedApp=state.appFilter||'';
 const hasPHP=(s,v)=>!v||(s.php_versions||[]).includes(v)||s.php_version===v;
 const hasApp=(s,v)=>!v||(s.app_type||'Other / undetermined')===v;
 const filtered=all.sites.filter(s=>hasPHP(s,selectedPHP)&&hasApp(s,selectedApp));
 state.data={...all,sites:filtered};let nodes;
 try{nodes=unfilteredWebsiteView();}finally{state.data=all;}
 const phpValues=[...new Set([...(all.php_available||[]),...visible.flatMap(s=>s.php_versions||[]),...visible.filter(s=>!(s.php_versions||[]).length).map(s=>s.php_version||'PHP undetermined')])];
 const apps=[...new Set(['WordPress','Other PHP','Next.js','Static / HTML',...visible.map(s=>s.app_type||'Other / undetermined')])].sort();
 const php=el('select',{'aria-label':'Filter by PHP version',class:'field',onchange:e=>{state.phpFilter=e.target.value;state.page.sites=0;render();}},el('option',{value:''},'All PHP versions'),phpValues.map(v=>el('option',{value:v},(/^\d/.test(v)?'PHP '+v:v)+' ('+searched.filter(s=>hasApp(s,selectedApp)&&hasPHP(s,v)).length+')')));php.value=selectedPHP;
 const app=el('select',{'aria-label':'Filter by application type',class:'field',onchange:e=>{state.appFilter=e.target.value;state.page.sites=0;render();}},el('option',{value:''},'All application types'),apps.map(v=>el('option',{value:v},v+' ('+searched.filter(s=>hasPHP(s,selectedPHP)&&hasApp(s,v)).length+')')));app.value=selectedApp;
 const count=searched.filter(s=>hasPHP(s,selectedPHP)&&hasApp(s,selectedApp)).length;
 const clear=btn('Clear filters',()=>{state.phpFilter='';state.appFilter='';state.search.sites='';state.page.sites=0;render();});
 const row=el('div',{class:'website-filter-row','aria-label':'Website filters'},php,app,clear);
 const countHint=el('p',{class:'hint','data-filter-count':'true'},'Showing '+count+' of '+visible.length+' '+(state.showAliases?'public hostnames':'websites')+'. Counts follow the selected filters and search. Types are detected from application files; undetermined sites are labelled explicitly.');
 const filterControls=el('div',{class:'website-filters'},row,countHint);
 const card=nodes.find(n=>n.classList?.contains('card')&&n.querySelector('h3')?.textContent==='Global default');
 const toolbar=nodes.find(n=>n.classList?.contains('toolbar'));
 const headerActions=card?.querySelector('.row-actions');
 if(toolbar){
  const domainSearch=toolbar.querySelector('input[type=search]'),aliases=toolbar.querySelector('.alias-toggle'),inventory=toolbar.querySelector('button');
  if(domainSearch)row.prepend(domainSearch);
  if(aliases){const checkbox=aliases.querySelector('input');aliases.replaceChildren(checkbox,' www aliases');if(headerActions)headerActions.append(aliases);else row.insertBefore(aliases,clear);}
  if(inventory){inventory.textContent='Refresh inventory';(headerActions||row).append(inventory);}
  nodes=nodes.filter(n=>n!==toolbar);
 }
 if(card){
  const header=el('div',{class:'split global-default-header'},...Array.from(card.childNodes));
  card.classList.remove('split');card.classList.add('website-controls');card.setAttribute('aria-label','Global default and website filters');
  card.replaceChildren(header,filterControls);
 }else nodes.unshift(el('div',{class:'card website-controls'},filterControls));
 return nodes;
};


/* Accessible, consistent modal navigation for evidence, rules and setup. */
let modalSerial=0,currentModal=null,modalReturnFocus=null;
function tabbedModal(title,subtitle,tabs){
 const target=$('#detail'),serial=++modalSerial;
 if(!target.open)modalReturnFocus=document.activeElement;
 const heading=el('h2',{id:'modal-title-'+serial,class:'modal-title'},title);
 const header=el('header',{class:'modal-header'},el('div',{class:'eyebrow'},'WEBSITE PROTECTION'),heading,subtitle?el('p',{class:'subtle'},subtitle):null);
 const nav=el('div',{class:'modal-tabs',role:'tablist','aria-label':title+' sections'}),body=el('div',{class:'modal-body'}),buttons=[],panels=[];
 const activate=(index,focus=false)=>{
  buttons.forEach((button,n)=>{button.setAttribute('aria-selected',String(n===index));button.tabIndex=n===index?0:-1;panels[n].hidden=n!==index;});
  if(focus)buttons[index].focus();
 };
 tabs.forEach((tab,n)=>{
  const id='modal-'+serial+'-'+n,button=el('button',{type:'button',class:'modal-tab',role:'tab',id:id+'-tab','aria-controls':id+'-panel',onclick:()=>activate(n)},tab.label);
  const panel=el('section',{role:'tabpanel',class:'modal-panel',id:id+'-panel','aria-labelledby':id+'-tab',tabindex:'0'},...(tab.nodes||[]));
  button.addEventListener('keydown',e=>{let next=n;if(e.key==='ArrowRight')next=(n+1)%tabs.length;else if(e.key==='ArrowLeft')next=(n+tabs.length-1)%tabs.length;else if(e.key==='Home')next=0;else if(e.key==='End')next=tabs.length-1;else return;e.preventDefault();activate(next,true);});
  buttons.push(button);panels.push(panel);nav.append(button);body.append(panel);
 });
 $('#detail-content').replaceChildren(header,nav,body);target.setAttribute('aria-labelledby',heading.id);activate(0);
 if(!target.open)target.showModal();
 currentModal={title,subtitle,panels,buttons,activate};return currentModal;
}
$('#detail').addEventListener('close',()=>{if(modalReturnFocus?.isConnected)modalReturnFocus.focus({preventScroll:true});});
dialog=function(...nodes){
 const first=nodes.find(n=>n?.tagName==='H2'),title=first?.textContent||'Details';nodes=nodes.filter(n=>n!==first);
 if(/^Edit Nginx/.test(title)){
  const editor=nodes.find(n=>n.tagName==='TEXTAREA'),save=nodes.find(n=>n.tagName==='BUTTON');
  return tabbedModal(title,nodes.find(n=>n.classList?.contains('mono'))?.textContent||'',[
   {label:'Configuration editor',nodes:[editor,save].filter(Boolean)},
   {label:'Validation & recovery',nodes:nodes.filter(n=>n!==editor&&n!==save).concat(el('div',{class:'notice'},'Saving checks for concurrent edits, keeps a rollback copy and runs the Nginx configuration test. Rejected drafts are restored before the service reloads.'))}
  ]);
 }
 if(/^Current (?:setup|Nginx)/.test(title)){
  const split=nodes.findIndex(n=>n.tagName==='H3');
  return tabbedModal(title,'Live inherited rules and active configuration files',[
   {label:'Protection & exceptions',nodes:split>=0?nodes.slice(0,split):nodes},
   {label:'Configuration files',nodes:split>=0?nodes.slice(split):[el('p',{class:'hint'},'No additional configuration files were reported.')]}
  ]);
 }
 return tabbedModal(title,'',[{label:'Overview',nodes}]);
};
function prepareEventModal(event,box){
 const summary=currentModal?[...currentModal.panels[0].childNodes]:[];
 // Replace the old links out of the dialog with actions in the tabs below.
 for(const node of summary){if(node.classList?.contains('form-actions'))node.remove();}
 const cleanSummary=summary.filter(n=>!n.classList?.contains('form-actions')&&!(n.tagName==='BUTTON'&&n.textContent==='Manage this IP'));
 const recommendation=el('div',{},el('p',{class:'loading'},'Preparing the recommendation…'));
 const ipControls=[el('div',{class:'notice warn'},'IP bans apply across all websites. A confirmed login or false-positive rule match should usually be handled by its specific exception, not by changing the client IP ban.')];
 if(event.ip){
  const banned=state.data.blocks.some(b=>b.ip===event.ip);
  ipControls.push(form(banned?'unban-ip':'ban-ip',[
   field('Client IP','ip',{value:event.ip,attrs:{readonly:'readonly'}}),
   field('Reason','reason',{placeholder:banned?'Explain why this IP should be unblocked':'Explain the confirmed abuse'})
  ],banned?'Unban this IP':'Permanently block this IP'));
 }
 const modal=tabbedModal(event.kind==='application'?'Verified user action failed':event.kind==='auth'?'WordPress login rejected':event.category||'Request details',event.host+' · '+event.path,[
  {label:'Summary',nodes:cleanSummary},
  {label:'Request evidence',nodes:[box]},
  {label:'Recommended action',nodes:[recommendation]},
  {label:'IP controls',nodes:ipControls}
 ]);
 return {modal,summary:modal.panels[0],recommendation};
}
function finishEventModal(eventTabs,box,x){
 const heading=[...box.children].find(n=>n.tagName==='H3'&&n.textContent==='Recommended next action');
 if(heading){const nodes=[];for(let n=heading;n;){const next=n.nextSibling;nodes.push(n);n=next;}eventTabs.recommendation.replaceChildren(...nodes);}
 if(x.verified_user)eventTabs.summary.prepend(el('div',{class:'notice'},el('strong',{},'WordPress verified this user: '+x.verified_user),el('p',{class:'hint'},'User ID '+x.user_id+' · Action: '+(x.action||'Page / endpoint request'))));
 else if(x.username)eventTabs.summary.prepend(el('div',{class:'notice'},el('strong',{},'Attempted username: '+x.username),el('p',{class:'hint'},'Rejected login; this is not a verified signed-in identity.')));
 eventTabs.summary.append(btn('Review recommended action',()=>eventTabs.modal.activate(2,true)));
}
ruleDetail=function(r){
 const domain=state.ruleDomain||'',scope=domain?'Website: '+domain:'Global rule catalog';
 const summary=[el('p',{class:'lead'},r.message),el('div',{class:'detail-grid'},el('div',{},el('span',{},'Rule ID'),el('strong',{class:'mono'},r.id)),el('div',{},el('span',{},'Configured state'),pill(r.disabled?'Disabled / excepted':'Configured',r.disabled?'warn':'good')),el('div',{},el('span',{},'Source'),el('strong',{},r.origin)),el('div',{},el('span',{},'Phase / severity'),el('strong',{},(r.phase||'Control')+' · '+(r.severity||'Not specified')))),el('div',{class:'chip-list'},r.tags.map(t=>pill(t))),el('p',{class:'hint'},r.scope||'Configured rules can run conditionally by website, path and request.')];
 for(const note of r.notes||[])summary.push(el('pre',{class:'code'},note));
 const source=[el('p',{class:'mono'},r.file+':'+r.line),el('pre',{class:'code'},r.source)];
 if(typeof editNginxConfig==='function')source.push(btn('Open configuration editor',()=>editNginxConfig(r.file)));
 const tune=[];
 if(r.origin==='vendor'&&!r.protected){
  tune.push(el('h3',{},domain?'Website rule override':'Global rule override'),el('div',{class:'notice warn'},domain?'This override follows the website and aliases sharing its Nginx virtual host.':'A global disable affects all websites. A specific request exception is usually a better fit for a false positive.'),form('set-rule-state',[
   field('Rule state','enabled',{options:[['1','Enabled / default'],['0',domain?'Disabled for this website':'Disabled globally']],value:r.disabled?'0':'1'})
  ],'Validate and apply rule state',{rule:r.id,domain,reason:'Rule state changed in dashboard'}));
 }else if(r.origin==='custom'&&!domain){
  tune.push(el('h3',{},'Edit local detection rules'),el('p',{class:'hint'},'This editor contains the configured local rules. Every change is validated before reload.'),form('save-custom',[
   field('Local rules','text',{multiline:true,wide:true,value:state.custom,attrs:{class:'editor',spellcheck:'false'}}),field('Reason','reason',{wide:true,placeholder:'Describe the rule change'})
  ],'Validate and save local rules',{base_hash:state.hash}));
 }else tune.push(el('div',{class:'notice'},'This rule is a managed or protected control. Inspect its source and inherited configuration before changing it.'));
 if(/^\d+$/.test(r.id)&&!r.id.startsWith('901')&&!r.id.startsWith('949')&&!r.id.startsWith('959')&&!r.id.startsWith('980')&&r.origin!=='managed'){
  tune.push(el('h3',{class:'spacer'},'Allow a specific legitimate request'),el('p',{class:'hint'},'Limit the exception to a website, exact path and affected input. Other requests keep their protection.'),form('add-exclusion',[
   field('Website','domain',{options:state.data.sites.map(s=>[s.host,s.host]),value:domain||state.prefill.domain||state.data.sites[0]?.host||''}),
   field('Exact request path','path',{value:state.prefill.path||'',placeholder:'/wp-admin/admin-ajax.php'}),
   field('Underlying rule ID','rule',{value:r.id,attrs:{readonly:'readonly'}}),
   field('Request input (recommended)','arg',{optional:true,value:state.prefill.arg||'',placeholder:'content'}),
   field('Reason / legitimate action confirmed','reason',{wide:true,placeholder:'Describe the false positive and the verified user action'})
  ],'Validate and add scoped exception'));
 }
 tabbedModal('Rule '+r.id,scope,[{label:'Overview',nodes:summary},{label:'Rule source',nodes:source},{label:'Tune & exceptions',nodes:tune}]);
};


const beforeWordPressDetails=websiteDetail;
websiteDetail=function(){
 const nodes=beforeWordPressDetails(),host=state.siteHost;
 const row=state.data?.sites.find(s=>s.host===host);
 if(!state.siteData||row?.app_type!=='WordPress')return nodes;
 const profile=state.wpProfile?.host===host?state.wpProfile:null;
 const section=el('section',{class:'card spacer'},el('div',{class:'split'},el('h2',{},'WordPress security'),pill('Website-specific controls','info')),
  el('p',{class:'hint'},'These policies apply to this domain and its www alias. Enabled policies actively block their matched paths in blocking or detection-only mode. An engine set to Off cannot enforce them. Existing related detection rules are shown as context.'));
 if(!profile){
  section.append(el('p',{class:'loading'},'Loading current WordPress protections…'));
  if(state.wpLoading!==host){state.wpLoading=host;api('wp-protection-status',{domain:host}).then(p=>{if(state.siteHost===host){state.wpProfile={...p,host};render();}}).catch(e=>{toast(e.message,true);}).finally(()=>{state.wpLoading=null;});}
 }else{
  const grid=el('div',{class:'wp-controls'});
  for(const c of profile.controls){
   const action=btn(c.enabled?'Turn off':'Enable protection',()=>manageWordPressControl(c,profile,host,2),c.enabled?'secondary':'');
   grid.append(el('article',{class:'wp-control'},el('div',{class:'split'},el('h3',{},c.name),pill(c.enabled?'Enabled':'Not enabled',c.enabled?'good':'')),el('p',{},c.description),el('p',{class:'hint'},c.caution),el('small',{class:'mono'},c.enabled?'Managed rule IDs: '+c.rule_ids.join(', '):'No dashboard override is active'),el('p',{class:'hint'},c.related_rules.length?'Related installed detections: '+c.related_rules.join(', ')+'. Their mode and conditions may differ.':'No matching named baseline control was identified.'),el('p',{class:'hint'},wpMatchingEvents(c).length+' recent matching requests · '+wpMatchingEvents(c).filter(e=>e.blocked).length+' confirmed WAF blocks'),action,btn('Details & activity',()=>manageWordPressControl(c,profile,host,0)),c.id==='enumeration'?exposureSummary(profile.exposure):null));
  }
  section.append(grid);
 }
 nodes.splice(3,0,section);return nodes;
};
const beforeWPRefresh=refresh;
refresh=function(options){if(state.view==='site')state.wpProfile=null;return beforeWPRefresh(options);};
const topButton=btn('↑',()=>window.scrollTo({top:0,behavior:'smooth'}),'secondary back-to-top');
topButton.setAttribute('aria-label','Back to top of page');topButton.title='Back to top';document.body.append(topButton);


names.settings='Settings';names.reports='Alert reports';
$('#navigation').append(el('button',{'data-view':'settings'},'⚙ ',el('span',{},'Settings')));
const reportsButton=$('#alerts-button').cloneNode(false);reportsButton.textContent='Alert reports';reportsButton.title='Open detailed alert reports';$('#alerts-button').replaceWith(reportsButton);reportsButton.addEventListener('click',()=>navigate('reports'));
function settingsView(){
 if(!state.alertSettings){
  if(!state.alertSettingsLoading){state.alertSettingsLoading=true;api('alert-settings').then(r=>{state.alertSettings=r;state.alertDraft={...r.settings};if(state.view==='settings')render();}).catch(e=>{toast(e.message,true);}).finally(()=>state.alertSettingsLoading=false);}
  return [el('div',{class:'loading'},'Loading alert settings…')];
 }
 const response=state.alertSettings,s=state.alertDraft||response.settings;
 const toggle=(key,label,hint)=>{const input=el('input',{type:'checkbox',onchange:e=>{s[key]=e.target.checked;}});input.checked=!!s[key];return el('label',{class:'setting-toggle'},input,el('span',{},el('strong',{},label),hint?el('small',{},hint):null));};
 const email=el('input',{type:'email',class:'field','aria-label':'Alert recipient email',placeholder:'admin@example.com',value:s.email,oninput:e=>{s.email=e.target.value;}});
 const interval=el('select',{class:'field','aria-label':'Report interval',onchange:e=>{s.interval=Number(e.target.value);}},[[5,'Every 5 minutes'],[15,'Every 15 minutes'],[30,'Every 30 minutes'],[60,'Hourly'],[1440,'Daily']].map(([v,t])=>el('option',{value:v},t)));interval.value=s.interval;
 const threshold=(key,label)=>{const input=el('input',{type:'number',min:'1',max:'1000',class:'field','aria-label':label,value:s[key],oninput:e=>s[key]=Number(e.target.value)});return el('label',{},label,input);};
 const save=btn('Save alert settings',async()=>{save.disabled=true;try{const r=await mutate('save-alert-settings',{text:JSON.stringify(s),reason:'Email alert preferences changed in dashboard'});state.alertSettings={...response,settings:r.settings};state.alertDraft={...r.settings};render();}catch{}finally{save.disabled=false;}},'');
 const test=btn('Send test email',async()=>{if(!s.email){toast('Set and save an email recipient first',true);return;}test.disabled=true;try{await mutate('send-test-alert',{reason:'Administrator requested an email delivery test'});state.alertSettings=null;render();}catch{}finally{test.disabled=false;}});
 return [el('p',{class:'lead'},'Choose which events need your attention and where detailed reports should be sent.'),
  el('section',{class:'card'},el('h2',{},'Email delivery'),toggle('enabled','Enable email alerts','Only selected alerts reaching their threshold are sent. Existing events are not emailed when alerts are first enabled.'),el('div',{class:'form-grid'},el('label',{},'Recipient email',email),el('label',{},'Report interval',interval)),el('p',{class:'hint'},'Reports include domain, application type, PHP version, category, ModSecurity actions, active Fail2ban/CrowdSec bans and a dashboard link. Raw passwords, session cookies, tokens and request bodies are excluded.'),pill(response.mail_available?'Local mail transport available':'Local mail transport unavailable',response.mail_available?'good':'warn')),
  el('section',{class:'card spacer'},el('h2',{},'Alerts to include'),toggle('waf_blocks','Confirmed ModSecurity blocks','Confirmed interruptions only; detection-only matches are excluded.'),toggle('wordpress_policy','WordPress security protections triggered','Enumeration, XML-RPC, uploads and sensitive-file controls.'),toggle('verified_failures','Verified WordPress user actions failed','WordPress authenticated the user and returned an HTTP error or fatal application error.'),toggle('login_failures','Repeated rejected WordPress logins','Grouped by website and client IP in the reporting window.')),
  el('section',{class:'card spacer'},el('h2',{},'Reporting thresholds'),el('div',{class:'form-grid'},threshold('block_threshold','Minimum WAF blocks per website'),threshold('login_threshold','Minimum login failures per website and IP')),el('p',{class:'hint'},'A background worker checks every five minutes. The report interval limits repeat emails. Each event is included once; reports retain up to 100 detailed records.')),
  el('div',{class:'form-actions'},save,test,btn('Open alert reports',()=>navigate('reports'))),
  el('section',{class:'card spacer'},el('h2',{},'Last delivery status'),el('p',{},response.delivery.message||'No email has been sent by this dashboard.'),response.delivery.time?el('small',{},readableTime(response.delivery.time)):null)];
}
function alertReportsView(){
 if(!state.alertReports){if(!state.alertReportsLoading){state.alertReportsLoading=true;api('alert-reports').then(r=>{state.alertReports=r.reports;Object.assign(state.data,{alert_report_count:r.alert_report_count,alert_unread_count:r.alert_unread_count});if(state.view==='reports')render();}).catch(e=>toast(e.message,true)).finally(()=>state.alertReportsLoading=false);}return [el('div',{class:'loading'},'Loading alert reports…')];}
 return [el('div',{class:'split'},el('p',{class:'lead'},'Opening a report marks its notification as read for your administrator account. Reports remain available here.'),btn('Refresh reports',()=>{state.alertReports=null;render();}),btn('Alert settings',()=>navigate('settings'))),paged(['Report time / status','Affected websites','Events / categories','Mail status',''],state.alertReports.map(r=>[el('div',{},readableTime(r.time),el('small',{},pill(r.read?'Read':'Unread',r.read?'':'info'))),el('span',{},r.domains.join(', ')||'Delivery test'),el('div',{},r.event_count+' events',el('small',{},r.categories.join(', '))),r.delivery,btn('Open report',()=>openAlertReport(r.id))]),'alertReports')];
}
async function openAlertReport(id){
 try{
  const r=await api('alert-report',{id}),report=r.report;state.extraLinkedDomains=report.domains;state.extraLinkedDomains=report.domains;state.extraLinkedDomains=report.domains;
  tabbedModal('Alert report',readableTime(report.time),[
   {label:'Summary',nodes:[el('div',{class:'detail-grid'},el('div',{},el('span',{},'Selected events'),el('strong',{},report.event_count)),el('div',{},el('span',{},'Websites'),el('strong',{},report.domains.length))),el('h3',{},'Affected websites'),el('p',{},report.domains.join(', ')||'Email delivery test'),el('h3',{},'Categories'),el('div',{class:'chip-list'},report.categories.map(c=>pill(c,'warn')))]},
   {label:'Attack & user details',nodes:[table(['Website / application','Event / time','Result / rules',''],report.events.map(e=>[el('div',{},el('strong',{},e.host),el('small',{},e.app_type+' · PHP '+e.php_version)),el('div',{},e.category,el('small',{},readableTime(e.time)),el('span',{class:'mono'},e.path)),el('div',{},e.blocked?'WAF blocked':e.kind==='application'?'Application failed':'Login failed',el('small',{class:'mono'},e.rules.map(r=>r.id).join(', '))),btn('Request details',()=>attackDetail(e))]))]},
   {label:'Security actions',nodes:[table(['Website / IP','Action taken / active service bans'],report.events.map(e=>[el('div',{},e.host,el('small',{class:'mono'},e.ip)),el('ul',{},(e.actions||['No service action snapshot was retained for this older report.']).map(a=>el('li',{},a)))]))]},
   {label:'Delivery',nodes:[el('div',{class:'notice'},report.delivery),el('p',{class:'hint'},'Accepted by the local mail queue confirms handoff to the server mail service. Final inbox delivery depends on that service and the recipient mailbox.'),el('p',{class:'mono'},'Report ID: '+report.id)]}
  ]);
  try{
   const ack=await api('ack-alert-report',{id},true);
   Object.assign(state.data,{alert_report_count:ack.alert_report_count,alert_unread_count:ack.alert_unread_count});
   if(state.alertReports)state.alertReports=state.alertReports.map(x=>x.id===id?{...x,read:true,read_at:ack.read_at}:x);
   render();
  }catch(e){toast('Report opened, but its read status could not be saved: '+e.message,true);}

 }catch(e){toast(e.message,true);}
}
const beforeAlertRender=render;
render=function(){
 if(!state.data)return;
 if(state.view==='settings'||state.view==='reports'){
  $('#page-title').textContent=names[state.view];for(const n of document.querySelectorAll('[data-view]'))n.classList.toggle('active',n.dataset.view===state.view);
  $('#content').replaceChildren(...(state.view==='settings'?settingsView():alertReportsView()));
 }else beforeAlertRender();
 const unread=Number(state.data.alert_unread_count??state.data.alert_report_count??0),notificationButton=$('#alerts-button');
 notificationButton.replaceChildren(...[el('span',{class:'notification-icon','aria-hidden':'true'},'🔔'),el('span',{},'Alert reports'),unread?el('span',{class:'notification-count','aria-hidden':'true'},unread>99?'99+':unread):null].filter(Boolean));
 notificationButton.classList.add('notification-button');notificationButton.classList.toggle('attention',unread>0);
 notificationButton.setAttribute('aria-label','Alert reports, '+unread+' unread');notificationButton.title=unread?unread+' unread reports — open a report to mark it read':'No unread reports — view report history';

 if(state.pendingReport){const id=state.pendingReport;state.pendingReport=null;openAlertReport(id);}
};
window.addEventListener('hashchange',()=>{if(location.hash.startsWith('#report='))openAlertReport(location.hash.slice(8));});
if(location.hash.startsWith('#report='))state.pendingReport=location.hash.slice(8);
if(['settings','reports'].includes(location.hash.slice(1)))state.view=location.hash.slice(1);

friendlyActions['set-wp-protection']='WordPress security changed';friendlyActions['save-alert-settings']='Email alert settings changed';friendlyActions['send-test-alert']='Test email requested';friendlyActions['save-config']='Server configuration updated';

const beforeReportNavigate=navigate;navigate=function(view){if(view==='reports')state.alertReports=null;return beforeReportNavigate(view);};
const beforeReportRefresh=refresh;refresh=function(options){if(options?.manual&&state.view==='reports')state.alertReports=null;return beforeReportRefresh(options);};



/* Modal CRUD questions preserve any underlying editor or detail dialog. */
function crudQuestion(message,{reason=false,title='',primary='Continue',danger=false}={}){
 return new Promise(resolve=>{
  const target=$('#detail'),previous=target.open?{nodes:[...$('#detail-content').childNodes],modal:currentModal,label:target.getAttribute('aria-labelledby'),focus:document.activeElement}:null;
  let done=false;
  const finish=value=>{
   if(done)return;done=true;target.removeEventListener('close',cancel);
   if(previous){$('#detail-content').replaceChildren(...previous.nodes);currentModal=previous.modal;target.setAttribute('aria-labelledby',previous.label);if(!target.open)target.showModal();if(previous.focus?.isConnected)previous.focus.focus();}
   else if(target.open)target.close();
   resolve(value);
  };
  const cancel=()=>finish(reason?null:false);
  const error=el('p',{class:'notice warn',role:'alert',hidden:'hidden'});
  const input=reason?el('textarea',{class:'field',rows:'4',maxlength:'200','aria-label':'Reason for change',placeholder:'Explain this change (8–200 characters)'}):null;
  const submit=btn(primary,()=>{},danger?'danger':'');submit.type='submit';
  const formNode=el('form',{novalidate:'novalidate'},el('p',{class:'crud-description'},message),input?el('label',{},'Reason for this change',input):null,error,el('div',{class:'form-actions'},submit,btn('Cancel',()=>finish(reason?null:false))));
  formNode.addEventListener('submit',e=>{e.preventDefault();const value=input?.value.trim();if(reason&&(!value||value.length<8||value.length>200)){error.hidden=false;error.textContent='Enter a reason between 8 and 200 characters.';input.focus();return;}finish(reason?value:true);});
  tabbedModal(title||(reason?'Review and apply change':'Confirm change'),state.view==='site'?state.siteHost:'Administrator action',[{label:'Change details',nodes:[formNode]}]);
  target.addEventListener('close',cancel);
  (input||submit).focus();
 });
}
const askReason=message=>crudQuestion(message,{reason:true,title:'Reason for this change',primary:'Continue'});
const askConfirm=message=>crudQuestion(message,{title:/Remove/.test(message)?'Remove scoped exception':'Review configuration change',primary:/Remove/.test(message)?'Remove exception':'Apply change',danger:/Remove/.test(message)});

function exposureSummary(report){
 if(!report)return el('p',{class:'hint'},'Public author exposure has not been checked. Use Check public exposure to inspect anonymous responses.');
 const current=report.users.map(u=>u.value),old=(report.historical_users||[]).filter(u=>!current.includes(u.value)).map(u=>u.value);
 const conclusive=report.checks.some(c=>typeof c.status==='number'),sources=[...new Set(report.users.flatMap(u=>u.sources||[]))];
 return el('div',{class:'exposure-summary'},el('strong',{},current.length?'Users / author slugs returned by the last check:':conclusive?'No users or author slugs were returned by the latest check.':'The last exposure check was inconclusive.'),
  current.length?el('p',{class:'mono inline-users'},current.join(', ')):null,
  old.length?el('p',{class:'hint'},'Previously observed publicly: '+old.join(', ')):null,
  sources.length?el('p',{class:'hint'},'Evidence: '+sources.join(', ')):null,
  el('p',{class:'hint'},'Last checked: '+readableTime(report.time)),el('p',{class:'hint'},report.note));
}
function wpMatchingEvents(control){
 const ids=new Set(control.rule_ids||[]);
 return (state.siteData?.events||[]).filter(e=>e.rules.some(r=>ids.has(r.id)||r.message?.includes(control.name))||
  (control.id==='enumeration'&&/\/wp-json\/wp\/v2\/users|\/wp-sitemap-users-/.test(e.path))||
  (control.id==='xmlrpc'&&/\/xmlrpc\.php$/.test(e.path))||
  (control.id==='uploads_php'&&/\/wp-content\/uploads\/.*\.(?:php\d*|phtml|phar)/i.test(e.path))||
  (control.id==='sensitive_files'&&/wp-config\.php|\/\.env|\/\.git|debug\.log|\.sql(?:\.gz)?$/i.test(e.path)));
}
function manageWordPressControl(control,profile,host,initialTab=2,notice=''){
 const events=wpMatchingEvents(control),ips=[...new Set(events.map(e=>e.ip))],paths=[...new Set(events.map(e=>e.path))];
 const overviewExposure=el('div'),changeExposure=el('div'),checkStatus=el('div');
 let currentExposure=profile.exposure,checking=false;
 const updateExposure=()=>{overviewExposure.replaceChildren(exposureSummary(currentExposure));changeExposure.replaceChildren(exposureSummary(currentExposure));};
 const check=async()=>{
  if(checking)return;checking=true;checkStatus.replaceChildren(el('p',{class:'loading'},'Checking anonymous public responses…'));
  try{const r=await api('wp-exposure-check',{domain:host,reason:'Administrator requested anonymous WordPress enumeration exposure check'},true);currentExposure=r.exposure;if(state.wpProfile?.host===host)state.wpProfile.exposure=currentExposure;updateExposure();checkStatus.replaceChildren(el('p',{class:'hint'},'Public-response check completed. No private user database was read.'));if(state.view==='site')render();}
  catch(e){checkStatus.replaceChildren(el('p',{class:'notice warn'},e.message));}
  finally{checking=false;}
 };
 updateExposure();
 const error=el('p',{class:'notice warn',role:'alert',hidden:'hidden'});
 const apply=btn(control.enabled?'Disable protection':'Enable protection',()=>{},control.enabled?'danger':'');apply.type='submit';
 const change=el('form',{novalidate:'novalidate'},el('div',{class:'notice'},(control.enabled?'Disable ':'Enable ')+control.name+' for '+host+' and its www alias.'),el('p',{class:'hint'},control.caution),control.id==='enumeration'?changeExposure:null,error,el('div',{class:'form-actions'},apply,btn('Cancel',()=>$('#detail').close())));
 change.addEventListener('submit',async e=>{
  e.preventDefault();const why=(control.enabled?'Disabled ':'Enabled ')+control.name+' in dashboard';
  apply.disabled=true;error.hidden=true;
  try{
   const r=await mutate('set-wp-protection',{domain:host,id:control.id,enabled:control.enabled?'0':'1',base_hash:profile.revision,reason:why});
   const next=await api('wp-protection-status',{domain:host});
   if(control.id==='enumeration'){try{const checked=await api('wp-exposure-check',{domain:host,reason:'Verify public enumeration exposure after protection change'},true);next.exposure=checked.exposure;}catch{}}
   state.wpProfile={...next,host};await openWebsite(host);
   manageWordPressControl(next.controls.find(c=>c.id===control.id),next,host,0,r.message);
  }catch(e){error.hidden=false;error.textContent=e.message;}finally{apply.disabled=false;}
 });
 const summary=[notice?el('div',{class:'notice',role:'status'},notice):null,el('div',{class:'split'},el('h3',{},control.name),pill(control.enabled?'Enabled':'Not enabled',control.enabled?'good':'')),el('p',{},control.description),el('p',{class:'notice warn'},control.caution),el('p',{class:'hint'},'Scope: '+profile.scope),el('p',{class:'mono'},'Managed rule IDs: '+(control.rule_ids.join(', ')||'None active')),el('p',{class:'hint'},'Related installed detections: '+(control.related_rules.join(', ')||'No named baseline match identified'))];
 if(control.id==='enumeration')summary.push(el('h3',{},'Publicly discovered users'),overviewExposure,btn('Check public exposure',check),checkStatus);
 const activity=[el('div',{class:'notice'},events.length+' matching events in the loaded website window · '+events.filter(e=>e.blocked).length+' confirmed WAF interruptions. A matching path alone does not prove exposure.'),el('p',{class:'hint'},'Observed client IPs: '+(ips.slice(0,20).join(', ')||'None in this window')),el('p',{class:'hint'},'Requested paths: '+(paths.slice(0,12).join(', ')||'None in this window')),table(['Detection / time','Website / path','Client IP','Result','Rules',''],attackRows(events.slice(0,50)))];
 const modal=tabbedModal(control.name,host,[{label:'Overview & findings',nodes:summary.filter(Boolean)},{label:'Related activity',nodes:activity},{label:'Change protection',nodes:[change]}]);
 modal.activate(initialTab);
 if(control.id==='enumeration'&&!currentExposure)check();
}

friendlyActions['wp-exposure-check']='WordPress public exposure checked';





/* Linked domains, managed policy recovery and remediation workflows. */
function domainLink(host){
 const known=state.data?.sites.find(s=>s.host===host)||state.data?.sites.find(s=>s.host===host.replace(/^www\./,''));
 const target=known?.host||host;
 return el('a',{href:'#website='+encodeURIComponent(target),class:'domain-link',onclick:e=>{e.preventDefault();if($('#detail').open)$('#detail').close();openWebsite(target);}},host);
}
function linkListedDomains(root){
 if(!state.data)return;
 const hosts=new Set(state.data.sites.flatMap(s=>[s.host,'www.'+s.host.replace(/^www\./,'')]));
 for(const e of state.data.events||[])if(e.host)hosts.add(e.host.toLowerCase());
 for(const r of state.alertReports||[])for(const h of r.domains||[])hosts.add(h.toLowerCase());
 for(const h of state.extraLinkedDomains||[])hosts.add(h.toLowerCase());
 const walker=document.createTreeWalker(root,NodeFilter.SHOW_TEXT),texts=[];
 while(walker.nextNode()){
  const n=walker.currentNode,parent=n.parentElement;
  if(!parent||parent.closest('a,button,input,select,textarea,pre,code,script,style,[data-domain-linked]'))continue;
  if(parent.closest('td,li,.incident,.chip-list,.detail-grid')&&/\.[a-z]{2,}/i.test(n.textContent))texts.push(n);
 }
 for(const node of texts){
  const text=node.textContent,pattern=/\b[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9-]+)+\b/gi;let match,last=0,changed=false;const fragment=document.createDocumentFragment();
  while((match=pattern.exec(text))){if(!hosts.has(match[0].toLowerCase()))continue;fragment.append(text.slice(last,match.index),domainLink(match[0].toLowerCase()));last=pattern.lastIndex;changed=true;}
  if(changed){fragment.append(text.slice(last));node.replaceWith(fragment);}
 }
}
const domainObserver=new MutationObserver(()=>{linkListedDomains($('#content'));linkListedDomains($('#detail-content'));});
domainObserver.observe($('#content'),{childList:true,subtree:true});domainObserver.observe($('#detail-content'),{childList:true,subtree:true});

const policyForm=form;
form=function(action,fields,label,extra={}){
 if(action==='add-exclusion')fields=[...fields,field('Exception lifetime','duration',{options:[['3600','1 hour'],['86400','24 hours'],['604800','7 days'],['2592000','30 days'],['0','No automatic expiry']],value:'86400'})];
 return policyForm(action,fields,label,extra);
};
const oldExceptions=exceptions;
exceptions=function(){
 const nodes=oldExceptions(),rows=state.data.settings.exclusions;
 nodes.push(el('section',{class:'card spacer'},el('h2',{},'Exception expiry'),el('p',{class:'hint'},'Temporary exceptions stop matching at their expiry time, even without a dashboard visit or background cleanup. Existing exceptions without an expiry remain unchanged.'),table(['Website','Path / rule','Expiry / status'],rows.map(x=>[domainLink(x.domain),el('span',{class:'mono'},x.path+' · '+x.rule),x.expires_at?el('div',{},readableTime(new Date(x.expires_at*1000).toISOString()),pill(x.expires_at*1000<=Date.now()?'Expired — normal rule evaluation':'Temporary',x.expires_at*1000<=Date.now()?'':'warn')):'No automatic expiry']))));
 return nodes;
};

names.recovery='Changes & recovery';names.review='Request review';
$('#navigation').append(el('button',{'data-view':'review'},'◉ ',el('span',{},'Request review')),el('button',{'data-view':'recovery'},'↶ ',el('span',{},'Changes & recovery')));
async function comparePolicy(id){
 try{
  const result=await api('policy-compare',{id});
  const restore=btn('Restore this checkpoint',async()=>{
   if(!await askConfirm('Restore the displayed managed policy files? The current policy is backed up and the web server configuration must validate before reload.'))return;
   restore.disabled=true;
   try{await mutate('policy-restore',{id,base_hash:result.revision,reason:'Administrator restored a reviewed policy checkpoint'});state.policyHistory=null;$('#detail').close();render();}
   catch{}finally{restore.disabled=false;}
  },'danger');
  if(result.files.every(f=>!f.diff)){restore.disabled=true;restore.textContent='Already matches current configuration';}
  tabbedModal('Compare / restore checkpoint',readableTime(result.checkpoint.time)+' · '+result.checkpoint.action,[
   {label:'Changes to restore',nodes:[el('p',{class:'notice warn'},'This comparison shows what restoring will change now. Only dashboard-managed policies are included. Server configuration edits, site modes stored elsewhere and IP-ban state are outside these checkpoints.'),...result.files.map(f=>el('section',{},el('h3',{class:'mono'},f.path),el('pre',{class:'code'},f.diff||'No difference from current configuration')))]},
   {label:'Restore',nodes:[el('p',{},'Review the comparison first. Concurrent changes require a fresh comparison; invalid configuration is restored before returning an error.'),restore]}
  ]);
 }catch(e){toast(e.message,true);}
}
function recoveryView(){
 if(!state.policyHistory){if(!state.policyLoading){state.policyLoading=true;api('policy-history').then(r=>{state.policyHistory=r.checkpoints;if(state.view==='recovery')render();}).catch(e=>toast(e.message,true)).finally(()=>state.policyLoading=false);}return [el('div',{class:'loading'},'Loading managed-policy checkpoints…')];}
 return [el('p',{class:'lead'},'Compare managed rules, WordPress controls and exact-request exceptions with previous dashboard changes. Recovery checkpoints begin with the baseline captured when this feature was installed.'),el('div',{class:'toolbar'},btn('Refresh checkpoints',()=>{state.policyHistory=null;render();})),paged(['When / administrator','Action / website','Managed files',''],state.policyHistory.map(c=>[el('div',{},readableTime(c.time),el('small',{},c.admin)),el('div',{},c.action,c.domain?domainLink(c.domain):null),el('div',{class:'mono'},c.paths.map(p=>el('small',{},p))),btn('Compare / restore',()=>comparePolicy(c.id))]),'policyHistory')];
}
function reviewGroups(){
 const groups=new Map();
 for(const event of state.data.events||[]){
  if(event.kind==='auth'||event.kind==='application')continue;
  for(const rule of event.rules||[]){
   if(!rule.id||/^(901|949|959|980)/.test(rule.id))continue;
   const key=[event.host,event.path,rule.id,rule.argument||''].join('\n');
   if(!groups.has(key))groups.set(key,{host:event.host,path:event.path,rule:rule.id,arg:rule.argument||'',message:rule.message,events:[],ids:new Set()});
   const g=groups.get(key);if(!g.ids.has(event.id)){g.ids.add(event.id);g.events.push(event);}
  }
 }
 return [...groups.values()].sort((a,b)=>b.events.length-a.events.length);
}
function openReview(group){
 const verified=group.events.filter(e=>e.verified_user),blocked=group.events.filter(e=>e.blocked);
 const allow=btn('Review a scoped exception',()=>{const event=blocked.find(e=>e.path?.startsWith('/'));if(event)attackDetail(event);else toast('No WAF interruption is confirmed. Review the evidence before changing protection.',true);});
 tabbedModal('Review recurring request matches',group.host+' · '+group.path,[
  {label:'Evidence',nodes:[el('p',{class:'notice'},'A repeated match is not proof of a false positive. Confirm the action is legitimate before creating an exception.'),el('p',{},group.events.length+' matched requests · '+blocked.length+' confirmed WAF blocks · '+verified.length+' verified-user events'),el('p',{class:'mono'},'Rule '+group.rule+' · '+group.message),table(['Detection / time','Website / path','Client','Result','Rules',''],attackRows(group.events))]},
  {label:'Next action',nodes:[el('p',{},'Inspect individual request details and verify the affected action. A scoped exception should match the exact website, path and input, with a short expiry for initial testing.'),allow]}
 ]);
}
function reviewView(){
 const rows=reviewGroups().filter(g=>match(g,'review'));
 return [el('p',{class:'lead'},'Recurring rule matches grouped by website, path, rule and request input from the current loaded event window. Review evidence before deciding a request is legitimate.'),el('div',{class:'toolbar'},search('review','Search website, path, rule or input')),paged(['Website / path','Rule / input','Matches / blocks',''],rows.map(g=>[el('div',{},domainLink(g.host),el('small',{class:'mono'},g.path)),el('div',{},g.rule,el('small',{},g.arg||'No recorded argument')),g.events.length+' / '+g.events.filter(e=>e.blocked).length,btn('Review requests',()=>openReview(g))]),'requestReview')];
}
const priorIncidentCards=incidentCards;
incidentCards=function(){
 return (state.data.incidents||[]).map(x=>el('section',{class:'notice incident '+(x.severity==='critical'?'critical':'warn')},el('div',{class:'split'},el('strong',{},x.title),pill(x.status,'warn')),el('p',{},domainLink(x.site),' · ',x.detail),el('p',{class:'hint'},x.next_step||''),el('div',{class:'form-actions'},btn('Open domain',()=>openWebsite(x.site)),btn('Mark sorted',async()=>{
  if(!await askConfirm('Mark this issue sorted? Its evidence will remain in the domain remediation history. This records your assessment; it does not change website files or rules.'))return;
  try{await mutate('sort-issue',{id:x.remediation_id,reason:'Administrator marked the overview issue sorted'});}catch{}
 }))));
};
function remediationSection(host){
 const section=el('section',{class:'card spacer'},el('h2',{},'History & remediations'));
 const tabs=el('div',{class:'modal-tabs',role:'tablist','aria-label':'Domain history sections'}),panel=el('div',{class:'domain-history-panel',role:'tabpanel'});
 const rows=state.data.history.filter(h=>h.details?.domain===host||h.domain===host);
 const buttons=[];
 const add=(label,load)=>{const b=btn(label,async()=>{for(const item of buttons)item.setAttribute('aria-selected',item===b?'true':'false');panel.replaceChildren(el('p',{class:'loading'},'Loading…'));try{const nodes=await load();panel.replaceChildren(...nodes);}catch(e){panel.replaceChildren(el('p',{class:'notice warn'},e.message));}},'modal-tab');b.setAttribute('role','tab');b.setAttribute('aria-selected',buttons.length?'false':'true');buttons.push(b);tabs.append(b);};
 add('Remediations',async()=>{const r=await api('remediation-history',{domain:host});return [table(['Resolved / administrator','Issue','Evidence / next step'],r.remediations.map(x=>[el('div',{},readableTime(x.time),el('small',{},x.admin)),x.title,el('div',{},x.detail,el('small',{},x.next_step))]))];});
 add('Administrator changes',async()=>[activityTable(rows.map(h=>({kind:'change',time:h.time,site:host,title:friendlyActions[h.action]||h.action,detail:h.reason,status:h.admin,type:'info'})),'domainAdminHistory')]);
 add('Exceptions',async()=>[table(['Website','Path / rule','Expiry'],state.data.settings.exclusions.filter(x=>x.domain.replace(/^www\./,'')===host.replace(/^www\./,'')).map(x=>[domainLink(x.domain),x.path+' · '+x.rule,x.expires_at?readableTime(new Date(x.expires_at*1000).toISOString()):'No automatic expiry']))]);
 section.append(tabs,panel);buttons[0].click();return section;
}
const priorHistoryWebsite=websiteDetail;
websiteDetail=function(){const nodes=priorHistoryWebsite();if(state.siteData)nodes.splice(4,0,remediationSection(state.siteHost));return nodes;};
const priorPolicyRender=render;
render=function(){
 if(!state.data)return;
 if(['review','recovery'].includes(state.view)){
  $('#page-title').textContent=names[state.view];for(const n of document.querySelectorAll('[data-view]'))n.classList.toggle('active',n.dataset.view===state.view);
  $('#content').replaceChildren(...(state.view==='review'?reviewView():recoveryView()));
 }else priorPolicyRender();
 updatePolicyNotificationBadge();
 linkListedDomains($('#content'));linkListedDomains($('#detail-content'));
};
function updatePolicyNotificationBadge(){
 const unread=Number(state.data.alert_unread_count??state.data.alert_report_count??0),button=$('#alerts-button');
 button.replaceChildren(...[el('span',{class:'notification-icon','aria-hidden':'true'},'🔔'),el('span',{},'Alert reports'),unread?el('span',{class:'notification-count','aria-hidden':'true'},unread>99?'99+':unread):null].filter(Boolean));
 button.classList.add('notification-button');button.classList.toggle('attention',unread>0);
 button.setAttribute('aria-label','Alert reports, '+unread+' unread');button.title=unread?unread+' unread reports — open a report to mark it read':'No unread reports — view report history';
}
linkListedDomains($('#content'));

const configuredOpenWebsite=openWebsite;
openWebsite=async function(host){
 state.observedHost=null;
 if(state.data?.sites.some(s=>s.host===host))return configuredOpenWebsite(host);
 state.siteHost=host;state.siteData=null;state.view='site';location.hash='website='+encodeURIComponent(host);render();
 try{const result=await api('site-status',{domain:host});if(state.siteHost===host){state.siteData=result;render();}}
 catch(e){if(state.siteHost===host){state.observedHost=host;state.siteData={events:(state.data.events||[]).filter(x=>x.host===host)};render();}}
};
const configuredWebsiteDetails=websiteDetail;
websiteDetail=function(){
 if(state.observedHost!==state.siteHost)return configuredWebsiteDetails();
 const host=state.siteHost,events=state.siteData.events;
 return [el('div',{class:'toolbar'},btn('← All websites',()=>navigate('sites'))),el('h2',{},host),el('p',{class:'notice warn'},'This hostname appears in request logs but has no available configured website record. Host headers can be supplied by clients. These are observed requests; no site owner, application or protection mode is inferred.'),table(['Detection / time','Website / path','Client','Result','Rules',''],attackRows(events)),remediationSection(host)];
};

if(['review','recovery'].includes(location.hash.slice(1)))state.view=location.hash.slice(1);

function openOperatorGuide(event){
 event?.preventDefault();
 const serverNotes=el('div',{},el('p',{class:'loading'},'Loading this server’s operator notes…'));
 const help=(title,text)=>el('section',{class:'guide-section'},el('h3',{},title),el('p',{},text));
 tabbedModal('Operator guide','Using the website protection dashboard',[
  {label:'Start here',nodes:[
   help('Find a website','Use Websites to search domains and filter by PHP version or application type. Click any linked domain in lists to open its single-domain view. Logged hostnames without a configured site record show observed activity only.'),
   help('Use domain tabs','Overview summarizes protection and recent health. Protection contains site controls; Attacks & activity, Health & verification, Software & PHP, Logs & setup and History hold their supporting evidence.'),
   help('Apply to matching applications','Websites → Bulk protection lets you select WordPress or another detected application type, choose controls, preview every target and apply. Concurrently changed settings are skipped. Bulk history retains per-site outcomes.'),
   help('Understand protection','Blocking can interrupt matched requests. Detection only records matches without CRS interruptions. WordPress-specific controls may explicitly block their own matched paths; read their scope and integration notes before enabling.'),
   help('Read notifications','The top-bar badge counts your unread alert reports. Opening a report marks it read for your administrator account. Read reports remain in report history.')
  ]},
  {label:'Investigate a failure',nodes:[
   help('Start with evidence','Open a request’s Details and compare the time, domain, path, client IP, HTTP result and underlying rules. A match is not proof of compromise or of a false positive.'),
   help('Separate causes','A confirmed WAF interruption differs from a rejected WordPress login or a PHP/application failure. Pre-WordPress blocks cannot verify the signed-in user. Passwords, cookies and tokens are redacted.'),
   help('Use Request review','This view groups matches by domain, path, rule and request input within the loaded event window. Inspect recorded evidence and confirm a genuine action before changing a rule.')
  ]},
  {label:'Change & recover',nodes:[
   help('Allow a legitimate action','Prefer an exact website/path/input exception to a global rule disable. New exceptions can expire after 1 hour, 24 hours, 7 days or 30 days. Choose no expiry only when appropriate. Expiry is checked by ModSecurity itself.'),
   help('Compare before restoring','Changes & recovery shows a baseline and later managed-policy checkpoints. Compare current files with the selected restore target, then confirm Restore. Concurrent edits require a new comparison; the server validates configuration before a graceful reload.'),
   help('Know checkpoint scope','Checkpoints cover dashboard-managed rules, WordPress controls and scoped exceptions. Arbitrary server files, unrelated site configuration and IP-ban state are outside this recovery feature.')
  ]},
  {label:'Alerts & remediations',nodes:[
   help('Configure email alerts','Settings lets you select alert types, recipient, thresholds and interval. Reports include observed WAF outcomes and current Fail2ban/CrowdSec action snapshots. Local mail-queue acceptance does not confirm inbox delivery.'),
   help('Mark an issue sorted','Use Mark sorted on an overview issue after checking the problem. This records your assessment and hides that issue; it does not repair files or change rules. Evidence, resolution time and administrator remain in the domain’s History & remediations.'),
   help('Use history tabs','The single-domain view includes Remediations, Administrator changes and Exceptions tabs. An empty remediation history means no issue has been marked sorted for that domain.')
  ]},
  {label:'Server notes',nodes:[serverNotes]}
 ]);
 fetch('guide.cgi',{cache:'no-store'}).then(async response=>{
  if(!response.ok)throw Error('The server operator notes could not be loaded.');
  const text=await response.text();serverNotes.replaceChildren(el('pre',{class:'code guide-notes'},text.slice(0,100000)));
 }).catch(error=>serverNotes.replaceChildren(el('p',{class:'notice warn'},error.message)));
}
document.querySelector('.sidebar-foot a[href="guide.cgi"]')?.addEventListener('click',openOperatorGuide);














































/* Per-domain workspace: summary first, controls and evidence in dedicated tabs. */
const SECURITY_LABELS={sensitive_paths:'Sensitive file and backup protection',path_traversal:'Explicit path-traversal protection',directory_listing:'Disable directory listings',frame_protection:'Clickjacking protection',content_type_protection:'Content-type protection',login_protection:'Failed WordPress login protection',admin_restrict:'Restrict admin/login paths by IP',file_editor:'Disable WordPress theme/plugin file editor',pingbacks:'Disable XML-RPC pingbacks only',application_passwords:'Disable WordPress application passwords',monitor:'Scheduled website health checks'};
function securityState(host){
 if(state.securitySite?.host===host)return state.securitySite.data;
 if(state.securityLoading!==host){
  state.securityLoading=host;
  api('security-status',{domain:host}).then(data=>{
   if(state.siteHost===host){state.securitySite={host,data};state.securityDrafts??={};if(!state.securityDrafts[host])state.securityDrafts[host]=JSON.parse(JSON.stringify(data.settings));render();}
  }).catch(e=>{if(state.siteHost===host){state.securityError={host,message:e.message};render();}}).finally(()=>state.securityLoading=null);
 }
 return null;
}
async function reloadSecurity(host){
 state.securitySite=null;state.securityError=null;
 const data=await api('security-status',{domain:host});
 state.securitySite={host,data};state.securityDrafts??={};state.securityDrafts[host]=JSON.parse(JSON.stringify(data.settings));if(state.siteHost===host)render();return data;
}
async function watchSecurityJob(id,host){
 state.securityJob={id,host,status:'queued'};render();
 const poll=async()=>{
  try{
   const {job}=await api('security-job',{id});
   if(state.securityJob?.id!==id)return;
   state.securityJob={...job,host};if(state.siteHost===host)render();
   if(['complete','failed'].includes(job.status)){await reloadSecurity(host);toast(job.message||'Background operation completed',job.status==='failed');return;}
   setTimeout(poll,2500);
  }catch(e){toast(e.message,true);}
 };poll();
}
async function queueSiteAction(action,host,extra={}){
 try{const result=await api(action,{domain:host,...extra},true);toast(result.message||'Queued');if(result.job_id)watchSecurityJob(result.job_id,host);return result;}catch(e){toast(e.message,true);}
}
function securityJobNotice(host){
 const job=state.securityJob?.host===host?state.securityJob:null;
 if(!job)return null;
 const result=job.result;
 return el('div',{class:'notice '+(job.status==='failed'?'warn':''),role:'status'},el('strong',{},job.status==='running'?'Background operation running':job.status==='queued'?'Operation queued':job.status==='failed'?'Operation needs attention':'Operation complete'),el('p',{},job.message||'The dashboard remains available while this operation runs.'),result?.errors?.length?el('pre',{class:'code'},JSON.stringify(result.errors,null,2)):null,
 result?.checked_files!==undefined?el('p',{class:'hint'},result.checked_files+' PHP files checked. '+result.note):null,
 (result?.health?.healthy===false||(job.kind==='health'&&result?.healthy===false))?el('p',{class:'notice warn'},'The public check needs attention. Review Health & verification and the website logs.'):null,
 (job.change_id||result?.change_id)?btn('Review configuration rollback',()=>previewSecurityRestore(host,job.change_id||result.change_id)):null,
 result?.id&&result.version&&result.checked_files!==undefined&&!result.errors?.length?btn('Apply this PHP switch',async()=>{if(await askConfirm('Switch this website to PHP '+result.version+'? Syntax checks do not guarantee plugin/runtime compatibility. Configuration backup, validation and a public health check will be kept.'))queueSiteAction('security-php-switch',host,{id:result.id});}):null);
}
function domainTabs(host,sections){
 const tabKey=state.domainTabs?.[host]||'overview',nav=el('div',{class:'domain-tabs',role:'tablist','aria-label':'Domain workspace sections'}),panels=[];
 const active=sections.some(s=>s.id===tabKey)?tabKey:'overview';
 sections.forEach((section,index)=>{
  const selected=section.id===active,id='domain-'+section.id;
  const b=btn(section.label,()=>{state.domainTabs??={};state.domainTabs[host]=section.id;render();document.querySelector('#'+id+'-tab')?.focus({preventScroll:true});},'domain-tab');
  b.id=id+'-tab';b.setAttribute('role','tab');b.setAttribute('aria-controls',id+'-panel');b.setAttribute('aria-selected',String(selected));b.tabIndex=selected?0:-1;
  b.addEventListener('keydown',e=>{let next;if(e.key==='ArrowRight')next=(index+1)%sections.length;else if(e.key==='ArrowLeft')next=(index-1+sections.length)%sections.length;else if(e.key==='Home')next=0;else if(e.key==='End')next=sections.length-1;else return;e.preventDefault();state.domainTabs??={};state.domainTabs[host]=sections[next].id;render();document.querySelector('#domain-'+sections[next].id+'-tab')?.focus();});
  nav.append(b);
  if(selected)panels.push(el('section',{class:'domain-page-panel',id:id+'-panel',role:'tabpanel','aria-labelledby':id+'-tab'},...section.load()));
 });
 return [nav,...panels];
}
function managedExceptionSummary(host,security){
 if(!security)return null;
 const canonical=host.replace(/^www\./,''),dashboard=(state.data.settings.exclusions||[]).filter(x=>x.domain.replace(/^www\./,'')===canonical),local=security.local_waf_exceptions||[],nginx=security.nginx_waf_bypasses||[];
 if(!dashboard.length&&!local.length&&!nginx.length)return null;
 const rows=[...dashboard.map(x=>['Dashboard scoped exception',x.path+' · rule '+x.rule+(x.arg?' · input '+x.arg:''),x.expires_at?readableTime(new Date(x.expires_at*1000).toISOString()):'No automatic expiry']),...local.map(x=>['Managed local WAF exception',x.path+' · '+x.effect,x.source]),...nginx.map(x=>['Nginx WAF bypass',x.location+' · '+x.effect,x.source])];
 return el('section',{class:'card spacer'},el('h2',{},'Active request exceptions and Nginx bypasses'),el('p',{class:'notice warn'},'These entries intentionally change request protection. Keep them as narrow as possible and review them after application updates. Nginx bypasses are shown here for visibility; they are not silently removed or changed by the dashboard.'),table(['Type','Scope / effect','Source / expiry'],rows));
}
function protectionSummary(host,security,site){
 const row=state.data.sites.find(s=>s.host===host)||{},enabled=security?Object.entries(SECURITY_LABELS).filter(([key])=>security.settings[key]):[];
 const wp=state.wpProfile?.host===host?state.wpProfile.controls.filter(c=>c.enabled):[];
 const totals=site.totals||{},metric=(label,value,hint,target,mode='all')=>el('button',{type:'button',class:'card metric metric-link','aria-label':'View '+label.toLowerCase()+' for '+host,onclick:()=>openWebsiteKpi(host,target,mode)},el('small',{},label),el('strong',{},Number(value||0).toLocaleString()),el('span',{class:'metric-hint'},hint),el('span',{class:'metric-open','aria-hidden':'true'},'View details →'));
 return [el('div',{class:'cards'},metric('SECURITY EVENTS',totals.matched,'Observed matches and application/login failures','activity'),metric('CONFIRMED WAF BLOCKS',totals.blocked,'Requests interrupted by the WAF','activity','blocked'),metric('CLIENT IPS',totals.clients,'Distinct clients in the indexed window','ips'),metric('ENABLED PROTECTIONS',enabled.length+wp.length,'Additional per-website controls','protection')),
 el('section',{class:'card'},el('div',{class:'split'},el('h2',{},'Protection status'),pill(row.mode==='On'?'CRS blocking':row.mode==='Off'?'Engine off':'CRS detection only',row.mode==='On'?'good':'warn')),el('p',{class:'hint'},(row.app_type||'Website')+' · PHP '+(security?.php||row.php_version||'not detected')),
 security?el('div',{class:'protection-status-grid'},Object.entries(SECURITY_LABELS).filter(([key])=>security.wordpress||!['file_editor','pingbacks','application_passwords','login_protection'].includes(key)).map(([key,label])=>el('div',{},el('span',{},label),pill(security.settings[key]?'Enabled':'Disabled',security.settings[key]?'good':''))),...(state.wpProfile?.host===host?state.wpProfile.controls.map(c=>el('div',{},el('span',{},c.name),pill(c.enabled?'Enabled':'Disabled',c.enabled?'good':''))):[]),el('div',{},el('span',{},'Content Security Policy'),pill(security.settings.csp_mode==='off'?'Disabled':'Enabled ('+security.settings.csp_mode+')',security.settings.csp_mode==='enforce'?'good':'info'))):el('p',{class:'loading'},'Loading protection status…'),
 el('p',{class:'hint'},'Enabled / Disabled shows each additional dashboard protection. Existing CRS rules, application plugins and server policies remain independent.'),
 btn('Manage protection',()=>{state.domainTabs??={};state.domainTabs[host]='protection';render();})),
 managedExceptionSummary(host,security),
 security?.php_unsupported?el('div',{class:'notice warn spacer'},'This PHP branch is outside the recorded security-support lifecycle. Open Software & PHP to plan a compatible upgrade.'):null,
 security?.health?el('section',{class:'card spacer'},el('h2',{},'Latest health check'),pill(security.health.healthy?'No checked failures':'Needs attention',security.health.healthy?'good':'warn'),el('p',{class:'hint'},readableTime(security.health.time)),el('p',{},security.health.checks.map(c=>c.path+' → '+(c.status||'unavailable')).join(' · ')),btn('Open health details',()=>{state.domainTabs[host]='health';render();})):el('div',{class:'notice spacer'},'No public health check has run yet. Use Health & verification to check this website without enabling a new restriction.')];
}
function securityControls(host,data,wpSection){
 const draft=state.securityDrafts[host],f=el('form',{class:'security-form',novalidate:'novalidate'}),error=el('p',{class:'notice warn',role:'alert',hidden:'hidden'});
 const toggle=(key,hint)=>{const input=el('input',{type:'checkbox','aria-label':SECURITY_LABELS[key]});input.checked=!!draft[key];input.addEventListener('change',()=>draft[key]=input.checked);return el('label',{class:'setting-toggle'},input,el('span',{},el('strong',{},SECURITY_LABELS[key]),el('small',{},hint)));};
 const input=(key,label,{type='text',array=false,options=null,hint=''}={})=>{
  const wrapper=field(label,key,{type,value:array?draft[key].join('\n'):draft[key],options:options||undefined,multiline:array,optional:true,hint}),control=wrapper.querySelector('input,select,textarea');
  control.addEventListener('input',()=>draft[key]=array?control.value.split(/[\n,]+/).map(v=>v.trim()).filter(Boolean):type==='number'?Number(control.value):control.value);control.addEventListener('change',()=>draft[key]=array?control.value.split(/[\n,]+/).map(v=>v.trim()).filter(Boolean):type==='number'?Number(control.value):control.value);
  return wrapper;
 };
 const card=(title,...nodes)=>el('section',{class:'card spacer'},el('h2',{},title),...nodes);
 const mode=el('select',{'aria-label':'Website CRS protection mode'},[['Inherit','Inherit global'],['On','Blocking'],['DetectionOnly','Detection only']].map(([value,text])=>el('option',{value},text)));mode.value=state.data.sites.find(s=>s.host===host)?.override||'Inherit';
 const modeCard=card('Baseline WAF protection',el('p',{class:'hint'},'Existing CRS detections include SQL injection, XSS, file access and protocol checks. Additional controls below do not replace those rules.'),el('div',{class:'row-actions baseline-mode-actions'},mode,btn('Apply protection mode',()=>mutate('domain-mode-save',{domain:host,mode:mode.value,reason:'Website protection changed in domain workspace'}).catch(()=>{})),btn('Review this website’s rules',()=>{if(typeof showWebsiteRules==='function')showWebsiteRules(host);else{state.ruleDomain=host;navigate('rules');}})));
 f.append(card('Request and file protection',toggle('sensitive_paths','Block exposed .env/Git files, WordPress configuration, debug logs and common database/backup extensions. Review any intentional downloads.'),toggle('path_traversal','Actively block decoded traversal patterns in the URL path. Existing CRS traversal rules remain independent.'),toggle('directory_listing','Turn off native directory listings. Application-generated directory pages are outside this setting.')));
 if(data.wordpress)f.append(card('WordPress application hardening',toggle('file_editor','Disable the built-in theme/plugin code editors; normal updates remain available.'),toggle('pingbacks','Remove pingback methods while preserving other XML-RPC integrations. Full XML-RPC blocking is a separate WordPress control.'),toggle('application_passwords','Disable programmatic application-password authentication; integrations using it will stop working.')));
 if(data.wordpress)f.append(card('Failed-login protection',toggle('login_protection','Block repeated rejected logins for this domain. Defaults: 3 failures and a permanent ban. Choose a temporary or custom duration below when needed.'),el('div',{class:'form-grid'},input('login_threshold','Failed attempts before a ban',{type:'number'}),input('login_window','Counting window (seconds)',{type:'number'}),el('label',{},'Block duration',durationPicker(draft.ban_seconds,value=>draft.ban_seconds=value)),input('trusted_ips','Trusted IPs / CIDRs',{array:true,hint:'One per line. Trusted IPs bypass this domain’s ModSecurity request checks and dashboard WordPress restrictions.'})),btn('Trust my current dashboard IP',()=>{if(data.client_ip&&!draft.trusted_ips.includes(data.client_ip)){draft.trusted_ips.push(data.client_ip);render();}})));
 f.append(card('Admin/login access',toggle('admin_restrict','Restrict the selected admin paths to approved IPs. WordPress admin-ajax.php and admin-post.php remain available for frontend integrations.'),el('div',{class:'form-grid'},input('admin_ips','Allowed admin IPs / CIDRs',{array:true,hint:'Your current dashboard client address must be included before enabling.'}),input('admin_paths','Admin URL paths',{array:true})),btn('Add my current IP to the allowlist',()=>{if(data.client_ip&&!draft.admin_ips.includes(data.client_ip)){draft.admin_ips.push(data.client_ip);render();}})));
 f.append(card('Response security headers',toggle('frame_protection','Use SAMEORIGIN to prevent framing by other sites. Existing native policies are preserved where possible.'),toggle('content_type_protection','Send X-Content-Type-Options: nosniff.'),el('div',{class:'form-grid'},input('csp_mode','Content Security Policy mode',{options:[['off','Disabled'],['report','Report only — start here'],['enforce','Enforce policy']]}),input('csp','Content Security Policy',{hint:'Report-only mode reports in the browser console; no violation collector is configured by this dashboard.'})),el('p',{class:'notice warn'},'CSP enforcement can affect scripts, fonts, payment widgets and embedded content. Existing per-location/CSP definitions may require manual review to avoid conflicting policies.')));
 f.append(card('Health monitoring',toggle('monitor','Schedule anonymous HTTPS checks, certificate checks and security-event correlation.'),el('div',{class:'form-grid'},input('check_interval','Check interval (seconds)',{type:'number'}),input('paths','Public URLs to check',{array:true,hint:'Local paths only, one per line. Checks do not log into the website.'}))));
 const save=el('button',{type:'submit',class:'button'},'Validate and save website controls');
 f.append(error,el('div',{class:'form-actions spacer'},save,btn('Discard unsaved changes',()=>{state.securityDrafts[host]=JSON.parse(JSON.stringify(data.settings));render();})));
 f.addEventListener('submit',async e=>{
  e.preventDefault();save.disabled=true;error.hidden=true;
  try{
   const r=await api('security-save',{domain:host,text:JSON.stringify(draft),base_hash:data.revision,reason:'Website-specific security controls changed in dashboard'},true);
   await reloadSecurity(host);await refresh();if(r.job_id)watchSecurityJob(r.job_id,host);toast(r.message);
  }catch(e){error.hidden=false;error.textContent=e.message;}finally{save.disabled=false;}
 });
 return [modeCard,data.worker_status?.ok===false?el('p',{class:'notice warn'},'Background worker needs attention: '+data.worker_status.error):el('p',{class:'hint'},data.worker_status?.time?'Background worker last completed '+readableTime(data.worker_status.time):'Background worker has not completed a scheduled run yet.'),wpSection||null,f,card('Domain IP bans',table(['IP','Reason','Expiry',''],data.bans.map(b=>[b.ip,b.reason,b.permanent||b.expires===0?'Permanent - until unbanned':readableTime(new Date(b.expires*1000).toISOString()),btn('Unban for this website',async()=>{if(await askConfirm('Remove this website’s managed ban for '+b.ip+'? Other WAF and service bans remain independent.')){await queueSiteAction('security-unban',host,{ip:b.ip});reloadSecurity(host);}})]))),card('Security control changes',table(['When','Action','Administrator',''],data.changes.map(c=>[readableTime(c.time),c.action,c.admin,btn('Compare / rollback',()=>previewSecurityRestore(host,c.id))])))].filter(Boolean);
}
async function previewSecurityRestore(host,id){
 try{
  const r=await api('security-change-preview',{domain:host,id});
  tabbedModal('Review website security rollback',host,[
   {label:'Comparison',nodes:r.files.map(file=>el('section',{},el('h3',{class:'mono'},file.path),el('pre',{class:'code'},file.diff||'No difference')))},
   {label:'Restore',nodes:[el('p',{class:'notice warn'},'Restoring can change controls shared by a native virtual host. Review the differences before proceeding.'),btn('Restore reviewed security state',async()=>{if(await askConfirm('Restore the displayed website security changes?')){await queueSiteAction('security-change-restore',host,{id,base_hash:r.revision});$('#detail').close();reloadSecurity(host);}})]}
  ]);
 }catch(e){toast(e.message,true);}
}
function healthView(host,data){
 const h=data.health,certificate=h?.certificate;
 return [el('section',{class:'card'},el('div',{class:'split'},el('h2',{},'Website health & change verification'),btn('Check website now',()=>queueSiteAction('security-check',host))),el('p',{class:'hint'},'Checks run in the background. After protection changes, selected public paths are checked automatically. A failed check is evidence to investigate; access restrictions may be intentional.')),
 h?el('section',{class:'card spacer'},el('h2',{},'Latest public checks'),el('p',{class:'hint'},readableTime(h.time)),table(['Path','HTTP / result','Response time','Observed protections'],h.checks.map(c=>[c.path,c.status||c.error,c.elapsed_ms+' ms',el('div',{},Object.entries(c.headers||{}).filter(([k,v])=>v).map(([k,v])=>el('small',{},k+': '+v)),c.index_listing?pill('Directory listing detected','bad'):null,c.php_error?pill('PHP error text detected','bad'):null)]))):el('p',{class:'notice spacer'},'No check has run for this domain yet.'),
 certificate?el('section',{class:'card spacer'},el('h2',{},'HTTPS certificate'),certificate.valid?el('p',{},certificate.days_left+' days remaining · '+certificate.expires):el('p',{class:'notice warn'},certificate.error)):null,
 h?el('section',{class:'card spacer'},el('h2',{},'Related observed security events'),el('p',{class:'hint'},h.note),table(['Time','Path','Event','Result'],h.related_events.map(e=>[readableTime(e.time),e.path,e.category,e.blocked?'WAF blocked':e.status||e.kind]))):null].filter(Boolean);
}
async function previewSoftwareUpdate(host,kind,name){
 try{
  const r=await api('security-update-plan',{domain:host,text:JSON.stringify({kind,name})},true);
  tabbedModal('Review selected software update',host,[
   {label:'Plan',nodes:[el('h3',{},kind+' · '+name+' → '+r.plan.version),el('p',{},r.summary),el('p',{class:'notice warn'},'Run updates during an appropriate maintenance window. Other plugins and application behavior may need testing after a version change.')]},
   {label:'Apply',nodes:[btn('Back up and apply this update',async()=>{if(await askConfirm('Back up files and the database, then update '+name+' to '+r.plan.version+'?')){$('#detail').close();queueSiteAction('security-update',host,{id:r.plan.id});}})]}
  ]);
 }catch(e){toast(e.message,true);}
}
function softwareView(host,data){
 const s=data.software,sections=[el('section',{class:'card'},el('div',{class:'split'},el('h2',{},'Software & PHP'),btn('Scan software',()=>queueSiteAction('security-software-scan',host))),el('p',{},'Configured PHP branch: '+(data.php||'not detected')),el('p',{class:data.php_unsupported?'notice warn':'hint'},data.php_unsupported?'This branch is outside the recorded PHP security-support lifecycle.':data.php_support_end?'Recorded security support until '+data.php_support_end:'PHP support status is undetermined.'))];
 if(!data.wordpress)sections.push(el('p',{class:'notice spacer'},'WordPress core/plugin/theme maintenance is available only for detected WordPress installations. Native WAF, header, admin-path and health controls apply to other website types.'));
 if(s&&!data.wordpress)sections.push(el('section',{class:'card spacer'},el('h2',{},'Application dependencies'),el('p',{class:'hint'},s.message),table(['Package','Declared version'],Object.entries(s.dependencies||{}))));
 if(s&&data.wordpress){
  sections.push(el('section',{class:'card spacer'},el('h2',{},'WordPress inventory'),el('p',{class:'hint'},'Scanned '+readableTime(s.time)+' · Core '+s.current_core),s.message?el('p',{class:'notice warn'},s.message):null,
   ...(s.core_updates||[]).map(c=>el('div',{class:'split'},el('span',{},'WordPress '+s.current_core+' → '+c.version),s.available?btn('Review core update',()=>previewSoftwareUpdate(host,'core','core')):pill('Runtime compatibility required','warn'))),
   ...['plugins','themes'].map(kind=>el('section',{class:'spacer'},el('h3',{},kind==='plugins'?'Plugins':'Themes'),table(['Component','Installed','Update',''],(s[kind]||[]).map(p=>[p.name,p.version,p.update_version||p.update||'Unknown',p.update_version&&s.available?btn('Review update',()=>previewSoftwareUpdate(host,kind==='plugins'?'plugin':'theme',p.name)):pill(p.update_version?'Update available':'No validated update plan',p.update_version?'warn':'')]))))));
 }
 const php=el('select',{'aria-label':'Target PHP version'},el('option',{value:''},'Choose a target PHP branch'),data.php_candidates.map(c=>el('option',{value:c.version,...(!c.available?{disabled:'disabled'}:{})},'PHP '+c.version+' · '+(c.available?c.message:'FPM service inactive'))));
 sections.push(el('section',{class:'card spacer'},el('h2',{},'Plan a PHP switch'),el('p',{class:'notice warn'},'This checks PHP syntax before switching the actual website handler. Syntax checks cannot prove application/plugin compatibility. Only active installed FPM services with an identifiable site pool are offered.'),el('div',{class:'row-actions'},php,btn('Check PHP compatibility',()=>{if(php.value)queueSiteAction('security-php-plan',host,{mode:php.value});})),!data.php_candidates.length?el('p',{class:'hint'},'No directly switchable PHP pool was identified. Review the website’s inherited/shared handler in Logs & setup.'):null));
 sections.push(el('section',{class:'card spacer'},el('h2',{},'Software backups'),el('p',{class:'notice warn'},'Restoring includes the selected component and the database. Later posts, orders and other database changes can be overwritten. A before-restore backup is retained.'),table(['Time','Component','Target version',''],data.software_backups.map(b=>[readableTime(b.time),b.kind+' · '+b.name,b.version,btn('Restore files and database',async()=>{if(await askConfirm('Restore this component and its database backup? Database changes made after the backup, including posts or orders, can be overwritten.'))queueSiteAction('security-software-restore',host,{id:b.id});},'danger small')]))));
 sections.push(el('section',{class:'card spacer'},el('h2',{},'Background job history'),table(['Time','Operation','Status',''],(data.jobs||[]).map(j=>[readableTime(j.time),j.kind,j.status,btn('Open job',()=>watchSecurityJob(j.id,host))]))));
 return sections;
}
function openWebsiteKpi(host,target,mode='all',ip=''){
 state.domainTabs??={};state.domainTabs[host]=target;
 if(target==='activity'){state.domainEventFilters??={};state.domainEventFilters[host]={mode,ip};state.search.domainEvents='';state.page.domainEventRows=0;}
 render();const panel=document.querySelector('.site-workspace-content'),heading=panel?.querySelector('h2');
 if(heading){heading.tabIndex=-1;heading.focus({preventScroll:true});}panel?.scrollIntoView({block:'start',behavior:'auto'});
}
function domainActivity(site,host){
 const events=site.events||[],filters=state.domainEventFilters?.[host]||{mode:'all',ip:''};
 const input=search('domainEvents','Search this domain’s events');
 const select=el('select',{'aria-label':'Security event type',onchange:e=>openWebsiteKpi(host,'activity',e.target.value,filters.ip)},el('option',{value:'all'},'All security events'),el('option',{value:'blocked'},'Confirmed WAF blocks'));select.value=filters.mode;
 const shown=events.filter(e=>(filters.mode!=='blocked'||e.blocked)&&(!filters.ip||e.ip===filters.ip)&&match(e,'domainEvents'));
 return [el('h2',{},filters.mode==='blocked'?'Confirmed WAF blocks':'Security events'),el('div',{class:'toolbar'},input,select),filters.ip?el('div',{class:'notice'},'Client IP: '+filters.ip,btn('Show all clients',()=>openWebsiteKpi(host,'activity',filters.mode))):null,el('p',{class:'hint'},'Showing '+shown.length+' matching events from the same recent indexed window used by this website’s KPI cards. Confirmed WAF blocks exclude application errors that were not interrupted by the WAF.'),paged(['Detection / time','Website / path','Client IP','Result','Rules',''],attackRows(shown),'domainEventRows')].filter(Boolean);
}
const untabbedWebsiteDetail=websiteDetail;
websiteDetail=function(){
 const historyFactory=remediationSection;let nodes;
 try{remediationSection=()=>el('section',{},el('h2',{},'History & remediations'));nodes=untabbedWebsiteDetail();}
 finally{remediationSection=historyFactory;}
 const host=state.siteHost,site=state.siteData;
 if(!site||state.observedHost===host)return nodes;
 const security=securityState(host),sections={wp:null,history:null,setup:[],logs:[]};let current='';
 for(const node of nodes){
  const heading=(node.tagName==='H2'?node.textContent:node.querySelector?.('h2')?.textContent)||'';
  if(heading==='WordPress security'){sections.wp=node;current='';continue;}
  if(heading==='History & remediations'){sections.history=node;current='';continue;}
  if(heading==='Website system information'||heading==='Current protection and path overrides'){current='setup';}
  else if(heading==='Website error and access logs'){current='logs';}
  else if(heading)current='';
  if(current)sections[current].push(node);
 }
 const tabs=[
  {id:'overview',label:'Overview',load:()=>protectionSummary(host,security,site).filter(Boolean)},
  {id:'protection',label:'Protection',load:()=>security?securityControls(host,security,sections.wp):[el('p',{class:'loading'},state.securityError?.host===host?state.securityError.message:'Loading website controls…')]},
  {id:'ips',label:'IP security',load:()=>security?domainIpsView(host,security,site):[el('p',{class:'loading'},'Loading domain IP controls…')]},
  {id:'activity',label:'Attacks & activity',load:()=>domainActivity(site,host)},
  {id:'health',label:'Health & verification',load:()=>security?healthView(host,security):[el('p',{class:'loading'},'Loading health status…')]},
  {id:'software',label:'Software & PHP',load:()=>security?softwareView(host,security):[el('p',{class:'loading'},'Loading software controls…')]},
  {id:'logs',label:'Logs & setup',load:()=>[...sections.setup,...sections.logs].length?[...sections.setup,...sections.logs]:[el('p',{class:'notice'},'No additional website log/configuration records were returned.')]},
  {id:'history',label:'History',load:()=>[historyFactory(host),security?el('section',{class:'card spacer'},el('h2',{},'Website protection checkpoints'),table(['When','Action','Administrator',''],security.changes.map(c=>[readableTime(c.time),c.action,c.admin,btn('Compare / rollback',()=>previewSecurityRestore(host,c.id))]))):null,security?el('section',{class:'card spacer'},el('h2',{},'Background operations'),table(['When','Operation','Status',''],security.jobs.map(j=>[readableTime(j.time),j.kind,j.status,btn('View result',()=>watchSecurityJob(j.id,host))]))):null].filter(Boolean)}
 ];
 return [el('div',{class:'toolbar'},btn('← All websites',()=>navigate('sites')),btn('Refresh domain',async()=>{try{await reloadSecurity(host);await openWebsite(host);}catch(e){toast(e.message,true);}})),el('div',{class:'split'},el('h2',{},host),pill(state.data.sites.find(s=>s.host===host)?.app_type||'Website','info')),securityJobNotice(host),...(site.configuration_warnings||[]).map(x=>el('p',{class:'notice warn'},x)),...domainTabs(host,tabs)].filter(Boolean);
};
const beforeSecurityMutation=mutate;
mutate=async function(action,fields){
 const result=await beforeSecurityMutation(action,fields);
 if(['set-wp-protection','set-mode','domain-mode-save','set-rule-state','add-exclusion','delete-exclusion'].includes(action)){
  const host=fields.domain||(state.view==='site'?state.siteHost:'');
  if(host&&state.data.sites.some(s=>s.host===host)){queueSiteAction('security-check',host);state.securitySite=null;}
 }
 return result;
};


const BULK_WP_LABELS={'wp:enumeration':'WordPress: prevent user enumeration','wp:xmlrpc':'WordPress: disable all XML-RPC','wp:uploads_php':'WordPress: block PHP execution in uploads','wp:sensitive_files':'WordPress: protect sensitive files','site:file_editor':'WordPress: disable theme/plugin editor','site:pingbacks':'WordPress: disable pingbacks only','site:application_passwords':'WordPress: disable application passwords','site:login_protection':'WordPress: failed-login protection'};
const BULK_COMMON_LABELS={'site:sensitive_paths':'Sensitive file / backup protection','site:path_traversal':'Explicit path-traversal protection','site:directory_listing':'Disable directory listings','site:frame_protection':'Clickjacking protection','site:content_type_protection':'Content-type protection','site:monitor':'Scheduled health checks'};
function openBulkProtection(){
 const available=state.data.sites.filter(s=>!s.alias),types=[...new Set(available.map(s=>s.app_type||'Other / undetermined'))].sort();
 const app=el('select',{'aria-label':'Bulk application type'},types.map(t=>el('option',{value:t},t)));app.value=types.includes('WordPress')?'WordPress':types[0];
 const mode=el('select',{'aria-label':'Bulk desired state'},el('option',{value:'1'},'Enable selected protections'),el('option',{value:'0'},'Disable selected managed protections'));
 const targets=el('div',{class:'bulk-targets'}),controls=el('div',{class:'bulk-controls'}),count=el('p',{class:'hint'}),review=el('div'),progress=el('div'),error=el('p',{class:'notice warn',role:'alert',hidden:'hidden'});
 let plan=null,reviewedCount=0,reviewedType='';
 const invalidate=()=>{plan=null;review.replaceChildren(el('p',{class:'notice'},'Selection changed. Preview the affected websites again.'));};
 mode.addEventListener('change',invalidate);targets.addEventListener('change',invalidate);controls.addEventListener('change',invalidate);
 const update=()=>{
  const rows=available.filter(s=>(s.app_type||'Other / undetermined')===app.value);
  targets.replaceChildren(...rows.map(s=>{const checkbox=el('input',{type:'checkbox',name:'bulk-domain',value:s.host});checkbox.checked=true;return el('label',{class:'bulk-choice'},checkbox,el('span',{},s.host));}));
  const choices={...BULK_COMMON_LABELS,...(app.value==='WordPress'?BULK_WP_LABELS:{})};
  controls.replaceChildren(...Object.entries(choices).map(([key,label])=>el('label',{class:'bulk-choice'},el('input',{type:'checkbox',name:'bulk-control',value:key}),el('span',{},label))));
  count.textContent=rows.length+' primary '+app.value+' websites available. Public www aliases are covered by their primary website controls.';plan=null;
 };
 app.addEventListener('change',update);update();
 const selectTargets=checked=>{targets.querySelectorAll('input').forEach(n=>n.checked=checked);invalidate();};
 const preview=btn('Preview affected websites',async()=>{
  error.hidden=true;const domains=[...targets.querySelectorAll('input:checked')].map(n=>n.value),changes=Object.fromEntries([...controls.querySelectorAll('input:checked')].map(n=>[n.value,mode.value==='1']));
  if(!domains.length||!Object.keys(changes).length){error.hidden=false;error.textContent='Select websites and at least one protection.';return;}
  preview.disabled=true;
  try{
   const r=await api('security-bulk-plan',{text:JSON.stringify({app_type:app.value,domains,changes})},true);plan=r.plan;reviewedCount=r.targets.length;reviewedType=app.value;
   review.replaceChildren(el('h3',{},r.targets.length+' '+app.value+' websites'),el('p',{class:'notice warn'},'This will '+(mode.value==='1'?'enable':'disable')+' the selected managed controls across the listed websites. Some controls can affect integrations or legitimate traffic. Existing inherited protections remain independent.'),el('p',{},r.message),el('div',{class:'chip-list'},Object.entries(changes).map(([key,value])=>pill((value?'Enable: ':'Disable: ')+({...BULK_COMMON_LABELS,...BULK_WP_LABELS}[key]),value?'info':'warn'))),table(['Website','Application type'],r.targets.map(t=>[domainLink(t.host),t.app_type])));
   modal.activate(1,true);
  }catch(e){error.hidden=false;error.textContent=e.message;}finally{preview.disabled=false;}
 });
 const apply=btn('Apply reviewed bulk protection',async()=>{
  if(!plan){toast('Preview the affected websites first.',true);return;}
  if(!await askConfirm('Apply this reviewed bulk operation to '+reviewedCount+' '+reviewedType+' websites? Each result will be recorded separately.'))return;
  apply.disabled=true;
  try{
   const r=await api('security-bulk-apply',{id:plan.id},true);modal.activate(2,true);
   const poll=async()=>{
    try{
     const response=await api('security-job',{id:r.job_id}),job=response.job,rows=job.progress?.results||job.result?.results||[];
     progress.replaceChildren(el('h3',{},job.status==='complete'?'Bulk operation completed':job.status==='failed'?'Bulk operation needs attention':'Applying reviewed protections…'),el('p',{},job.progress?job.progress.done+' of '+job.progress.total+' websites processed':job.message||'Queued in the background'),table(['Website','Outcome'],rows.map(row=>[domainLink(row.host),el('div',{},pill(row.ok?'Completed':'Needs review',row.ok?'good':'warn'),el('small',{},row.status),row.partial_change?el('small',{},'Some selected changes applied before this error; inspect the domain checkpoints.'):null)])));
     if(['complete','failed'].includes(job.status)){state.securitySite=null;state.wpProfile=null;await refresh();apply.disabled=false;return;}
     setTimeout(poll,3000);
    }catch(e){progress.replaceChildren(el('p',{class:'notice warn'},e.message));}
   };poll();
  }catch(e){toast(e.message,true);apply.disabled=false;}
 },'');
 const modal=tabbedModal('Bulk website protection','Select a website type, review targets, then apply',[
  {label:'Select websites & controls',nodes:[el('div',{class:'form-grid'},el('label',{},'Application type',app),el('label',{},'Desired state',mode)),count,el('div',{class:'form-actions'},btn('Select all websites',()=>selectTargets(true)),btn('Clear website selection',()=>selectTargets(false))),el('div',{class:'bulk-selection-grid'},el('section',{},el('h3',{},'Websites'),targets),el('section',{},el('h3',{},'Protections'),controls)),error,preview]},
  {label:'Review',nodes:[review,apply]},
  {label:'Progress & results',nodes:[progress,el('p',{class:'hint'},'This operation continues on the server if the modal is closed. Reopen domain software/jobs or review configuration checkpoints to inspect changes.')]}
 ]);
}
async function showBulkHistory(){
 try{
  const r=await api('security-bulk-history');
  tabbedModal('Bulk protection history','Server-side operations and per-website outcomes',[
   {label:'Operations',nodes:[table(['Time','Status','Processed',''],r.jobs.map(j=>[readableTime(j.time),j.status,j.progress?j.progress.done+' / '+j.progress.total:'Queued',btn('View results',()=>showBulkResult(j.id))]))]}
  ]);
 }catch(e){toast(e.message,true);}
}
async function showBulkResult(id){
 try{
  const r=await api('security-job',{id}),j=r.job,rows=j.progress?.results||j.result?.results||[];
  tabbedModal('Bulk protection results',j.message||j.status,[
   {label:'Websites',nodes:[el('p',{},j.progress?j.progress.done+' of '+j.progress.total+' processed':j.status),table(['Website','Result'],rows.map(t=>[domainLink(t.host),t.status])),btn('Refresh results',()=>showBulkResult(id))]}
  ]);
 }catch(e){toast(e.message,true);}
}
const beforeBulkSites=sites;
sites=function(){
 const nodes=beforeBulkSites(),card=nodes.find(n=>n.classList?.contains('website-controls'));
 card?.querySelector('.global-default-header .row-actions')?.append(btn('Bulk protection',openBulkProtection),btn('Bulk history',showBulkHistory));
 return nodes;
};

/* Customer reports and protection mode controls are available on every configured domain. */
function domainReportUrl(host,id,format='pdf',inline=false){
 return 'domain-report.cgi?'+new URLSearchParams({domain:host,id,format,...(inline?{inline:'1'}:{})});
}
async function openDomainReport(host){
 const to=el('input',{type:'email',class:'field','aria-label':'Customer email',placeholder:'customer@example.com',maxlength:'254',autocomplete:'off'});
 const cc=el('textarea',{class:'field','aria-label':'CC emails',placeholder:'Add optional copies, separated by commas',rows:'1'});
 const copies=el('div',{class:'report-recipient-chips'});
 const updateCopies=()=>copies.replaceChildren(...cc.value.split(/[\n,;]+/).map(s=>s.trim()).filter(Boolean).map(email=>el('span',{class:'report-email-chip'},el('span',{},email),btn('×',()=>{cc.value=cc.value.split(/[\n,;]+/).map(s=>s.trim()).filter(s=>s&&s!==email).join(', ');updateCopies();},'secondary small'))));
 cc.addEventListener('input',updateCopies);
 const fields={organisation:el('input',{class:'field','aria-label':'Prepared by organisation',value:'Site security',maxlength:'100'}),email:el('input',{class:'field',type:'email','aria-label':'Preparer contact email',value:'admin@example.com',maxlength:'254'}),name:el('input',{class:'field','aria-label':'Preparer name or role',placeholder:'e.g. Support team',maxlength:'100'}),notes:el('textarea',{class:'field','aria-label':'Report note',rows:'2',maxlength:'1200',placeholder:'Optional message or recommendations for this customer…'})};
 const period=el('select',{'aria-label':'Report period'},[['1','Last 24 hours'],['7','Last 7 days'],['30','Last 30 days'],['90','Last 90 days']].map(([value,text])=>el('option',{value},text)));period.value='7';
 const notice=el('p',{class:'report-status',role:'status'},'Prepare a preview before sending.');
 const stamp=el('p',{class:'report-stamp'},'Date stamp: added automatically when prepared (UTC).');
 const preview=el('div',{},el('p',{class:'hint'},'Your email preview will appear here after preparing.')),attachment=el('div',{},el('p',{class:'hint'},'Your PDF will be ready after preparing.')),history=el('div',{},el('p',{class:'hint'},'Loading report history…'));
 let report=null,busy=false,preparerEdited=false,defaultsLoaded=false;
 const invalidate=()=>{report=null;send.disabled=true;notice.textContent='Details changed. Prepare a fresh preview.';notice.className='report-status';stamp.textContent='Date stamp: added automatically when prepared (UTC).';preview.replaceChildren(el('p',{class:'hint'},'Prepare a fresh preview to include the updated details.'));attachment.replaceChildren(el('p',{class:'hint'},'Prepare a fresh preview to update the PDF.'));};
 period.addEventListener('change',invalidate);
 Object.values(fields).forEach(field=>field.addEventListener('input',()=>{preparerEdited=true;invalidate();}));
 const showReport=r=>{
  report=r;period.value=String(r.days);if(r.prepared_by)for(const [key,field] of Object.entries(fields))field.value=r.prepared_by[key]||'';stamp.textContent='Prepared: '+new Date(r.prepared_by?.prepared_at||r.time).toISOString().replace('T',' ').replace(/\.\d+Z$|Z$/,'')+' UTC';
  preview.replaceChildren(...((r.data_version!==2||r.content_version!==5)?[el('p',{class:'notice warn'},r.data_version!==2?'This saved snapshot predates the attack-log reporting fix. Prepare a fresh report for corrected activity counts.':'This saved snapshot uses an older customer report layout. Prepare a fresh report for hosting details and enabled protection descriptions.')]:[]),el('p',{class:'hint'},r.days+' day report · '+readableTime(r.time)+' · '+r.delivery),el('iframe',{class:'domain-report-preview',title:'Customer HTML email preview',sandbox:'',src:domainReportUrl(host,r.id,'html')}));
  attachment.replaceChildren(el('p',{},'The PDF includes your preparer details and note, protection status, security activity, health and recent changes.'),el('a',{class:'button secondary',href:domainReportUrl(host,r.id),target:'_blank',rel:'noopener'},'Download PDF attachment'),el('p',{class:'hint'},'If your browser does not display PDFs here, use Download PDF attachment.'),el('iframe',{class:'domain-report-preview',title:'PDF attachment preview',src:domainReportUrl(host,r.id,'pdf',true)}));
  send.disabled=r.delivery!=='Draft - not sent'||r.data_version!==2||r.content_version!==5;notice.textContent=r.data_version!==2?'Older snapshot. Prepare a fresh report to include corrected attack activity.':r.content_version!==5?'Prepare a fresh report for the current customer layout and hosting details.':r.delivery==='Draft - not sent'?'Preview ready. Review it, then send.':r.delivery;
 };
 const loadHistory=async()=>{
  try{
   const r=await api('domain-report-history',{domain:host});
   if(!defaultsLoaded){if(!preparerEdited&&r.prepared_by_defaults)for(const [key,field] of Object.entries(fields))field.value=r.prepared_by_defaults[key]||'';defaultsLoaded=true;}
   history.replaceChildren(table(['Prepared','Prepared by','Period','Delivery','To / CC',''],r.reports.map(item=>[readableTime(item.time),el('div',{},item.prepared_by?.organisation||'Not recorded',el('small',{},item.prepared_by?.email||'')),item.days+' days',item.data_version===2&&item.content_version===5?item.delivery:item.delivery+' · Older snapshot',el('div',{},item.to||'Not sent',item.cc?.length?el('small',{},'CC: '+item.cc.join(', ')):null),btn('View report',()=>{showReport(item);modal.activate(1,true);})])));
  }catch(e){history.replaceChildren(el('p',{class:'notice warn'},e.message));}
 };
 const prepare=btn('Prepare & preview',async()=>{
  if(busy)return;
  if(!fields.organisation.value.trim()||!fields.email.value.trim()||!fields.email.validity.valid){notice.className='report-status error';notice.textContent='Enter the preparer organisation and a valid contact email.';modal.activate(0,true);return;}
  busy=true;preparerEdited=true;Object.values(fields).forEach(f=>f.disabled=true);period.disabled=true;prepare.disabled=true;send.disabled=true;notice.className='report-status';notice.textContent='Preparing your HTML email and PDF…';
  try{const result=await api('domain-report-prepare',{domain:host,mode:period.value,text:JSON.stringify({prepared_by:Object.fromEntries(Object.entries(fields).map(([key,field])=>[key,field.value.trim()]))})},true);showReport(result.report);await loadHistory();modal.activate(1,true);}
  catch(e){notice.className='report-status error';notice.textContent=e.message;toast(e.message,true);}
  finally{busy=false;Object.values(fields).forEach(f=>f.disabled=false);period.disabled=false;prepare.disabled=false;send.disabled=busy||!report||report.delivery!=='Draft - not sent'||report.data_version!==2||report.content_version!==5;}
 },'secondary');
 const send=btn('Send email + PDF',async()=>{
  if(busy||!report)return;
  const destination=to.value.trim(),copies=cc.value.split(/[\n,;]+/).map(s=>s.trim()).filter(Boolean);
  if(!destination||!to.validity.valid){notice.className='report-status error';notice.textContent='Enter a valid customer email address.';modal.activate(0,true);return;}
  if(!await crudQuestion('Send the '+host+' report to '+destination+(copies.length?' with CC to '+copies.join(', '):'')+'? Prepared by '+(report.prepared_by?.organisation||'the details shown in the preview')+'. The email includes the matching PDF attachment.',{title:'Send customer report',primary:'Send email + PDF'}))return;
  busy=true;send.disabled=true;prepare.disabled=true;Object.values(fields).forEach(f=>f.disabled=true);period.disabled=true;to.disabled=true;cc.disabled=true;
  try{
   const result=await api('domain-report-send',{domain:host,id:report.id,text:JSON.stringify({to:destination,cc:copies})},true);
   report=result.report;notice.className='report-status';notice.textContent=result.message;toast(result.message);await loadHistory();modal.activate(3,true);
  }catch(e){notice.className='report-status error';notice.textContent=e.message;toast(e.message,true);await loadHistory();modal.activate(0,true);}
  finally{busy=false;Object.values(fields).forEach(f=>f.disabled=false);period.disabled=false;to.disabled=false;cc.disabled=false;prepare.disabled=false;send.disabled=!report||report.delivery!=='Draft - not sent'||report.data_version!==2||report.content_version!==5;}
 });send.disabled=true;
 const compose=el('div',{class:'report-compose'},
  el('div',{class:'report-delivery-summary'},el('div',{},el('span',{class:'report-document-icon','aria-hidden':'true'},'↗'),el('div',{},el('strong',{},'Customer security report'),el('small',{},'Styled email with a matching PDF attachment'))),el('label',{},'Period',period)),
  el('fieldset',{class:'report-fieldset'},el('legend',{},'Recipients'),el('div',{class:'report-field-grid'},el('label',{},'To',to),el('label',{},el('span',{},'CC ',el('small',{},'(optional)')),cc)),copies),
  el('fieldset',{class:'report-fieldset report-preparer'},el('legend',{},'Prepared by'),el('div',{class:'report-author-grid'},el('label',{},'Organisation',fields.organisation),el('label',{},'Contact email',fields.email),el('label',{},el('span',{},'Name / role ',el('small',{},'(optional)')),fields.name)),stamp,el('label',{class:'report-note-label'},el('span',{},'Customer note ',el('small',{},'(optional, included in email and PDF)')),fields.notes),el('p',{class:'hint'},'Company and contact details are remembered for your administrator account. The customer note applies to this report only.')),
  el('p',{class:'report-privacy'},'Includes only this website and its www alias. Passwords, cookies, usernames and request bodies are excluded.'));
 const modal=tabbedModal('Send domain report',host,[{label:'Compose report',nodes:[compose]},{label:'HTML email preview',nodes:[preview]},{label:'PDF attachment',nodes:[attachment]},{label:'Report history',nodes:[history]}]);
 $('#detail-content').append(el('footer',{class:'report-footer'},notice,el('div',{class:'report-footer-actions'},prepare,send)));
 loadHistory();
}
function openDomainMode(host){
 const row=state.data.sites.find(s=>s.host===host)||{},mode=el('select',{'aria-label':'Domain protection mode'},[['Inherit','Inherit global'],['On','Blocking'],['DetectionOnly','Detection only']].map(([value,text])=>el('option',{value},text)));mode.value=row.override||'Inherit';
 const error=el('p',{class:'notice warn',role:'alert',hidden:'hidden'});
 const apply=btn('Apply protection mode',async()=>{
  apply.disabled=true;error.hidden=true;
  try{await mutate('domain-mode-save',{domain:host,mode:mode.value,reason:'Protection mode changed from single-domain overview'});$('#detail').close();state.securitySite=null;}
  catch(e){error.hidden=false;error.textContent=e.message;}
  finally{apply.disabled=false;}
 });
 tabbedModal('Website protection mode',host,[{label:'Protection mode',nodes:[el('p',{class:'hint'},'Blocking interrupts requests that reach the configured rule threshold. Detection only records baseline CRS matches. Inherit follows the server default. Existing additional protections remain independent.'),el('div',{class:'row-actions baseline-mode-actions'},mode,apply),error]}]);
}
const beforeReportsWebsiteDetail=websiteDetail;
websiteDetail=function(){
 const nodes=beforeReportsWebsiteDetail(),host=state.siteHost;
 if(state.siteData&&state.observedHost!==host&&state.data.sites.some(s=>s.host===host)){
  const toolbar=nodes.find(n=>n.classList?.contains('toolbar'));
  toolbar?.append(btn('Change protection mode',()=>openDomainMode(host)),btn('Send domain report',()=>openDomainReport(host)));
 }
 return nodes;
};
const beforeDomainStatusRender=render;
render=function(){
 beforeDomainStatusRender();
 const row=state.view==='site'?state.data?.sites.find(s=>s.host===state.siteHost):null;
 if(row){
  const badge=$('#health');badge.textContent=row.mode==='On'?'Domain: Blocking':row.mode==='Off'?'Domain: Off':'Domain: Detection only';badge.className='pill '+(row.mode==='On'?'good':'warn');badge.title='Protection mode for '+row.host;
 }else $('#health').removeAttribute('title');
};

/* Domain-scoped bans and trust, with explicit permanent/temporary choices. */
const BLOCK_DURATIONS=[['0','Permanent - until unbanned'],['900','15 minutes'],['3600','1 hour'],['86400','24 hours'],['604800','7 days'],['2592000','30 days'],['custom','Custom duration']];
function durationPicker(value,onchange){
 const group=el('div',{class:'block-duration-picker'}),select=el('select',{'aria-label':'IP block duration'},BLOCK_DURATIONS.map(([value,label])=>el('option',{value},label))),custom=el('input',{type:'number',min:'60',max:'2592000','aria-label':'Custom IP block duration in seconds',placeholder:'Seconds (60 to 2592000)'});
 const known=BLOCK_DURATIONS.some(([key])=>key===String(value));select.value=known?String(value):'custom';custom.value=known?'3600':String(value);
 const update=()=>{custom.hidden=select.value!=='custom';onchange(select.value==='custom'?Number(custom.value):Number(select.value));};
 select.addEventListener('change',update);custom.addEventListener('input',update);custom.hidden=select.value!=='custom';group.append(select,custom);return group;
}
async function saveDomainTrust(host,networks,expectedRevision){
 const current=await api('security-status',{domain:host}),previousDraft=state.securityDrafts?.[host];
 if(expectedRevision && current.revision!==expectedRevision)throw new Error('Domain settings changed. Reload this panel before editing trusted IPs.');
 const r=await api('security-save',{domain:host,text:JSON.stringify({...current.settings,trusted_ips:networks}),base_hash:current.revision,reason:'Domain trusted IP list updated'},true);
 await reloadSecurity(host);if(previousDraft)state.securityDrafts[host]={...previousDraft,trusted_ips:networks};
 if(r.job_id)watchSecurityJob(r.job_id,host);toast(r.message);
}
function openTrustIp(host,data,initial=''){
 const input=el('input',{class:'field',value:initial,'aria-label':'IP or CIDR to trust',placeholder:'203.0.113.5 or 2001:db8::/64'}),error=el('p',{class:'notice warn',hidden:'hidden',role:'alert'});
 const apply=btn('Trust for this domain',async()=>{
  apply.disabled=true;error.hidden=true;
  try{await saveDomainTrust(host,[...data.settings.trusted_ips,input.value.trim()].filter(Boolean),data.revision);$('#detail').close();}
  catch(e){error.hidden=false;error.textContent=e.message;}finally{apply.disabled=false;}
 });
 tabbedModal('Trust an IP for this domain',host,[{label:'Trusted IP',nodes:[el('label',{},'IP address or CIDR network',input),el('p',{class:'notice warn'},'Trusted addresses bypass all ModSecurity request rules and dashboard WordPress restrictions for this domain and its www alias. Existing domain bans for those addresses are removed. Application authentication, native response headers/directory settings and network-level Fail2ban/CrowdSec bans remain independent.'),error,apply]}]);
}
function openDomainBan(host){
 let seconds=0;
 const input=el('input',{class:'field','aria-label':'IP to block for domain',placeholder:'203.0.113.5'}),duration=durationPicker(0,v=>seconds=v),error=el('p',{class:'notice warn',hidden:'hidden',role:'alert'});
 const apply=btn('Block IP for this domain',async()=>{
  apply.disabled=true;error.hidden=true;
  try{const r=await api('security-ban',{domain:host,ip:input.value.trim(),duration:String(seconds),reason:'Manual domain IP block'},true);toast(r.message);await reloadSecurity(host);$('#detail').close();}
  catch(e){error.hidden=false;error.textContent=e.message;}finally{apply.disabled=false;}
 });
 tabbedModal('Block IP for this domain',host,[{label:'Block details',nodes:[el('label',{},'IP address',input),el('label',{},'Block duration',duration),el('p',{class:'hint'},'Permanent is the default. Temporary bans expire automatically. This action does not block the address on other domains.'),error,apply]}]);
}
function domainIpsView(host,data,site){
 const blocked=el('section',{class:'card'},el('div',{class:'split'},el('h2',{},'Banned IPs for this domain'),btn('Block IP',()=>openDomainBan(host))),el('p',{class:'hint'},'Automatic login bans use the threshold and duration configured under Protection.'),table(['IP address','Reason','Expiry','Actions'],data.bans.map(b=>[b.ip,b.reason,b.permanent||b.expires===0?'Permanent - until unbanned':readableTime(new Date(b.expires*1000).toISOString()),el('div',{class:'row-actions'},btn('Unban',async()=>{try{const r=await api('security-unban',{domain:host,ip:b.ip,reason:'Domain IP unblocked'},true);toast(r.message);await reloadSecurity(host);}catch(e){toast(e.message,true);}}),btn('Trust & unban',()=>openTrustIp(host,data,b.ip)))])));
 const trusted=el('section',{class:'card spacer'},el('div',{class:'split'},el('h2',{},'Trusted IPs for this domain'),btn('Trust IP',()=>openTrustIp(host,data))),el('p',{class:'hint'},'Applies across this domain’s ModSecurity rules and dashboard WordPress restrictions. Native server policies, application authentication and network-level bans remain independent.'),table(['IP address / CIDR','Scope',''],data.settings.trusted_ips.map(ip=>[ip,'This domain and its www alias',btn('Remove trust',async()=>{try{await saveDomainTrust(host,data.settings.trusted_ips.filter(value=>value!==ip),data.revision);}catch(e){toast(e.message,true);}})])),data.client_ip?btn('Trust my current IP',()=>openTrustIp(host,data,data.client_ip)):null);
 const global=(site.blocks||[]).filter(b=>b.observed_here);
 return [blocked,trusted,el('section',{class:'card spacer'},el('h2',{},'Related global / service bans'),el('p',{class:'hint'},'These addresses were observed targeting this domain. Global WAF, Fail2ban and CrowdSec bans can protect multiple websites; their management remains under IP blocks.'),table(['IP','Service / scope','Expiry'],global.map(b=>[b.ip,(b.jails||[]).join(', ')||(b.manual?'Global manual WAF ban':'Global automatic WAF ban'),b.expires||'Until unbanned / service policy'])),btn('Open global IP blocks',()=>navigate('blocks')))];
}

/* Client KPI lists observed clients, including addresses that were never banned. */
const beforeClientKpiIps=domainIpsView;
domainIpsView=function(host,data,site){
 const clients=new Map();
 for(const event of site.events||[]){if(!event.ip)continue;let row=clients.get(event.ip);if(!row){row={ip:event.ip,events:0,blocked:0,last:''};clients.set(event.ip,row);}row.events++;if(event.blocked)row.blocked++;if((event.time||'')>row.last)row.last=event.time;}
 const rows=[...clients.values()].sort((a,b)=>b.events-a.events||a.ip.localeCompare(b.ip));
 return [el('section',{class:'card'},el('h2',{},'Observed client IPs'),el('p',{class:'hint'},rows.length+' distinct client IPs in this website’s recent indexed event window. An observed address is not automatically a banned address.'),table(['Client IP','Security events','WAF blocks','Last observed',''],rows.map(row=>[el('span',{class:'mono'},row.ip),row.events,row.blocked,readableTime(row.last),btn('View requests',()=>openWebsiteKpi(host,'activity','all',row.ip))]))),...beforeClientKpiIps(host,data,site)];
};

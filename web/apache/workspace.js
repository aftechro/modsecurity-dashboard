'use strict';
/* Website navigation groups keep only a few related sections visible at once. */
function menuIcon(name){
 const paths={overview:'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',sites:'M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0 M3 12h18 M12 3c4 5 4 13 0 18 M12 3c-4 5-4 13 0 18',activity:'M3 12h4l3-7 4 14 3-7h4',attacks:'M12 3 2 21h20L12 3z M12 9v5 M12 17v1',blocks:'M12 22s9-4 9-11V5l-9-3-9 3v6c0 7 9 11 9 11z M8 12h8',rules:'M5 5h14 M5 12h14 M5 19h14 M2 5h0 M2 12h0 M2 19h0',settings:'M4 7h16 M4 17h16 M8 4v6 M16 14v6',reports:'M5 3h10l4 4v14H5z M9 11h6 M9 15h6',recovery:'M3 11a9 9 0 1 1 2 7 M3 4v7h7',review:'M10 3a7 7 0 1 0 0 14 7 7 0 0 0 0-14 M15 15l6 6',logtools:'M5 3h14v18H5z M9 7h6 M9 11h6 M9 15h4'};
 const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');for(const[k,v]of Object.entries({viewBox:'0 0 24 24',fill:'none',stroke:'currentColor','stroke-width':'1.6','stroke-linecap':'round','stroke-linejoin':'round','aria-hidden':'true',class:'menu-icon'}))svg.setAttribute(k,v);
 const path=document.createElementNS(svg.namespaceURI,'path');path.setAttribute('d',paths[name]||paths.rules);svg.append(path);return svg;
}
function rebuildMainNavigation(){
 const nav=$('#navigation'),groups=[['MONITORING',[['overview','Overview'],['sites','Websites'],['activity','Activity & alerts']]],['PROTECTION',[['attacks','Attack traffic'],['blocks','Blocked IPs'],['review','Review requests'],['rules','Firewall rules'],['exceptions','Request exceptions']]],['ADMINISTRATION',[['reports','Alert reports'],['recovery','Changes & recovery'],['logtools','Log storage'],['settings','Settings']]]];
 const existing=new Map([...nav.querySelectorAll('[data-view]')].map(n=>[n.dataset.view,n]));nav.replaceChildren();
 for(const [title,items] of groups){const section=el('section',{class:'main-nav-section'},el('h2',{class:'main-nav-heading'},title));for(const[key,label]of items){const button=existing.get(key)||el('button',{'data-view':key});const badge=button.querySelector('.site-count');button.replaceChildren(menuIcon(key),el('span',{class:'menu-label'},label));if(badge)button.append(badge);button.title=label;section.append(button);}nav.append(section);}
 $('.sidebar-label')?.remove();const sidebar=$('.sidebar');
 if(!$('#main-menu-toggle')){const toggle=btn('Menu',()=>{const open=sidebar.classList.toggle('menu-open');toggle.setAttribute('aria-expanded',String(open));},'main-menu-toggle');toggle.id='main-menu-toggle';toggle.setAttribute('aria-controls','navigation');toggle.setAttribute('aria-expanded','false');sidebar.insertBefore(toggle,nav);}
 nav.addEventListener('click',e=>{if(e.target.closest('[data-view]')){sidebar.classList.remove('menu-open');$('#main-menu-toggle').setAttribute('aria-expanded','false');}});
}
function websiteToolIcon(section){
 const paths={
  overview:'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
  troubleshoot:'M10 3a7 7 0 1 0 0 14 7 7 0 0 0 0-14 M15 15l6 6 M7 10l2 2 4-4',
  'verified-users':'M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8 M2 21v-2a7 7 0 0 1 14 0v2 M17 4a4 4 0 0 1 0 8 M19 15a6 6 0 0 1 3 6',
  software:'M12 3v12 M8 11l4 4 4-4 M4 16v5h16v-5',
  protection:'M12 22s9-4 9-11V5l-9-3-9 3v6c0 7 9 11 9 11z M8 12l3 3 5-6',
  ips:'M9 3h6v6H9z M2 16h6v6H2z M16 16h6v6h-6z M12 9v4 M5 16v-3h14v3',
  activity:'M2 12h5l3-8 4 16 3-8h5',
  'apache-config':'M5 2h10l4 4v16H5z M15 2v5h4 M10 11l-3 3 3 3 M14 11l3 3-3 3',
  'runtime-permissions':'M6 6h12v12H6z M9 9h6v6H9z M9 2v4 M15 2v4 M9 18v4 M15 18v4 M2 9h4 M2 15h4 M18 9h4 M18 15h4',
  logs:'M5 3h14v18H5z M8 7h8 M8 11h8 M8 15h5 M8 18h5',
  health:'M20.8 4.6a5.5 5.5 0 0 0-7.8 0L12 5.7l-1.1-1.1a5.5 5.5 0 0 0-7.8 7.8L12 21l8.8-8.6a5.5 5.5 0 0 0 0-7.8 M3 12h4l2-4 3 8 2-4h7',
  history:'M3 11a9 9 0 1 1 2 7 M3 4v7h7 M12 7v5l3 2'
 };
 const icon=menuIcon('overview');icon.classList.add('site-tool-icon');icon.setAttribute('focusable','false');icon.querySelector('path').setAttribute('d',paths[section]||paths.overview);return icon;
}
function groupedDomainTabs(host,sections){
 const row=state.data.sites.find(s=>s.host===host),wordpress=row?.wordpress||row?.app_type==='WordPress';
 if(wordpress&&!sections.some(s=>s.id==='troubleshoot'))sections.push({id:'troubleshoot',label:'Diagnose an issue',load:()=>diagnosticView(host)});
 const groups=[['SITE',['overview']],...(wordpress?[['WORDPRESS',['troubleshoot','verified-users','software']]]:[]),['PROTECTION',['protection','ips','activity']],['SERVER',['apache-config','runtime-permissions','logs',...(!wordpress?['software']:[])]],['MAINTENANCE',['health','history']]];
 const labels={'overview':'Site overview','troubleshoot':'Diagnose an issue','health':'Health checks','verified-users':'User requests','software':wordpress?'Software updates':'Software & PHP','protection':'Rules & settings','ips':'IP protection','activity':'Attack activity','apache-config':'Apache configuration','runtime-permissions':'PHP & file access','logs':'Website logs','history':'Change history'};
 const all=groups.flatMap(([,ids])=>ids).filter(id=>sections.some(s=>s.id===id));let selected=state.domainTabs?.[host]||'overview';if(!all.includes(selected))selected='overview';
 const choose=id=>{state.domainTabs??={};state.domainTabs[host]=id;render();};
 const select=el('select',{'aria-label':'Website section',onchange:e=>choose(e.target.value)});
 const rail=el('nav',{class:'site-navigation','aria-label':'Website tools'},el('div',{class:'site-navigation-heading'},el('small',{},'WEBSITE TOOLS'),el('strong',{},host)));
 for(const [title,ids] of groups){const available=ids.filter(id=>all.includes(id));if(!available.length)continue;const group=el('section',{class:'site-nav-group'},el('h3',{},title)),options=el('optgroup',{label:title});
  for(const id of available){const button=btn(labels[id]||id,()=>choose(id),'site-tool'+(id===selected?' selected':''));button.replaceChildren(websiteToolIcon(id),el('span',{class:'site-tool-label'},labels[id]||id));button.setAttribute('aria-current',id===selected?'page':'false');button.dataset.section=id;group.append(button);options.append(el('option',{value:id},labels[id]||id));}rail.append(group);select.append(options);}
 select.value=selected;const active=sections.find(s=>s.id===selected),panel=el('section',{class:'site-workspace-content','aria-label':labels[selected]||selected},...(selected==='history'&&wordpress?[...repairHistoryView(host),...active.load()]:active.load()));
 return [el('div',{class:'site-mobile-navigation'},el('label',{},'Website tools',select)),el('div',{class:'site-workspace'},rail,panel)];
}
rebuildMainNavigation();
function diagnosticModel(host){return ops['diagnostic:'+host]??=( {issue:'updates',username:'',ip:'',report:null,busy:false,error:null,lastRepair:null} );}
async function runDiagnostics(host){
 const model=diagnosticModel(host),issue=model.issue,seq=model.seq=(model.seq||0)+1;model.busy=true;model.error=null;model.history=false;render();
 try{const report=await api('wp-diagnose-check',{domain:host,mode:issue,arg:model.username,ip:model.ip,reason:'Administrator selected guided WordPress diagnostics: '+issue},true);if(model.seq===seq&&model.issue===issue&&report.issue===issue)model.report=report;}
 catch(e){if(model.seq===seq)model.error=e.message;}finally{if(model.seq===seq)model.busy=false;if(state.siteHost===host)render();}
}
function investigateIssue(host,issue,parent){const m=diagnosticModel(host);m.issue=issue;m.parent=parent||null;m.report=null;m.history=false;state.domainTabs??={};state.domainTabs[host]='troubleshoot';runDiagnostics(host);}
function invalidateRepairViews(host){for(const key of ['repair-history:','runtime:','apache:'])delete ops[key+host];}
function repairHistoryView(host){
 const data=opsData('repair-history:'+host,'wp-diagnose-history',{domain:host});if(!data.ok)return [opsPending(data)];
 return [el('section',{class:'card spacer'},el('div',{class:'split'},el('h2',{},'Applied fixes & rollback'),btn('Refresh history',()=>{delete ops['repair-history:'+host];render();})),el('p',{class:'hint'},'Repairs made through this issue checker are recorded here. Older changes remain in the existing change history. Revert checks for newer edits and newer website repairs before restoring anything.'),!data.repairs.length?el('p',{},'No repairs recorded by the new issue checker yet.'):null,...data.repairs.map(r=>el('article',{class:'card spacer'},el('div',{class:'split'},el('h3',{},r.label),pill(r.status,r.status==='applied'||r.status==='reverted'?'good':'warn')),el('p',{class:'hint'},readableTime(r.time)+' · '+r.admin+' · '+r.issue),el('p',{},r.reason),el('p',{},r.message),r.transitions?.length?table(['Finding','Before','After'],r.transitions.map(x=>[x.title,x.before,x.after])):null,r.regressions?.length?el('div',{class:'notice warn'},el('strong',{},'Possible new issues — verify cause'),...r.regressions.map(x=>el('div',{},el('p',{},x.title+': '+x.detail),btn('Investigate this issue',()=>investigateIssue(host,x.issue,r.id))))):null,r.rollback_error?el('p',{class:'notice warn'},r.rollback_error):null,r.reverted_at?el('p',{class:'hint'},'Reverted '+readableTime(r.reverted_at)+' by '+r.reverted_by):null,el('div',{class:'form-actions'},btn('Recheck original issue',()=>investigateIssue(host,r.issue,r.id)),r.can_revert?btn('Review rollback',()=>reviewRepairRollback(host,r),'warning'):null))))];
}
async function reviewRepairRollback(host,repair){
 try{const plan=await api('wp-diagnose-revert-preview',{domain:host,id:repair.id,reason:'Review rollback of '+repair.label},true),status=el('p',{role:'status'}),apply=btn('Revert this repair',async()=>{
  const reason=await askReason('Revert the reviewed repair for '+host+'? Add the reason.');if(!reason)return;apply.disabled=true;
  try{const r=await api('wp-diagnose-revert',{domain:host,id:repair.id,base_hash:plan.base_hash,reason},true),m=diagnosticModel(host);invalidateRepairViews(host);m.lastRepair=r.message;if(r.report?.issue===m.issue)m.report=r.report;$('#detail').close();render();}
  catch(e){status.textContent=e.message;apply.disabled=false;invalidateRepairViews(host);}
 },'danger');tabbedModal('Review rollback',host+' · '+repair.label,[{label:'Restore saved state',nodes:[...plan.notes.map(x=>el('p',{class:'notice warn'},x)),apply,status]}]);}
 catch(e){toast(e.message,true);}
}
function diagnosticView(host){
 const presets=opsData('diagnostic-presets','wp-diagnose-presets',{});if(!presets.ok)return [opsPending(presets)];
 const model=diagnosticModel(host),select=el('select',{class:'field','aria-label':'Website issue',onchange:e=>{model.issue=e.target.value;model.seq=(model.seq||0)+1;model.busy=false;model.report=null;model.error=null;model.parent=null;render();}},Object.entries(presets.presets).map(([v,t])=>el('option',{value:v},t)));select.value=model.issue;
 const username=el('input',{class:'field',value:model.username,'aria-label':'Affected WordPress login',placeholder:'Optional: affected WordPress username',oninput:e=>model.username=e.target.value});
 const ip=el('input',{class:'field',value:model.ip,'aria-label':'Affected client IP',placeholder:'Optional: affected client IP',oninput:e=>model.ip=e.target.value});
 const run=btn(model.busy?'Running checks…':'Run issue checks',()=>runDiagnostics(host),'');run.disabled=model.busy;
 const load=btn('Load last report',async()=>{const issue=model.issue,seq=model.seq=(model.seq||0)+1;try{const r=await api('wp-diagnose-last',{domain:host,mode:issue});if(model.seq!==seq||model.issue!==issue)return;if(r.report?.issue===issue){model.report=r.report;render();}else toast('No current report for this website and selected issue. Run issue checks.');}catch(e){toast(e.message,true);}});
 const history=btn(model.history?'Back to issue checks':'Applied fixes & rollback',()=>{model.history=!model.history;render();});
 const nodes=[el('section',{class:'card diagnostic-intro'},el('h2',{},'What is wrong with this WordPress website?'),el('p',{},'Choose a symptom to run its relevant checks. Shared environment information is kept separate from pass/fail results. Supported repairs have a review step, saved history and guarded rollback.'),el('div',{class:'diagnostic-selection'},el('label',{},'Website issue',select),el('label',{},'WordPress user',username),el('label',{},'Client IP',ip)),el('div',{class:'form-actions'},run,load,history)),
  model.busy?el('p',{class:'notice',role:'status'},'Checking this website. WordPress bootstrap, outbound update connectivity and protected endpoint checks can take a little time.'):null,
  model.error?el('p',{class:'notice warn',role:'alert'},model.error):null,
  model.lastRepair?el('p',{class:'notice'},model.lastRepair):null].filter(Boolean);
 if(model.history)return [...nodes,...repairHistoryView(host)];
 const report=model.report;if(!report||report.issue!==model.issue)return nodes;
 if(report.environment)nodes.push(el('details',{class:'card spacer'},el('summary',{},'Website environment (not counted as passing checks)'),el('pre',{class:'code'},JSON.stringify(report.environment,null,2))));
 const counts={problem:0,warning:0,unknown:0,pass:0,info:0};for(const f of report.findings)counts[f.status]=(counts[f.status]||0)+1;
 nodes.push(el('div',{class:'split spacer'},el('div',{},el('h2',{},report.title),el('p',{class:'hint'},'Checked '+readableTime(report.time))),el('div',{class:'chip-list'},pill(counts.problem+' problems',counts.problem?'bad':'good'),pill(counts.warning+' warnings','warn'),pill(counts.unknown+' unknown','info'),pill(counts.pass+' passed','good'))));
 const ordered=[...report.findings].sort((a,b)=>['problem','warning','unknown','info','pass'].indexOf(a.status)-['problem','warning','unknown','info','pass'].indexOf(b.status));
 nodes.push(el('div',{class:'diagnostic-findings'},ordered.map(f=>{
  const actions=[];
  if(f.fix)actions.push(btn('Review & apply: '+f.fix.label,()=>reviewDiagnosticFix(host,report,f)));
  if(f.tab)actions.push(btn('Review '+({'runtime-permissions':'PHP & permissions',protection:'protection',software:'software',logs:'logs',ips:'IP security','verified-users':'user requests'}[f.tab]||f.tab),()=>{state.domainTabs??={};state.domainTabs[host]=f.tab;render();}));
  if(f.id==='user-capability')actions.push(el('a',{class:'button secondary small',href:'https://'+host+'/wp-admin/users.php',target:'_blank',rel:'noopener'},'Open WordPress users'));
  if(f.wordpress_path&&/^\/wp-admin\/[A-Za-z0-9_-]+\.php$/.test(f.wordpress_path))actions.push(el('a',{class:'button secondary small',href:'https://'+host+f.wordpress_path,target:'_blank',rel:'noopener'},'Open WordPress settings'));
  return el('section',{class:'card diagnostic-finding '+f.status},el('div',{class:'split'},el('h3',{},f.title),pill(f.status,{problem:'bad',warning:'warn',pass:'good',unknown:'info'}[f.status]||'')),el('p',{},f.detail),f.examples?.length?el('details',{},el('summary',{},'Example affected paths'),el('pre',{class:'code'},f.examples.join('\n'))):null,f.log_evidence?.length?el('details',{},el('summary',{},'Recent log evidence'),...f.log_evidence.map(x=>el('div',{},el('small',{class:'mono'},x.file),el('pre',{class:'code'},x.message)))):null,f.source?el('a',{href:f.source,target:'_blank',rel:'noopener',class:'hint'},'Vendor documentation'):null,actions.length?el('div',{class:'form-actions'},actions):null);
 })));
 if(report.requests?.length)nodes.push(el('section',{class:'card spacer'},el('h2',{},'Verified requests with scoped exclusion candidates'),table(['User / time','Request / action','Confirmed result',''],report.requests.map(e=>[el('div',{},e.verified_user,el('small',{},readableTime(e.time))),el('div',{},e.path,el('small',{},actionSummary(e))),pill('WAF blocked','bad'),el('div',{},btn('View evidence',()=>attackDetail(e)),btn('Review scoped repair',()=>{const f=report.findings.find(x=>x.fix&&x.title.includes(e.path)&&x.id.startsWith('verified-request-'));if(f)reviewDiagnosticFix(host,report,f);else attackDetail(e);}))]))));
 nodes.push(el('details',{class:'card spacer diagnostic-coverage'},el('summary',{},'Checks performed and remaining coverage'),el('ul',{},report.coverage.map(x=>el('li',{},x))),...report.limitations.map(x=>el('p',{class:'hint'},x)),el('a',{href:'https://developer.wordpress.org/advanced-administration/wordpress/wp-config/',target:'_blank',rel:'noopener'},'WordPress configuration documentation')));
 return nodes;
}
async function reviewDiagnosticFix(host,report,finding){
 try{
  const plan=await api('wp-diagnose-preview',{domain:host,id:report.id,rule:finding.fix.id,reason:'Review proposed WordPress repair: '+finding.fix.id},true);
  const busy=el('p',{class:'hint',role:'status'}),apply=btn('Apply this repair',async()=>{
   const reason=await askReason('Apply the reviewed repair for '+host+': '+finding.fix.label+'? Add the reason.');if(!reason)return;
   apply.disabled=true;
   try{const r=await api('wp-diagnose-apply',{domain:host,id:report.id,rule:finding.fix.id,base_hash:diagnosticModel(host).parent||'',reason},true);const model=diagnosticModel(host);model.lastRepair=r.message+(r.repair?.regressions?.length?' Possible new issues were detected; review Applied fixes & rollback.':'');model.parent=r.repair?.id||null;if(r.report?.issue===model.issue)model.report=r.report;invalidateRepairViews(host);model.history=!!r.repair?.regressions?.length;$('#detail').close();render();}
   catch(e){invalidateRepairViews(host);toast(e.message,true);busy.textContent=e.message+' Check Applied fixes & rollback for any recorded changes before trying another repair.';apply.disabled=false;}
  },'');apply.disabled=!plan.can_apply;
  tabbedModal('Review WordPress repair',host+' · '+finding.title,[{label:'Proposed change',nodes:[el('p',{},finding.detail),el('h3',{},'Current findings'),el('pre',{class:'code'},JSON.stringify(plan.current,null,2)),el('h3',{},'Proposed configuration'),el('pre',{class:'code'},JSON.stringify(plan.proposed,null,2)),...plan.notes.map(x=>el('p',{class:'notice warn'},x)),plan.error?el('p',{class:'notice warn'},plan.error):null,plan.examples?.length?el('details',{},el('summary',{},'Reviewed paths'),el('pre',{class:'code'},plan.examples.join('\n'))):null,plan.draft?el('details',{},el('summary',{},'Apache draft'),el('pre',{class:'code'},plan.draft)):null,apply,busy].filter(Boolean)}]);
 }catch(e){toast(e.message,true);}
}
const navigationRender=render;
render=function(){navigationRender();for(const button of document.querySelectorAll('#navigation [data-view]')){const active=button.dataset.view===(state.view==='site'?'sites':state.view);button.classList.toggle('active',active);if(active)button.setAttribute('aria-current','page');else button.removeAttribute('aria-current');}};
const sequentialOpenWebsite=openWebsite;
openWebsite=function(host){
 const pending=sequentialOpenWebsite(host),row=state.data?.sites.find(s=>s.host===host);
 if(row){
  securityState(host);
  if((row.wordpress||row.app_type==='WordPress')&&state.wpProfile?.host!==host&&state.wpLoading!==host){
   state.wpLoading=host;
   api('wp-protection-status',{domain:host}).then(profile=>{if(state.siteHost===host){state.wpProfile={...profile,host};render();}}).catch(e=>{if(state.siteHost===host)toast(e.message,true);}).finally(()=>{if(state.wpLoading===host)state.wpLoading=null;});
  }
 }
 return pending;
};
if(state.data)render();

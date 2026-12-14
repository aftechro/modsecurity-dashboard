/* ModSecurity releases: isolated jobs; badge-only polling outside Updates. */
(() => {
 'use strict';
 names.updates='ModSecurity updates';
 let data=null,loading=false,selected=null,details=null,pollTimer=null;
 const nav=el('button',{'data-view':'updates',class:'waf-updates-nav'},el('span',{'aria-hidden':'true'},'↻'),el('span',{},'Updates'),el('span',{class:'waf-update-badge',hidden:true,'aria-label':'Available updates'}));
 const settings=$('#navigation [data-view="settings"]');
 if(settings)settings.after(nav);else $('#navigation').append(nav);
 const badge=nav.querySelector('.waf-update-badge');
 function updateBadge(){const count=data?.badge||0;badge.textContent=String(count);badge.hidden=!count;nav.title=count?`${count} ModSecurity update${count===1?'':'s'} available`:'ModSecurity updates';}
 async function load(redraw=true){
  if(loading)return;loading=true;
  try{data=await api('updates-status');updateBadge();if(data.job)watch(data.job.id);if(state.view==='updates')render();}
  catch(e){if(state.view==='updates'){toast(e.message,true);$('#content').replaceChildren(el('div',{class:'notice warn'},e.message));}}
  finally{loading=false;}
 }
 function watch(id){
  if(pollTimer)return;
  pollTimer=setTimeout(async()=>{
   pollTimer=null;
   try{
    const response=await api('updates-job',{id});if(selected===id){details=response;}await load(false);
    if(response.job.status==='succeeded'&&['apply','rollback'].includes(response.job.kind)){
     const key='modsecurity-update-refreshed:'+response.job.id;
     if(!sessionStorage.getItem(key)){sessionStorage.setItem(key,'1');sessionStorage.setItem('modsecurity-update-confirmed',response.job.id);location.reload();return;}
    }
    if(state.view==='updates')render();if(['queued','running'].includes(response.job.status))watch(id);
   }
   catch(e){toast(e.message,true);}
  },2000);
 }
 async function action(name,fields={}){
  try{const response=await api(name,fields,true);if(response.job){if(['updates-apply','updates-rollback'].includes(name))sessionStorage.removeItem('modsecurity-update-confirmed');selected=response.job.id;details={job:response.job,log:''};watch(response.job.id);}await load();}
  catch(e){toast(e.message,true);}
 }
 async function apply(item){
  const restart=data.server==='nginx'&&item.component==='engine';
  const message=`Update ${item.component==='crs'?'OWASP CRS':'ModSecurity engine'} from ${item.installed} to ${item.latest}? The signed release will be staged, checked against website configurations and tested before activation.`+(restart?' This engine update needs a brief Nginx restart after testing; websites may be briefly unavailable. Proceed only during an approved maintenance window.':' Activation uses a graceful reload.');
  if(await askConfirm(message))await action('updates-apply',{path:item.component,text:item.latest,enabled:restart?'restart-approved':'',reason:'Administrator approved signed ModSecurity update'});
 }
 async function showJob(job){selected=job.id;try{details=await api('updates-job',{id:job.id});if(state.view==='updates')render();if(['queued','running'].includes(job.status))watch(job.id);}catch(e){toast(e.message,true);}}
 function view(){
  if(!data){if(!loading)load();return [el('div',{class:'loading'},'Loading installed releases and update history…')];}
  const busy=!!data.job;
  const scan=btn(busy?'Job running…':'Check for updates',()=>action('updates-scan',{},true));scan.disabled=busy;
  const rows=data.components.map(item=>{
   const label=item.component==='engine'?'ModSecurity engine':'OWASP Core Rule Set';
   const controls=el('div',{class:'row-actions'});
   if(item.available){
    const install=btn('Apply update',()=>apply(item),'');install.disabled=busy||item.stale||data.scan_errors.length>0;controls.append(install);
    if(item.skipped)controls.append(btn('Stop skipping',()=>action('updates-unskip',{path:item.component})));
    else controls.append(btn('Skip this version',()=>action('updates-skip',{path:item.component,text:item.latest})));
   }
   const release=item.source?.url?el('a',{href:item.source.url,target:'_blank',rel:'noopener noreferrer'},item.latest):item.latest||'Not checked';
   return [label,item.installed,release,item.stale?pill('Scan failed; cached result','warn'):item.skipped?pill('Skipped '+item.skipped_version,'warn'):item.available?pill('Update available','bad'):pill(item.latest?'Up to date':'Scan required',item.latest?'good':''),controls];
  });
  const revert=btn('Revert last applied update',async()=>{
   const restart=data.rollback_requires_restart;
   const versions=data.rollback_versions||{};
   if(await askConfirm('Restore ModSecurity '+(versions.engine||'the previous engine')+' and CRS '+(versions.crs||'the previous rules')+' while preserving current website policies and IP blocks?'+(restart?' This engine rollback requires a brief Nginx restart.':'')))action('updates-rollback',{enabled:restart?'restart-approved':'',reason:'Administrator requested ModSecurity release rollback'});
  },'danger small');revert.disabled=busy||!data.rollback_available;
  const confirmed=sessionStorage.getItem('modsecurity-update-confirmed');
  const result=[confirmed?el('div',{class:'notice good'},'Update completed. This page was refreshed; the installed versions and update badge below are confirmed from the server.'):null,el('div',{class:'split'},el('p',{class:'lead'},'Update the firewall engine and rules with signed releases, compatibility checks and recovery history.'),scan),el('p',{class:'hint'},'Last release scan: '+(data.checked_at?readableTime(data.checked_at):'Not yet run')+'. Skipping hides this release from the badge; a newer release appears again.'),...data.scan_errors.map(e=>el('div',{class:'notice warn'},e)),table(['Component','Installed','Latest stable','Status','Actions'],rows),el('div',{class:'card spacer'},el('h2',{},'Safe activation'),el('p',{},'Downloads are verified against pinned official signing keys. Every update tests all website configurations and compares normal requests and attack blocking in a private server. Failed activation checks automatically restore the previous release.'),el('p',{class:'hint'},data.server==='nginx'?'Rules use a graceful reload. Engine library replacement requires a separately confirmed brief Nginx restart.':'Engine and rule changes use a graceful Apache reload.'),revert),el('h2',{class:'spacer'},'Update history'),table(['Started','Operation','Result',''],data.history.map(j=>[readableTime(j.created_at),(j.kind==='scan'?'Release scan':j.kind==='rollback'?'Revert previous release':j.component+' → '+j.version),pill(j.status,j.status==='failed'?'bad':j.status==='succeeded'?'good':'warn'),btn('Details',()=>showJob(j))]))].filter(Boolean);
  if(details){const j=details.job;result.push(el('section',{class:'card spacer','aria-live':'polite'},el('h2',{},'Job details · '+j.status),el('p',{class:'hint'},j.id+' · '+j.admin),j.error?el('div',{class:'notice warn'},j.error):null,j.automatic_rollback?el('div',{class:'notice'},'The previous release was restored automatically.'):null,table(['Check','Result','Details'],j.checks.map(p=>[p.name,pill(p.status,p.status==='failed'?'bad':p.status==='passed'?'good':'warn'),p.error||''])),j.canary?table(['Request test','Before','After','Result'],j.canary.map(t=>[(t.domain?t.domain+' · ':'')+t.method+' '+t.path+(t.attack?' · attack probe':''),t.before,t.after,t.passed?'Passed':'Failed'])):null,details.log?el('details',{},el('summary',{},'Build and compatibility log'),el('pre',{class:'waf-update-log'},details.log)):null));}
  return result;
 }
 const previousRender=render;
 render=function(){
  if(state.view==='updates'){
   $('#page-title').textContent=names.updates;for(const n of document.querySelectorAll('[data-view]'))n.classList.toggle('active',n.dataset.view==='updates');$('#content').replaceChildren(...view());return;
  }
  previousRender();
  if(state.view==='settings')$('#content').prepend(el('div',{class:'card split'},el('div',{},el('h2',{},'ModSecurity updates'),el('p',{class:'hint'},'Engine and CRS releases, compatibility checks, skipped versions and rollback history.')),btn('Open Updates'+(data?.badge?' ('+data.badge+')':''),()=>navigate('updates'))));
 };
 if(location.hash==='#updates'){state.view='updates';render();}
 load(false);
 setInterval(()=>{if(!document.hidden)load(false);},300000);
})();

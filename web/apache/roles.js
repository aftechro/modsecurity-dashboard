/* Convenience UI restrictions; the management gateway remains authoritative. */
(()=>{
 const originalApi=api;let permissions=null;
 const checks=new Set(['ops-scan','ops-regression-run','ops-plan','ops-propose']);
 api=async function(action,fields={},mutation=false){
  if(permissions&&permissions.role!=='administrator'&&mutation&&!(permissions.role==='proposer'&&checks.has(action)))throw Error('Your dashboard role can inspect findings'+(permissions.role==='proposer'?' and propose changes':'')+'. An administrator must apply this action.');
  return originalApi(action,fields,mutation);
 };
 originalApi('ops-status').then(data=>{
  permissions=data.role;if(permissions.role==='administrator')return;
  const notice=el('div',{class:'notice ops-role-notice'},'Dashboard role: '+permissions.role+(permissions.domains.length?' · Assigned websites: '+permissions.domains.join(', '):'')+'. Changes require administrator review.');document.querySelector('.topbar')?.after(notice);
  function restrict(){
   for(const b of document.querySelectorAll('button')){
    if(b.dataset.view){if(permissions.role==='site-viewer'&&!['overview','sites','attacks','activity','operations'].includes(b.dataset.view))b.hidden=true;continue;}
    if(/^(?:apply\b|save\b|delete\b|remove\b|restore\b|revert\b|allow this\b|ban\b|unban\b|send test\b|enable\b|disable\b|switch\b|create encrypted\b|authenticate and preview\b)/i.test(b.textContent.trim()))b.disabled=true;
   }
  }
  restrict();new MutationObserver(restrict).observe(document.querySelector('.workspace'),{subtree:true,childList:true});
 }).catch(()=>{});
})();

(() => {
'use strict';
const SERVER=document.currentScript.dataset.server;
function showOperatorGuide(event){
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
  {label:'Updates',nodes:[
   help('Check engine and rules','Open Settings → Updates and choose Check for updates. Daily scans also check official stable engine and CRS releases. The red Updates badge counts newer releases that have not been skipped.'),
   help('Skip one release','Skip this version removes that release from the badge. A version newer than the skipped release becomes visible again. Stop skipping restores the notification for the current release.'),
   help('Apply a tested update','Apply update downloads a release and verifies its official signature, then builds if required, tests all website configurations and compares normal requests and attack probes in a private server. Job details show checks, failures and the build log.'),
   help('Activate and recover',SERVER==='nginx'?'CRS activation uses a graceful reload. Engine library activation needs explicit approval for a brief Nginx restart. Failed activation checks restore the previous release. Revert last applied update is available after a successful update.':'Apache engine and CRS activation use a graceful reload. Failed activation checks restore the previous release. Revert last applied update restores the previous tested bundle while retaining local website policies and IP blocks.'),
   help('Understand upgrade safeguards','The APT pre-install gate tests incoming web-server binaries with the active ModSecurity module. Incompatible upgrades stop before package installation. Manual source or dpkg installations must be validated separately.')
  ]},
  {label:'Operations',nodes:[
   help('Start with the checklist','Operations & health shows implementation and verification status for all ten additions. Cached reports keep the dashboard quick; hourly checks refresh diagnostic evidence.'),
   help('Inspect before changing','Coverage and drift checks identify protection gaps. The incident timeline distinguishes shared request identifiers from nearby, unconfirmed evidence. Exclusion review proposes scoped changes rather than deleting rules automatically.'),
   help('Test and maintain','Saved synthetic website cases run in isolation and during release updates. Performance, IP-source review and certificate/DNS/origin checks explain findings. DNS expectations are monitoring settings, not DNS-provider edits.'),
   help('Review and recover','Repair previews bind to current configuration hashes. Apply verifies configuration and website health; failures restore the prior state. Schedule reviewed changes in Maintenance queue. Subsequent edits stop stale plans and recovery.'),
   help('Delegate carefully','Existing administrators remain protected. Read-only analysts, change proposers and website-scoped viewers are enforced by the management gateway. No user is delegated automatically.'),
   help('Protect recovery bundles','Recovery exports use authenticated encryption. Keep the passphrase separately. Private keys, application databases and IP-ban state are excluded. Restore previews require this server and matching release metadata.')
  ]},
  {label:'Server notes',nodes:[serverNotes]}
 ]);
 fetch('guide.cgi',{cache:'no-store'}).then(async response=>{
  if(!response.ok)throw Error('The server operator notes could not be loaded.');
  const text=await response.text();serverNotes.replaceChildren(el('pre',{class:'code guide-notes'},text.slice(0,100000)));
 }).catch(error=>serverNotes.replaceChildren(el('p',{class:'notice warn'},error.message)));
}
document.querySelector('.operator-guide-launch')?.addEventListener('click',showOperatorGuide);
})();

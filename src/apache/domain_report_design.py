"""One customer-facing report layout for HTML mail and PDF attachments."""
from html import escape
from io import BytesIO
from pathlib import Path

INK='#173047';TEAL='#087F75';MUTED='#64748B';LIGHT='#F1F7F8';LINE='#DFE8ED'
SECURITY_NOTICE='We work continuously to protect our hosting platform and respond to relevant security updates and emerging threats. These measures reduce risk but cannot guarantee complete security against evolving attacks, including automated and AI-assisted threats. Website application maintenance, including WordPress, plugins, themes and custom code, remains the responsibility of your web developer.'
def h(value):return escape(str(value),quote=True)
def period(r):return r['since']+' to '+r['until']+' (UTC)'
def outcome(e):return e.get('outcome','Detection recorded')

def enabled_protections(r):return [p for p in r.get('protections',[]) if p.get('status','').startswith('Enabled')]

ACTIVITY_GROUPS=(('blocked','Blocked attacks','blocked'),('detected','WAF detections - not blocked','detected'),('auth','Rejected login attempts','logins'),('application','Application failures','applications'))

def grouped_activity(r):
 def group(e):return e.get('group') or {'WAF blocked':'blocked','Login rejected':'auth','Application failed':'application'}.get(e.get('outcome'),'detected')
 counts={key:r['metrics'].get(metric,0) for key,_,metric in ACTIVITY_GROUPS}
 counts['detected']=r['metrics'].get('detected',max(0,r['metrics']['events']-r['metrics']['blocked']-r['metrics']['logins']-r['metrics']['applications']))
 return [(title,counts[key],[e for e in r['events'] if group(e)==key]) for key,title,_ in ACTIVITY_GROUPS]

def preparer_rows(r):
 prepared=r.get('prepared_by')
 if not prepared:return []
 rows=[('Prepared by',prepared['organisation'])]
 if prepared.get('name'):rows.append(('Name / role',prepared['name']))
 rows.extend([('Contact',prepared['email']),('Prepared on',r['generated']+' UTC')])
 return rows

def html_report(r,url=None):
 def section(title,body):return '<h2 style="margin:28px 0 12px;font-size:17px;color:'+INK+'">'+h(title)+'</h2>'+body
 def table(head,rows):
  if not rows:return '<p style="color:'+MUTED+';font-size:12px">No records available for this section.</p>'
  return '<table width="100%" cellspacing="0" cellpadding="0" style="border:1px solid '+LINE+';border-collapse:collapse;font-size:11px;line-height:1.7"><tr>'+''.join('<th align="left" style="padding:10px;background:'+LIGHT+';color:'+MUTED+'">'+h(x)+'</th>' for x in head)+'</tr>'+''.join('<tr>'+''.join('<td valign="top" style="padding:10px;border-top:1px solid '+LINE+';overflow-wrap:anywhere">'+h(x).replace('\n','<br>')+'</td>' for x in row)+'</tr>' for row in rows)+'</table>'
 m=r['metrics'];cards='<table width="100%" cellspacing="6"><tr>'+''.join('<td width="33%" style="padding:18px 10px;border-radius:9px;background:'+LIGHT+';text-align:center"><div style="font-size:28px;font-weight:bold;color:'+TEAL+'">'+h(value)+'</div><div style="margin-top:6px;font-size:10px;color:'+MUTED+'">'+h(label)+'</div></td>' for label,value in [('Security events',m['events']),('WAF blocks',m['blocked']),('Client IPs',m['ips'])])+'</tr></table>'
 intro='<p style="color:'+MUTED+';font-size:12px;line-height:1.8">'+h(r['site']['app_type'])+' · PHP '+h(r['site']['php'] or 'Not detected')+' · Baseline WAF: <strong>'+h(r['site']['mode'])+'</strong><br>'+h(period(r))+'</p>'
 notes=section('Recommended next steps','<ul style="font-size:12px;color:'+INK+';line-height:1.8;padding-left:20px">'+''.join('<li>'+h(v)+'</li>' for v in r['recommendations'])+'</ul>') if r['recommendations'] else section('Current assessment','<p style="font-size:12px;color:'+MUTED+'">No issue was flagged by the available checks. This is not a guarantee that every request or website component is secure.</p>')
 prepared=r.get('prepared_by',{})
 signature=''
 if prepared:
  signature='<div style="margin:15px 0 22px;border-left:3px solid '+TEAL+';padding:16px 18px;background:'+LIGHT+';border-radius:0 8px 8px 0"><div style="font-size:10px;letter-spacing:1px;color:'+TEAL+';font-weight:bold">PREPARED BY</div><div style="font-size:16px;margin:7px 0;color:'+INK+';font-weight:bold">'+h(prepared['organisation'])+'</div>'
  if prepared.get('name'):signature+='<div style="font-size:12px;line-height:1.8">'+h(prepared['name'])+'</div>'
  signature+='<div style="font-size:12px;line-height:1.8"><a style="color:'+TEAL+';text-decoration:none" href="mailto:'+h(prepared['email'])+'">'+h(prepared['email'])+'</a></div><div style="font-size:10px;color:'+MUTED+';margin-top:7px">Prepared '+h(r['generated'])+' UTC</div></div>'
  if prepared.get('notes'):signature+='<div style="margin:0 0 24px"><div style="font-size:11px;font-weight:bold;color:'+INK+';margin-bottom:8px">A note from your support team</div><p style="font-size:12px;line-height:1.8;margin:0;color:'+INK+'">'+h(prepared['notes']).replace('\n','<br>')+'</p></div>'
 body=intro+signature+cards+notes
 body+=section('Attack and failure summary',table(['Category','Observed events'],[(v['name'],v['count']) for v in r['categories']]))
 body+=table(['Outcome','Events in reporting period'],[(title,count) for title,count,_ in grouped_activity(r)])
 if m.get('unparsed_times'):body+='<p style="font-size:12px;color:#A83232">'+h(m['unparsed_times'])+' retained events have unreadable timestamps and could not be placed within this reporting period.</p>'
 body+='<p style="font-size:11px;color:'+MUTED+'">The activity below is recorded for this website within the selected reporting period. Detections and failed logins are not confirmed WAF blocks. Samples include each activity type so login floods do not hide attacks.</p>'
 for title,count,rows in grouped_activity(r):
  if not count:continue
  body+=section(title+' ('+str(count)+')','<p style="font-size:11px;color:'+MUTED+'">Showing '+str(min(4,len(rows)))+' recent records. The PDF contains the larger sample.</p>'+table(['Time (UTC) / client','Request / rules','Result / security action'],[(e['time']+'\n'+e['ip'],e['category']+'\n'+e['path']+'\nRules: '+(', '.join(e['rules']) or 'Not recorded'),e['outcome']+'\nHTTP '+str(e['status'])+'\n'+'; '.join(e['actions'])) for e in rows[:4]]))
 protections=enabled_protections(r)
 body+=section('Enabled protection modules',table(['Protection','Status','What it does'],[(p['name'],p['status'],p.get('description','')) for p in protections]) if protections else '<p style="font-size:12px;color:'+MUTED+'">No enabled dashboard protection modules were recorded for this website.</p>')
 body+='<p style="font-size:10px;color:'+MUTED+'">Only confirmed enabled dashboard modules are listed. Inherited server controls and application security may also apply.</p>'
 body+=section('Hosting and PHP patch details',table(['Hosting aspect','Domain configuration / installed version'],r.get('hosting_rows',[])))
 health=r.get('health')
 body+=section('Website health',table(['Check','Result'],health_rows(health)))
 body+=section('Software status',table(['Component','Installed / available'],r['software_rows']))
 body+=section('Recent changes',table(['Time (UTC)','Change'],[(v['time'],v['action']) for v in r['changes'][:12]]))
 body+=section('Scoped rule exceptions',table(['Path','Rule','Expiry'],[(v['path'],v['rule'],v['expiry']) for v in r['exceptions']]))
 body+=section('Security and maintenance responsibilities','<p style="font-size:12px;line-height:1.9;color:'+MUTED+'">'+h(SECURITY_NOTICE)+'</p>')
 footer='Statistics cover indexed events retained for this domain and its www alias. Details are sampled; configuration, hosting, health, software and ban states are snapshots as of their recorded times. Credentials, usernames, cookies, query strings, request bodies, private hosting paths and other domains are excluded.'
 return '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>'+h(r['host'])+' security report</title></head><body style="margin:0;background:#EDF2F6;font-family:Arial,Helvetica,sans-serif;color:'+INK+'"><table width="100%" cellspacing="0" cellpadding="0"><tr><td align="center" style="padding:30px 12px"><table width="700" cellspacing="0" cellpadding="0" style="max-width:700px;width:100%;background:white;border:1px solid '+LINE+';border-radius:14px;overflow:hidden"><tr><td style="padding:29px;background:'+INK+';color:white"><div style="font-size:10px;letter-spacing:1.8px;color:#8DD4CB">WEBSITE PROTECTION / CUSTOMER REPORT</div><h1 style="font-size:26px;line-height:1.4;margin:13px 0 7px">'+h(r['host'])+'</h1><div style="font-size:12px;color:#C3D7E0">Security activity and protection review</div></td></tr><tr><td style="padding:25px 28px">'+body+'</td></tr><tr><td style="padding:22px 28px;background:'+LIGHT+';font-size:10px;line-height:1.9;color:'+MUTED+'">'+h(footer)+'<br>Generated '+h(r['generated'])+' UTC · Report '+h(r['id'][:12])+'</td></tr></table></td></tr></table></body></html>'

def health_rows(health):
 if not health:return [('Latest check','Not yet checked')]
 rows=[('Last checked',health['time']),('Overall result','No checked failures' if health['healthy'] else 'Needs attention')]
 rows.extend((c['path'],'HTTP '+str(c['status'])+(' · '+str(c.get('elapsed_ms',0))+' ms')) for c in health['checks'])
 cert=health.get('certificate',{})
 rows.append(('TLS certificate',str(cert.get('days_left','?'))+' days remaining' if cert.get('valid') else 'Verification failed'))
 return rows

def pdf_report(r):
 from reportlab.lib import colors
 from reportlab.lib.styles import ParagraphStyle
 from reportlab.lib.enums import TA_LEFT
 from reportlab.lib.pagesizes import A4
 from reportlab.platypus import SimpleDocTemplate,Paragraph,Spacer,Table,TableStyle,PageBreak,KeepTogether
 from reportlab.pdfbase import pdfmetrics
 from reportlab.pdfbase.ttfonts import TTFont
 font='Helvetica';bold='Helvetica-Bold'
 for directory in [Path('/usr/share/fonts/truetype/dejavu'),Path('C:/Windows/Fonts')]:
  normal=directory/('DejaVuSans.ttf' if directory.name=='dejavu' else 'arial.ttf');heavy=directory/('DejaVuSans-Bold.ttf' if directory.name=='dejavu' else 'arialbd.ttf')
  if normal.is_file() and heavy.is_file():
   if 'ReportSans' not in pdfmetrics.getRegisteredFontNames():pdfmetrics.registerFont(TTFont('ReportSans',str(normal)));pdfmetrics.registerFont(TTFont('ReportSansBold',str(heavy)))
   font='ReportSans';bold='ReportSansBold';break
 width=A4[0]-88;stream=BytesIO()
 styles={name:ParagraphStyle(name,fontName=bold if name in ('title','section','label') else font,fontSize=size,leading=leading,textColor=colors.HexColor(color),spaceAfter=after,wordWrap='LTR',keepWithNext=name=='section') for name,size,leading,color,after in [('title',25,32,INK,10),('section',13,18,INK,9),('label',8,12,TEAL,8),('body',9,15,INK,8),('small',7.5,12,MUTED,6),('cell',8,12,INK,0)]}
 def p(value,style='body'):return Paragraph(h(value).replace('\n','<br/>'),styles[style])
 story=[]
 def section(title):story.extend([Spacer(1,15),p(title,'section')])
 def table(headers,rows,widths=None):
  if not rows:story.append(p('No records available.','small'));return
  data=[[p(v,'label') for v in headers]]+[[p(v,'cell') for v in row] for row in rows]
  t=Table(data,colWidths=widths or [width/len(headers)]*len(headers),repeatRows=1,hAlign='LEFT')
  t.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),colors.HexColor(LIGHT)),('LINEBELOW',(0,0),(-1,0),.6,colors.HexColor(LINE)),('LINEBELOW',(0,1),(-1,-1),.35,colors.HexColor(LINE)),('TOPPADDING',(0,0),(-1,-1),9),('BOTTOMPADDING',(0,0),(-1,-1),9),('LEFTPADDING',(0,0),(-1,-1),10),('RIGHTPADDING',(0,0),(-1,-1),10),('VALIGN',(0,0),(-1,-1),'TOP')]))
  story.append(t)
 story+=[Spacer(1,9),p(('SAMPLE / ' if r.get('sample') else '')+'CUSTOMER SECURITY REPORT','label'),p(r['host'],'title'),p('Website protection, activity and recommended next steps','body'),p(period(r),'small'),Spacer(1,10)]
 if r.get('prepared_by'):
  table(['Report prepared by','Details'],preparer_rows(r),[width*.29,width*.71]);story.append(Spacer(1,14))
  if r['prepared_by'].get('notes'):story.extend([p('A note from your support team','section'),p(r['prepared_by']['notes']),Spacer(1,8)])
 m=r['metrics'];cards=Table([[p(str(m[k]),'title') for k in ('events','blocked','ips')],[p(label,'label') for label in ('SECURITY EVENTS','WAF BLOCKS','CLIENT IPS')]],colWidths=[width/3]*3)
 cards.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,-1),colors.HexColor(LIGHT)),('BOX',(0,0),(-1,-1),.5,colors.HexColor(LINE)),('LEFTPADDING',(0,0),(-1,-1),15),('TOPPADDING',(0,0),(-1,0),14),('BOTTOMPADDING',(0,1),(-1,1),12)]));story.append(cards)
 section('Website at a glance')
 table(['Application','PHP','Baseline WAF'],[[r['site']['app_type'],r['site']['php'] or 'Not detected',r['site']['mode']]])
 section('Recommended next steps')
 for i,note in enumerate(r['recommendations'] or ['No issue was flagged by the available checks. Continue reviewing updates, health and security activity.'],1):story.append(p(str(i)+'. '+note))
 story.append(p('A detection is not proof of compromise. The enabled protection modules are described later in this report; inherited server and application security may also apply.','small'))
 story.append(PageBreak());section('Attack and failure summary')
 table(['Outcome','Events in reporting period'],[(title,count) for title,count,_ in grouped_activity(r)],[width*.73,width*.27])
 section('Detection categories')
 table(['Category','Observed events'],[(v['name'],v['count']) for v in r['categories']],[width*.75,width*.25])
 if m.get('unparsed_times'):story.append(p(str(m['unparsed_times'])+' retained events have unreadable timestamps and could not be placed within this reporting period.','small'))
 story.append(p('Recorded security activity for this website and reporting period. Up to 40 recent records are sampled across all activity types. Failed logins and non-blocking detections are distinct from confirmed WAF interruptions.','small'))
 for title,count,events in grouped_activity(r):
  if not count:continue
  heading=[Spacer(1,15),p(title+' ('+str(count)+')','section'),p('Showing '+str(len(events))+' recent records from '+str(count)+' in the reporting period.','small')]
  for i,event in enumerate(events,1):
   items=[p(str(i)+'. '+event['category'],'section'),p(event['time']+' UTC | '+event['outcome']+' | HTTP '+str(event['status']),'small'),p('Path: '+event['path'],'cell'),p('Client IP: '+event['ip'],'cell'),p('Rules: '+(', '.join(event['rules']) or 'Not recorded'),'small'),p('Action: '+'; '.join(event['actions']),'small'),Spacer(1,10)]
   story.append(KeepTogether((heading if i==1 else [])+items))
  if not events:story.extend(heading)
 if not r['events']:story.append(p('No indexed events were found in this reporting period.','small'))
 story.append(PageBreak());section('Enabled protection modules')
 protections=enabled_protections(r)
 if protections:table(['Protection','Status','What it does'],[(v['name'],v['status'],v.get('description','')) for v in protections],[width*.28,width*.17,width*.55])
 else:story.append(p('No enabled dashboard protection modules were recorded for this website.','small'))
 story.append(p('Only confirmed enabled dashboard modules are listed. Inherited server controls and application security may also apply.','small'))
 section('Hosting and PHP patch details');table(['Hosting aspect','Domain configuration / installed version'],r.get('hosting_rows',[]),[width*.40,width*.60])
 section('Latest health checks');table(['Check','Result'],health_rows(r.get('health')),[width*.43,width*.57])
 section('Software inventory');table(['Component','Installed / available'],r['software_rows'],[width*.45,width*.55])
 section('Recent changes');table(['Time (UTC)','Action'],[(v['time'],v['action']) for v in r['changes']],[width*.32,width*.68])
 section('Scoped rule exceptions');table(['Path','Rule','Expiry'],[(v['path'],v['rule'],v['expiry']) for v in r['exceptions']],[width*.5,width*.2,width*.3])
 section('About this report')
 story.append(p('Security and maintenance responsibilities','section'));story.append(p(SECURITY_NOTICE))
 story.append(p('Counts use retained, indexed records for this domain and its www alias. Configuration, health, software and active-ban states are snapshots, not proof that every request was inspected or every vulnerability is covered. Health and software timestamps identify their freshness. Credentials, usernames, query strings, request bodies, private file paths and other domains are excluded.','small'))
 def page(canvas,doc):
  canvas.saveState();canvas.setFillColor(colors.HexColor(TEAL));canvas.rect(0,A4[1]-8,A4[0],8,fill=1,stroke=0)
  canvas.setFont(font,7);canvas.setFillColor(colors.HexColor(MUTED));canvas.drawString(44,24,r['host']+' | '+r['generated']+' UTC');canvas.drawRightString(A4[0]-44,24,'Report '+r['id'][:8]+' | Page '+str(doc.page));canvas.restoreState()
 doc=SimpleDocTemplate(stream,pagesize=A4,rightMargin=44,leftMargin=44,topMargin=38,bottomMargin=47,title=r['host']+' - Website security report',author=r.get('prepared_by',{}).get('organisation','Website Protection Dashboard'))
 doc.build(story,onFirstPage=page,onLaterPages=page);return stream.getvalue()

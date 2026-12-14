import unittest,tempfile,json,sqlite3,sys,types,os,pwd,time,base64,hmac,hashlib
from pathlib import Path
from unittest.mock import patch
import dashboard_ops as ops
import manage

class OperationsTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name);self.old=manage.D;manage.D=self.root
    def tearDown(self):manage.D=self.old;ops.PENDING_CURSORS.clear();self.temp.cleanup()
    def event(self,n,host='example.com',verified=False,blocked=False):
        x={'id':str(n),'host':host,'ip':'192.0.2.45','blocked':blocked,'time':'2026-12-09','status':403 if blocked else 200,'path':'/wp-admin/admin-ajax.php','rules':[{'id':'942100','argument':'content'}],'evidence':{'method':'POST','action':'editpost'}}
        if verified:x.update(verified_user='editor',user_id=12,identity_verified=True)
        return x
    def seed(self,count):
        c=manage.db()
        for n in range(count):
            x=self.event(n);c.execute('INSERT INTO events VALUES(?,?,?,?,?)',(x['id'],x['host'],x['ip'],0,json.dumps(x)))
        c.commit();c.close()
    def test_pagination_bound_and_no_duplicate(self):
        self.seed(211);a=ops.events(manage,limit=999999);b=ops.events(manage,before=a['next']);c=ops.events(manage,before=b['next'])
        self.assertEqual([len(x['events']) for x in (a,b,c)],[100,100,11]);self.assertEqual(len({e['id'] for p in (a,b,c) for e in p['events']}),211)
    def test_host_scope(self):
        self.seed(5);self.assertEqual(ops.events(manage,'other.example')['events'],[])
        self.assertEqual(len(ops.events(manage,'www.example.com')['events']),5)
    def test_recent_totals_are_bounded(self):
        self.seed(150);rows,totals=ops.recent(manage);self.assertEqual(totals['matched'],100);self.assertIn('window',totals['scope'])
    def test_partial_transaction_retried_and_incremental(self):
        p=self.root/'audit.log';p.write_text('--abc-A--\nfirst\n--abc-Z--\n--def-A--\npartial')
        raw=ops.tail_incremental(p,self.root);self.assertNotIn('partial',raw);ops.flush_cursors(manage)
        with p.open('a') as f:f.write('\n--def-Z--\n')
        raw=ops.tail_incremental(p,self.root);self.assertIn('partial',raw);self.assertNotIn('first',raw)
    def test_log_rotation_restarts_cursor(self):
        p=self.root/'audit.log';p.write_text('--abc-A--\nfirst\n--abc-Z--\n');ops.tail_incremental(p,self.root);ops.flush_cursors(manage)
        p.rename(self.root/'old');p.write_text('--def-A--\nsecond\n--def-Z--\n');self.assertIn('second',ops.tail_incremental(p,self.root))
    def test_clear_preserves_blocks_and_exclusions(self):
        self.seed(4);protected=['manual-ip-blocks.json','exclusions.json','security-bans.json','dashboard-history.jsonl']
        for name in protected:(self.root/name).write_text('KEEP EXACTLY')
        audit=self.root/'log/apache2/audit.log';audit.parent.mkdir(parents=True);audit.write_text('old raw log');auth=self.root/'log/auth.log';auth.write_text('old auth')
        with patch.object(ops,'AUDIT_LOG',audit),patch.object(ops,'AUTH_LOG',auth),patch.object(manage.sites,'scoped',return_value=[]),patch.object(manage,'audit'):
            ops.clear_history(manage,{'text':'CLEAR EVENT HISTORY','enabled':'0'})
        self.assertEqual(ops.events(manage)['events'],[]);self.assertEqual(audit.read_text(),'old raw log')
        for name in protected:self.assertEqual((self.root/name).read_text(),'KEEP EXACTLY')
    def test_clear_requires_exact_confirmation(self):
        with self.assertRaises(ValueError):ops.clear_history(manage,{'text':'clear'})
    def test_automatic_allow_rejects_unverified_and_nonblocked(self):
        c=manage.db();x=self.event(1,verified=False,blocked=True);c.execute('INSERT INTO events VALUES(?,?,?,?,?)',('1',x['host'],x['ip'],1,json.dumps(x)));c.commit();c.close()
        with patch.object(manage.helpers,'reason'):
            with self.assertRaises(ValueError):ops.dispatch(manage,{'action':'allow-verified-request','id':'1','domain':'example.com','rule':'942100'})
    def test_allow_is_derived_from_event_not_submitted_path(self):
        c=manage.db();x=self.event(1,verified=True,blocked=True);c.execute('INSERT INTO events VALUES(?,?,?,?,?)',('1',x['host'],x['ip'],1,json.dumps(x)));c.commit();c.close()
        req={'action':'allow-verified-request','id':'1','domain':'example.com','rule':'942100','reason':'Confirmed editor save','path':'/evil'}
        with patch.object(manage.helpers,'reason'),patch.object(manage,'catalog',return_value=[{'id':'942100','phase':'2'}]),patch.object(manage,'commit',side_effect=lambda files,req:files):
            result=ops.dispatch(manage,req)
        rule=json.loads(result[self.root/'exclusions.json'])[0]
        self.assertEqual(rule['path'],x['path']);self.assertEqual(rule['method'],'POST');self.assertEqual(rule['action'],'editpost');self.assertEqual(rule['arg'],'content')
    def test_action_exclusion_phase_and_chain(self):
        text=manage.render_exceptions([{'domain':'example.com','path':'/wp-admin/admin-ajax.php','rule':'942100','arg':'content','method':'POST','action':'editpost','reason':'Save post'}])
        for value in ('phase:2','REQUEST_METHOD','ARGS:action','ruleRemoveTargetById=942100;ARGS:content'):self.assertIn(value,text)
        self.assertNotIn('ctl:ruleEngine=Off',text)
    def test_unsigned_cookie_does_not_verify_identity(self):
        import wordpress_identity as identity
        self.assertIsNone(identity.verify_audit_identity('example.com','Cookie: wordpress_logged_in_x=fake',True,'invalid',self.root))
    def test_snapshot_metadata_skips_large_configuration_contents(self):
        p=self.root/'snapshot.json';p.write_text(json.dumps({'id':'test','host':'example.com','time':'today','action':'security-save','before':{'large':'x'*5000000},'failed':True},indent=2))
        result=ops.metadata(p,('id','host','time','action','failed'))
        self.assertEqual(result,{'id':'test','host':'example.com','time':'today','action':'security-save','failed':True})
    def test_change_index_returns_only_host_and_successful_checkpoints(self):
        folder=self.root/'security-changes';folder.mkdir()
        for n in range(4):
            row={'id':str(n),'host':'example.com' if n<3 else 'other.example','time':str(n),'action':'security-save','admin':'test','failed':n==2,'before':{'config':'retained'}}
            (folder/(str(n)+'.json')).write_text(json.dumps(row,indent=2))
        result=ops.index_changes(self.root);self.assertEqual(result['indexed'],4)
        self.assertEqual([x['id'] for x in ops.change_list(self.root,'example.com')],['1','0'])
    def test_signed_observer_accepts_only_valid_site_signature(self):
        import authenticated_activity as auth
        key='test-only-key';(self.root/'authenticated-observers.json').write_text(json.dumps({'example.com':{'key':key}}))
        x={'host':'example.com','ip':'192.0.2.45','time':int(time.time()),'verified_user':'editor','user_id':12,'path':'/wp-admin/','status':200,'event':'signed-test'}
        data=base64.b64encode(json.dumps(x).encode());signature=hmac.new(key.encode(),data,hashlib.sha256).hexdigest()
        log=self.root/'auth.log';log.write_bytes(b'Dec 9 waf-user-activity: authenticated_v2 '+data+b' '+signature.encode()+b'\nDec 9 waf-user-activity: authenticated_v2 '+data+b' '+b'0'*64+b'\n')
        with patch.object(auth,'AUTH_LOG',log):rows=auth.read_failures(self.root)
        self.assertEqual(len(rows),1);self.assertEqual(rows[0]['verified_user'],'editor');self.assertEqual(rows[0]['kind'],'user')
    def test_owner_profile_rolls_back_rejected_fpm_configuration(self):
        owner=pwd.getpwnam('nobody');root=self.root/'site';root.mkdir();(root/'wp-content').mkdir();(root/'wp-config.php').write_text('<?php')
        for p in (root,root/'wp-content',root/'wp-config.php'):os.chown(p,owner.pw_uid,owner.pw_gid)
        pool=self.root/'pool.conf';old='[test]\nuser = www-data\ngroup = www-data\n';pool.write_text(old)
        policy=self.root/'policy.json';original=json.dumps({'sites':[]});policy.write_text(original)
        info={'selected_pool':{'path':str(pool),'version':'8.4','user':'www-data','group':'www-data'},'pool_id':'123'}
        site={'domain':'example.com','docroot':str(root),'user':'nobody'}
        req={'action':'site-runtime-owner-apply','base_hash':manage.helpers.digest(old)}
        result=types.SimpleNamespace(returncode=1)
        with patch.object(ops,'runtime',return_value=info),patch.object(ops,'probe',return_value={'actual':{'uid':pwd.getpwnam('www-data').pw_uid}}),patch.object(ops,'ISOLATION_POLICY',policy),patch.object(manage.core,'run',return_value=result):
            with self.assertRaisesRegex(ValueError,'rejected'):ops.native_owner(manage,site,req)
        self.assertEqual(pool.read_text(),old);self.assertEqual(policy.read_text(),original)
    def test_owner_profile_rejects_stale_preview(self):
        owner=pwd.getpwnam('nobody');root=self.root/'site';root.mkdir();(root/'wp-content').mkdir();(root/'wp-config.php').write_text('<?php')
        for p in (root,root/'wp-content',root/'wp-config.php'):os.chown(p,owner.pw_uid,owner.pw_gid)
        pool=self.root/'pool';pool.write_text('user = www-data\ngroup = www-data\n')
        with patch.object(ops,'runtime',return_value={'selected_pool':{'path':str(pool),'user':'www-data','group':'www-data'}}):
            with self.assertRaisesRegex(ValueError,'changed'):ops.native_owner(manage,{'domain':'example.com','docroot':str(root),'user':'nobody'},{'action':'site-runtime-owner-apply','base_hash':'stale'})
    def test_http_probe_uses_local_vhost_binding_and_canonical_alias(self):
        root=self.root/'web';root.mkdir();config=self.root/'vhost';config.write_text('<VirtualHost 192.0.2.10:443>\n</VirtualHost>')
        site={'domain':'example.com','hosts':['example.com','www.example.com'],'user':'root','docroot':str(root),'config':str(config)}
        calls=[]
        def fake(args,**kwargs):
            calls.append(args)
            if args[0]=='ip':return types.SimpleNamespace(returncode=0,stdout=json.dumps([{'addr_info':[{'local':'192.0.2.10'}]}]))
            return types.SimpleNamespace(returncode=0,stdout=json.dumps({'php':'8.4','sapi':'fpm-fcgi','uid':0}).encode() if args[-1].startswith('https://www.') else b'Canonical redirect')
        with patch.object(ops.subprocess,'run',side_effect=fake):result=ops.probe(site)
        self.assertEqual(result['host_checked'],'www.example.com');self.assertIn('www.example.com:443:192.0.2.10',calls[-1]);self.assertEqual(list(root.glob('waf-check-*')),[])
    def test_primary_fcgid_version_ignores_legacy_extension_aliases(self):
        import site_facts
        config='FCGIWrapper /home/example/fcgi-bin/php8.4.fcgi .php\nFCGIWrapper /home/example/fcgi-bin/php5.6.fcgi .php5.6\n'
        paths,versions=site_facts.primary_fcgid(config)
        self.assertEqual(versions,{'8.4'});self.assertEqual(paths,['/home/example/fcgi-bin/php8.4.fcgi'])

if __name__=='__main__':unittest.main()

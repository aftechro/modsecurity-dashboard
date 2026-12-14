import unittest,tempfile,json,os,types,copy
from pathlib import Path
from unittest.mock import patch
import manage,dashboard_ops as ops,wp_troubleshoot as wp

class WordPressDiagnosticsTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name);self.old=manage.D;manage.D=self.root/'state';manage.D.mkdir()
        self.web=self.root/'web';self.web.mkdir();self.config=self.web/'wp-config.php';self.config.write_text("<?php\ndefine('DISALLOW_FILE_MODS', false);\ndefine('DISALLOW_FILE_EDIT', true);\n")
        self.apache=self.root/'apache.conf';self.apache.write_text('<VirtualHost 192.0.2.10:443>\n DocumentRoot '+str(self.web)+'\n</VirtualHost>')
        self.site={'domain':'example.com','user':'root','docroot':str(self.web),'home':str(self.root),'config':str(self.apache),'hosts':['example.com','www.example.com']}
        self.info={'uid':0,'owner':'root','selected_pool':None,'pools':[],'pool_id':'123','configured_mode':'fcgid'}
        self.actual={'php':'8.4.28','sapi':'cgi-fcgi','uid':0,'user':'root','document_writable':True,'wp_content_writable':True,'session_writable':True,'tmp_writable':True,'sessions':'/private/sessions','tmp':'/tmp','wordpress_loaded':True,'wordpress_version':'6.8','filesystem_method':'direct','file_modifications_allowed':True,'constants':{'DISALLOW_FILE_MODS':False,'DISALLOW_FILE_EDIT':True},'paths':{'root':{'writable':True},'wp-content':{'writable':True}},'php_settings':{'memory_limit':'512M','max_input_vars':'5000','max_execution_time':'0'},'update_connectivity':{'ok':True,'status':200},'extensions':{'gd':True},'active_plugins':['elementor/elementor.php']}
    def tearDown(self):manage.D=self.old;self.tmp.cleanup()
    def check(self,issue='updates',actual=None,http=None):
        with patch.object(manage,'get_site',return_value=self.site),patch.object(manage.sites,'scoped',return_value=[]),patch.object(ops,'runtime',return_value=self.info),patch.object(ops,'probe',return_value={'ok':True,'actual':actual or self.actual,'host_checked':'example.com','scheme_checked':'https'}),patch.object(ops,'events',return_value={'events':[]}),patch.object(wp,'http_check',side_effect=http or (lambda s,h,scheme,p,**kwargs:{'path':p,'status':400 if 'ajax' in p else 200,'curl_exit':0,'headers':{}})):
            return wp.check(manage,{'domain':'example.com','mode':issue})
    def test_constant_parser_ignores_comments(self):
        text="<?php\n// define('DISALLOW_FILE_MODS', true);\n/* define('FS_METHOD', 'ssh2'); */\ndefine('DISALLOW_FILE_MODS', false);\n"
        defs=wp.definitions(text);self.assertIs(defs['DISALLOW_FILE_MODS']['value'],False);self.assertNotIn('FS_METHOD',defs)
        start,end=defs['DISALLOW_FILE_MODS']['span'];self.assertEqual(text[start:end],'false')
    def test_ambiguous_constant_is_not_auto_editable(self):
        defs=wp.definitions("<?php define('DISALLOW_FILE_MODS', true); define('DISALLOW_FILE_MODS', false);")
        self.assertTrue(defs['DISALLOW_FILE_MODS']['dynamic'])
    def test_builtin_file_editor_is_not_treated_as_elementor_block(self):
        report=self.check('elementor');finding=next(f for f in report['findings'] if f['id']=='file-edit')
        self.assertEqual(finding['status'],'info');self.assertNotIn('fix',finding);self.assertFalse(any(f.get('fix',{}).get('id')=='enable-updates' for f in report['findings']))
    def test_modifications_block_has_specific_fix(self):
        self.config.write_text("<?php define('DISALLOW_FILE_MODS',true); define('DISALLOW_FILE_EDIT',true);")
        actual=copy.deepcopy(self.actual);actual['constants']['DISALLOW_FILE_MODS']=True
        report=self.check(actual=actual);finding=next(f for f in report['findings'] if f['id']=='file-mods')
        self.assertEqual(finding['status'],'problem');self.assertEqual(finding['fix']['id'],'enable-updates')
    def test_report_does_not_expose_private_plans(self):
        report=self.check();self.assertFalse(any(k.startswith('_') for k in report));self.assertNotIn('DB_PASSWORD',json.dumps(report))
    def test_enabling_updates_preserves_code_editor_block(self):
        old="<?php\ndefine('DB_PASSWORD', 'TEST_ONLY_SECRET');\ndefine('DISALLOW_FILE_MODS', true);\n";self.config.write_text(old)
        backup=self.root/'backup';backup.mkdir()
        with patch.object(ops,'probe',return_value={'actual':self.actual}),patch('subprocess.run',return_value=types.SimpleNamespace(returncode=0)):
            wp.patch_flag(manage,self.site,{},'enable-updates',backup)
        defs=wp.definitions(self.config.read_text());self.assertIs(defs['DISALLOW_FILE_MODS']['value'],False);self.assertIs(defs['DISALLOW_FILE_EDIT']['value'],True)
        self.assertEqual((backup/'wp-config-before.php').read_text(),old);self.assertIn('TEST_ONLY_SECRET',self.config.read_text())
    def test_config_syntax_failure_restores_original(self):
        old="<?php define('DISALLOW_FILE_MODS', true);";self.config.write_text(old);backup=self.root/'backup';backup.mkdir()
        with patch.object(ops,'probe',return_value={'actual':self.actual}),patch('subprocess.run',return_value=types.SimpleNamespace(returncode=1)):
            with self.assertRaisesRegex(ValueError,'syntax'):wp.patch_flag(manage,self.site,{},'enable-updates',backup)
        self.assertEqual(self.config.read_text(),old)
    def test_repair_rejects_configuration_changed_after_check(self):
        report=self.check();p=manage.D/'troubleshooting'/(report['id']+'.json');raw=json.loads(p.read_text());raw['findings'].append({'fix':{'id':'enable-updates'}});p.write_text(json.dumps(raw));self.config.write_text('<?php // changed')
        with self.assertRaisesRegex(ValueError,'changed'):wp.apply(manage,{'id':report['id'],'domain':'example.com','rule':'enable-updates'})
    def test_unproposed_repair_is_rejected(self):
        report=self.check()
        with self.assertRaisesRegex(ValueError,'not proposed'):wp.apply(manage,{'id':report['id'],'domain':'example.com','rule':'disable-all-security'})
    def test_reports_are_bound_to_the_website(self):
        report=self.check()
        with self.assertRaisesRegex(ValueError,'Rerun'):wp.apply(manage,{'id':report['id'],'domain':'other.example','rule':'enable-updates'})
    def test_php_profile_preserves_higher_and_unlimited_settings(self):
        pool=self.root/'pool';old='[test]\nuser=root\n';pool.write_text(old);info={**self.info,'selected_pool':{'path':str(pool),'version':'8.4'}};backup=self.root/'backup';backup.mkdir()
        with patch.object(ops,'runtime',return_value=info),patch.object(ops,'probe',return_value={'actual':self.actual}),patch.object(manage.core,'run') as command:
            result=wp.repair_php_limits(manage,self.site,backup)
        self.assertEqual(pool.read_text(),old);command.assert_not_called();self.assertIn('no reload',result['message'])
    def test_rejected_pool_profile_does_not_reload_php(self):
        pool=self.root/'pool';old='[test]\nuser=root\nphp_admin_value[memory_limit] = 128M\n';pool.write_text(old);info={**self.info,'selected_pool':{'path':str(pool),'version':'8.4'}};backup=self.root/'backup';backup.mkdir();actual=copy.deepcopy(self.actual);actual['php_settings']['memory_limit']='128M'
        with patch.object(ops,'runtime',return_value=info),patch.object(ops,'probe',return_value={'actual':actual}),patch.object(manage.core,'run',return_value=types.SimpleNamespace(returncode=1)) as command:
            with self.assertRaisesRegex(ValueError,'rejected'):wp.repair_php_limits(manage,self.site,backup)
        self.assertEqual(pool.read_text(),old);self.assertEqual(command.call_count,1)
    def test_handler_profile_uses_primary_fcgid_wrapper(self):
        old=self.apache.read_text().replace('</VirtualHost>','FCGIWrapper /home/test/php8.4.fcgi .php\nFCGIWrapper /home/test/php5.6.fcgi .php5.6\n</VirtualHost>');self.apache.write_text(old);site={**self.site,'user':'nobody'}
        with patch.object(ops,'runtime',return_value=self.info):plan=ops.handler_profile(manage,site,{'action':'site-handler-plan'})
        self.assertEqual(plan['php'],'8.4');self.assertIn('SetHandler "fcgid-script"',plan['draft']);self.assertEqual(self.apache.read_text(),old)
    def test_stale_handler_profile_is_rejected(self):
        old=self.apache.read_text().replace('</VirtualHost>','FCGIWrapper /home/test/php8.4.fcgi .php\n</VirtualHost>');self.apache.write_text(old)
        with patch.object(ops,'runtime',return_value=self.info):
            with self.assertRaisesRegex(ValueError,'changed'):ops.handler_profile(manage,{**self.site,'user':'nobody'},{'action':'site-handler-apply','base_hash':'stale'})
    def test_ownership_plan_excludes_configuration_backups_and_symlinks(self):
        uploads=self.web/'wp-content/uploads';uploads.mkdir(parents=True);backup=uploads/'backups';backup.mkdir()
        for path in (uploads/'photo.jpg',backup/'private.sql',self.web/'wp-config-backup.php',self.config):path.write_text('fixture');path.chmod(0o400)
        (uploads/'linked').symlink_to(backup,target_is_directory=True)
        entries,_=wp.ownership_plan(self.site,self.info,self.actual);names={Path(x['path']).name for x in entries}
        self.assertIn('photo.jpg',names);self.assertNotIn('wp-config.php',names);self.assertNotIn('private.sql',names);self.assertNotIn('wp-config-backup.php',names);self.assertNotIn('linked',names)
    def test_all_new_presets_have_issue_specific_results(self):
        expected={'slow':'bootstrap-timing','database':'database-read','email':'mail-delivery','cron':'cron-overdue','permalinks':'rewrite-comparison','redirects':'https-verification','maintenance':'maintenance-file','rest-api':'integration-context','plugins':'activation-php'}
        for issue,key in expected.items():
            with self.subTest(issue=issue):self.assertIn(key,{f['id'] for f in self.check(issue)['findings']})
    def test_rewrite_comparison_distinguishes_pretty_route_failure(self):
        actual=copy.deepcopy(self.actual);actual['rewrite']={'structure':'/%postname%/','rule_count':10}
        http=lambda s,h,scheme,p,**kw:{'path':p,'status':404 if p=='/wp-json/' else 200,'curl_exit':0,'headers':{}}
        finding=next(f for f in self.check('permalinks',actual,http)['findings'] if f['id']=='rewrite-comparison')
        self.assertEqual(finding['status'],'problem');self.assertIn('200',finding['detail'])
    def test_cron_check_reports_overdue_events_without_running_them(self):
        import time
        actual=copy.deepcopy(self.actual);actual['cron']={'overdue':2,'oldest_due':int(time.time())-7200,'scanned':5,'hooks':['scheduled_post']}
        finding=next(f for f in self.check('cron',actual)['findings'] if f['id']=='cron-overdue')
        self.assertEqual(finding['status'],'warning');self.assertIn('No event was executed',finding['detail'])
    def test_maintenance_check_preserves_the_marker(self):
        import time
        p=self.web/'.maintenance';text='<?php $upgrading = '+str(int(time.time()))+';';p.write_text(text)
        finding=next(f for f in self.check('maintenance')['findings'] if f['id']=='maintenance-file')
        self.assertEqual(finding['status'],'warning');self.assertEqual(p.read_text(),text)
    def test_email_check_does_not_send_a_test_message(self):
        report=self.check('email');finding=next(f for f in report['findings'] if f['id']=='mail-delivery');self.assertEqual(finding['status'],'unknown')
        source=Path(wp.__file__).with_name('wordpress-diagnostic.php').read_text();self.assertNotRegex(source,r'\b(?:wp_mail|mail)\s*\(')
    def test_redirect_check_does_not_follow_external_domains(self):
        calls=[]
        def http(s,h,scheme,p,**kwargs):
            calls.append(h);return {'path':p,'status':302,'curl_exit':0,'headers':{'location':'https://external.invalid/'}}
        report=self.check('redirects',http=http);self.assertNotIn('external.invalid',calls)
        self.assertIn('not followed',next(f for f in report['findings'] if f['id']=='redirect-chain')['detail'])

if __name__=='__main__':unittest.main()

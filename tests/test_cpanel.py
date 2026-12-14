"""Fixture tests only; does not establish live cPanel compatibility."""
import importlib.util,json,pathlib,subprocess,sys,tempfile,types,unittest
from unittest.mock import patch
# Windows has no fcntl. Only fixture tests use this stub; production requires Linux.
if sys.platform=='win32':sys.modules.setdefault('fcntl',types.SimpleNamespace(LOCK_EX=2,flock=lambda *args:None))
spec=importlib.util.spec_from_file_location('cpanel',pathlib.Path(__file__).parents[1]/'src/panels/cpanel.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class NativeFixture:
    def __init__(self,root):self.root=str(root);self.calls=[];self.php={'version':'ea-php84','php_fpm':1};self.fail_preview=False
    def __call__(self,args,**kwargs):
        self.calls.append(args)
        if args[0]==m.API:
            name=args[2];params=dict(x.split('=',1) for x in args[3:])
            if name=='listaccts':data={'acct':[{'user':'example','domain':'example.com'}]}
            elif name=='domainuserdata':data={'userdata':{'user':'example','documentroot':self.root}}
            elif name=='php_get_vhost_versions':data={'versions':[{'vhost':'example.com','account':'example',**self.php}]}
            elif name=='php_get_installed_versions':data={'versions':['ea-php83','ea-php84']}
            elif name=='php_set_vhost_versions':self.php={'version':params['version'],'php_fpm':int(params['php_fpm'])};data={}
            else:raise AssertionError(name)
            return subprocess.CompletedProcess(args,0,json.dumps({'metadata':{'result':1},'data':data}),'')
        if args[0].endswith('/uapi'):return subprocess.CompletedProcess(args,0,json.dumps({'result':{'status':1,'data':{'main_domain':'example.com','addon_domains':[],'parked_domains':[],'sub_domains':[]}}}),'')
        if '--preview' in args and self.fail_preview:
            self.fail_preview=False;return subprocess.CompletedProcess(args,1,'','fixture invalid configuration')
        return subprocess.CompletedProcess(args,0,'Syntax OK','')

class CPanelTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=pathlib.Path(self.tmp.name)
        self.web=self.root/'public_html';self.web.mkdir();(self.web/'wp-content').mkdir()
        (self.web/'wp-config.php').write_text("<?php define('DISALLOW_FILE_MODS', true);")
        self.native=NativeFixture(self.web)
        self.a=m.CPanel(config={'experimental_writes':True},runner=self.native,state=self.root/'state')
        self.a.paths.update(dir_conf_userdata=str(self.root/'userdata'),file_conf=str(self.root/'httpd.conf'))
    def tearDown(self):self.tmp.cleanup()
    def req(self,**kw):return {'domain':'example.com','admin':'root','reason':'Reviewed fixture change',**kw}
    def test_inventory_uses_native_account_and_handler(self):
        s=self.a.inventory()[0];self.assertEqual((s['user'],s['php_version']),('example','ea-php84'));self.assertTrue(s['wordpress'])
        self.assertTrue(any('/uapi' in x[0] for x in self.native.calls))
    def test_read_only_default_blocks_every_write(self):
        self.a.config={}
        for action in ('save-config','save-php','revert'):
            with self.assertRaisesRegex(ValueError,'disabled'):self.a.dispatch(self.req(action=action))
        self.assertEqual(self.native.calls,[])
    def test_arbitrary_api_and_unknown_actions_refused(self):
        with self.assertRaises(ValueError):self.a.api('deleteacct')
        with self.assertRaises(ValueError):self.a.dispatch(self.req(action='virtualmin-delete'))
        self.assertEqual(self.native.calls,[])
    def test_include_applies_native_preview_and_graceful(self):
        view=self.a.dispatch(self.req(action='config'))
        r=self.a.dispatch(self.req(action='save-config',text='# fixture\nSecRuleEngine DetectionOnly\n',base_hash=view['hash']))
        self.assertTrue(r['ok']);self.assertEqual(self.a.history()[0]['status'],'applied')
        calls=self.native.calls
        self.assertIn([m.SCRIPTS+'/rebuildhttpdconf','--preview'],calls)
        self.assertIn([m.SCRIPTS+'/restartsrv_httpd','--graceful'],calls)
        self.assertFalse(any('systemctl' in x or 'virtualmin' in x for row in calls for x in row))
    def test_stale_include_rejected_without_write(self):
        with self.assertRaisesRegex(ValueError,'changed'):self.a.dispatch(self.req(action='save-config',text='SecRuleEngine On',base_hash='stale'))
        self.assertFalse((self.root/'userdata').exists())
    def test_arbitrary_directive_refused(self):
        view=self.a.dispatch(self.req(action='config'))
        for text in ['Include /etc/shadow','SecRuleEngine Off','RewriteRule .* /x','SecRuleRemoveById 1\nInclude /tmp/x']:
            with self.assertRaises(ValueError):self.a.dispatch(self.req(action='save-config',text=text,base_hash=view['hash']))
        self.assertFalse((self.root/'userdata').exists())
    def test_failed_validation_restores_both_files(self):
        view=self.a.dispatch(self.req(action='config'));self.native.fail_preview=True
        with self.assertRaisesRegex(ValueError,'rolled-back'):self.a.dispatch(self.req(action='save-config',text='SecRuleEngine On',base_hash=view['hash']))
        self.assertTrue(all(not p.exists() for p in self.a.include_paths(self.a.site('example.com'))))
        self.assertEqual(self.a.history()[0]['status'],'rolled-back')
    def test_multiphp_and_stale_hash(self):
        view=self.a.dispatch(self.req(action='php'))
        self.a.dispatch(self.req(action='save-php',version='ea-php83',php_fpm='1',base_hash=view['hash']))
        self.assertEqual(self.native.php['version'],'ea-php83')
        with self.assertRaisesRegex(ValueError,'changed'):self.a.dispatch(self.req(action='save-php',version='ea-php84',php_fpm='1',base_hash=view['hash']))
    def test_multiphp_invalid_branch(self):
        with self.assertRaisesRegex(ValueError,'installed'):self.a.dispatch(self.req(action='save-php',version='ea-php99;touch /tmp/x',php_fpm='1'))
    def test_revert_and_stale_restore(self):
        view=self.a.dispatch(self.req(action='php'))
        r=self.a.dispatch(self.req(action='save-php',version='ea-php83',php_fpm='1',base_hash=view['hash']))
        self.a.dispatch(self.req(action='revert',id=r['change']))
        self.assertEqual(self.native.php['version'],'ea-php84')
        with self.assertRaisesRegex(ValueError,'successfully applied'):self.a.dispatch(self.req(action='revert',id=r['change']))
    def test_diagnostics_follow_selected_issue(self):
        checks={k:self.a.dispatch(self.req(action='diagnose',issue=k))['findings'] for k in m.ISSUES}
        self.assertTrue(any(x['check']=='DISALLOW_FILE_MODS' and x['status']=='fail' for x in checks['updates']))
        self.assertFalse(any(x['check']=='DISALLOW_FILE_MODS' for x in checks['sessions']))
        self.assertTrue(any('REST' in x['check'] for x in checks['editor']))
    def test_reason_required_and_history_traversal_refused(self):
        with self.assertRaises(ValueError):self.a.dispatch(self.req(action='save-php',reason=''))
        with self.assertRaises(ValueError):self.a.dispatch(self.req(action='revert',id='../../etc/passwd'))
    def test_failed_php_validation_restores_native_version(self):
        view=self.a.dispatch(self.req(action='php'));self.native.fail_preview=True
        with self.assertRaisesRegex(ValueError,'rolled-back'):
            self.a.dispatch(self.req(action='save-php',version='ea-php83',php_fpm='0',base_hash=view['hash']))
        self.assertEqual(self.native.php,{'version':'ea-php84','php_fpm':1})
        self.assertEqual(self.a.history()[0]['status'],'rolled-back')
    def test_whm_schema_failure_is_not_treated_as_success(self):
        self.a.runner=lambda args,**kw:subprocess.CompletedProcess(args,0,json.dumps({'metadata':{'result':0,'reason':'fixture denial'}}),'')
        with self.assertRaisesRegex(ValueError,'WHM rejected'):self.a.inventory()
    @unittest.skipIf(sys.platform=='win32','Symlink privilege is not assumed on Windows')
    def test_symbolic_link_destination_refused(self):
        target=self.root/'target';target.write_text('original')
        link=self.root/'link';link.symlink_to(target)
        with self.assertRaisesRegex(ValueError,'symbolic-link'):m.atomic(link,'changed')
        self.assertEqual(target.read_text(),'original')
    def test_redaction(self):
        s=m.redact('Cookie: secret\nAuthorization: Bearer secret\nPOST /wp-admin/a?nonce=secret HTTP/1.1')
        self.assertNotIn('secret',s)

if __name__=='__main__':unittest.main()

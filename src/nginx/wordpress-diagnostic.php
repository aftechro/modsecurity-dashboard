<?php
// Appended only to the token-protected temporary diagnostic. Never served as a plugin.
$waf_data['wordpress_loaded'] = false;
$waf_probe_started = microtime(true);
$waf_data['php_settings'] = array();
foreach (array('memory_limit','max_execution_time','max_input_vars','post_max_size','upload_max_filesize','max_file_uploads','opcache.validate_timestamps') as $key) {
    $waf_data['php_settings'][$key] = ini_get($key);
}
$waf_data['extensions'] = array();
foreach (array('curl','mysqli','mbstring','dom','xml','zip','gd','imagick','fileinfo','openssl') as $key) {
    $waf_data['extensions'][$key] = extension_loaded($key);
}
$waf_data['paths'] = array();
foreach (array('', 'wp-admin','wp-includes','wp-content','wp-content/plugins','wp-content/themes','wp-content/upgrade','wp-content/uploads','wp-content/languages') as $name) {
    $path = __DIR__.($name ? '/'.$name : '');
    $exists = file_exists($path);
    $waf_data['paths'][$name ? $name : 'root'] = array('exists'=>$exists, 'writable'=>$exists ? is_writable($path) : is_writable(dirname($path)), 'owner'=>$exists ? fileowner($path) : null);
}
$waf_level = ob_get_level(); ob_start(); $waf_finished = false;
$waf_emit = function () use (&$waf_data, $waf_level) {
    $last = error_get_last(); $buffer = (string)ob_get_contents();
    if ($last && in_array($last['type'],array(E_ERROR,E_PARSE,E_CORE_ERROR,E_COMPILE_ERROR),true)) {
        $summary = 'PHP fatal error';
        if (preg_match('/Call to undefined function ([a-zA-Z0-9_\\\\]+)\(/',$last['message'],$m)) { $summary = 'Undefined PHP function '.$m[1].'()'; }
        elseif (strpos($last['message'],'Allowed memory size') !== false) { $summary = 'PHP memory limit exhausted'; }
        elseif (strpos($last['message'],'Maximum execution time') !== false) { $summary = 'PHP execution time limit exceeded'; }
        elseif (strpos($last['message'],'TypeError') !== false) { $summary = 'PHP TypeError in website code'; }
        $waf_data['wordpress_error'] = $summary.' in '.basename($last['file']).':'.(int)$last['line'];
    } elseif (!$waf_data['wordpress_loaded']) {
        $waf_data['wordpress_error'] = stripos($buffer,'Error establishing a database connection')!==false ? 'WordPress could not establish its database connection' : (stripos($buffer,'scheduled maintenance')!==false ? 'WordPress maintenance response prevented bootstrap' : 'WordPress bootstrap stopped before completing, possibly a redirect, access policy or plugin exit');
    }
    while (ob_get_level() > $waf_level) { ob_end_clean(); }
    if (!headers_sent()) { header_remove('Location'); http_response_code(200); header('Content-Type: application/json'); }
    echo json_encode($waf_data);
};
register_shutdown_function(function () use (&$waf_finished,$waf_emit) { if (!$waf_finished) { $waf_emit(); } });
if (!defined('DISABLE_WP_CRON')) { define('DISABLE_WP_CRON',true); }
if (!defined('WP_USE_THEMES')) { define('WP_USE_THEMES',false); }
$waf_config = is_file(__DIR__.'/wp-config.php') ? __DIR__.'/wp-config.php' : dirname(__DIR__).'/wp-config.php';
if (function_exists('opcache_invalidate')) { @opcache_invalidate($waf_config,true); }
require __DIR__.'/wp-load.php';
$waf_data['wordpress_loaded'] = true;
$waf_data['bootstrap_ms'] = (int)round((microtime(true)-$waf_probe_started)*1000);
$waf_db_start = microtime(true); $waf_db_test = $wpdb->get_var('SELECT 1');
$waf_data['database'] = array('read_ok'=>(string)$waf_db_test==='1','read_ms'=>(int)round((microtime(true)-$waf_db_start)*1000),'version'=>$wpdb->db_version());
$waf_data['object_cache'] = function_exists('wp_using_ext_object_cache') ? wp_using_ext_object_cache() : null;
$waf_data['opcache_enabled'] = (bool)ini_get('opcache.enable');
$waf_data['mail'] = array('php_mail_available'=>function_exists('mail'),'sendmail_configured'=>(bool)ini_get('sendmail_path'),'custom_mail_hook'=>(bool)has_filter('pre_wp_mail') || (bool)has_action('phpmailer_init'));
$waf_data['cron'] = array('overdue'=>0,'oldest_due'=>null,'hooks'=>array(),'scanned'=>0);
if (function_exists('_get_cron_array')) {
    $cron = _get_cron_array(); if (!is_array($cron)) { $cron=array(); } ksort($cron,SORT_NUMERIC);
    foreach ($cron as $timestamp=>$hooks) {
        if ($waf_data['cron']['scanned']>=2000) { break; }
        if (!is_array($hooks)) { $waf_data['cron']['malformed']=true; continue; }
        foreach ($hooks as $hook=>$events) {
            if (!is_array($events)) { $waf_data['cron']['malformed']=true; continue; }
            $waf_data['cron']['scanned']+=count($events);
            if ($timestamp < time()-900) {
                $waf_data['cron']['overdue']+=count($events);
                if ($waf_data['cron']['oldest_due']===null) { $waf_data['cron']['oldest_due']=(int)$timestamp; }
                if (count($waf_data['cron']['hooks'])<12) { $waf_data['cron']['hooks'][]=substr($hook,0,120); }
            }
        }
    }
}
$waf_data['rewrite'] = array('structure'=>(string)get_option('permalink_structure'),'rule_count'=>count((array)get_option('rewrite_rules',array())));
$waf_data['wordpress_version'] = isset($wp_version) ? $wp_version : '';
$waf_data['multisite'] = is_multisite();
$waf_data['constants'] = array();
foreach (array('DISALLOW_FILE_MODS','DISALLOW_FILE_EDIT','FS_METHOD','AUTOMATIC_UPDATER_DISABLED','WP_AUTO_UPDATE_CORE','WP_MEMORY_LIMIT','WP_MAX_MEMORY_LIMIT','WP_HTTP_BLOCK_EXTERNAL') as $key) {
    $waf_data['constants'][$key] = defined($key) ? constant($key) : null;
}
$waf_data['file_modifications_allowed'] = function_exists('wp_is_file_mod_allowed') ? wp_is_file_mod_allowed('dashboard_update') : !defined('DISALLOW_FILE_MODS') || !DISALLOW_FILE_MODS;
require_once ABSPATH.'wp-admin/includes/file.php';
$waf_data['filesystem_method'] = get_filesystem_method(array(),ABSPATH);
$waf_data['core_file_owner'] = fileowner(ABSPATH.'wp-admin/includes/file.php');
$waf_data['urls'] = array('home'=>home_url(),'site'=>site_url());
$waf_data['permalinks'] = (bool)get_option('permalink_structure');
$waf_data['rest_hooks'] = has_filter('rest_authentication_errors');
$waf_data['file_mod_hooks'] = has_filter('file_mod_allowed');
$waf_data['active_plugins'] = array_values((array)get_option('active_plugins',array()));
require_once ABSPATH.'wp-admin/includes/plugin.php';
$waf_data['plugin_requirements'] = array(); $waf_data['all_plugin_requirements'] = array();
foreach (get_plugins() as $slug=>$plugin) {
    if (!empty($plugin['RequiresPHP']) && version_compare(PHP_VERSION,$plugin['RequiresPHP'],'<')) {
        $item=array('plugin'=>$slug,'requires_php'=>$plugin['RequiresPHP'],'active'=>in_array($slug,$waf_data['active_plugins'],true));
        $waf_data['all_plugin_requirements'][]=$item;
        if ($item['active']) { $waf_data['plugin_requirements'][]=$item; }
    }
}
if (function_exists('wp_get_theme')) {
    $waf_theme=wp_get_theme();
    $waf_data['theme']=array('name'=>$waf_theme->get('Name'),'requires_php'=>$waf_theme->get('RequiresPHP'),'version'=>$waf_theme->get('Version'));
}
$waf_data['package_unavailable'] = array(); $waf_updates = get_site_transient('update_plugins');
if (is_object($waf_updates) && isset($waf_updates->response)) {
    foreach ((array)$waf_updates->response as $slug=>$update) {
        if (empty($update->package)) { $waf_data['package_unavailable'][] = $slug; }
    }
}
$waf_login = json_decode(base64_decode('__WAF_LOGIN__'),true);
if ($waf_login) {
    $user = get_user_by('login',$waf_login); $waf_data['wp_user'] = array('exists'=>(bool)$user,'login'=>$waf_login);
    if ($user) {
        $waf_data['wp_user']['roles'] = $user->roles; $waf_data['wp_user']['capabilities'] = array();
        foreach (array('read','edit_posts','edit_pages','upload_files','update_plugins','update_themes','update_core','activate_plugins','switch_themes') as $cap) { $waf_data['wp_user']['capabilities'][$cap] = user_can($user,$cap); }
    }
}
if (__WAF_NETWORK__) {
    $response = wp_remote_get('https://api.wordpress.org/core/version-check/1.7/',array('timeout'=>4,'redirection'=>0,'limit_response_size'=>1024));
    $waf_data['update_connectivity'] = is_wp_error($response) ? array('ok'=>false,'error'=>$response->get_error_code()) : array('ok'=>wp_remote_retrieve_response_code($response)===200,'status'=>wp_remote_retrieve_response_code($response));
}
foreach (array_keys($waf_data['php_settings']) as $key) { $waf_data['php_settings'][$key] = ini_get($key); }
$waf_data['peak_memory_bytes']=memory_get_peak_usage(true);
$waf_finished = true; register_shutdown_function($waf_emit);

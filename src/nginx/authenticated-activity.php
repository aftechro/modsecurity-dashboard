<?php
/** Plugin Name: Dashboard authenticated request evidence */
if (!defined('ABSPATH')) { exit; }
if (!function_exists('openlog') || !function_exists('syslog')) { return; }
add_action('shutdown', function () {
    if (!function_exists('is_user_logged_in') || !is_user_logged_in()) { return; }
    $user = wp_get_current_user();
    $path = parse_url(isset($_SERVER['REQUEST_URI']) ? $_SERVER['REQUEST_URI'] : '/', PHP_URL_PATH);
    $action = isset($_REQUEST['action']) && is_string($_REQUEST['action']) ? $_REQUEST['action'] : '';
    if (!preg_match('/^[a-zA-Z0-9_-]{1,80}$/D', $action)) { $action = ''; }
    $ip = isset($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : '';
    if (!filter_var($ip, FILTER_VALIDATE_IP)) { return; }
    $last = error_get_last();
    $fatal = $last && in_array($last['type'], array(E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR), true);
    $status = http_response_code();
    $entry = array('host' => '__WAF_HOST__', 'ip' => $ip, 'path' => substr((string)$path,0,500),
        'method' => substr(isset($_SERVER['REQUEST_METHOD']) ? $_SERVER['REQUEST_METHOD'] : '',0,12),
        'action' => $action, 'status' => $fatal ? 500 : (is_int($status) ? $status : 200),
        'verified_user' => substr((string)$user->user_login,0,200), 'user_id' => (int)$user->ID,
        'reason' => $fatal ? 'PHP fatal error during authenticated request' : ($status >= 400 ? 'WordPress returned an HTTP error' : 'WordPress authenticated request completed'),
        'request_id' => substr(isset($_SERVER['UNIQUE_ID']) ? $_SERVER['UNIQUE_ID'] : '',0,120),
        'event' => uniqid('',true), 'time' => time());
    $data = base64_encode(json_encode($entry));
    openlog('waf-user-activity',LOG_PID,LOG_AUTHPRIV);
    syslog(LOG_INFO,'authenticated_v2 '.$data.' '.hash_hmac('sha256',$data,'__WAF_KEY__'));
    closelog();
},PHP_INT_MAX);

<?php
// Executed only by the collector as the website's unprivileged Unix owner.
$input = json_decode(stream_get_contents(STDIN), true);
if (!is_array($input) || !isset($input['root'], $input['host'], $input['cookie'])) { exit(1); }
$_SERVER['HTTP_HOST'] = $input['host']; $_SERVER['SERVER_NAME'] = $input['host'];
$_SERVER['REQUEST_URI'] = '/'; $_SERVER['REQUEST_METHOD'] = 'GET'; $_SERVER['HTTPS'] = 'on';
$_SERVER['REMOTE_ADDR'] = '127.0.0.1'; $_SERVER['SERVER_PORT'] = '443';
define('WP_USE_THEMES', false); define('DISABLE_WP_CRON', true);
ob_start(); require $input['root'].'/wp-load.php'; ob_end_clean();
$cookie = '';
foreach (explode(';', $input['cookie']) as $pair) {
    $parts = explode('=', trim($pair), 2);
    if (count($parts) === 2 && $parts[0] === LOGGED_IN_COOKIE) { $cookie = urldecode($parts[1]); break; }
}
if (!$cookie) { exit; }
$id = wp_validate_auth_cookie($cookie, 'logged_in');
if (!$id) { exit; }
$user = get_userdata($id);
if ($user) { echo 'WAF_IDENTITY:'.json_encode(array('user_id' => (int)$id, 'user' => $user->user_login))."\n"; }

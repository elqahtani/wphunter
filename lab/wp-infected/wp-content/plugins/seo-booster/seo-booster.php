<?php
/**
 * Plugin Name: SEO Booster
 * Version: 2.1.0
 * Description: Benign example. Adds a robots meta tag for crawlers (false-positive control).
 */
add_action('wp_head', function () {
    $ua = $_SERVER['HTTP_USER_AGENT'] ?? '';
    if (stripos($ua, 'googlebot') !== false) {
        echo '<meta name="robots" content="max-image-preview:large">';
    }
});

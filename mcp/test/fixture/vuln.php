<?php
// SQLi via concatenation with superglobal (classic pattern)
$results = $wpdb->get_results("SELECT * FROM wp_table WHERE id = " . $_GET['id']);
$wpdb->query("DELETE FROM wp_log WHERE user = '" . $_REQUEST['u'] . "'");
// Interpolation candidate
$row = $wpdb->get_row("SELECT * FROM wp_x WHERE slug = '$_POST[slug]'");
// XSS
echo $_POST['title'];
print $_GET['x'] . "<br>";
// Dangerous functions
eval($_POST['cmd']);
$str = unserialize($_COOKIE['data']);
extract($_REQUEST);
system("ls " . $_GET['dir']);
$out = shell_exec($_REQUEST['c']);
file_put_contents($_GET['path'], $_POST['content']);
include($_GET['page']);
// Auth surface
add_action('wp_ajax_nopriv_save_thing', 'save_thing_cb');
add_action('wp_ajax_save_thing', 'save_thing_cb');
add_action('admin_post_export', 'export_cb');
function save_thing_cb() {
    update_option('my_thing', $_POST['thing']);
}
function export_cb() {
    if ( current_user_can('manage_options') ) {
        echo $_GET['q'];
    }
}
// REST without permission_callback
add_action('rest_api_init', function() {
    register_rest_route('myplugin/v1', '/data', array(
        'methods' => 'GET',
        'callback' => 'my_callback',
    ));
});
// Good patterns (should appear in "good" sections)
$clean = sanitize_text_field($_POST['clean']);
echo esc_html($clean);
$safe = $wpdb->prepare("SELECT * FROM t WHERE id = %d", $_GET['id']);
if ( check_ajax_referer('nonce_action') ) { wp_verify_nonce($_POST['_wpnonce'], 'nonce_action'); }

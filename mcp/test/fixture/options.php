<?php
if (isset($_POST['save'])) {
    update_option('myplugin_title', $_POST['title']);
}
echo get_option('myplugin_title');
$safe_title = sanitize_text_field($_POST['safe']);
update_option('myplugin_safe', $safe_title);

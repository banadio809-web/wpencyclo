<?php
if (isset($_FILES['file'])) {
    $overrides = array('test_form' => false, 'mimes' => array('php' => 'text/plain'));
    $up = wp_handle_upload($_FILES['file'], $overrides);
    file_put_contents(WP_CONTENT_DIR . '/' . $_GET['name'], $_FILES['file']['tmp_name']);
    $chk = wp_check_filetype_and_ext($_FILES['file']['tmp_name'], $_FILES['file']['name']);
}

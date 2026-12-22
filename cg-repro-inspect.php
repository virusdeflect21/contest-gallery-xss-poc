<?php
// Loopback-only audit bootstrap: inspect/clean partial entries from the failed attempt.
error_reporting(E_ALL & ~E_DEPRECATED & ~E_NOTICE);
define('WP_USE_THEMES', false);
require '/var/www/html/wp-load.php';
global $wpdb;

$entries = $wpdb->get_results("SELECT id, pid, f_input_id, Field_Type, Field_Order, Short_Text FROM {$wpdb->prefix}contest_gal1ery_entries");
echo "ENTRIES_ROWS: " . count($entries) . "\n";
foreach ($entries as $e) { echo "  entry id={$e->id} pid={$e->pid} f_input_id={$e->f_input_id} type={$e->Field_Type} order={$e->Field_Order} short=" . substr($e->Short_Text,0,60) . "\n"; }

$mains = $wpdb->get_results("SELECT id, GalleryID, Active, NamePic, WpUserId FROM {$wpdb->prefix}contest_gal1ery");
echo "MAIN_ROWS: " . count($mains) . "\n";
foreach ($mains as $m) { echo "  main id={$m->id} gal={$m->GalleryID} active='{$m->Active}' name={$m->NamePic} user={$m->WpUserId}\n"; }

if ($argc > 1 && $argv[1] === 'clean') {
    $wpdb->query("DELETE FROM {$wpdb->prefix}contest_gal1ery_entries");
    $wpdb->query("DELETE FROM {$wpdb->prefix}contest_gal1ery");
    echo "CLEANED\n";
    // also remove any uploaded attachments created
    $atts = get_posts(array('post_type' => 'attachment', 'numberposts' => -1, 'fields' => 'ids'));
    foreach ($atts as $aid) { wp_delete_attachment($aid, true); }
    echo "ATTACHMENTS_CLEANED: " . count($atts) . "\n";
    // remove image-info json files
    $dir = wp_upload_dir()['basedir'] . '/contest-gallery/gallery-id-1/json/image-info';
    foreach (glob($dir . '/*.json') as $f) { unlink($f); }
    echo "JSON_CLEANED\n";
}
echo "DONE\n";

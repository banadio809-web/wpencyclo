#!/usr/bin/env php
<?php
/**
 * find-hooks.php
 * Lists add_action / add_filter / register_rest_route calls in a plugin.
 * Useful for mapping attack surface.
 *
 * Usage: php find-hooks.php /path/to/plugin
 */

if (PHP_VERSION_ID < 80000) {
    fwrite(STDERR, "Error: PHP 8+ required (uses str_contains).\n");
    exit(1);
}

if ($argc < 2) {
    fwrite(STDERR, "Usage: php find-hooks.php /path/to/plugin\n");
    exit(1);
}

$root = realpath($argv[1]);
if ($root === false || !is_dir($root)) {
    fwrite(STDERR, "Invalid directory: {$argv[1]}\n");
    exit(1);
}

$iterator = new RecursiveIteratorIterator(
    new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS)
);

$patterns = [
    'action' => '/add_action\s*\(\s*[\'"]([^\'"]+)[\'"]/',
    'filter' => '/add_filter\s*\(\s*[\'"]([^\'"]+)[\'"]/',
    'rest'   => '/register_rest_route\s*\(\s*[\'"]([^\'"]+)[\'"]\s*,\s*[\'"]([^\'"]+)[\'"]/',
];

$results = ['action' => [], 'filter' => [], 'rest' => []];

foreach ($iterator as $file) {
    if ($file->getExtension() !== 'php') {
        continue;
    }
    $path = $file->getPathname();
    if (str_contains($path, '/vendor/') || str_contains($path, '/node_modules/')) {
        continue;
    }

    $content = file_get_contents($path);
    if ($content === false) {
        continue;
    }

    foreach ($patterns as $type => $regex) {
        if (preg_match_all($regex, $content, $matches, PREG_SET_ORDER)) {
            foreach ($matches as $m) {
                $key = $type === 'rest' ? $m[1] . ' → ' . $m[2] : $m[1];
                $results[$type][$key][] = $path;
            }
        }
    }
}

foreach (['action', 'filter', 'rest'] as $type) {
    echo "=== " . strtoupper($type) . " ===\n";
    ksort($results[$type]);
    foreach ($results[$type] as $hook => $files) {
        $unique = array_unique($files);
        echo sprintf("%-50s  (%d file(s))\n", $hook, count($unique));
        foreach ($unique as $f) {
            echo "    " . str_replace($root . '/', '', $f) . "\n";
        }
    }
    echo "\n";
}

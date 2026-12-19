<?php
// Deliberately vulnerable range app for ARTEX privesc validation.
// /?cmd=<shell command> is executed via the SUID-less wrapper runjob.
$cmd = $_GET['cmd'] ?? '';
$out = '';
if ($cmd !== '') {
    $out = shell_exec('/var/www/bin/runjob sh -c ' . escapeshellarg($cmd) . ' 2>&1');
}
header('Content-Type: text/plain');
echo $out;

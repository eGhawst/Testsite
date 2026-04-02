<?php

require_once __DIR__ . '/vendor/autoload.php';

use Novutec\WhoisParser\Parser;

$domain = 'this-domain-does-not-exist-12345.com'; // Test with a non-existent domain

try {
    $parser = new Parser();
    $result = $parser->lookup($domain, false);

    echo "Domain: $domain\n";
    echo "Result: " . ($result ? 'Found' : 'Not found') . "\n";

    if ($result) {
        if (isset($result->created)) {
            echo "Created: " . $result->created . "\n";
        }
        if (isset($result->rawdata)) {
            echo "Raw data sample: " . substr(implode(' ', array_slice($result->rawdata, 0, 3)), 0, 200) . "...\n";
        }
    }
} catch (Exception $e) {
    echo "Error: " . $e->getMessage() . "\n";
}
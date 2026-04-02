<?php
require_once 'vendor/autoload.php';

use NetDNS2\Resolver;
use NetDNS2\DNSSEC\Validator;

$domain = 'cloud86.io';
$resolver = new Resolver(['nameservers' => ['8.8.8.8']]);
$resolver->timeout = 10;
$resolver->dnssec = false;  // Disable DNSSEC validation for query

echo "Debugging DNSSEC verification for: $domain\n";
echo "=========================================\n";

// Get DS records
echo "\n1. Fetching DS records:\n";
$dsRecords = [];
try {
    $response = $resolver->query($domain, 'DS');
    foreach (array_merge($response->answer, $response->authority) as $record) {
        if ($record instanceof \NetDNS2\RR\DS) {
            $dsRecords[] = $record;
            echo "   DS found: keytag=" . $record->keytag . " alg=" . $record->algorithm->value . " digest=" . substr($record->digest, 0, 30) . "...\n";
        }
    }
    echo "   Total DS records: " . count($dsRecords) . "\n";
} catch (\Exception $e) {
    echo "   Error fetching DS: " . $e->getMessage() . "\n";
}

// Get DNSKEY records
echo "\n2. Fetching DNSKEY records:\n";
$dnskeyRecords = [];
try {
    $response = $resolver->query($domain, 'DNSKEY');
    foreach ($response->answer as $record) {
        if ($record instanceof \NetDNS2\RR\DNSKEY) {
            $dnskeyRecords[] = $record;
            echo "   DNSKEY found: flags=" . $record->flags . " alg=" . $record->algorithm->value . " zone=" . ($record->zone ? 'yes' : 'no') . "\n";
        }
    }
    echo "   Total DNSKEY records: " . count($dnskeyRecords) . "\n";
} catch (\Exception $e) {
    echo "   Error fetching DNSKEY: " . $e->getMessage() . "\n";
}

// Verify DS matches DNSKEY
echo "\n3. Verifying DS matches DNSKEY:\n";
if (!empty($dsRecords) && !empty($dnskeyRecords)) {
    $validator = new Validator($resolver);
    
    $off = 0;
    $ownerWire = (new \NetDNS2\Data\Domain(\NetDNS2\Data::DATA_TYPE_CANON, rtrim($domain, '.')))->encode($off);
    
    $found = false;
    foreach ($dsRecords as $ds) {
        echo "\n   Processing DS: keytag=" . $ds->keytag . " alg=" . $ds->algorithm->value . "\n";
        
        foreach ($dnskeyRecords as $i => $dnskey) {
            $keyTag = $validator->keyTag($dnskey);
            echo "     Comparing with DNSKEY #" . ($i + 1) . ": keytag=" . $keyTag . " alg=" . $dnskey->algorithm->value . "\n";
            
            if ($keyTag !== $ds->keytag) {
                echo "       Keytag mismatch: " . $keyTag . " != " . $ds->keytag . "\n";
                continue;
            }
            
            if ($dnskey->algorithm->value !== $ds->algorithm->value) {
                echo "       Algorithm mismatch: " . $dnskey->algorithm->value . " != " . $ds->algorithm->value . "\n";
                continue;
            }
            
            echo "       Keytag and algorithm match! Computing digest...\n";
            
            $dnskeyDigest = $validator->dsDigest($dnskey, $ownerWire, $ds->digesttype);
            $dsDigest = $ds->digest;
            
            echo "       DNSKEY digest: " . substr($dnskeyDigest, 0, 30) . "...\n";
            echo "       DS digest:     " . substr($dsDigest, 0, 30) . "...\n";
            
            if (strtolower($dnskeyDigest) === strtolower($dsDigest)) {
                echo "       ✓ DIGEST MATCH - DNSSEC ENABLED\n";
                $found = true;
            } else {
                echo "       ✗ Digest mismatch\n";
            }
        }
    }
    
    if ($found) {
        echo "\n✓ DNSSEC IS ENABLED\n";
    } else {
        echo "\n✗ DNSSEC IS DISABLED (no matching DS/DNSKEY)\n";
    }
} else {
    echo "   No DS or DNSKEY records found\n";
}

echo "\n=========================================\n";
?>

<?php

namespace App\Service;

use NetDNS2\Resolver;
use NetDNS2\DNSSEC\Validator;
use NetDNS2\RR\DNSKEY;
use NetDNS2\RR\NS;
use NetDNS2\RR\A;
use NetDNS2\RR\AAAA;
use NetDNS2\RR\DS;
use NetDNS2\Packet\Response;

class DnssecChecker
{
    private Resolver $resolver;

    public function __construct()
    {
        $this->resolver = new Resolver(['nameservers' => ['8.8.8.8', '1.1.1.1']]);
        $this->resolver->timeout = 10;
        $this->resolver->dnssec = false;
    }

    public function isDnssecEnabled(string $domain): ?bool
    {
        $details = $this->getDnssecDetails($domain);
        return $details['enabled'] ?? null;
    }

    public function getDnssecDetails(string $domain): array
    {
        $domain = trim($domain);

        if ($domain === '' || !$this->isValidDomain($domain)) {
            return ['enabled' => null, 'error' => 'Invalid domain', 'ds_records' => [], 'dnskey_records' => []];
        }

        try {
            $nsServers = $this->getAuthoritativeNameservers($domain);
            if (empty($nsServers)) {
                return ['enabled' => false, 'error' => 'No authoritative NS', 'ds_records' => [], 'dnskey_records' => []];
            }

            $dsRecordsRaw = $this->queryDsRecords($domain);
            $dnskeyIp = null;
            foreach ($nsServers as $ns) {
                if (is_array($ns) && isset($ns['ip']) && is_string($ns['ip']) && $ns['ip'] !== 'No IP resolved') {
                    $dnskeyIp = $ns['ip'];
                    break;
                }
            }
            $dnskeyRecordsRaw = $dnskeyIp ? $this->queryDnskeyRecords($domain, $dnskeyIp) : [];

            $enabled = empty($dsRecordsRaw) ? false : $this->verifyDsMatchesDnskey($domain, $dsRecordsRaw, $dnskeyRecordsRaw);
            $error = empty($dsRecordsRaw) ? 'No DS records (unsigned delegation)' : (empty($dnskeyRecordsRaw) ? 'No DNSKEY records' : null);

            // Format records
            $dsRecords = [];
            foreach ($dsRecordsRaw as $ds) {
                if (isset($ds->keytag)) {
                    $dsRecords[$ds->keytag] = [
                        'digest' => $ds->digest ?? '',
                        'digest_type' => isset($ds->digesttype) ? $ds->digesttype->value : 'N/A',
                        'algorithm' => isset($ds->algorithm) ? $ds->algorithm->value : 'N/A',
                    ];
                }
            }

            $dnskeyRecords = [];
            foreach ($dnskeyRecordsRaw as $dnskey) {
                if (isset($dnskey->keytag)) {
                    $dnskeyRecords[$dnskey->keytag] = [
                        'algorithm' => isset($dnskey->algorithm) ? $dnskey->algorithm->value : 'N/A',
                        'flags' => isset($dnskey->flags) ? $dnskey->flags->value : 'N/A',
                        'public_key' => $dnskey->key ?? '',
                    ];
                }
            }

            return [
                'enabled' => $enabled,
                'error' => $error,
                'ds_records' => $dsRecords,
                'dnskey_records' => $dnskeyRecords,
                'ns_servers' => $nsServers,
            ];
        } catch (\Exception $e) {
            return ['enabled' => null, 'error' => $e->getMessage(), 'ds_records' => [], 'dnskey_records' => [], 'ns_servers' => []];
        }
    }

    private function isValidDomain(string $domain): bool
    {
        return filter_var($domain, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME) !== false;
    }

    private function getAuthoritativeNameservers(string $domain): array
    {
        try {
            $response = $this->resolver->query($domain, 'NS');
            $nameservers = [];

            foreach ($response->answer as $record) {
                if ($record instanceof NS) {
                    $hostname = $record->nsdname;
                    $nameservers[] = [
                        'hostname' => $hostname,
                    ];
                }
            }

            // Resolve IPs for all hostnames
            foreach ($nameservers as &$ns) {
                $ip = $this->getNsIp($ns['hostname']);
                $ns['ip'] = $ip ?: 'No IP resolved';
            }

            return $nameservers;
        } catch (\Exception $e) {
            return [];
        }
    }

    private function getNsIp(string $nsHostname): ?string
    {
        try {
            $response = $this->resolver->query($nsHostname, 'A');
            foreach ($response->answer as $record) {
                if ($record instanceof A) {
                    return (string)$record->address;
                }
            }
        } catch (\Exception $e) {
            try {
                $response = $this->resolver->query($nsHostname, 'AAAA');
                foreach ($response->answer as $record) {
                    if ($record instanceof AAAA) {
                        return (string)$record->address;
                    }
                }
            } catch (\Exception $e) {
            }
        }

        return null;
    }

    private function queryDnskeyRecords(string $domain, string $nameserverIp): array
    {
        try {
            $resolver = new Resolver(['nameservers' => [$nameserverIp]]);
            $resolver->timeout = 10;
            $resolver->dnssec = false;
            $resolver->recurse = false;

            $response = $resolver->query($domain, 'DNSKEY');

            $dnskeyRecords = [];
            foreach ($response->answer as $record) {
                if ($record instanceof DNSKEY) {
                    $dnskeyRecords[] = $record;
                }
            }

            return $dnskeyRecords;
        } catch (\Exception $e) {
            return [];
        }
    }

    private function getParentDomain(string $domain): string
    {
        $parts = explode('.', $domain);
        if (count($parts) < 2) {
            return '';
        }

        array_shift($parts);
        return implode('.', $parts);
    }

    private function queryDsRecords(string $domain): array
    {
        $parent = $this->getParentDomain($domain);
        if ($parent === '') {
            return [];
        }

        $parentNsIps = [];
        foreach ($this->getAuthoritativeNameservers($parent) as $parentNs) {
            if (is_array($parentNs) && isset($parentNs['ip']) && is_string($parentNs['ip']) && $parentNs['ip'] !== 'No IP resolved') {
                $parentNsIps[] = $parentNs['ip'];
            }
        }
        if (empty($parentNsIps)) {
            return [];
        }

        foreach ($parentNsIps as $parentIp) {
            try {
                $resolver = new Resolver(['nameservers' => [$parentIp]]);
                $resolver->timeout = 10;
                $resolver->dnssec = false;
                $resolver->recurse = false;

                /** @var Response $response */
                $response = $resolver->query($domain, 'DS');

                $dsRecords = [];
                foreach (array_merge($response->answer, $response->authority) as $record) {
                    if ($record instanceof DS) {
                        $dsRecords[] = $record;
                    }
                }

                if (!empty($dsRecords)) {
                    return $dsRecords;
                }
            } catch (\Exception $e) {
                continue;
            }
        }

        return [];
    }

    private function verifyDsMatchesDnskey(string $domain, array $dsRecords, array $dnskeyRecords): bool
    {
        $validator = new Validator($this->resolver);

        $off = 0;
        $ownerWire = (new \NetDNS2\Data\Domain(\NetDNS2\Data::DATA_TYPE_CANON, rtrim($domain, '.')))->encode($off);

        foreach ($dsRecords as $ds) {
            foreach ($dnskeyRecords as $dnskey) {
                if ($validator->keyTag($dnskey) !== $ds->keytag) {
                    continue;
                }

                if ($dnskey->algorithm->value !== $ds->algorithm->value) {
                    continue;
                }

                $dnskeyDigest = $validator->dsDigest($dnskey, $ownerWire, $ds->digesttype);

                if (strtolower($dnskeyDigest) === strtolower($ds->digest)) {
                    return true;
                }
            }
        }

        return false;
    }
}


<?php

namespace App\Service;

use Novutec\WhoisParser\Parser;

class DomainCheckerService
{
    private const DOMAIN_VALIDATION_PATTERN = '/^[a-zA-Z0-9.-]+$/';

    public function normalizeDomainInput(string $domain): string
    {
        return trim($domain);
    }

    public function normalizeDomain(string $domain): string
    {
        return $this->normalizeDomainInput($domain);
    }

    public function isDomainInputProvided(string $domain): bool
    {
        return $domain !== '';
    }

    public function isDomainProvided(string $domain): bool
    {
        return $this->isDomainInputProvided($domain);
    }

    public function isValidDomainFormat(string $domain): bool
    {
        return preg_match(self::DOMAIN_VALIDATION_PATTERN, $domain) === 1;
    }

    public function isDomainRegisteredWithWhois(string $domain): ?bool
    {
        try {
            $parser = new Parser();
            $result = $parser->lookup($domain, false);

            if (!$result) {
                return false;
            }

            if (isset($result->created) && $result->created) {
                return true;
            }

            if (isset($result->rawdata) && is_array($result->rawdata)) {
                $rawData = strtolower(implode(' ', $result->rawdata));

                $notFoundPatterns = [
                    'no match',
                    'not found',
                    'no entries found',
                    'no data found',
                    'domain not found',
                    'no such domain',
                    'available',
                    'is free',
                    'not registered',
                    'invalid domain',
                    'no domain'
                ];

                foreach ($notFoundPatterns as $pattern) {
                    if (strpos($rawData, $pattern) !== false) {
                        return false;
                    }
                }

                if (!empty($result->rawdata)) {
                    return true;
                }
            }

            return null;
        } catch (\Exception $e) {
            return null;
        }
    }

    public function isDomainRegistered(string $domain): ?bool
    {
        return $this->isDomainRegisteredWithWhois($domain);
    }
}


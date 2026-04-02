<?php

namespace App\Service;

class DomainService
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
}
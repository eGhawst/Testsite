<?php

namespace App\Controller;

use App\Service\DnssecChecker;
use App\Service\DomainService;
use App\Service\DomainRegistrationService;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;

class DNSSecController extends AbstractController
{
    private const DOMAIN_QUERY_PARAMETER = 'domain';
    private const ERROR_FLASH_TYPE = 'danger';
    private const INVALID_DOMAIN_FORMAT_MESSAGE = 'Invalid domain name format.';
    private const DOMAIN_NOT_REGISTERED_MESSAGE = 'Domain not registered. Please check spelling and try again.';
    private const REGISTRATION_CHECK_FAILED_MESSAGE = 'Unable to verify domain registration. Please try again later.';

    public function __construct(
        private DomainService $domainService,
        private DomainRegistrationService $domainRegistrationService,
        private DnssecChecker $dnssecChecker
    ) {}

    #[Route('/dnssec-checker', name: 'app_dnssec_checker')]
    public function checkDnssecStatus(Request $request): Response
    {
        $requestedDomain = $this->domainService->normalizeDomain(
            (string) $request->query->get(self::DOMAIN_QUERY_PARAMETER, '')
        );

        if (!$this->domainService->isDomainProvided($requestedDomain)) {
            return $this->render('dns/index.html.twig', [
                self::DOMAIN_QUERY_PARAMETER => $requestedDomain,
                'result' => null,
            ]);
        }

        if (!$this->domainService->isValidDomainFormat($requestedDomain)) {
            $this->addFlash(self::ERROR_FLASH_TYPE, self::INVALID_DOMAIN_FORMAT_MESSAGE);
            return $this->render('dns/index.html.twig', [
                self::DOMAIN_QUERY_PARAMETER => $requestedDomain,
                'result' => null,
            ]);
        }

        $registrationStatus = $this->domainRegistrationService->isDomainRegisteredWithWhois($requestedDomain);
        if ($registrationStatus === false) {
            $this->addFlash(self::ERROR_FLASH_TYPE, self::DOMAIN_NOT_REGISTERED_MESSAGE);
            return $this->render('dns/index.html.twig', [
                self::DOMAIN_QUERY_PARAMETER => $requestedDomain,
                'result' => null,
            ]);
        }

        if ($registrationStatus === null) {
            $this->addFlash(self::ERROR_FLASH_TYPE, self::REGISTRATION_CHECK_FAILED_MESSAGE);
            return $this->render('dns/index.html.twig', [
                self::DOMAIN_QUERY_PARAMETER => $requestedDomain,
                'result' => null,
            ]);
        }

        $dnssecCheckResult = $this->dnssecChecker->isDnssecEnabled($requestedDomain);

        return $this->render('dns/index.html.twig', [
            self::DOMAIN_QUERY_PARAMETER => $requestedDomain,
            'result' => $dnssecCheckResult,
        ]);
    }
}
<?php

namespace App\Controller;

use App\Service\DnssecChecker;
use App\Service\DomainCheckerService;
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
        private DomainCheckerService $domainCheckerService,
        private DnssecChecker $dnssecChecker
    ) {}

    #[Route('/dnssec-checker', name: 'app_dnssec_checker')]
    public function checkDnssecStatus(Request $request): Response
    {
$requestedDomain = $this->domainCheckerService->normalizeDomain(
            (string) $request->query->get(self::DOMAIN_QUERY_PARAMETER, '')
        );

        if (!$this->domainCheckerService->isDomainProvided($requestedDomain)) {
            return $this->render('dns/index.html.twig', [
                self::DOMAIN_QUERY_PARAMETER => $requestedDomain,
            ]);
        }

        if (!$this->domainCheckerService->isValidDomainFormat($requestedDomain)) {
            $this->addFlash(self::ERROR_FLASH_TYPE, self::INVALID_DOMAIN_FORMAT_MESSAGE);
            return $this->render('dns/index.html.twig', [
                self::DOMAIN_QUERY_PARAMETER => $requestedDomain,
            ]);
        }

        $registrationStatus = $this->domainCheckerService->isDomainRegisteredWithWhois($requestedDomain);
        if ($registrationStatus === false) {
            $this->addFlash(self::ERROR_FLASH_TYPE, self::DOMAIN_NOT_REGISTERED_MESSAGE);
            return $this->render('dns/index.html.twig', [
                self::DOMAIN_QUERY_PARAMETER => $requestedDomain,
            ]);
        }

        if ($registrationStatus === null) {
            $this->addFlash(self::ERROR_FLASH_TYPE, self::REGISTRATION_CHECK_FAILED_MESSAGE);
            return $this->render('dns/index.html.twig', [
                self::DOMAIN_QUERY_PARAMETER => $requestedDomain,
            ]);
        }

        $details = $this->dnssecChecker->getDnssecDetails($requestedDomain);

        return $this->render('dns/index.html.twig', [
            self::DOMAIN_QUERY_PARAMETER => $requestedDomain,
            'details' => $details,
        ]);
    }
}


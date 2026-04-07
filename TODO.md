# DNSSEC Merge Plan

- [x] Create DomainCheckerService.php (merge DomainService + DomainRegistrationService)
- [x] Update DNSSecController.php (constructor injection)
- [x] Delete DomainService.php
- [x] Delete DomainRegistrationService.php
- [x] bin/console cache:clear --env=dev
- [x] Test /dnssec-checker?domain=cloudflare.com (works!)

- [ ] Test /dnssec-checker?domain=cloudflare.com



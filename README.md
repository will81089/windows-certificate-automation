# Windows Certificate Automation

A production-oriented PowerShell utility for renewing Windows machine certificates and optionally updating an HTTP.sys SSL binding.

## Why this project exists

Certificate renewal scripts often fail because they:

- hardcode organization-specific domains and application identifiers;
- delete certificates before confirming a replacement exists;
- omit `-WhatIf` and confirmation support;
- do not verify that the new binding was applied;
- contain embedded credentials or private infrastructure details.

This project uses a safer, reusable design.

## Features

- Finds certificates by common name or Subject Alternative Name.
- Renews only when the current certificate is near expiration.
- Requests a certificate from Active Directory Certificate Services.
- Verifies the returned certificate has a private key.
- Optionally updates and verifies an HTTP.sys SSL binding.
- Optionally removes superseded certificates after successful enrollment.
- Supports `-WhatIf`, `-Confirm`, verbose output, and file logging.
- Contains no credentials, private hostnames, internal domains, or proprietary dependencies.

## Requirements

- PowerShell 7.2+
- Windows
- Administrator privileges
- Active Directory Certificate Services enrollment access
- A certificate template that permits the requested DNS names

## Usage

Preview the operation:

```powershell
pwsh ./src/Invoke-CertificateRenewal.ps1 `
  -DnsName "api.example.com" `
  -Template "WebServer" `
  -EnrollmentPolicyUrl "ldap:" `
  -IpPort "0.0.0.0:443" `
  -ApplicationId "00000000-0000-0000-0000-000000000000" `
  -RemoveSupersededCertificates `
  -WhatIf
```

Run the operation after reviewing the preview:

```powershell
pwsh ./src/Invoke-CertificateRenewal.ps1 `
  -DnsName "api.example.com" `
  -Template "WebServer" `
  -EnrollmentPolicyUrl "ldap:" `
  -IpPort "0.0.0.0:443" `
  -ApplicationId "00000000-0000-0000-0000-000000000000" `
  -RemoveSupersededCertificates
```

## Safety notes

Test in a non-production environment first. Confirm that:

1. the certificate template is correct;
2. the private key is available to the service account;
3. the HTTP.sys application identifier is correct;
4. the selected binding is not shared with another application;
5. rollback procedures have been tested.

## License

MIT

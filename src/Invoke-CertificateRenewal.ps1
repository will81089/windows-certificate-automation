#requires -Version 7.2
#requires -RunAsAdministrator

<#
.SYNOPSIS
Safely renews a Windows machine certificate and optionally updates an HTTP.sys SSL binding.

.DESCRIPTION
Finds a matching certificate in the LocalMachine\My store, checks whether it expires
within the configured threshold, requests a replacement certificate from Active Directory
Certificate Services, verifies the new certificate, optionally removes superseded certificates,
and updates an HTTP.sys SSL binding.

The script is intentionally generic. It contains no organization-specific hostnames, domains,
registry paths, credentials, application identifiers, or proprietary product dependencies.

.EXAMPLE
.\Invoke-CertificateRenewal.ps1 `
  -DnsName "api.example.com" `
  -Template "WebServer" `
  -EnrollmentPolicyUrl "ldap:" `
  -IpPort "0.0.0.0:443" `
  -ApplicationId "00000000-0000-0000-0000-000000000000" `
  -WhatIf

.EXAMPLE
.\Invoke-CertificateRenewal.ps1 `
  -DnsName @("api.example.com","api.internal.example.com") `
  -Template "WebServer" `
  -EnrollmentPolicyUrl "ldap:" `
  -IpPort "0.0.0.0:443" `
  -ApplicationId "00000000-0000-0000-0000-000000000000" `
  -RemoveSupersededCertificates
#>

[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string[]] $DnsName,

    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string] $Template,

    [ValidateNotNullOrEmpty()]
    [string] $EnrollmentPolicyUrl = 'ldap:',

    [ValidateRange(1, 365)]
    [int] $RenewWithinDays = 30,

    [ValidatePattern('^(?:\d{1,3}\.){3}\d{1,3}:\d{1,5}$')]
    [string] $IpPort,

    [ValidatePattern('^[{]?[0-9a-fA-F-]{36}[}]?$')]
    [string] $ApplicationId,

    [switch] $RemoveSupersededCertificates,

    [ValidateNotNullOrEmpty()]
    [string] $LogPath = "$env:ProgramData\CertificateAutomation\certificate-renewal.log"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Write-Log {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Message,
        [ValidateSet('INFO','WARN','ERROR')][string] $Level = 'INFO'
    )

    $directory = Split-Path -Parent $LogPath
    if (-not (Test-Path -LiteralPath $directory)) {
        New-Item -ItemType Directory -Path $directory -Force | Out-Null
    }

    $entry = '{0:u} [{1}] {2}' -f (Get-Date), $Level, $Message
    Add-Content -LiteralPath $LogPath -Value $entry -Encoding utf8
    Write-Verbose $entry
}

function Get-MatchingMachineCertificate {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string[]] $Names)

    $normalized = $Names | ForEach-Object { $_.Trim().ToLowerInvariant() }

    Get-ChildItem -Path Cert:\LocalMachine\My |
        Where-Object {
            $certificate = $_
            $sanNames = @()

            foreach ($extension in $certificate.Extensions) {
                if ($extension.Oid.FriendlyName -eq 'Subject Alternative Name') {
                    $sanText = $extension.Format($false)
                    $sanNames += [regex]::Matches($sanText, 'DNS Name=([^,\r\n]+)') |
                        ForEach-Object { $_.Groups[1].Value.Trim().ToLowerInvariant() }
                }
            }

            $subjectCn = if ($certificate.Subject -match 'CN=([^,]+)') {
                $Matches[1].Trim().ToLowerInvariant()
            }

            ($normalized | Where-Object { $_ -eq $subjectCn -or $_ -in $sanNames }).Count -gt 0
        } |
        Sort-Object NotAfter -Descending
}

function Request-MachineCertificate {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string[]] $Names,
        [Parameter(Mandatory)][string] $CertificateTemplate,
        [Parameter(Mandatory)][string] $PolicyUrl
    )

    if (-not (Get-Command Get-Certificate -ErrorAction SilentlyContinue)) {
        throw 'Get-Certificate is unavailable. Install the Windows PKI client components and run on Windows.'
    }

    if ($PSCmdlet.ShouldProcess(($Names -join ', '), "Request certificate using template '$CertificateTemplate'")) {
        Write-Log "Requesting certificate for DNS name(s): $($Names -join ', ')"
        $result = Get-Certificate `
            -Template $CertificateTemplate `
            -Url $PolicyUrl `
            -DnsName $Names `
            -CertStoreLocation 'Cert:\LocalMachine\My'

        if (-not $result.Certificate) {
            throw 'The enrollment request did not return a certificate.'
        }

        if (-not $result.Certificate.HasPrivateKey) {
            throw 'The enrolled certificate does not have an accessible private key.'
        }

        return $result.Certificate
    }
}

function Set-HttpSysSslBinding {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string] $Binding,
        [Parameter(Mandatory)][string] $Thumbprint,
        [Parameter(Mandatory)][Guid] $AppId
    )

    if (-not $IsWindows) {
        throw 'HTTP.sys SSL binding management is supported only on Windows.'
    }

    $netsh = Join-Path $env:SystemRoot 'System32\netsh.exe'
    if (-not (Test-Path -LiteralPath $netsh)) {
        throw "netsh.exe was not found at '$netsh'."
    }

    if ($PSCmdlet.ShouldProcess($Binding, "Replace HTTP.sys SSL binding with certificate $Thumbprint")) {
        & $netsh http delete sslcert "ipport=$Binding" 2>$null | Out-Null
        & $netsh http add sslcert "ipport=$Binding" "certhash=$Thumbprint" "appid={$AppId}" | Out-Null

        $showOutput = & $netsh http show sslcert "ipport=$Binding"
        if ($LASTEXITCODE -ne 0 -or ($showOutput -join "`n") -notmatch [regex]::Escape($Thumbprint)) {
            throw "The HTTP.sys SSL binding for '$Binding' could not be verified."
        }

        Write-Log "Updated and verified HTTP.sys SSL binding '$Binding'."
    }
}

try {
    Write-Log 'Certificate renewal check started.'

    $matchingCertificates = @(Get-MatchingMachineCertificate -Names $DnsName)
    $currentCertificate = $matchingCertificates | Select-Object -First 1
    $renewalCutoff = (Get-Date).AddDays($RenewWithinDays)

    if ($currentCertificate -and $currentCertificate.NotAfter -gt $renewalCutoff) {
        Write-Log "Certificate $($currentCertificate.Thumbprint) is valid until $($currentCertificate.NotAfter:u). No renewal required."
        [pscustomobject]@{
            Status     = 'NotRequired'
            Thumbprint = $currentCertificate.Thumbprint
            Expires    = $currentCertificate.NotAfter
        }
        return
    }

    $newCertificate = Request-MachineCertificate `
        -Names $DnsName `
        -CertificateTemplate $Template `
        -PolicyUrl $EnrollmentPolicyUrl `
        -WhatIf:$WhatIfPreference

    if (-not $newCertificate) {
        Write-Log 'No certificate was created because the requested action was not executed.' 'WARN'
        return
    }

    if ($IpPort -or $ApplicationId) {
        if (-not ($IpPort -and $ApplicationId)) {
            throw 'IpPort and ApplicationId must be provided together.'
        }

        Set-HttpSysSslBinding `
            -Binding $IpPort `
            -Thumbprint $newCertificate.Thumbprint `
            -AppId ([Guid]$ApplicationId) `
            -WhatIf:$WhatIfPreference
    }

    if ($RemoveSupersededCertificates) {
        foreach ($certificate in $matchingCertificates) {
            if ($certificate.Thumbprint -eq $newCertificate.Thumbprint) {
                continue
            }

            $target = "Cert:\LocalMachine\My\$($certificate.Thumbprint)"
            if ($PSCmdlet.ShouldProcess($target, 'Remove superseded certificate')) {
                Remove-Item -LiteralPath $target -Force
                Write-Log "Removed superseded certificate $($certificate.Thumbprint)."
            }
        }
    }

    Write-Log "Certificate renewal completed successfully. New thumbprint: $($newCertificate.Thumbprint)"

    [pscustomobject]@{
        Status     = 'Renewed'
        Thumbprint = $newCertificate.Thumbprint
        Subject    = $newCertificate.Subject
        Expires    = $newCertificate.NotAfter
        DnsName    = $DnsName
    }
}
catch {
    Write-Log $_.Exception.Message 'ERROR'
    throw
}

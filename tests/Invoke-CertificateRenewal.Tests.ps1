Describe 'Invoke-CertificateRenewal' {
    It 'contains no obvious embedded secrets' {
        $content = Get-Content "$PSScriptRoot/../src/Invoke-CertificateRenewal.ps1" -Raw
        $content | Should -Not -Match '(?i)password\s*='
        $content | Should -Not -Match '(?i)token\s*='
    }

    It 'supports WhatIf' {
        $content = Get-Content "$PSScriptRoot/../src/Invoke-CertificateRenewal.ps1" -Raw
        $content | Should -Match 'SupportsShouldProcess'
    }
}

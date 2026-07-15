@{
    DnsName = @(
        'api.example.com'
    )
    Template = 'WebServer'
    EnrollmentPolicyUrl = 'ldap:'
    RenewWithinDays = 30
    IpPort = '0.0.0.0:443'
    ApplicationId = '00000000-0000-0000-0000-000000000000'
    RemoveSupersededCertificates = $false
}

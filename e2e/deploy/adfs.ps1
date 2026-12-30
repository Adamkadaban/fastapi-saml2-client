# Sets up AD FS for test_adfs.py on a new Windows Server that is thrown away afterwards.
#
# First make the server a domain controller and restart it:
#
#   Install-WindowsFeature AD-Domain-Services, ADFS-Federation -IncludeManagementTools
#   Install-ADDSForest -DomainName saml2.test -DomainNetbiosName SAML2 -InstallDns
#
# Then sign in as a domain administrator and run this with the metadata of the test application in
# basic.xml, strict.xml and reauth.xml in the current directory.
param([Parameter(Mandatory)][string]$TestPassword)

$ErrorActionPreference = 'Stop'
$name = 'fs.saml2.test'

$servicePassword = ConvertTo-SecureString "Aa1!$([guid]::NewGuid())" -AsPlainText -Force
New-ADUser adfssvc -AccountPassword $servicePassword -Enabled $true
$userPassword = ConvertTo-SecureString $TestPassword -AsPlainText -Force
New-ADUser albert -GivenName Albert -UserPrincipalName albert@saml2.test `
    -EmailAddress albert@example.edu -AccountPassword $userPassword -Enabled $true

$certificate = New-SelfSignedCertificate -DnsName $name -CertStoreLocation Cert:\LocalMachine\My
Install-AdfsFarm -CertificateThumbprint $certificate.Thumbprint -FederationServiceName $name `
    -ServiceAccountCredential (New-Object PSCredential 'SAML2\adfssvc', $servicePassword)

$claims = 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims'
$rules = @"
c:[Type == "http://schemas.microsoft.com/ws/2008/06/identity/claims/windowsaccountname", Issuer == "AD AUTHORITY"]
 => issue(store = "Active Directory", types = ("$claims/emailaddress", "$claims/givenname"), query = ";mail,givenName;{0}", param = c.Value);
c:[Type == "$claims/emailaddress"]
 => issue(Type = "$claims/nameidentifier", Issuer = c.Issuer, OriginalIssuer = c.OriginalIssuer, Value = c.Value, ValueType = c.ValueType, Properties["http://schemas.xmlsoap.org/ws/2005/05/identity/claimproperties/format"] = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress");
"@
foreach ($app in 'basic', 'strict', 'reauth') {
    Add-AdfsRelyingPartyTrust -Name $app -MetadataFile (Resolve-Path "$app.xml") `
        -AccessControlPolicyName 'Permit everyone' -IssuanceTransformRules $rules
    # The application's certificate is self-signed, so there is nowhere to ask about revocation.
    Set-AdfsRelyingPartyTrust -TargetName $app `
        -SigningCertificateRevocationCheck None -EncryptionCertificateRevocationCheck None
}
Set-AdfsRelyingPartyTrust -TargetName strict -SamlResponseSignature MessageAndAssertion

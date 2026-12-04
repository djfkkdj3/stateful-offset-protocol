param(
    [Parameter(Mandatory = $true)]
    [string]$IdentityName,

    [Parameter(Mandatory = $true)]
    [ValidateSet("server", "client")]
    [string]$Role,

    [Parameter(Mandatory = $true)]
    [string]$CsrPath,

    [Parameter(Mandatory = $true)]
    [string]$ExpectedCsrSha256,

    [Parameter(Mandatory = $true)]
    [string]$RootCertificatePath,

    [Parameter(Mandatory = $true)]
    [string]$RootPrivateKeyPath,

    [Parameter(Mandatory = $true)]
    [string]$OutputDirectory,

    [string]$ServerDnsName
)

$ErrorActionPreference = "Stop"

$versionText = (& openssl version 2>&1 | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or $versionText -notmatch 'OpenSSL\s+(\d+)\.(\d+)\.(\d+)') {
    throw "OpenSSL 3.5 or later is required. Found: $versionText"
}
$major = [int]$Matches[1]
$minor = [int]$Matches[2]
if (($major -lt 3) -or ($major -eq 3 -and $minor -lt 5)) {
    throw "OpenSSL 3.5 or later is required for ML-DSA-65 certificates. Found: $versionText"
}

if ($IdentityName -notmatch '^[A-Za-z0-9._-]{1,64}$') {
    throw "IdentityName may contain only letters, digits, dot, underscore, and hyphen."
}
if ($Role -eq "server" -and [string]::IsNullOrWhiteSpace($ServerDnsName)) {
    throw "ServerDnsName is required when Role is server."
}

$csrText = (& openssl req -in $CsrPath -noout -text 2>&1 | Out-String)
if ($LASTEXITCODE -ne 0 -or $csrText -notmatch 'Public Key Algorithm:\s*ML-DSA-65') {
    throw "CSR must contain an ML-DSA-65 public key."
}

& openssl req -in $CsrPath -verify -noout
if ($LASTEXITCODE -ne 0) {
    throw "CSR self-signature verification failed."
}

$subjectText = (& openssl req -in $CsrPath -noout -subject -nameopt RFC2253 2>&1 | Out-String)
$expectedSubjectPattern = "CN=$([regex]::Escape($IdentityName))($|,|/)"
if ($LASTEXITCODE -ne 0 -or $subjectText -notmatch $expectedSubjectPattern) {
    throw "CSR subject CN does not match the approved IdentityName."
}

New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
$extensionsPath = Join-Path $OutputDirectory "$IdentityName.ext"
$certificatePath = Join-Path $OutputDirectory "$IdentityName.crt.pem"
$certificateDer = Join-Path $OutputDirectory "$IdentityName.crt.der"
$csrDerPath = Join-Path $OutputDirectory "$IdentityName.csr.der"

& openssl req -in $CsrPath -outform DER -out $csrDerPath
if ($LASTEXITCODE -ne 0) {
    throw "CSR DER export failed."
}

$csrHashText = (& openssl dgst -sha256 $csrDerPath 2>&1 | Out-String)
if ($LASTEXITCODE -ne 0) {
    throw "CSR fingerprint calculation failed."
}
$csrHashMatch = [regex]::Match($csrHashText, '=\s*([0-9a-fA-F]{64})')
if (-not $csrHashMatch.Success) {
    throw "Could not parse CSR fingerprint."
}

$actualCsrHash = $csrHashMatch.Groups[1].Value
$expectedCsrHash = $ExpectedCsrSha256 -replace '[:\s]', ''
if ($expectedCsrHash -notmatch '^[0-9a-fA-F]{64}$') {
    throw "ExpectedCsrSha256 must be a 64-character SHA-256 fingerprint."
}
if ($actualCsrHash -ine $expectedCsrHash) {
    throw "CSR fingerprint does not match the value authenticated independently by the endpoint."
}

if ($Role -eq "server") {
    $san = "DNS:$ServerDnsName"
} else {
    $san = "URI:urn:stateful-offset:client:$IdentityName"
}

@"
[leaf_ext]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth,clientAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
subjectAltName=$san
"@ | Set-Content -Path $extensionsPath -Encoding ascii

& openssl x509 -req -in $CsrPath -CA $RootCertificatePath -CAkey $RootPrivateKeyPath -CAcreateserial -out $certificatePath -days 365 -extfile $extensionsPath -extensions leaf_ext
if ($LASTEXITCODE -ne 0) {
    throw "Certificate signing failed."
}

$certText = (& openssl x509 -in $certificatePath -noout -text 2>&1 | Out-String)
if ($LASTEXITCODE -ne 0 -or
    $certText -notmatch 'Public Key Algorithm:\s*ML-DSA-65' -or
    $certText -notmatch 'Signature Algorithm:\s*ML-DSA-65') {
    throw "Issued certificate does not use ML-DSA-65 for both its public key and certificate signature."
}

& openssl verify -CAfile $RootCertificatePath $certificatePath
if ($LASTEXITCODE -ne 0) {
    throw "Issued certificate did not validate against the root."
}

& openssl x509 -in $certificatePath -outform DER -out $certificateDer
if ($LASTEXITCODE -ne 0) {
    throw "Certificate DER export failed."
}

Write-Host ""
Write-Host "Leaf certificate SHA-256 fingerprint (DER):"
& openssl dgst -sha256 $certificateDer
if ($LASTEXITCODE -ne 0) {
    throw "Leaf fingerprint calculation failed."
}

Write-Host ""
Write-Host "Copy only $IdentityName.crt.pem to the endpoint."
Write-Host "The endpoint's private key must remain on the endpoint where its CSR was generated."

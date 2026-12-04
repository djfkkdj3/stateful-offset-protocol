param(
    [Parameter(Mandatory = $true)]
    [string]$IdentityName,

    [Parameter(Mandatory = $true)]
    [string]$OutputDirectory
)

$ErrorActionPreference = "Stop"

$versionText = (& openssl version 2>&1 | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or $versionText -notmatch 'OpenSSL\s+(\d+)\.(\d+)\.(\d+)') {
    throw "OpenSSL 3.5 or later is required. Found: $versionText"
}
$major = [int]$Matches[1]
$minor = [int]$Matches[2]
if (($major -lt 3) -or ($major -eq 3 -and $minor -lt 5)) {
    throw "OpenSSL 3.5 or later is required for ML-DSA-65 keys. Found: $versionText"
}

if ($IdentityName -notmatch '^[A-Za-z0-9._-]{1,64}$') {
    throw "IdentityName may contain only letters, digits, dot, underscore, and hyphen."
}

New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
$keyPath = Join-Path $OutputDirectory "$IdentityName.key.pem"
$csrPath = Join-Path $OutputDirectory "$IdentityName.csr.pem"
$csrDerPath = Join-Path $OutputDirectory "$IdentityName.csr.der"

& openssl req -new -newkey mldsa65 -keyout $keyPath -out $csrPath -nodes -subj "/CN=$IdentityName"
if ($LASTEXITCODE -ne 0) { throw "Endpoint key and CSR generation failed." }

& openssl req -in $csrPath -verify -noout
if ($LASTEXITCODE -ne 0) { throw "Generated CSR self-signature verification failed." }

& openssl req -in $csrPath -outform DER -out $csrDerPath
if ($LASTEXITCODE -ne 0) { throw "CSR DER export failed." }

& icacls $keyPath /inheritance:r /grant:r "$($env:USERNAME):(F)" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Could not restrict endpoint private-key file permissions." }

Write-Host "Private key remains in: $keyPath"
Write-Host "Send only this public CSR to the offline CA: $csrPath"
Write-Host "CSR SHA-256 fingerprint (DER); authenticate this value to the CA operator separately:"
& openssl dgst -sha256 $csrDerPath

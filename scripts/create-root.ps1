param(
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
    throw "OpenSSL 3.5 or later is required for ML-DSA-65 X.509 certificates. Found: $versionText"
}

New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
$rootKey = Join-Path $OutputDirectory "root-ca.key.pem"
$rootCert = Join-Path $OutputDirectory "root-ca.crt.pem"
$rootDer = Join-Path $OutputDirectory "root-ca.der"

& openssl req -x509 -newkey mldsa65 -keyout $rootKey -out $rootCert -days 3650 -subj "/CN=Stateful Offset Offline Root" -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign,digitalSignature" -addext "subjectKeyIdentifier=hash" -nodes
if ($LASTEXITCODE -ne 0) { throw "Root certificate generation failed." }

& icacls $rootKey /inheritance:r /grant:r "$($env:USERNAME):(F)" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Could not restrict root private-key file permissions." }

& openssl x509 -in $rootCert -outform DER -out $rootDer
if ($LASTEXITCODE -ne 0) { throw "Root certificate DER export failed." }

Write-Host ""
Write-Host "Root certificate SHA-256 fingerprint (DER):"
& openssl dgst -sha256 $rootDer
if ($LASTEXITCODE -ne 0) { throw "Root fingerprint calculation failed." }

Write-Host ""
Write-Host "Keep root-ca.key.pem offline. Never copy it to either endpoint."
Write-Host "Distribute root-ca.crt.pem and its fingerprint through an independent trusted channel."


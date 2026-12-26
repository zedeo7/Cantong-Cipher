param(
    [string]$Thumbprint = 'EB4D106DA58F0B4B9301B584ECF2DE68BA48F110',
    [string]$TimestampServer = 'http://timestamp.digicert.com',
    [switch]$NoTimestamp
)

# Signs the Windows GUI and CLI binaries with the CTZIP development certificate.
# The private key stays in Cert:\CurrentUser\My; only the public certificate is
# committed under certs/. This is a self-signed development certificate, not a
# publicly trusted CA-issued code-signing certificate.

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path $PSScriptRoot -Parent
$binDir = Join-Path $projectRoot 'bin'
$cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert |
    Where-Object { $_.Thumbprint -eq $Thumbprint } |
    Select-Object -First 1
if (-not $cert) {
    throw "CTZIP development code-signing certificate $Thumbprint was not found in Cert:\CurrentUser\My."
}

$targets = @(
    (Join-Path $binDir 'CTZIP.exe'),
    (Join-Path $binDir 'ctzip-windows-amd64.exe')
)
foreach ($target in $targets) {
    if (-not (Test-Path -LiteralPath $target)) {
        throw "Missing target: $target"
    }
    $params = @{
        FilePath      = $target
        Certificate   = $cert
        HashAlgorithm = 'SHA256'
    }
    if (-not $NoTimestamp) {
        $params.TimestampServer = $TimestampServer
    }
    $sig = Set-AuthenticodeSignature @params
    if (-not $sig.SignerCertificate -or $sig.SignerCertificate.Thumbprint -ne $cert.Thumbprint) {
        throw "Signing did not produce the expected signer for $target (status: $($sig.Status))."
    }
    Write-Output ("Signed {0} | status={1} | signer={2}" -f (Split-Path $target -Leaf), $sig.Status, $sig.SignerCertificate.Thumbprint)
}

Write-Output ("Certificate subject: {0}" -f $cert.Subject)
Write-Output 'Note: Status UnknownError with "root certificate is not trusted" is expected for this self-signed development certificate.'

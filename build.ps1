$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$pin = Join-Path $env:LOCALAPPDATA 'Switchboard\signing.sha1'
$id = (Get-Content -LiteralPath $pin -Raw).Trim()
if ($id -notmatch '^[0-9A-F]{40}$') { throw 'Invalid signing fingerprint' }
$cert = Get-Item -LiteralPath "Cert:\CurrentUser\My\$id"
if (!$cert.HasPrivateKey -or $cert.NotAfter -le (Get-Date) -or $cert.NotBefore -gt (Get-Date)) {
    throw 'Pinned code signing certificate unavailable or expired'
}
cargo build --release --locked --bin switchboard --target-dir target/windows
if ($LASTEXITCODE) { throw 'Windows build failed' }
$dir = New-Item -ItemType Directory -Force -Path 'target/release/signed'
$temp = Join-Path $dir.FullName "$([guid]::NewGuid()).exe"
Copy-Item -LiteralPath 'target/windows/release/switchboard.exe' -Destination $temp
$signature = Set-AuthenticodeSignature -LiteralPath $temp -Certificate $cert -HashAlgorithm SHA256
if ($signature.SignerCertificate.Thumbprint -ne $id -or
    ($signature.Status -ne 'Valid' -and !($cert.Subject -eq $cert.Issuer -and
        $signature.Status -in 'UnknownError','NotTrusted' -and
        $signature.StatusMessage -match 'root certificate|trusted root'))) {
    throw "Signing failed: $($signature.StatusMessage)"
}
if ($signature.Status -ne 'Valid') { Write-Warning $signature.StatusMessage }
Move-Item -LiteralPath $temp -Destination (Join-Path $dir.FullName 'switchboard.exe') -Force
Write-Output "Signed target/release/signed/switchboard.exe with $id"

param(
    [Parameter(Mandatory)]
    [ValidatePattern('\A[0-9]+\.[0-9]+\.[0-9]+\z')]
    [string]$Version
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Set-Location -LiteralPath (Join-Path $PSScriptRoot '..')

$thumbprint = $env:WINDOWS_SIGNING_THUMBPRINT
if ($thumbprint -notmatch '\A[0-9A-F]{40}\z') { throw 'Missing or invalid WINDOWS_SIGNING_THUMBPRINT' }
$cert = Get-Item -LiteralPath "Cert:\CurrentUser\My\$thumbprint"
if (!$cert.HasPrivateKey -or $cert.Subject -eq $cert.Issuer -or
    $cert.NotBefore -gt (Get-Date) -or $cert.NotAfter -le (Get-Date)) {
    throw 'The pinned code-signing identity is unavailable, self-signed or expired'
}
$signTool = (Get-Command -Name signtool.exe -CommandType Application).Source
$compiler = (Get-Command -Name ISCC.exe -CommandType Application).Source
$signArgs = @('sign', '/sha1', $thumbprint, '/fd', 'SHA256',
              '/tr', 'http://timestamp.digicert.com', '/td', 'SHA256')

function Assert-SwitchboardSignature([string]$Path) {
    & $signTool verify /pa /all /tw $Path
    if ($LASTEXITCODE) { throw 'Authenticode verification failed' }
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne 'Valid' -or !$signature.TimeStamperCertificate -or
        $signature.SignerCertificate.Thumbprint -ne $thumbprint) {
        throw 'Expected a trusted timestamp and the pinned signer'
    }
}

$app = 'target\unsigned\switchboard.exe'
& $signTool @signArgs $app
if ($LASTEXITCODE) { throw 'Application signing failed' }
Assert-SwitchboardSignature $app

# Inno substitutes $q for quotes and $f for each file it needs signed,
# including the uninstaller before it is embedded in the installer.
$command = '/Sswitchboard=$q' + $signTool + '$q ' + ($signArgs -join ' ') + ' $f'
& $compiler "/DAppVersion=$Version" $command 'packaging\windows.iss'
if ($LASTEXITCODE) { throw 'Installer build or signing failed' }
Assert-SwitchboardSignature "target\packages\Switchboard-$Version-windows-x64.exe"

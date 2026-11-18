[CmdletBinding(PositionalBinding = $false)]
param(
    [switch]$Panel,
    [switch]$Tauri,
    [switch]$MacOS,
    [switch]$WindowsInjection,
    [switch]$WindowsObservation,
    [switch]$Help
)
$ErrorActionPreference = 'Stop'
if ($Help) {
    Write-Output 'Usage: check-rebuild.ps1 [-Panel] [-Tauri] [-MacOS] [-WindowsInjection] [-WindowsObservation]'
    Write-Output 'Core: focused fmt, locked offline library/integration tests, strict all-target clippy.'
    Write-Output 'Panel: existing npm test/build. Tauri: separately excluded crate checks.'
    Write-Output 'MacOS: strict cross-clippy for installed Apple targets only; never installs.'
    Write-Output 'WindowsInjection: Windows record-construction tests/clippy; never submits native input.'
    Write-Output 'WindowsObservation: fake library tests and probe build/clippy only; never executes the probe.'
    Write-Output 'Software checks only; no physical/native input certification.'
    exit 0
}
if ($WindowsInjection -and $env:OS -ne 'Windows_NT') {
    throw '-WindowsInjection requires a Windows host; use default pure encoding checks on other hosts.'
}
if ($WindowsObservation -and $env:OS -ne 'Windows_NT') {
    throw '-WindowsObservation requires a Windows host; default checks exercise the pure fake core.'
}
function Invoke-Check {
    param([string]$Program, [string[]]$Arguments)
    Write-Host "Running: $Program $($Arguments -join ' ')"
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Program failed with exit code $LASTEXITCODE" }
}
$repo = Split-Path -Parent $PSScriptRoot
$previousAutoInstall = $env:RUSTUP_AUTO_INSTALL
Push-Location -LiteralPath $repo
try {
    $env:RUSTUP_AUTO_INSTALL = '0'
    Write-Host 'Software checks only; no physical/native input certification.'
    $packages = @('-p', 'kvm-foundation', '-p', 'kvm-agent-model', '-p', 'kvm-agent-ipc', '-p', 'kvm-agent-api', '-p', 'kvm-agent', '-p', 'kvm-input-engine', '-p', 'kvm-keymap', '-p', 'kvm-layout', '-p', 'kvm-session-gate', '-p', 'kvm-press-ledger', '-p', 'kvm-input-windows', '-p', 'kvm-keyboard-route', '-p', 'kvm-keyboard-coordinator', '-p', 'kvm-agent-readiness', '-p', 'kvm-committed-config', '-p', 'kvm-layout-store', '-p', 'kvm-layout-store-fs', '-p', 'kvm-windows-observation', '-p', 'kvm-keyboard-transport')
    Invoke-Check cargo (@('fmt') + $packages + @('--', '--check'))
    Invoke-Check cargo (@('test', '--locked', '--offline') + $packages + @('--lib', '--tests'))
    Invoke-Check cargo @('test', '--locked', '--offline', '-p', 'kvm-input-windows', '--doc')
    Invoke-Check cargo @('test', '--locked', '--offline', '-p', 'kvm-keyboard-route', '--doc')
    Invoke-Check cargo @('test', '--locked', '--offline', '-p', 'kvm-agent-readiness', '--doc')
    Invoke-Check cargo @('test', '--locked', '--offline', '-p', 'kvm-committed-config', '--doc')
    Invoke-Check cargo @('test', '--locked', '--offline', '-p', 'kvm-layout-store', '--doc')
    Invoke-Check cargo @('test', '--locked', '--offline', '-p', 'kvm-layout-store-fs', '--doc')
    Invoke-Check cargo @('test', '--locked', '--offline', '-p', 'kvm-keyboard-route', '--features', 'test-support', '--test', 'warm_path_allocations')
    Invoke-Check cargo @('clippy', '--locked', '--offline', '-p', 'kvm-keyboard-route', '--features', 'test-support', '--all-targets', '--', '-D', 'warnings')
    Invoke-Check cargo (@('clippy', '--locked', '--offline') + $packages + @('--all-targets', '--', '-D', 'warnings'))
    if ($WindowsInjection) {
        Invoke-Check cargo @('test', '--locked', '--offline', '-p', 'kvm-input-windows', '--features', 'native-injection', '--lib', '--tests')
        Invoke-Check cargo @('clippy', '--locked', '--offline', '-p', 'kvm-input-windows', '--features', 'native-injection', '--all-targets', '--', '-D', 'warnings')
    }
    if ($WindowsObservation) {
        Invoke-Check cargo @('test', '--locked', '--offline', '-p', 'kvm-windows-observation', '--features', 'native-observation', '--lib')
        Invoke-Check cargo @('clippy', '--locked', '--offline', '-p', 'kvm-windows-observation', '--features', 'native-observation', '--all-targets', '--', '-D', 'warnings')
        Invoke-Check cargo @('build', '--locked', '--offline', '-p', 'kvm-windows-observation', '--features', 'native-observation', '--bin', 'kvm-windows-observe')
    }
    if ($MacOS) {
        $installed = @(& rustup target list --installed)
        if ($LASTEXITCODE -ne 0) { throw 'Cannot list installed Rust targets' }
        $found = $false
        foreach ($target in @('aarch64-apple-darwin', 'x86_64-apple-darwin')) {
            if ($installed -contains $target) {
                $found = $true
                Invoke-Check cargo (@('clippy', '--locked', '--offline') + $packages + @('--all-targets', '--target', $target, '--', '-D', 'warnings'))
            }
        }
        if (-not $found) { Write-Host 'Skipping macOS: no Apple target installed.' }
    }
    if ($Panel) {
        Push-Location -LiteralPath (Join-Path $repo 'apps/control-panel')
        try {
            Invoke-Check npm @('run', 'test')
            Invoke-Check npm @('run', 'build')
        } finally { Pop-Location }
    }
    if ($Tauri) {
        $manifest = @('--manifest-path', 'apps/control-panel/src-tauri/Cargo.toml')
        Invoke-Check cargo (@('fmt') + $manifest + @('--', '--check'))
        Invoke-Check cargo (@('test') + $manifest + @('--locked', '--offline', '--lib', '--tests'))
        Invoke-Check cargo (@('clippy') + $manifest + @('--locked', '--offline', '--all-targets', '--', '-D', 'warnings'))
    }
    Write-Host 'Selected software checks passed. Physical/native input certification remains pending.'
} finally {
    Pop-Location
    $env:RUSTUP_AUTO_INSTALL = $previousAutoInstall
}

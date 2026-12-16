# Keeps Switchboard up to date on Windows.
#   .\update.ps1             check once: pull, build, install and launch
#   .\update.ps1 -Now        same, but also retry a failed build and replace an app in use
#   .\update.ps1 -Install    check every five minutes in the background
#   .\update.ps1 -Uninstall  stop checking
param([switch]$Install, [switch]$Uninstall, [switch]$Now)
$ErrorActionPreference = 'Stop'
$repo = $PSScriptRoot
Set-Location -LiteralPath $repo
$task = 'Switchboard Update'
$root = Join-Path $env:LOCALAPPDATA 'Switchboard'
$state = Join-Path $root 'update'
$app = Join-Path $root 'app\switchboard.exe'
$old = Join-Path $root 'app\previous.exe'
$staged = Join-Path $state 'switchboard.exe'
$log = Join-Path $state 'update.log'
$buildLog = Join-Path $state 'build.log'
# Commits that only touch other files need no new build.
$inputs = 'src', 'assets', 'Cargo.toml', 'Cargo.lock', 'build.ps1', 'macos/Info.plist', 'macos/build.sh'

if ($Uninstall) {
    Unregister-ScheduledTask -TaskName $task -Confirm:$false
    Write-Output 'Automatic updates are off. The installed app stays.'
    return
}
if ($Install) {
    # conhost --headless keeps a console window from flashing up.
    $action = New-ScheduledTaskAction -Execute 'conhost.exe' -WorkingDirectory $repo -Argument (
        '--headless powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}"' -f $PSCommandPath)
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5)
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -StartWhenAvailable `
        -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 1)
    Register-ScheduledTask -TaskName $task -Action $action -Trigger $trigger -Settings $settings -Force | Out-Null
    Write-Output "Checking for updates every five minutes. Log: $log"
    return
}

New-Item -ItemType Directory -Force -Path $state, (Split-Path $app) | Out-Null

function Write-Log([string]$text) {
    Write-Output $text
    # Skip repeats, so an idle updater does not grow the log.
    $lines = @(Get-Content -LiteralPath $log -Tail 200 -ErrorAction SilentlyContinue)
    if ($lines.Count -and $lines[-1].EndsWith("  $text")) { return }
    $lines + "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')  $text" | Set-Content -LiteralPath $log -Encoding UTF8
}
function Read-State([string]$name) {
    $path = Join-Path $state $name
    if (Test-Path -LiteralPath $path) { (Get-Content -LiteralPath $path -Raw).Trim() } else { '' }
}
function Write-State([string]$name, [string]$value) {
    Set-Content -LiteralPath (Join-Path $state $name) -Value $value -Encoding ASCII
}
# Git output, with $LASTEXITCODE as the result. Its stderr must not stop the script.
function Invoke-Git {
    $ErrorActionPreference = 'Continue'
    & git @args 2>$null
}
function Clear-Build {
    $target = Join-Path $repo 'target'
    $item = Get-Item -LiteralPath $target -Force -ErrorAction SilentlyContinue
    if (!$item -or $item.LinkType) { return }
    # A build that is still running keeps its own file; the next wipe gets it.
    Remove-Item -LiteralPath $target -Recurse -Force -ErrorAction SilentlyContinue
}
function Test-SameApp([string]$from, [string]$to) {
    if (!$from) { return $false }
    Invoke-Git diff --quiet $from $to '--' @inputs
    $LASTEXITCODE -eq 0
}

function Update-Source {
    if ((Invoke-Git branch --show-current) -ne 'main') { Write-Log 'Waiting: the project is not on main.'; return }
    if (Invoke-Git status --porcelain) { Write-Log 'Waiting: the project has uncommitted changes.'; return }
    Invoke-Git fetch --quiet origin main
    if ($LASTEXITCODE) { Write-Log 'Waiting: GitHub could not be reached.'; return }
    Invoke-Git merge --ff-only --quiet origin/main | Out-Null
    $head = Invoke-Git rev-parse HEAD
    if ($head -ne (Invoke-Git rev-parse origin/main)) { Write-Log 'Waiting: local commits are not on GitHub.'; return }

    $ready = Read-State 'staged'
    if (!$ready) { $ready = Read-State 'installed' }
    if ((Test-Path -LiteralPath $app) -or (Test-Path -LiteralPath $staged)) {
        if (Test-SameApp $ready $head) { return }
    }
    if (!$Now -and (Read-State 'failed') -eq $head) { return }
    if (Get-Process cargo, rustc -ErrorAction SilentlyContinue) { Write-Log 'Waiting: another Rust build is running.'; return }

    $short = $head.Substring(0, 7)
    Write-Log "Building $short."
    # Keep the old build until an installed copy exists to fall back on.
    if (Test-Path -LiteralPath $app) { Clear-Build }
    (Get-Process -Id $PID).PriorityClass = 'BelowNormal'
    & cmd.exe /d /c "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$repo\build.ps1`" > `"$buildLog`" 2>&1"
    $built = Join-Path $repo 'target\release\signed\switchboard.exe'
    if ($LASTEXITCODE -or !(Test-Path -LiteralPath $built)) {
        Write-State 'failed' $head
        Write-Log "Build $short failed; the current app stays. See $buildLog"
        return
    }
    Copy-Item -LiteralPath $built -Destination $staged -Force
    Write-State 'staged' $head
    Clear-Build
    Write-Log "Built $short and cleared the build files."
}

function Install-Build {
    $commit = Read-State 'staged'
    if (!$commit -or !(Test-Path -LiteralPath $staged)) { return }
    $short = $commit.Substring(0, 7)
    $running = @(Get-Process switchboard -ErrorAction SilentlyContinue)
    if ($running -and !$Now) {
        $connected = Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue |
            Where-Object { $running.Id -contains $_.OwningProcess }
        # The app reconnects by itself, so only shared input has to wait. Versions
        # that do not report it cannot reconnect either.
        $activity = Get-Content -LiteralPath (Join-Path $env:APPDATA 'Switchboard\activity') -ErrorAction SilentlyContinue
        $idle = $running | Where-Object { $activity -eq "idle $($_.Id)" }
        if ($connected -and !$idle) { Write-Log "Update $short is ready. It installs when Switchboard is not in use."; return }
    }
    foreach ($p in $running) {
        $null = $p.CloseMainWindow()
        if (!$p.WaitForExit(5000)) { Stop-Process -InputObject $p -Force; $null = $p.WaitForExit(5000) }
    }
    if (Test-Path -LiteralPath $app) { Move-Item -LiteralPath $app -Destination $old -Force }
    Move-Item -LiteralPath $staged -Destination $app
    Remove-Item -LiteralPath (Join-Path $state 'staged') -Force
    if (Start-App) {
        Write-State 'installed' $commit
        Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue
        Clear-Build
        Write-Log "Installed and launched $short."
        return
    }
    Write-State 'failed' $commit
    if (Test-Path -LiteralPath $old) {
        Move-Item -LiteralPath $old -Destination $app -Force
        $null = Start-App
        Write-Log "Update $short did not stay open; went back to the previous app."
    } else {
        Write-Log "Update $short did not stay open."
    }
}
# Explorer starts the app, so it outlives this script and its scheduled task.
function Start-App {
    Start-Process -FilePath explorer.exe -ArgumentList "`"$app`""
    Start-Sleep -Seconds 8
    [bool](Get-Process switchboard -ErrorAction SilentlyContinue | Where-Object Path -eq $app)
}

$mutex = New-Object Threading.Mutex($false, 'Local\SwitchboardUpdate')
try { $owned = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $owned = $true }
if (!$owned) { Write-Output 'An update is already running.'; return }
try {
    Update-Source
    Install-Build
} catch {
    Write-Log "Update stopped: $($_.Exception.Message)"
    exit 1
} finally {
    $mutex.ReleaseMutex()
}

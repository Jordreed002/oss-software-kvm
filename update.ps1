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
# The app's own folder, where it looks for requests.
$requests = Join-Path $env:APPDATA 'Switchboard'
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
function Remove-State([string]$name) {
    Remove-Item -LiteralPath (Join-Path $state $name) -Force -ErrorAction SilentlyContinue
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
    Remove-State 'staged'
    Copy-Item -LiteralPath $built -Destination $staged -Force
    Write-State 'staged' $head
    Clear-Build
    Write-Log "Built $short and cleared the build files."
}

# Only the installed app is ever asked to quit, never a copy from elsewhere.
function Get-Switchboard([switch]$Elsewhere) {
    $session = (Get-Process -Id $PID).SessionId
    Get-Process switchboard -ErrorAction SilentlyContinue |
        Where-Object { $_.SessionId -eq $session -and ($_.Path -eq $app) -ne [bool]$Elsewhere }
}
# True if the app took the request, which it shows by deleting the file.
function Send-Request([string]$verb, $process) {
    $file = Join-Path $requests "$verb.$($process.Id)"
    New-Item -ItemType File -Force -Path $file | Out-Null
    for ($i = 0; $i -lt 40 -and !$process.HasExited; $i++) {
        if (!(Test-Path -LiteralPath $file)) { return $true }
        Start-Sleep -Milliseconds 250
    }
    # A move fails if the app took the request just now, so only one side wins.
    try { [IO.File]::Move($file, "$file.withdrawn") } catch [IO.FileNotFoundException] { return $true }
    Remove-Item -LiteralPath "$file.withdrawn" -Force
    $false
}
# Explorer starts the app, so it outlives this script and its scheduled task.
function Start-App {
    Start-Process -FilePath explorer.exe -ArgumentList "`"$app`""
    for ($i = 0; $i -lt 60; $i++) {
        Start-Sleep -Milliseconds 250
        $p = Get-Switchboard | Select-Object -First 1
        if ($p) { return $p }
    }
}
# False if the app is in use. The app decides, so input cannot be shared meanwhile.
function Stop-App {
    foreach ($p in @(Get-Switchboard)) {
        $verb = if ($Now) { 'quitnow' } else { 'quit' }
        if (!(Send-Request $verb $p) -and !$p.HasExited) {
            # In use, stuck, or a version that does not know requests.
            $connected = Get-NetTCPConnection -State Established -OwningProcess $p.Id -ErrorAction SilentlyContinue
            if ($connected -and !$Now) { return $false }
            $null = $p.CloseMainWindow()
        }
        if (!$p.WaitForExit(10000)) { Stop-Process -InputObject $p -Force; $null = $p.WaitForExit(5000) }
    }
    $true
}
# True if the new app still runs and answers after half a minute.
function Test-App {
    $p = Get-Switchboard | Select-Object -First 1
    if (!$p) { $p = Start-App }
    if (!$p) { return $false }
    Start-Sleep -Seconds 3
    $alive = Join-Path $requests "alive.$($p.Id)"
    if (!$p.HasExited) { New-Item -ItemType File -Force -Path $alive | Out-Null } else { return $false }
    if ($p.WaitForExit(27000)) {
        # The app removes the file when the user quits it.
        if (!(Test-Path -LiteralPath $alive)) { return $true }
        Remove-Item -LiteralPath $alive -Force
        return $false
    }
    Remove-Item -LiteralPath $alive -Force -ErrorAction SilentlyContinue
    $p.Refresh()
    $p.Responding -and (Send-Request 'check' $p)
}
# Keeps the new app if it works. Otherwise goes back to the previous one.
function Confirm-Build([string]$commit) {
    $short = $commit.Substring(0, 7)
    if (Test-App) {
        Write-State 'installed' $commit
        Remove-State 'installing'
        Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue
        Clear-Build
        Write-Log "Installed and launched $short."
        return
    }
    Write-State 'failed' $commit
    foreach ($p in @(Get-Switchboard)) { Stop-Process -InputObject $p -Force; $null = $p.WaitForExit(5000) }
    if (!(Test-Path -LiteralPath $old)) {
        Remove-State 'installing'
        Write-Log "Update $short did not work, and there is no previous app."
        return
    }
    Move-Item -LiteralPath $old -Destination $app -Force
    $started = Start-App
    Remove-State 'installing'
    if ($started) { Write-Log "Update $short did not work; went back to the previous app." }
    else { Write-Log "Update $short did not work; the previous app is back but did not start." }
}
# Finishes or undoes an install that was cut short. `installing` holds its commit
# from before the app is asked to quit until the new one is confirmed.
function Restore-App {
    if (!(Test-Path -LiteralPath $staged)) { Remove-State 'staged' }
    $restored = !(Test-Path -LiteralPath $app) -and (Test-Path -LiteralPath $old)
    if ($restored) {
        Move-Item -LiteralPath $old -Destination $app
        Write-Log 'Put the previous app back after an interrupted update.'
    }
    $commit = Read-State 'installing'
    if (!$commit) { return }
    if (!(Test-Path -LiteralPath $app)) { Remove-State 'installing'; return }
    if (!(Test-Path -LiteralPath $staged)) {
        # Without a previous copy, a failed commit has already been undone.
        $undone = $restored -or ((Read-State 'failed') -eq $commit -and !(Test-Path -LiteralPath $old))
        if (!$undone) { Confirm-Build $commit; return }
        Write-State 'failed' $commit
    }
    if (!(Get-Switchboard)) { $null = Start-App }
    Remove-State 'installing'
}

function Install-Build {
    $commit = Read-State 'staged'
    if (!$commit -or !(Test-Path -LiteralPath $staged)) { return }
    $short = $commit.Substring(0, 7)
    $other = Get-Switchboard -Elsewhere | Select-Object -First 1
    if ($other) { Write-Log "Update $short is ready. It installs once you quit the copy running from $($other.Path)."; return }
    # From here on, `failed` means that this install was given up.
    Remove-State 'failed'
    Write-State 'installing' $commit
    if (!(Stop-App)) {
        Remove-State 'installing'
        Write-Log "Update $short is ready. It installs when Switchboard is not in use."
        return
    }
    for ($try = 1; ; $try++) {
        try {
            # The previous copy is only replaced while there is an app to take its place.
            if (Test-Path -LiteralPath $app) { Move-Item -LiteralPath $app -Destination $old -Force }
            Move-Item -LiteralPath $staged -Destination $app
            break
        } catch {
            $problem = $_.Exception.Message
            if (!(Test-Path -LiteralPath $app) -and (Test-Path -LiteralPath $old)) { Move-Item -LiteralPath $old -Destination $app }
            # A virus scanner can hold a file for a moment.
            if ($try -lt 5) { Start-Sleep -Seconds 1; continue }
            Write-State 'failed' $commit
            Remove-State 'staged'
            if (Test-Path -LiteralPath $app) { $null = Start-App }
            Remove-State 'installing'
            Write-Log "Update $short could not be installed; the current app stays. $problem"
            return
        }
    }
    Remove-State 'staged'
    Confirm-Build $commit
}

$mutex = New-Object Threading.Mutex($false, 'Local\SwitchboardUpdate')
try { $owned = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $owned = $true }
if (!$owned) { Write-Output 'An update is already running.'; return }
try {
    Restore-App
    Update-Source
    Install-Build
} catch {
    Write-Log "Update stopped: $($_.Exception.Message)"
    exit 1
} finally {
    $mutex.ReleaseMutex()
}

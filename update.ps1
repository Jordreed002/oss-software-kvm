# Keeps Switchboard up to date on Windows.
#   .\update.ps1             check once: pull, build, install and launch
#   .\update.ps1 -Now        same, but also retry a failed build and request quit even when in use
#   .\update.ps1 -Install    check every five minutes in the background
#   .\update.ps1 -Uninstall  stop checking
param([switch]$Install, [switch]$Uninstall, [switch]$Now)
$ErrorActionPreference = 'Stop'
$repo = $PSScriptRoot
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

if ($MyInvocation.InvocationName -ne '.') {
    Set-Location -LiteralPath $repo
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

    New-Item -ItemType Directory -Force -Path $state, (Split-Path $app), $requests | Out-Null
}

function Write-Log([string]$text) {
    Write-Output $text
    # Skip repeats, so an idle updater does not grow the log.
    $lines = @(Get-Content -LiteralPath $log -Tail 200 -ErrorAction SilentlyContinue)
    if ($lines.Count -and $lines[-1].EndsWith("  $text")) { return }
    $line = "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')  $text"
    Write-State status $line
    $lines + $line | Set-Content -LiteralPath $log -Encoding UTF8
}
function Read-State([string]$name) {
    $path = Join-Path $state $name
    if (Test-Path -LiteralPath $path) { [IO.File]::ReadAllText($path).Trim() } else { '' }
}
function Write-State([string]$name, [string]$value) {
    $path = Join-Path $state $name
    [IO.File]::WriteAllText("$path.new", $value)
    if ([IO.File]::Exists($path)) { [IO.File]::Replace("$path.new", $path, "$path.bak"); [IO.File]::Delete("$path.bak") }
    else { [IO.File]::Move("$path.new", $path) }
}
function Remove-State([string]$name) {
    [IO.File]::Delete((Join-Path $state $name))
}
# Git output, with $LASTEXITCODE as the result. Its stderr must not stop the script.
function Invoke-Git {
    $ErrorActionPreference = 'Continue'
    & git @args 2>$null
}
function Test-CleanMain {
    $branch = Invoke-Git branch --show-current
    if ($LASTEXITCODE -or $branch -ne 'main') { return $false }
    $dirty = Invoke-Git status --porcelain
    !$LASTEXITCODE -and !$dirty
}
function Test-Current([string]$commit) {
    if ($commit -notmatch '^[a-f0-9]{40}$' -or !(Test-CleanMain)) { return $false }
    foreach ($ref in 'HEAD','origin/main','FETCH_HEAD') {
        $rev = Invoke-Git rev-parse --verify $ref
        if ($LASTEXITCODE -or $rev -ne $commit) { return $false }
    }
    $true
}

# Record the signed output before copying it. A partial copy, stale manifest
# or modified executable must never authorize a restart.
function Test-Staged([string]$commit) {
    if ((Read-State staged) -ne $commit -or ![IO.File]::Exists($staged)) { return $false }
    $digest = Read-State staged.sha256
    $digest -match '^[a-f0-9]{64}$' -and $digest -eq (Get-FileHash -LiteralPath $staged -Algorithm SHA256).Hash
}

function Update-Source {
    if (!(Test-CleanMain)) { Write-Log 'Waiting for a clean checkout on main.'; return }
    Invoke-Git fetch --quiet origin main
    if ($LASTEXITCODE -or !(Test-CleanMain)) { Write-Log 'Waiting for a successful fetch on clean main.'; return }
    Invoke-Git merge --ff-only --quiet origin/main | Out-Null
    if ($LASTEXITCODE) { Write-Log 'Waiting for main to fast-forward.'; return }
    $head = Invoke-Git rev-parse HEAD
    if ($LASTEXITCODE -or !(Test-Current $head)) { Write-Log 'Waiting for local and fetched main to match.'; return }
    $short = $head.Substring(0, 7)
    if (!$Now -and (Read-State failed) -eq $head) {
        if ([IO.File]::Exists($app)) { Write-Log "Skipping failed $short. Use -Now to retry." }
        else { Write-Log "Recovery required. $short failed and no previous app exists." }
        return
    }
    if (![IO.File]::Exists($app)) { Remove-State installed }
    if ((Read-State staged) -eq $head) {
        if (Test-Staged $head) { Install-Build $head; return }
        Remove-State staged
        Remove-State staged.sha256
        Write-Log "Discarded incomplete staging information for $short."
    }
    $installed = Read-State installed
    if ($installed -match '^[a-f0-9]{40}$' -and [IO.File]::Exists($app)) {
        Invoke-Git diff --quiet $installed $head '--' @inputs
        if (!$LASTEXITCODE) { return }
    }

    # Compile a fixed snapshot. No developer target directory is touched.
    Write-Log "Building $short."
    $dir = Join-Path $state "build-$([guid]::NewGuid())"
    Invoke-Git clone --quiet --local --no-hardlinks --no-checkout -- $repo $dir
    if ($LASTEXITCODE) { throw "Could not prepare build $short." }
    try {
        Invoke-Git -C $dir checkout --quiet --detach $head
        if ($LASTEXITCODE) { throw "Could not check out $short." }
        $builder = Join-Path $dir 'build.ps1'
        $built = Join-Path $dir 'target\release\signed\switchboard.exe'
        $result = Start-Process powershell.exe -WindowStyle Hidden -Wait -PassThru -RedirectStandardOutput $buildLog -RedirectStandardError "$buildLog.errors" -ArgumentList (
            '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}"' -f $builder)
        if ($result.ExitCode -or ![IO.File]::Exists($built)) {
            Write-State failed $head
            Write-Log "Build $short failed. See build.log and build.log.errors."
            return
        }
        $digest = (Get-FileHash -LiteralPath $built -Algorithm SHA256).Hash
        Remove-State staged
        Copy-Item -LiteralPath $built -Destination $staged -Force
        Write-State staged.sha256 $digest
        Write-State staged $head
    } finally {
        $item = Get-Item -LiteralPath $dir -Force
        if (!($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $item.Parent.FullName -eq (Resolve-Path -LiteralPath $state).Path -and $item.Name -match '^build-[a-f0-9-]{36}$') {
            Get-ChildItem -LiteralPath (Join-Path $dir '.git\objects') -File -Recurse -Force | ForEach-Object { $_.IsReadOnly = $false }
            # Directory.Delete does not recurse into reparse points.
            [IO.Directory]::Delete($item.FullName, $true)
        }
    }
    Install-Build $head
}

# Only the installed app is ever asked to quit, never a copy from elsewhere.
function Get-Switchboard([switch]$Elsewhere) {
    [Diagnostics.Process]::GetProcessesByName('switchboard') |
        Where-Object { ($_.Path -eq $app -and $_.SessionId -eq (Get-Process -Id $PID).SessionId) -ne [bool]$Elsewhere }
}
# True if the app took the request, which it shows by deleting the file.
function Send-Request([string]$verb, $process) {
    $file = Join-Path $requests "$verb.$($process.Id)"
    [IO.File]::Delete("$file.withdrawn")
    New-Item -ItemType File -Force -Path $file | Out-Null
    # A health check now waits for the UI, saved settings and displays.
    $polls = if ($verb -eq 'check') { 120 } else { 40 }
    for ($i = 0; $i -lt $polls -and !$process.HasExited; $i++) {
        if (!(Test-Path -LiteralPath $file)) { return $true }
        Start-Sleep -Milliseconds 250
    }
    # A move fails if the app took the request just now, so only one side wins.
    try { [IO.File]::Move($file, "$file.withdrawn") } catch [IO.FileNotFoundException] { return $true }
    Remove-Item -LiteralPath "$file.withdrawn" -Force
    $false
}
function Test-Empty {
    ![Diagnostics.Process]::GetProcessesByName('switchboard').Length
}
function Stop-App {
    $running = @(Get-Switchboard)
    if ($running.Count -gt 1 -or (Get-Switchboard -Elsewhere)) { return $false }
    if ($running.Count) {
        $verb = if ($Now) { 'quitnow' } else { 'quit' }
        $p = $running[0]
        if (!(Send-Request $verb $p) -or !$p.WaitForExit(10000)) { return $false }
    }
    Test-Empty
}

# Explorer starts the app, so it outlives this script and its scheduled task.
function Start-App {
    if (!(Test-Empty)) { return 'defer' }
    try { Start-Process -FilePath explorer.exe -ArgumentList "`"$app`"" }
    catch { return }
    for ($i = 0; $i -lt 60; $i++) {
        Start-Sleep -Milliseconds 250
        $running = @(Get-Switchboard)
        if ($running.Count -gt 1 -or (Get-Switchboard -Elsewhere)) { return 'defer' }
        if ($running.Count) { return $running[0] }
    }
}
# True for a healthy app or deliberate exit, false for confirmed failure,
# no result for an ambiguous observation. Keep alive armed during the IPC too.
function Test-App {
    $running = @(Get-Switchboard)
    if ($running.Count -gt 1 -or (Get-Switchboard -Elsewhere)) { return }
    $p = $running[0]
    if (!$p) { $p = Start-App }
    if ($p -is [string] -and $p -eq 'defer') { return }
    if (!$p) { return $false }
    $alive = Join-Path $requests "alive.$($p.Id)"
    New-Item -ItemType File -Force -Path $alive | Out-Null
    try {
        if ($p.WaitForExit(30000)) { return !(Test-Path -LiteralPath $alive) }
        $running = @(Get-Switchboard)
        if ($running.Count -ne 1 -or $running[0].Id -ne $p.Id -or (Get-Switchboard -Elsewhere)) { return }
        $answered = Send-Request 'check' $p
        if ($p.HasExited) { return !(Test-Path -LiteralPath $alive) }
        $running = @(Get-Switchboard)
        if ($running.Count -ne 1 -or $running[0].Id -ne $p.Id -or (Get-Switchboard -Elsewhere)) { return }
        $answered
    } finally {
        [IO.File]::Delete($alive)
    }
}

function Get-LoginTarget([string]$value) {
    $prefix = (Join-Path $repo 'target') + '\'
    if ($value -match '^"([^"]+\\switchboard\.exe)" --minimized$' -and
        [IO.Path]::GetFullPath($Matches[1]).StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
        '"{0}" --minimized' -f $app
    }
}
function Repair-Login {
    if (![IO.File]::Exists($app)) { return }
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software\Microsoft\Windows\CurrentVersion\Run', $true)
    if (!$key) { return }
    try {
        $value = $key.GetValue('Switchboard')
        $replacement = Get-LoginTarget $value
        if ($replacement -and $key.GetValue('Switchboard') -eq $value) {
            $key.SetValue('Switchboard', $replacement)
        }
    } finally { $key.Close() }
}

# 'rollback' is durable before the failed copy moves. Once previous.exe is
# gone, the original app is back in place and only its health check remains.
function Resume-Rollback([string]$commit) {
    $short = $commit.Substring(0,7)
    $mode = Read-State rollback
    if (![IO.File]::Exists($app) -and ![IO.File]::Exists($old)) { $mode = 'first' }
    Write-State failed $commit
    if ([IO.File]::Exists($old) -or $mode -eq 'first') {
        if (!(Stop-App)) { Write-Log "Recovery required for $short. Quit Switchboard to finish rollback."; return }
        if ([IO.File]::Exists($app)) {
            [IO.File]::Delete("$app.rejected")
            [IO.File]::Move($app, "$app.rejected")
        }
        if ($mode -eq 'first') {
            Remove-State installed
            Remove-State installing
            Remove-State rollback
            Write-Log "Recovery required. $short failed and no previous app exists."
            return
        }
        [IO.File]::Move($old, $app)
    }
    if (![IO.File]::Exists($app) -or !(Test-App)) {
        Write-Log "Recovery required after $short. Check the previous app before retrying."
        return
    }
    Remove-State installing
    Remove-State rollback
    Write-Log "Rolled back $short. The previous app passed its health check."
}
function Confirm-Build([string]$commit) {
    $short = $commit.Substring(0,7)
    $health = Test-App
    if ($null -eq $health) {
        Write-Log "Verification of $short deferred. Waiting for a single installed copy."
        return
    }
    if ($health) {
        Write-State installed $commit
        if ((Read-State failed) -eq $commit) { Remove-State failed }
        Remove-State installing
        Write-Log "Installed $short and verified startup."
        Repair-Login
        return
    }
    $mode = if ([IO.File]::Exists($old)) { 'restore' } else { 'first' }
    Write-State rollback $mode
    Resume-Rollback $commit
}

function Restore-App {
    $commit = Read-State installing
    if (!$commit) {
        Remove-State preparing
        Remove-State rollback
        if (![IO.File]::Exists($app) -and [IO.File]::Exists($old)) {
            if (!(Test-Empty)) { throw 'Recovery required. Quit all copies of Switchboard.' }
            [IO.File]::Move($old, $app)
            Remove-State installed
            Write-Log 'Restored a previous app after finding an empty install directory.'
        }
        return
    }
    if (Read-State rollback) { Resume-Rollback $commit; return }
    if ((Read-State preparing) -eq $commit -or [IO.File]::Exists($staged)) {
        # The candidate never reached the install path. Undo a partial swap.
        if (![IO.File]::Exists($app) -and [IO.File]::Exists($old)) {
            if (!(Test-Empty)) { throw 'Recovery required. Quit all copies of Switchboard.' }
            [IO.File]::Move($old, $app)
        }
        if ([IO.File]::Exists($app)) {
            $health = Test-App
            if ($null -eq $health) { Write-Log 'Restored app verification deferred. Quit other copies of Switchboard.'; return }
            if (!$health) { Write-Log 'Recovery required. Restored app did not respond.'; return }
        }
        if (![IO.File]::Exists($staged)) {
            Remove-State staged
            Remove-State staged.sha256
        }
        Remove-State installing
        Remove-State preparing
        Write-Log "Interrupted before installing $($commit.Substring(0,7)). Source will be checked again."
        return
    }
    Remove-State staged
    Remove-State staged.sha256
    if ([IO.File]::Exists($app) -and (Read-State installed) -eq $commit) {
        Remove-State installing
        Write-Log "Finished recording verified install $($commit.Substring(0,7))."
        return
    }
    if (![IO.File]::Exists($app) -or (Read-State failed) -eq $commit) {
        # Also handles the old updater's interrupted rollback.
        $mode = if (![IO.File]::Exists($app) -and ![IO.File]::Exists($old)) { 'first' } else { 'restore' }
        Write-State rollback $mode
        Resume-Rollback $commit
        return
    }
    Confirm-Build $commit
}

function Install-Build([string]$commit) {
    if (!(Test-Staged $commit)) { return }
    $short = $commit.Substring(0,7)
    if (!(Test-Current $commit)) { Write-Log "Staged $short is waiting for clean, matching main."; return }
    if ((Get-Switchboard -Elsewhere) -or @(Get-Switchboard).Count -gt 1) {
        Write-Log "Staged $short is waiting for other Switchboard copies to quit."
        return
    }
    # Until the backup move finishes, a vanished stage must not be mistaken
    # for a successful replacement and recorded against the old executable.
    Write-State preparing $commit
    Write-State installing $commit
    if (!(Stop-App)) {
        Remove-State installing
        Remove-State preparing
        Write-Log "Staged $short is waiting for Switchboard to acknowledge quit and exit."
        return
    }
    try {
        if (!(Test-Current $commit) -or !(Test-Staged $commit) -or !(Test-Empty)) { throw 'Checkout, stage or running app changed.' }
        if ((Read-State failed) -eq $commit) { Remove-State failed }
        if ([IO.File]::Exists($app)) {
            [IO.File]::Delete($old)
            [IO.File]::Move($app, $old)
        }
        Remove-State preparing
        if (!(Test-Empty)) { throw 'Another copy started.' }
        [IO.File]::Move($staged, $app)
    } catch {
        # The original must be restored even when the log cannot be written.
        try { Write-Log "Interrupted while installing $short. $($_.Exception.Message)" }
        finally { Restore-App }
        return
    }
    Remove-State staged
    Remove-State staged.sha256
    Confirm-Build $commit
}

# One updater per user, even across simultaneous desktop sessions. Closing
# the handle (including on process termination) releases the exclusive lock.
function Enter-UpdateLock {
    $path = Join-Path $state 'update.lock'
    try {
        [IO.File]::Open($path, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    } catch [IO.IOException] {
        if (($_.Exception.HResult -band 0xffff) -ne 32) { throw }
    }
}

if ($MyInvocation.InvocationName -eq '.') { return }
$lock = Enter-UpdateLock
if (!$lock) { Write-Output 'An update is already running.'; return }
try {
    if (Test-Path -LiteralPath (Join-Path $state 'installing')) {
        if ((Read-State installing) -notmatch '^[a-f0-9]{40}$') { throw 'Recovery required. Invalid installation record.' }
        Restore-App
        return
    }
    Restore-App
    Repair-Login
    Update-Source
} catch {
    Write-Log "Update stopped: $($_.Exception.Message)"
    exit 1
} finally {
    $lock.Dispose()
}

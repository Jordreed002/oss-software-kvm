# Run from a fresh powershell.exe -NoProfile -File tests\update.ps1
. "$PSScriptRoot\..\update.ps1"
$fixture = Join-Path ([IO.Path]::GetTempPath()) "switchboard-test-$([guid]::NewGuid())"
$null = New-Item -ItemType Directory -Path $fixture
$repo = $state = $requests = $fixture
$log = Join-Path $state 'update.log'
$app = Join-Path $state 'app.exe'
$old = Join-Path $state 'previous.exe'
$staged = Join-Path $state 'stage.exe'
$a = 'a' * 40
$b = 'b' * 40

function Assert-True($value, $message) { if (!$value) { throw $message } }
function Repair-Login {}
function Start-App { throw 'unexpected launch' }
function Start-Sleep {}
function Test-Empty { !$script:running -and !$script:other }
function Get-Switchboard([switch]$Elsewhere) {
    if ($Elsewhere) { if ($script:other) { $script:fake } }
    elseif ($script:running) { $script:fake }
}
$fake = [pscustomobject]@{Id=123; HasExited=$false; Responding=$true}
$fake | Add-Member ScriptMethod Refresh {}
$fake | Add-Member ScriptMethod WaitForExit {
    param($ms)
    if ($ms -eq 30000 -and $script:cleanExit) {
        [IO.File]::Delete((Join-Path $requests 'alive.123'))
        return $true
    }
    if ($ms -eq 30000 -and $script:crash) { $script:running = $false; return $true }
    $false
}
try {
    $owner = Enter-UpdateLock
    try { Assert-True ($null -eq (Enter-UpdateLock)) 'overlapping update lock' }
    finally { $owner.Dispose() }
    (Enter-UpdateLock).Dispose()
    $running = $true
    Assert-True (!(Stop-App)) 'timeout accepted'
    Assert-True (!(Test-Path "$requests\quit.123")) 'request not withdrawn'
    $poll = 0
    function Start-Sleep {
        $script:poll++
        if ($script:poll -eq 55) { [IO.File]::Delete((Join-Path $requests 'check.123')) }
    }
    Assert-True (Send-Request check $fake) 'slow UI acknowledgment'
    function Send-Request($verb, $process) {
        if ($script:race -and $verb -eq 'check') { $script:other = $true }
        $verb -eq 'quit' -or $script:responsive
    }
    Assert-True (!(Stop-App)) 'accepted quit without exit'
    $other = $true
    Assert-True (!(Stop-App)) 'ambiguous copy'
    $other = $false
    $crash = $true
    Assert-True ($false -eq (Test-App)) 'delayed crash accepted'
    $running = $true
    $crash = $false
    Assert-True ($false -eq (Test-App)) 'frozen engine accepted'
    $cleanExit = $true
    Assert-True (Test-App) 'immediate intentional quit'
    $cleanExit = $false
    Write-State installing $a
    Write-State failed $b
    $race = $true
    Confirm-Build $a
    Assert-True ((Read-State installing) -eq $a -and (Read-State failed) -eq $b -and !(Read-State rollback)) 'mid-check ambiguity caused rollback'
    Confirm-Build $a
    Assert-True ((Read-State installing) -eq $a -and (Read-State failed) -eq $b -and !(Read-State rollback)) 'initial ambiguity caused rollback'
    $race = $other = $false
    $responsive = $true
    Confirm-Build $a
    Assert-True ((Read-State installed) -eq $a -and !(Read-State installing) -and (Read-State failed) -eq $b) 'candidate did not recover after ambiguous verification'
    Remove-State failed
    Remove-State installed

    Assert-True ((Get-LoginTarget ('"{0}\target\release\switchboard.exe" --minimized' -f $repo)) -eq ('"{0}" --minimized' -f $app)) 'login migration'
    Assert-True (!(Get-LoginTarget '')) 'opted in'
    Assert-True (!(Get-LoginTarget '"C:\other\switchboard.exe" --minimized')) 'foreign login'

    function Test-App { $script:healthy }
    # Simulate Git responses without contacting a remote or changing any clone.
    function Invoke-Git {
        $script:LASTEXITCODE = 0
        switch ($args[0]) {
            branch { $script:branch }
            status { if ($script:dirty) { 'modified' } }
            fetch { if ($script:offline) { $script:LASTEXITCODE = 1 } }
            merge {}
            rev-parse {
                if ($args[-1] -eq 'HEAD') { $script:head }
                else { $script:remote }
            }
            clone {
                $script:buildDir = $args[-1]
                $null = New-Item -ItemType Directory -Path "$buildDir\.git\objects" -Force
            }
            '-C' {}
            default { throw "unexpected git command $args" }
        }
    }
    function Start-Process {
        if (!$script:buildDir -or (Split-Path $buildDir) -ne $fixture) { throw 'not isolated' }
        [pscustomobject]@{ExitCode=1}
    }
    $branch = 'main'
    $buildLog = Join-Path $state 'build.log'
    $remote = $b
    $head = $b
    Write-State staged $a
    [IO.File]::WriteAllText($staged, 'candidate')
    Write-State staged.sha256 (Get-FileHash -LiteralPath $staged -Algorithm SHA256).Hash
    [IO.File]::WriteAllText($app, 'original')
    Update-Source
    Assert-True (!(Test-Path $buildDir) -and (Read-State failed) -eq $b) 'failed build cleanup'
    $head = $a
    Assert-True (!(Test-Current $a)) 'unpushed accepted'
    $remote = $a
    $branch = 'topic'
    Assert-True (!(Test-Current $a)) 'branch accepted'
    $branch = 'main'
    $dirty = $true
    Assert-True (!(Test-Current $a)) 'dirty accepted'
    $dirty = $false
    $offline = $true
    Update-Source
    Assert-True ((Read-State status) -match 'fetch') 'offline install'
    $offline = $false
    $remote = $b
    Install-Build $a
    Assert-True (!(Read-State installing) -and (Read-State failed) -eq $b) 'stale stage'
    $remote = $a
    Install-Build $a
    Assert-True ((Read-State failed) -eq $b -and [IO.File]::Exists($staged)) 'deferral forgot B'
    $running = $false
    $healthy = $true
    Write-State preparing $a
    Write-State installing $a
    [IO.File]::Delete($staged)
    Restore-App
    Assert-True (!(Read-State installed) -and !(Read-State staged) -and !(Read-State preparing) -and (Get-Content $app) -eq 'original') 'lost stage marked as installed'
    Write-State staged $a
    [IO.File]::WriteAllText($staged, 'candidate')
    Write-State staged.sha256 (Get-FileHash -LiteralPath $staged -Algorithm SHA256).Hash
    [IO.File]::WriteAllText($staged, 'different')
    Install-Build $a
    Assert-True ((Get-Content $app) -eq 'original' -and !(Read-State installing)) 'changed stage accepted'
    [IO.File]::WriteAllText($staged, 'candidate')
    Assert-True (Test-Staged $a) 'valid stage rejected'
    # Deny the second rename and fail logging at the same time. File locks and
    # the bogus status path live only inside this fixture.
    $lockStage = [IO.File]::Open($staged, 'Open', 'Read', 'Read')
    $badStatus = Join-Path $state 'status.new'
    $null = New-Item -ItemType Directory -Path $badStatus
    try {
        $logFailed = $false
        try { Install-Build $a } catch { $logFailed = $true }
        Assert-True ($logFailed -and (Get-Content $app) -eq 'original' -and !(Read-State installing)) 'log failure stranded backup'
    } finally {
        $lockStage.Dispose()
        [IO.Directory]::Delete($badStatus)
    }
    Write-State installing $a
    [IO.File]::Move($app, $old)
    $healthy = $false
    Restore-App
    Assert-True ((Read-State installing) -eq $a -and (Get-Content $app) -eq 'original') 'unhealthy restore completed'
    $running = $true
    Restore-App
    Assert-True ((Read-State installing) -eq $a) 'running but unresponsive restore accepted'
    $running = $false
    $healthy = $true
    Restore-App
    Assert-True ((Get-Content $app) -eq 'original' -and [IO.File]::Exists($staged)) 'interrupted before placement'

    Write-State installing $a
    [IO.File]::Move($app, $old)
    [IO.File]::Move($staged, $app)
    $healthy = $false
    $running = $true
    Restore-App
    Assert-True ((Get-Content $app) -eq 'candidate' -and (Get-Content $old) -eq 'original' -and (Read-State rollback) -eq 'restore') 'unsafe rollback'
    $running = $false
    [IO.File]::Move($app, "$app.rejected")
    Restore-App
    Assert-True ((Get-Content $app) -eq 'original' -and (Read-State installing) -eq $a -and (Read-State status) -match 'Recovery required') 'backup launch failure'
    $healthy = $true
    Restore-App
    Assert-True (!(Read-State installing) -and !(Read-State rollback) -and (Read-State failed) -eq $a) 'rollback did not resume'
    $remote = $head = $b
    Write-State staged $b
    [IO.File]::WriteAllText($staged, 'good')
    Write-State staged.sha256 (Get-FileHash -LiteralPath $staged -Algorithm SHA256).Hash
    Install-Build $b
    Assert-True ((Read-State installed) -eq $b -and (Get-Content $old) -eq 'original') 'successful install'
    Write-State installing $b
    $healthy = $false
    Restore-App
    Assert-True (!(Read-State installing) -and (Get-Content $app) -eq 'good') 'already verified install rolled back'
    [IO.File]::Delete($old)
    Remove-State installed
    Write-State installing $b
    Restore-App
    Assert-True (!(Read-State installing) -and (Read-State failed) -eq $b -and (Read-State status) -match 'no previous') 'missing first-install recovery'
    Write-State installing $a
    Restore-App
    Assert-True (!(Read-State installing) -and !(Read-State rollback) -and (Read-State failed) -eq $a) 'missing candidate blocked recovery'
    $healthy = $true
    [IO.File]::WriteAllText($staged, 'repaired')
    Write-State staged.sha256 (Get-FileHash -LiteralPath $staged -Algorithm SHA256).Hash
    Write-State staged $b
    Install-Build $b
    Assert-True ((Read-State installed) -eq $b -and (Get-Content $app) -eq 'repaired') 'corrected first build unable to install'
    'Windows installer fixtures passed.'
} finally {
    $dir = Get-Item -LiteralPath $fixture
    if (!$dir.LinkType -and $dir.Parent.FullName -eq (Resolve-Path -LiteralPath ([IO.Path]::GetTempPath())).Path.TrimEnd('\') -and $dir.Name -match '^switchboard-test-[a-f0-9-]{36}$') {
        [IO.Directory]::Delete($dir.FullName, $true)
    }
}

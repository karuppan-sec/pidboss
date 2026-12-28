# Updates the EDR sensor on this PC. Needs an administrator.
#
# The new version is checked first, and the old one is kept until the new one
# has proven itself. Whatever goes wrong, a sensor runs again at the end.
#
# If the sensor has a guard, first choose "Allow stopping" for this PC in the
# portal, under Machines. That lasts 15 minutes, and this takes less than 10.
#
#   update-sensor.ps1 -New <edr.exe> -Hash <its SHA-256> -Rules <folder> -Out <report file>
param(
    [Parameter(Mandatory)] [string]$New,
    [Parameter(Mandatory)] [string]$Hash,
    [Parameter(Mandatory)] [string]$Rules,
    [Parameter(Mandatory)] [string]$Out,
    [string]$Program = "$env:ProgramFiles\edr",
    [string]$Data = "$env:ProgramData\edr",
    [int]$Settle = 20,
    [int]$PolicyWait = 100
)
$ErrorActionPreference = 'Stop'
$env:PSModulePath = "$PSHOME\Modules"
$name = 'EdrSensor'
$guard = 'EdrGuard'
$check = 'PIDboss check'
$log = Join-Path $Data 'service.log'
# Only administrators can change files below $Data.
$stage = Join-Path $Data ('update-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
$edr = Join-Path $stage 'edr.exe'
$replacing = $false
$good = $false

# Never fails: a report that cannot be written must not end the script while
# the sensor is stopped.
function Say([string]$text) {
    $line = "$(Get-Date -Format 'HH:mm:ss') $text`r`n"
    foreach ($n in 1..10) {
        try { [IO.File]::AppendAllText($Out, $line); return } catch { Start-Sleep -Milliseconds 100 }
    }
}

function Wait-Until([scriptblock]$ready, [int]$seconds) {
    $end = (Get-Date).AddSeconds($seconds)
    while (-not (& $ready)) {
        if ((Get-Date) -gt $end) { return $false }
        Start-Sleep -Milliseconds 300
    }
    $true
}

# Runs the new edr.exe, but not for longer than given.
function Invoke-Edr([string]$arguments, [int]$seconds) {
    $info = New-Object Diagnostics.ProcessStartInfo $edr, $arguments
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $process = [Diagnostics.Process]::Start($info)
    $texts = $process.StandardOutput.ReadToEndAsync(), $process.StandardError.ReadToEndAsync()
    $ended = $process.WaitForExit($seconds * 1000)
    if (-not $ended) { $process.Kill() }
    $said = foreach ($text in $texts) { if ($text.Wait(20000)) { $text.Result.Trim() } }
    [pscustomobject]@{
        Code = if ($ended) { $process.ExitCode } else { "none, it took over $seconds seconds" }
        Text = ($said | Where-Object { $_ }) -join "`r`n"
    }
}

function Get-State { "$((Get-Service $name).Status)" }

function Get-SensorId { [int](Get-CimInstance Win32_Service -Filter "Name='$name'").ProcessId }

# The guard goes first, or it would start the sensor again.
function Get-Parts { @($guard, $name | Where-Object { Get-Service $_ -ErrorAction SilentlyContinue }) }

function Stop-Sensor {
    foreach ($part in Get-Parts) {
        if ((Get-Service $part).Status -eq 'Stopped') { continue }
        if (-not (Wait-Until { (Get-Service $part).CanStop } 15)) {
            throw 'PIDboss does not let itself be stopped. In the portal, open Machines and choose "Allow stopping" for this PC first'
        }
        Stop-Service $part -NoWait
        if (-not (Wait-Until { (Get-Service $part).Status -eq 'Stopped' } 60)) { throw "$part does not stop" }
    }
}

function Start-Sensor {
    foreach ($part in $name, $guard | Where-Object { (Get-Parts) -contains $_ }) {
        if ((Get-Service $part).Status -ne 'Running') { Start-Service $part }
        if (-not (Wait-Until { (Get-Service $part).Status -eq 'Running' } 30)) { throw "$part does not start" }
    }
}

# The guard is the same program under another name. It would put its own
# version back in place of an older sensor.
function Restore-Guard {
    if (Test-Path "$stage\old\edr-guard.exe") {
        Copy-Item "$stage\old\edr-guard.exe" "$Program\edr-guard.exe" -Force
        return
    }
    if (Get-Service $guard -ErrorAction SilentlyContinue) { & "$env:SystemRoot\System32\sc.exe" delete $guard | Out-Null }
    Get-ScheduledTask $check -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false
    if (Test-Path "$Program\edr-guard.exe") { Remove-Item "$Program\edr-guard.exe" -Force }
}

# What the service has written since the log had so many lines.
function Get-News([int]$since) {
    if (-not (Test-Path $log)) { return }
    $all = @(Get-Content $log)
    # A log that has grown too large is started anew.
    if ($all.Count -lt $since) { $since = 0 }
    $all | Select-Object -Skip $since
}

try {
    Say 'preparing; the installed sensor still runs'
    New-Item -ItemType Directory $stage | Out-Null
    Copy-Item $New $edr
    if ((Get-FileHash $edr -Algorithm SHA256).Hash -ne $Hash) { throw 'this is not the edr.exe that was tested' }
    New-Item -ItemType Directory "$stage\old" | Out-Null
    Copy-Item "$Program\edr.exe", "$Program\rules" "$stage\old" -Recurse
    if (Test-Path "$Program\edr-guard.exe") { Copy-Item "$Program\edr-guard.exe" "$stage\old" }
    $tried = Invoke-Edr "check-rules --rules `"$Rules`"" 180
    if ($tried.Code -ne 0) { throw "the rules are not usable: exit code $($tried.Code) $($tried.Text)" }
    Say (($tried.Text -split "`n") -match 'rules loaded')

    Say 'stopping the installed sensor'
    Stop-Sensor
    $passed = $false
    foreach ($try in 1, 2) {
        $test = Invoke-Edr 'self-test' 100
        Say "self-test, try ${try}: exit code $($test.Code)`r`n$($test.Text)"
        $passed = $test.Code -eq 0
        if ($passed) { break }
    }
    if (-not $passed) { throw 'the self-test did not pass, so nothing was installed' }

    $lines = @(Get-News 0).Count
    $kept = Test-Path "$Data\policy.json"
    $replacing = $true
    $install = Invoke-Edr "install --rules `"$Rules`"" 120
    Say "install: exit code $($install.Code)`r`n$($install.Text)"
    if ($install.Code -ne 0) { throw 'the installation failed' }
    if ((Get-FileHash "$Program\edr.exe" -Algorithm SHA256).Hash -ne $Hash) { throw 'the new program is not in place' }

    $id = Get-SensorId
    if (-not (Wait-Until { (Get-News $lines) -match '^Watching this PC' } 60)) { throw 'the new sensor does not watch' }
    # Rules that came in an earlier run are used without a word.
    $orders = $kept -or (Wait-Until { (Get-News $lines) -match '^The server changed the rules' } $PolicyWait)
    Say "rules from the server: $(if ($kept) { 'known from before' } elseif ($orders) { 'arrived' } else { 'not yet' })"
    Start-Sleep -Seconds $Settle
    if ((Get-State) -ne 'Running' -or (Get-SensorId) -ne $id) { throw 'the new sensor does not keep running' }
    $good = $true
} catch {
    Say "PROBLEM: $($_.Exception.Message)"
    if ($replacing) {
        Say 'bringing the old version back'
        foreach ($n in 1..6) {
            try {
                Stop-Sensor
                # A program that has just ended can still hold its file.
                Copy-Item "$stage\old\edr.exe" "$Program\edr.exe" -Force
                Restore-Guard
                if (Test-Path "$Program\rules") { Remove-Item "$Program\rules" -Recurse -Force }
                Copy-Item "$stage\old\rules" "$Program\rules" -Recurse
                # Windows may have started it meanwhile, with half of its rules.
                Stop-Sensor
                break
            } catch {
                Say "PROBLEM: $($_.Exception.Message)"
                Start-Sleep -Seconds 2
            }
        }
    }
}

foreach ($n in 1..5) {
    try { Start-Sensor; break } catch {
        Say "PROBLEM: $($_.Exception.Message)"
        Start-Sleep -Seconds 3
    }
}
try {
    $id = Get-SensorId
    $process = Get-Process -Id $id
    foreach ($part in Get-Parts) { Say "${part}: $((Get-Service $part).Status)" }
    Say ("process $id, {0:n0} MB, {1:n1} s of processor time" -f ($process.WorkingSet64 / 1MB), $process.CPU)
    Say "program: $((Get-FileHash "$Program\edr.exe" -Algorithm SHA256).Hash)"
    Say "rule files: $(@(Get-ChildItem "$Program\rules" -Recurse -File).Count)"
    Say "data folder:`r`n$((Get-ChildItem $Data | ForEach-Object { "  $($_.Name)  $($_.Length)" }) -join "`r`n")"
    Say "who may open the rules from the server:`r`n$((& "$env:SystemRoot\System32\icacls.exe" "$Data\*.json") -join "`r`n")"
    Say "service log:`r`n$((Get-Content $log -Tail 40) -join "`r`n")"
} catch { Say "PROBLEM: $($_.Exception.Message)" }
if ($good) {
    try { Remove-Item $stage -Recurse -Force } catch { Say "PROBLEM: $($_.Exception.Message)" }
} elseif (Test-Path $stage) {
    Say "the old version is also kept in $stage"
}
Say "finished: $(if ($good) { 'UPDATED' } else { 'NOT UPDATED' })"
try { [IO.File]::WriteAllText("$Out.done", 'done') } catch { Start-Sleep 1; [IO.File]::WriteAllText("$Out.done", 'done') }

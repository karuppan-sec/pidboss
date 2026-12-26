# Updates the EDR sensor on this PC. Needs an administrator.
#
# The new version is checked first, and the old one is kept until the new one
# has proven itself. Whatever goes wrong, a sensor runs again at the end.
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

function Stop-Sensor {
    if ((Get-State) -ne 'Stopped') { Stop-Service $name -NoWait }
    if (-not (Wait-Until { (Get-State) -eq 'Stopped' } 60)) { throw 'the sensor does not stop' }
}

function Start-Sensor {
    if ((Get-State) -ne 'Running') { Start-Service $name }
    if (-not (Wait-Until { (Get-State) -eq 'Running' } 30)) { throw 'the sensor does not start' }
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
    $check = Invoke-Edr "check-rules --rules `"$Rules`"" 60
    if ($check.Code -ne 0) { throw "the rules are not usable: $($check.Text)" }
    Say (($check.Text -split "`n") -match 'rules loaded')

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
    Say ("service: $(Get-State), process $id, {0:n0} MB, {1:n1} s of processor time" -f ($process.WorkingSet64 / 1MB), $process.CPU)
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

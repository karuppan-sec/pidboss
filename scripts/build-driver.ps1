# Builds the driver for the Windows kernel and writes it to pidboss.sys.
# It is an experiment for fun. Windows refuses it, as it is not signed: leave
# driver signature checks on, on every PC that you use. See the README.
#   scripts\build-driver.ps1 [-Out <file>]
param([string]$Out = 'pidboss.sys')
$ErrorActionPreference = 'Stop'
$driver = Join-Path $PSScriptRoot '..\driver'
$target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $driver 'target' }
cargo build --release --manifest-path (Join-Path $driver 'Cargo.toml')
if ($LASTEXITCODE) { throw 'The driver does not build.' }
$built = Join-Path $target 'release\pidboss.exe'
# Whatever a driver asks for outside the kernel, Windows cannot find.
$text = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($built))
$foreign = [regex]::Matches($text, '(?i)[a-z0-9_\-]+\.dll') | ForEach-Object Value | Sort-Object -Unique
if ($foreign) { throw "The driver asks for $($foreign -join ', '), which the kernel does not have." }
Copy-Item $built $Out
"Written to $Out"

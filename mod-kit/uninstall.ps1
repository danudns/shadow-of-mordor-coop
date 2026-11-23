# Shadow of Mordor co-op mod: uninstall. Puts the game's original bink2w64.dll back and removes the mod.
#   Double-click Uninstall.cmd (both live in <game>\x64\somcoop after install).
param([switch]$NoPause)   # -NoPause: started from Uninstall.cmd, which pauses itself
$ErrorActionPreference = 'Stop'
$OriginalBink = '3C8A28354D790755A53902CC6390091DCBAA2E2A4D9E6778C8CEE7FA5AAE30FE'
trap { Write-Host ''; Write-Host "Uninstall stopped: $_" -ForegroundColor Red; if (-not $NoPause) { Read-Host 'Press Enter to close' }; exit 1 }
$x64 = if ((Split-Path $PSScriptRoot -Leaf) -ieq 'somcoop') { Split-Path $PSScriptRoot -Parent } else { $PSScriptRoot }
if (-not (Test-Path "$x64\ShadowOfMordor.exe")) { throw "Run this from <game>\x64\somcoop (not found: $x64\ShadowOfMordor.exe)." }
if (Get-Process ShadowOfMordor -ErrorAction SilentlyContinue) { throw 'Close Shadow of Mordor first.' }
$orig = Join-Path $x64 'bink2w64_.dll'
if (-not (Test-Path $orig)) { throw 'bink2w64_.dll not found: the mod is not installed (or Steam already restored the original).' }
if ((Get-FileHash $orig -Algorithm SHA256).Hash -ne $OriginalBink) { throw 'bink2w64_.dll is not the original; not touching it. Use Steam > Verify integrity of game files instead.' }
Remove-Item (Join-Path $x64 'bink2w64.dll') -Force
Rename-Item $orig 'bink2w64.dll'
Remove-Item (Join-Path $x64 'somguard.ini') -Force -ErrorAction SilentlyContinue
Write-Host 'The original bink2w64.dll is back; the mod is off.'
$keep = Read-Host "Delete the mod's folder with its co-op session saves and log ($x64\somcoop)? (y/n)"
if ($keep -eq 'y') {
    Set-Location $env:TEMP
    Remove-Item (Join-Path $x64 'somcoop') -Recurse -Force
    Write-Host 'Deleted.'
} else { Write-Host "Kept $x64\somcoop (you can delete it any time)." }
if (-not $NoPause) { Read-Host 'Press Enter to close' }

# Shadow of Mordor co-op mod: install (or update) into your Steam copy of the game.
#
#   Double-click Install.cmd (it runs this script and keeps the window open), or:
#   powershell -ExecutionPolicy Bypass -File install.ps1 [-GameDir <install folder>]
#
# What it changes, only in <game>\x64:
#   bink2w64.dll   -> kept as bink2w64_.dll (the game's original video library; the mod passes every call to it)
#   bink2w64.dll   <- the co-op mod
#   somguard.ini   <- the mod's settings
#   somcoop\       <- the mod's folder: save backups, the co-op slot, log, uninstall.ps1
# Settings and language are never touched. Alone or hosting, the game uses your normal save (a dated backup is
# kept in somcoop\backups at each start); joining a friend, it plays from somcoop\coop and your save is not written.
# Steam's "Verify integrity of game files" removes the mod again (it restores the original bink2w64.dll).
param([string]$GameDir = '', [switch]$NoPause)   # -NoPause: started from Install.cmd, which pauses itself
$ErrorActionPreference = 'Stop'
$kit = $PSScriptRoot
$ExpectedExe = 'F5D72578F7E5FCF05E6D15D8BD231F763078620C8545F8464BB186E842279455'
$OriginalBink = '3C8A28354D790755A53902CC6390091DCBAA2E2A4D9E6778C8CEE7FA5AAE30FE'
$AppId = 241930
function Say([string]$m) { Write-Host $m }
trap { Write-Host ''; Write-Host "Install stopped: $_" -ForegroundColor Red; if (-not $NoPause) { Read-Host 'Press Enter to close' }; exit 1 }

if (-not $GameDir) {
    $steamPath = ((Get-ItemProperty 'HKCU:\Software\Valve\Steam' -ErrorAction Stop).SteamPath) -replace '/', '\'
    $libs = @($steamPath)
    $vdf = Join-Path $steamPath 'steamapps\libraryfolders.vdf'
    if (Test-Path $vdf) { foreach ($m in [regex]::Matches((Get-Content $vdf -Raw), '"path"\s+"([^"]+)"')) { $libs += ($m.Groups[1].Value -replace '\\\\', '\') } }
    foreach ($l in ($libs | Select-Object -Unique)) {
        $acf = Join-Path $l "steamapps\appmanifest_$AppId.acf"
        if (Test-Path $acf) {
            $inst = [regex]::Match((Get-Content $acf -Raw), '"installdir"\s+"([^"]+)"').Groups[1].Value
            $cand = Join-Path $l "steamapps\common\$inst"
            if (Test-Path "$cand\x64\ShadowOfMordor.exe") { $GameDir = $cand; break }
        }
    }
}
if (-not $GameDir -or -not (Test-Path "$GameDir\x64\ShadowOfMordor.exe")) { throw 'Shadow of Mordor not found. Run again with -GameDir "<your install folder>".' }
$x64 = Join-Path $GameDir 'x64'
Say "Game: $GameDir"

if ((Get-FileHash "$x64\ShadowOfMordor.exe" -Algorithm SHA256).Hash -ne $ExpectedExe) {
    throw 'Your ShadowOfMordor.exe is a different build than the one the mod was made for (Steam build 7348332). Not installing.'
}
if (Get-Process ShadowOfMordor -ErrorAction SilentlyContinue) { throw 'Close Shadow of Mordor first.' }

$kitDll = Join-Path $kit 'bink2w64.dll'
$kitHash = (Get-FileHash $kitDll -Algorithm SHA256).Hash
$cur = Join-Path $x64 'bink2w64.dll'
$orig = Join-Path $x64 'bink2w64_.dll'
if (Test-Path $orig) {
    if ((Get-FileHash $orig -Algorithm SHA256).Hash -ne $OriginalBink) { throw "$orig is not the game's original bink2w64.dll; not touching it." }
    Say 'Already installed: updating the mod.'
} else {
    if ((Get-FileHash $cur -Algorithm SHA256).Hash -ne $OriginalBink) { throw "$cur is not the game's original bink2w64.dll (another mod?). Not installing." }
    Rename-Item $cur 'bink2w64_.dll'
    Say 'Kept the original as bink2w64_.dll'
}
Copy-Item $kitDll $cur -Force
if ((Get-FileHash $cur -Algorithm SHA256).Hash -ne $kitHash) { throw 'Copying the mod failed.' }
Copy-Item (Join-Path $kit 'somguard.ini') (Join-Path $x64 'somguard.ini') -Force
New-Item -ItemType Directory -Force (Join-Path $x64 'somcoop') | Out-Null
Copy-Item (Join-Path $kit 'uninstall.ps1') (Join-Path $x64 'somcoop\uninstall.ps1') -Force
Copy-Item (Join-Path $kit 'Uninstall.cmd') (Join-Path $x64 'somcoop\Uninstall.cmd') -Force
Copy-Item (Join-Path $kit 'README.txt') (Join-Path $x64 'somcoop\README.txt') -Force

Say ''
Say 'Installed. Start Shadow of Mordor from Steam as usual.'
Say 'A co-op window opens when the game starts.'
Say 'Hosting: choose Host a game (your room code is copied), load into the world, send the code to your friend.'
Say 'Joining: start the game, type the host''s room code and press Enter. (Steam invites also work: game CLOSED, then accept.)'
Say "Uninstall: double-click $x64\somcoop\Uninstall.cmd"
if (-not $NoPause) { Read-Host 'Press Enter to close' }

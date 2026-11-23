# Shadow of Mordor Co-op

An **experimental two-player online co-op mod** for *Middle-earth: Shadow of Mordor* (PC, Steam).

Each player runs their own copy of the game. The mod links the two over Steam, shows your friend as a second
Talion in your world (and you in theirs), and shares the host's enemies with the invited player. You play the
**host's** world: the host's save is sent to the friend when they join, into a separate co-op slot, so nobody's
own save is touched.

> **Status: early and experimental.** It is playable for walking around together, fighting side by side and
> watching each other's moves, but many things are not shared yet (see [What is not shared yet](#what-is-not-shared-yet)).
> Expect bugs. Quitting the game can crash it (harmless, your save is already written).

## Features

| Feature | State |
|---|---|
| **Steam invite**: host invites through the Steam overlay, friend accepts, both games connect peer-to-peer | ✅ works (tested with a friend) |
| **Host's world for both**: the host's save is sent to the friend into a separate co-op slot | ✅ works |
| **Saves are safe**: alone or hosting, your normal save is used and a dated backup is kept at every start (newest 10); joining, your own save is never written; settings and language are never touched | ✅ works |
| **Second Talion**: your friend appears as a second Talion, moving smoothly (30 updates/s, blended) | ✅ works |
| Second Talion **animations**: idle, walk, run, turning | ✅ works |
| Second Talion **attacks**: every named attack the partner starts is replayed | ✅ works |
| **Sword** draw and **sheathe** (with the sheathe animation) | ✅ works |
| **Stealth**: crouching into stealth (daggers stance) | ✅ works |
| **Stealth kills / executions** shown on the partner's Talion (released after the move) | ✅ works |
| Robust joining: lobby, join and creation retries, restarted partner picked up again | ✅ works |
| **Shared enemies** (host-authoritative): the invited player's game spawns no roaming orcs, wargs or prisoners of its own and shows the host's near either player, with position, facing, movement and idle animations; when the host kills one it disappears for the friend | 🧪 works in two-copy lab tests, first sessions with a friend |
| The **friend's kills** count in the host's world | 🧪 new in v0.1.0, untested |
| **Joining next to the host**: the friend's Talion is moved beside the host on joining | 🧪 new in v0.1.0, untested |
| More partner animations: sprint, running and standing jumps, landings, ledges, walls, climbing | 🧪 new in v0.1.0, untested |
| **Session check**: every 5 s both games compare what they show (both Talions and the enemies) and log the differences in metres | 🧪 new in v0.1.0 |

## What is not shared yet

- **Hits that do not kill**: the friend's hits on the host's orcs (staggers, lost health) are not sent yet; only kills.
- **Orcs ignore the friend**: in the host's world the orcs do not notice or attack the friend's Talion.
- **Deaths**: orcs the host kills vanish for the friend instead of falling; the friend's kills may die with an
  explosion-like reaction on the host's side.
- **Orc attacks and walk clips** on the friend's side: puppets move and idle, but do not play every walk clip or
  attack yet.
- **Captains, Nemesis, story missions, collectibles, progression**: separate for each player.
- If the host disconnects, the friend's world has no roaming enemies until they restart normally.

## Roadmap

1. **Fighting the same orcs (phase 2)**: send the friend's hits to the host and apply them through the game's
   own damage code; send staggers, knockdowns and deaths back, so orcs fall properly on both screens.
2. **Orcs react to the friend (phase 3)**: in the host's world, orcs notice, target and attack the friend's Talion.
3. **Full orc animations**: walk, run and turn clips and orc attacks on the friend's side.
4. **Captains and Nemesis**: share captains near the players, their fights and deaths.
5. **Missions and progression**: at least make story/side missions and collectibles not break co-op.
6. **Research: one truly shared world**: the engine internally splits into a "server" (simulation) and a
   "client" (drawing) that talk through an in-process message queue. Feeding the friend's game from the host's
   server would give one real shared world instead of two synced ones. Feasibility is still unknown.

## Requirements

- *Middle-earth: Shadow of Mordor* on **Steam** (Windows, 64-bit), the current Steam build. The mod checks the
  game's executable and stays off on any other build.
- Both players install the mod.
- Windows Defender or other antivirus may warn about `bink2w64.dll`, because it hooks into the game. Only install
  it if you trust where you got it from (or build it yourself from this source).

## Install

1. Download `shadow-of-mordor-coop-<version>.zip` from [Releases](../../releases) and **extract** the whole folder.
2. Close the game. Double-click `Install.cmd`. If Windows shows "Windows protected your PC", choose
   *More info > Run anyway*.
3. The installer finds the game through Steam, checks the build, keeps the original `bink2w64.dll` as
   `bink2w64_.dll` and adds the mod. The window stays open and tells you what happened.

**Uninstall**: double-click `<game>\x64\somcoop\Uninstall.cmd`, or Steam > *Properties > Installed Files >
Verify integrity of game files*.

## Play together

- **Host**: start the game from Steam and load your save. Then *Shift+Tab* (Steam overlay) > *Friends* >
  right-click your friend > *Invite to game*.
- **Friend**: **close the game first**, then accept the invite in Steam. Steam starts the game; it waits for the
  host's save (up to 2 minutes), then load with *Continue*. Your Talion is moved next to the host.
- Bug reports: `<game>\x64\somcoop\coop\somguard.log` from **both** players (it contains SteamIDs and folder paths,
  so share it only with people you trust).

## How it works (short)

The game loads `bink2w64.dll` (a video library) at startup. The mod is a stand-in `bink2w64.dll` that forwards
every video call to the original (renamed `bink2w64_.dll`) and, from inside the game, hooks a few of the game's own
functions:

- **Saves**: Steam cloud save calls are redirected so the joining player plays from a separate co-op slot.
- **Link**: Steam peer-to-peer networking (positions unreliable at 30/s; attacks, animations, enemies and checks on a
  reliable channel), with the partner taken from the Steam lobby.
- **Second Talion**: a second player character is created through the game's own object API and driven by the
  partner's position, animation-graph inputs, replayed named animations and animation clips.
- **Enemies**: the host reads the game's own NPC table and streams the nearby ones; the invited game skips its own
  population spawns and spawns puppets of the same type from the game's spawn templates.

Details, message formats and the game functions used: [docs/how-it-works.md](docs/how-it-works.md).

## Build from source

Needs Visual Studio 2022 (or newer) with the *Desktop development with C++* workload.

```
build.bat
build\tests\somguard_tests.exe build\guard\bink2w64.dll build\negctl\bink2w64.dll "<path to the game's ORIGINAL bink2w64.dll>"
```

The offline test suite runs the mod against fakes of the game's data (no game needed except the original video
DLL, which some tests forward to). `build\negctl` is a negative control with the save protection compiled out: the
protection tests must fail against it.

`tools/ghidra-scripts` holds the read-only Ghidra scripts used to study the game (decompile, callers, string and
field references, disassembly).

## Disclaimer

Unofficial fan project, not affiliated with or endorsed by Warner Bros. Games or Monolith Productions.
*Middle-earth: Shadow of Mordor* and related names are trademarks of their owners. This repository contains **no
game files**: you need your own copy of the game. Use at your own risk; the mod keeps backups of your save, but
keep your own too.

Reverse engineering, code and documentation were done with the help of Claude Code (Anthropic), following the
[Co-op Anything](https://github.com/cranebeaker/coop-anything) approach.

## License

[MIT](LICENSE)

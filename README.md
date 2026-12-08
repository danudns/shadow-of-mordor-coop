# Shadow of Mordor Co-op

An **experimental two-player online co-op mod** for *Middle-earth: Shadow of Mordor* (PC, Steam).

Each player runs their own copy of the game. The mod links the two over Steam, shows your friend as a second
Talion in your world (and you in theirs), and shares the host's enemies with the invited player. You play the
**host's** world: the host's save is sent to the friend when they join, into a separate co-op slot, so nobody's
own save is touched.

> **Status: early and experimental.** It is playable for walking around together, fighting side by side and
> watching each other's moves, but many things are not shared yet and some animations still go wrong (see
> [Known issues](#known-issues)). Expect bugs.

## Features

| Feature | State |
|---|---|
| **Room codes**: a small window at start offers *Play alone*, *Host a game* (shows a code like `ABC-1234`) or *Join with room code*; joining connects straight to the host over Steam peer-to-peer, no lobby or invite needed | ✅ works (tested with a friend) |
| **Steam invite** as a second way to join; an invite accepted while the game already runs now joins too (in the player's own world) | ✅ works |
| **Host's world for both**: the host's save is sent to the friend into a separate co-op slot | ✅ works |
| **Saves are safe**: alone or hosting, your normal save is used and a dated backup is kept at every start (newest 10); joining, your own save is never written; settings and language are never touched | ✅ works |
| **Second Talion**: your friend appears as a second Talion, moving smoothly (30 updates/s, blended) | ✅ works |
| Second Talion **animations**: idle, walk, run, turning, attacks, executions, sword draw and sheathe | ✅ works |
| **Clean quit**: quitting no longer crashes the game | ✅ works |
| **Shared enemies** (host-authoritative): the invited player's game spawns no roaming orcs, wargs or prisoners of its own and shows the host's near either player | ✅ works (with known issues, see below) |
| **Shared hits**: every hit either player lands on a shared enemy is replayed on the other player's copy of it with the game's own damage code (staggers, health, deaths that fall); executions, grabs and stealth kills are not replayed (the death is), so no kill camera on the other screen | 🧪 new in v0.2.0, seen working in sessions |
| **Orcs fight the friend**: in the host's world orcs notice and attack the friend's Talion; their hits land on the friend's own Talion | 🧪 new in v0.2.0, seen in a lab test |
| **More movement**: climbing, jumps and leaps, landings, wall and rail runs, ledges, hanging, quick turns (played by name, even the first time); all other animation inputs of the partner's Talion | 🧪 new in v0.2.0, seen in session logs |
| **Orc walk clips**: the host's orcs' clips are played on the friend's copies | 🧪 new in v0.2.0 (does not stop the sliding, see below) |
| **Host gone**: if nothing comes from the host for 90 s, the friend's game brings back its own enemies | 🧪 new in v0.2.0, untested |
| **Session check**: every 5 s both games compare what they show (both Talions, the enemies, the Talions' animation states) and log the differences | ✅ works |

## Known issues

- **Orcs slide on the friend's screen**: the friend's copies of the host's orcs are moved to the host's positions
  but their own movement system has no path, so they often stand in idle while moving. Fixing this needs the copies
  to walk with the game's own AI movement (research, see the roadmap).
- **The partner's Talion can freeze in an animation**: the second Talion's animation graph never leaves the state a
  player has before entering the world, so some moves land in a state that was not made for them.
- **Crouching is not shown**: the stealth switches are not copied onto the partner's Talion (they froze him), so
  he stays upright while the partner sneaks.
- **Captains, Nemesis, story missions, collectibles, progression**: separate for each player.

## Roadmap

1. **Orcs that walk on their own**: drive the friend's copies with the game's AI movement modes (`Goto`,
   `GotoContinuous`, `Follow`) towards the host's positions instead of placing them every frame.
2. **A real "entered the world" second Talion**: follow the game's own enter-world path for players, so his
   animation graph is in the in-world state like a real player's.
3. **Captains and Nemesis**: share captains near the players, their fights and deaths.
4. **Missions and progression**: at least make story/side missions and collectibles not break co-op.

A truly shared world (the friend's game drawing the host's simulation) was studied and is not possible in this
engine: the drawing side reads the simulation's memory directly instead of receiving messages, so the co-op stays
two synced worlds. Details in [docs/how-it-works.md](docs/how-it-works.md).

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

- **Host**: start the game from Steam. In the co-op window click *Host a game*: your room code is shown and copied.
  Click *Continue* and load into the world, then send the code to your friend (Discord, Steam chat, ...).
- **Friend**: start the game normally, type the code and press Enter. The game waits for the host's save (up to 2
  minutes), then load with *Continue*. Your Talion is moved next to the host. The host must already be in the world.
- **Steam invite** (also works): the host invites through the Steam overlay; the friend **closes the game first**,
  then accepts the invite.
- Bug reports: `<game>\x64\somcoop\coop\somguard.log` from **both** players (it contains SteamIDs and folder
  paths, so share it only with people you trust).

## How it works (short)

The game loads `bink2w64.dll` (a video library) at startup. The mod is a stand-in `bink2w64.dll` that forwards
every video call to the original (renamed `bink2w64_.dll`) and, from inside the game, hooks a few of the game's own
functions:

- **Saves**: Steam cloud save calls are redirected so the joining player plays from a separate co-op slot.
- **Link**: Steam peer-to-peer networking (positions unreliable at 30/s; attacks, animations, hits, enemies and checks
  on a reliable channel), with the partner taken from the room code or the Steam lobby.
- **Second Talion**: a second player character is created through the game's own object API and driven by the
  partner's position, animation-graph inputs, replayed named animations and animation clips.
- **Enemies**: the host reads the game's own NPC table and streams the nearby ones; the invited game skips its own
  population spawns and spawns puppets of the same type from the game's spawn templates.
- **Hits**: the game's attack sweep is hooked; each player's hits on shared enemies are replayed on the other side
  through the same function, so the game's own rules decide staggers, health and deaths.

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

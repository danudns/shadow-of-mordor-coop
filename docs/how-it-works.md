# How it works

Everything here refers to the current Steam build of *Middle-earth: Shadow of Mordor* (64-bit `ShadowOfMordor.exe`,
SHA-256 `f5d72578…279455`, 27 930 624 bytes). Addresses are offsets from the executable's load address (`exe+…`).
The mod refuses to run on any other build.

## The proxy DLL

The game imports `bink2w64.dll`. The mod is a DLL with that name whose exports forward to the original, renamed
`bink2w64_.dll` (`src/forwarders.h`). When the game loads it, the mod:

1. checks the executable's size and hash (any other build: the mod stays off and the game runs normally);
2. reads `x64\somguard.ini`;
3. installs its hooks (entry hooks with relocated prologues, vtable slot swaps, one call-site redirect).

Every game function the mod calls from its own code runs inside SEH (`__try`): an unexpected state raises an
exception that is caught, logged, and switches the feature off for the session instead of crashing the game.

## Saves (mod mode)

- Alone or hosting: Steam remote-storage calls go to the real save; at every start a dated copy goes to
  `x64\somcoop\backups` (newest 10).
- Invited (`+connect_lobby` on the command line): the remote-storage calls are redirected to `x64\somcoop\coop`.
  The host's save arrives over Steam (`SVHD` header with SHA-256, `SVCK` chunks) before the game reads it. Any
  attempt to write the real save stops the game.
- The `Documents` settings (language, graphics) are never redirected or touched.

## Steam link

`ISteamMatchmaking009` lobby (friends-only, 2 players): the host creates it and invites through the overlay; the
friend's game joins from the command line (or `GameLobbyJoinRequested`) and reads the host's SteamID from the lobby
data. Joining and creating are retried on failure. `ISteamNetworking005` peer-to-peer, only the partner's packets
are accepted:

| Channel | Use |
|---|---|
| 7 (unreliable) | positions and animation inputs (`SOMD`, 30/s), enemy snapshots (`SNPC`, 10/s) |
| 8 (reliable) | host save transfer (`SVRQ`, `SVHD`, `SVCK`) |
| 9 (reliable) | attacks, sword, graph switches, animation clips, enemy types / animations / kills, session checks |

Every message kind carries a sequence number; after 2 s without a position packet any number is accepted again
(a restarted partner counts from 1).

### Messages

| Magic | Size | Content |
|---|---|---|
| `SOMD` | 48 | position, rotation, own graph inputs (`RawMoveMag`, `DeltaYaw`, `Game_SmoothedVelocity`) |
| `SANM` | 128 | a named animation request (attack, execution…): name, body mask, speed, weight, time, flags |
| `SSWD` | 12 | sword sheathed / drawn |
| `STAG` | 76 | a named true/false animation-graph switch (`InCombat`, `Sheathed`, `Stealth`, `Daggers`…) |
| `SAST` | 72 | an animation clip by name (sheathe, sprint, jumps, ledges…) |
| `SNPC` | 12 + 24/NPC | host's enemies near either player: id, type, dead flag, movement inputs, position, yaw |
| `SNTY` | 64 | host's enemy type index → spawn template name (`Orc_Infantry`, `Orc_Archer`…) |
| `SNAN` | 132 | a named animation of one of the host's enemies (idle loops, guard stances…) |
| `SKIL` | 12 | the friend killed the puppet of host enemy *id* |
| `SCHK` | 40 + 16/NPC | session check: own position, where the partner is shown, up to 30 enemies |

## The second Talion

- **Creation**: the object API (`*(exe+19D80D0)`) creates a `CPlayerObj` with a spawn record
  `{0, character data, 0, empty handle {0, -1}, 1}` (all six fields: the character init `bee2b0` reads them).
- **Animation**: the animation set-up of the player spawner (`79f950`, `784dc0`), a controller in local-player
  slot 1 taken back out of the slot table, and every frame `81b950` / `7a0940` on its animation component
  (`player+0xB60`).
- **Movement**: set every frame from the partner's samples, 100 ms behind, blended (position linear, rotation
  normalised-linear); large jumps snap.
- **Graph inputs**: `RawMoveMag`, `DeltaYaw`, `Game_SmoothedVelocity` set by name (`785bc0` lookup, `77b1c0` set).
- **Named animations**: the entry of `79f150` (play request) is hooked; the partner's requests are rebuilt with
  `77af10` and replayed after `7a16b0` (end the previous combat move). Paired moves (`…_Sync_…`, executions) are
  ended after 3.5 s or when the partner moves again.
- **Graph switches**: `785bb0` (a 16-byte thunk into `785a70`, set a named predicate) is replaced by a jump to the
  mod, which forwards and mirrors.
- **Clips**: `79f9b0` (play an animation action) is hooked; a copy of the action data is kept per clip name and
  replayed for the partner after checking its asset (`+0x60`) still names that clip.
- **Sword**: weapon component `player+0x910`, sheathed flag per item; applied with `7bdc70`.

## Enemies

- **NPC table** (`aae540` registers): `exe+19835C0`, capacity `*(u32*)(exe+1984C40)`, 0x30-byte entries
  `{NPC, flag, position, awareness slot}`; the NPC points back at its entry (`+0xE88`). Objects are pooled, so the
  network id is *slot | generation*.
- **Types**: spawn templates and character records are data objects with their name at `+0x20` (when byte `+1`
  has bit 2 set, as `aa1cf0` reads it).
- **No own enemies (invited player)**: the population spawner's call `exe+AE2B53 → B03640` is redirected; on the
  invited side it returns nothing (the spawner treats that like a failed spawn) and the arguments are kept per
  template name.
- **Puppets**: spawned from those arguments with the original `B03640`, senses off (`**(npc+0xC78) = 0`), placed
  every frame; animation component `*(npc+0xC38)` gets the host NPC's `RawMoveMag` / `DeltaYaw`; host NPC named
  animations are replayed like the second Talion's.
- **Death**: `IsDead` = `character+0x178` bit 0. A dead or out-of-range puppet is removed like
  `GameBase.RemoveFromWorld` (`4b65f0` → object vt+0xB0 → object API vt+0x50).
- **The friend's kills**: the host builds the damage message of the console command `Player.FragSelf` (`3fb690`:
  record vt `exe+13BB4E8`, amount `*(exe+1462B70)`, type `7a94f0("Explode")`) and delivers it to the NPC with
  `4b7790`.

## Session check

Every 5 s each side sends `SCHK`; the receiver logs one `SESSIONCHECK` line: how far off it shows the partner, how
far off the partner shows it, and for enemies the number matched, average and largest distance, and enemies that
exist on only one side (with a line each for any more than 3 m apart).

## Testing

- `tests/somguard_tests.cpp`: 70 offline tests against fakes of the game's data and functions (protection, saves,
  hooks, every message parser, the enemy table, puppets, smoothing, retries…), plus a negative control build.
- Lab: a second copy of the game with its own sandbox and swapped ports runs next to the first on one PC
  (loopback UDP instead of Steam), so both sides can be tested alone.
- A per-frame profiler (`frameprof=1`) times the game's update and every step of the mod.

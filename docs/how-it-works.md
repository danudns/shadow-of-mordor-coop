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

## Session window and room codes

A game that Steam did not start from an invite shows a small window before it reads its save (`session_ui=1`); the
game's thread waits in the first `SteamRemoteStorage()` call until a choice is made:

- **Play alone**: no lobby, nobody is accepted.
- **Host a game**: the room code is the host's Steam account id (from the registry key Steam writes while it runs)
  plus 3 check bits, 7 characters of Crockford base32 shown as `ABC-1234`. Every single-character typo is caught.
- **Join with room code**: the code gives the host's SteamID64; the joining game redirects its cloud save like an
  invited one (and protects Steam `userdata` from then on), asks for the save on channel 8 straight away and waits up
  to 2 minutes. The host accepts the first player who connects (`P2PSessionRequest_t`, callback 1202).

No Steam lobby is involved, so this also works where Steam's lobby service does not answer for an account.

## Steam link

`ISteamMatchmaking009` lobby (friends-only, 2 players): the host creates it and invites through the overlay; the
friend's game joins from the command line (or `GameLobbyJoinRequested`) and reads the host's SteamID from the lobby
data. Joining and creating are retried on failure. `ISteamNetworking005` peer-to-peer, only the partner's packets
are accepted:

| Channel | Use |
|---|---|
| 7 (unreliable) | positions and animation inputs (`SOMD`, 30/s), enemy snapshots (`SNPC`, 10/s) |
| 8 (reliable) | host save transfer (`SVRQ`, `SVHD`, `SVCK`) |
| 9 (reliable) | attacks, sword, graph switches, animation clips, graph inputs, hits, enemy types / animations / clips / kills, session and mode checks |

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
| `SDMG` | 80 | a hit: host enemy id, kind (player hit / enemy hit on the friend), attack record category and name, sweep flags |
| `SINP` | 12 + 8/input | changed animation-graph inputs of the sender's Talion (hash, value), up to 64 per message |
| `SNAS` | 64 | an animation clip one of the host's enemies played (by name) |
| `SMOD` | 36 | the 7 active animation-graph nodes of the sender's Talion (mode check, logging only) |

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

- **Clips by name**: a clip the partner played is built the way the game does it for the sheathe
  (`791d90(action, component, name)`, then `79f9b0(component, action, 1, 0)`, then the action's reference-counted part
  at `+0x50` is released); `7864a0` first checks the graph has a clip of that name.
- **All graph inputs** (`inputnet=1`): every input of the sender's Talion that changed (the table at
  `component+0x3258`, entries sorted by name hash) goes out at most 20 times a second, all non-zero ones every 3 s;
  movement inputs (already in `SOMD`) and camera / combat-target inputs are not sent.
- `tag_skip=Stealth,Daggers`: switches not set on the second Talion (see below).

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

- **Range**: enemies within 60 m of either player, the 40 nearest; one already streamed stays until 75 m and keeps its
  place; a puppet is removed 4 s after its last update.
- **Clips**: every clip a streamed enemy's component plays on the host (the `79f9b0` hook, name at `component+0x448`)
  is sent once per 250 ms per enemy and name and played on its puppet by name.

## Hits (shared fighting)

The attack sweep `c73a60` is hooked (20-byte entry: four register spills). It is
`c73a60(attacker engine object, target character, position, attack record, weapon value, u8, u8, u8)`; a static
reading had attacker and target the other way round, which a lab run corrected.

- **Players hit enemies**: when this player's Talion hits a shared enemy, `SDMG` goes to the partner, who replays the
  hit through the sweep on their copy of that enemy with the second Talion as attacker, so the target turns on the
  right Talion and the game decides staggers, health and deaths. Replays are never sent back.
- **Not replayed**: executions, grabs, stealth kills and other paired kills (a player stealth kill on the other side
  started the game's kill camera). The death still arrives through the dead flag / `SKIL`.
- **Attack records** are 0x30-byte entries of category tables (`+0x28` count, `+0x38` entries sorted by the name's
  hash, name at `+0x20`; globals near `exe+18F8000`). The sender sends the category it found its record in; the
  receiver looks the name up in its own table.
- **Enemies hit the friend** (host): a streamed enemy's hit on the second Talion is not applied there; it goes to the
  friend, whose game replays it on their own Talion with that enemy's puppet as attacker.
- **Orcs notice the friend** (`aiseen=1`, host): players are perceived through two AI presence stimuli that the player
  registers in `bd6f30` (`CPlayerObj` vt+0x310) only when its state byte `+0xD00` is 2 (in the world). The second
  Talion never entered the world (state 1); every 2 s the host sets his state to 2 and calls vt+0x310.

## Quitting

The game's exit-time static destructors (run by the C runtime's `doexit`, `exe+F0FDA8`) hit a reference-count assert
(`exe+D59E56`) when the second Talion's controller exists. With `quitclean=1`, a full exit with the controller in place
goes straight to `ExitProcess` with the game's exit code (the game has saved long before).

## Session check

Every 5 s each side sends `SCHK`; the receiver logs one `SESSIONCHECK` line: how far off it shows the partner, how
far off the partner shows it, and for enemies the number matched, average and largest distance, and enemies that
exist on only one side (with a line each for any more than 3 m apart).

A mode check (`SMOD` / `MODECHECK` lines) compares the partner's active animation-graph nodes with the second
Talion's. It showed that the second Talion stays in a pre-world node (`D1AE0651`) while a real player's graph goes
`D1AE0651` → `Teleport` → `C600ECE7` when the world loads.

## What did not work

- **One shared world**: the engine runs a server (simulation) and a client (drawing) in one process. The client
  objects (`CCharacterProxy`…) read their server objects' memory directly, and the in-process message queues carry
  events, not world state; even the animation runs on the server object. A second game attached as a "remote client"
  would see no world, so the co-op stays two synced worlds.
- **Second Talion through the Teleport node** (`second_enter=1`, off): teleporting him in place (`3f1050`) and
  activating the `Teleport` node both ran without error, but his graph stayed in the pre-world node.
- **Orc inputs at animation time** (`npc_inputs_hook=1`, off): setting the puppets' movement inputs right before
  their animation update (hook on `7a0940`) showed their own AI changed them about 1 frame in 5, but the orcs still
  slid: their locomotion follows the AI's path, not these inputs.

## Testing

- `tests/somguard_tests.cpp`: 75 offline tests against fakes of the game's data and functions (protection, saves,
  hooks, every message parser, the enemy table, puppets, smoothing, retries…), plus a negative control build.
- Lab: a second copy of the game with its own sandbox and swapped ports runs next to the first on one PC
  (loopback UDP instead of Steam), so both sides can be tested alone.
- A per-frame profiler (`frameprof=1`) times the game's update and every step of the mod.

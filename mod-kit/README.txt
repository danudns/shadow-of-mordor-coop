Shadow of Mordor co-op mod (experimental)
=========================================

What it does
  Two players, each in their own game: you see your friend as a second Talion who walks, runs,
  attacks, draws and sheathes the sword, and crouches into stealth as they do. You both play the
  HOST's world (the host's save is sent to the friend when they join, into a separate co-op slot).
  Enemies (TEST): the roaming orcs, wargs and prisoners are the HOST's. The friend's game spawns none
  of its own and shows the host's near either player, moving where they move; when the host kills
  one it disappears for the friend too.
  Movement (TEST): the friend's Talion also crouches and sneaks, climbs, jumps, leaps, runs along walls
  and railings, hangs from ledges and lands as the friend does.
  Hits (TEST): every hit either player lands on one of those enemies is replayed on the other
  player's copy of it with the game's own damage code, so staggers, health and deaths match and
  killed orcs fall on both screens. If the friend's kill still gets ahead of the host, the host's
  game kills the real orc too (it may die with an explosion-like reaction). During the friend's
  executions and stealth kills the victim is left free to play its part.
  If the host leaves (nothing from the host for 90 seconds), the friend's game brings back its own
  enemies for the rest of that session.
  Orcs and the friend (TEST): in the host's world orcs can notice and fight the friend's Talion too; their
  hits land on the friend's own Talion.
  Not shared yet: captains / story / Nemesis are separate.
  The friend's first sheathe of a session may show the sword just disappear; after you have sheathed
  once yourself, theirs plays the full animation.
  Expect bugs.

Saves, settings and language
  Playing alone or HOSTING: the game uses your normal save, exactly as without the mod; your progress
  counts. Each time the game starts, the mod first keeps a dated copy of your save in
  <game>\x64\somcoop\backups (the newest 10).
  JOINING (invited): you play the host's world from a separate co-op slot, <game>\x64\somcoop\coop.
  Your own save is never written while joined (the mod stops the game if anything tries); start the
  game normally next time and your own save is there as you left it.
  Settings and language are always your own: the mod does not copy, move or change them.

Requirements
  Shadow of Mordor on Steam (Windows), the current Steam build. Both players install the mod.
  Windows Defender or other antivirus may warn about bink2w64.dll because it hooks the game; only
  install this if you trust the person who sent it.

Install
  Extract (unzip) the whole folder first. Then double-click Install.cmd in the extracted folder.
  If Windows shows "Windows protected your PC", click More info > Run anyway (the file came from the internet).
  The window stays open and tells you what happened.
  It finds the game, checks the build, keeps the original bink2w64.dll as bink2w64_.dll and adds the mod.

Play together (room code)
  When the game starts, a small "Shadow of Mordor co-op" window asks how to play.
  Host:   choose "Host a game". The window shows your room code (like ABC-1234) and copies it.
          Click Continue and load into the world. Then send the code to your friend (Discord, Steam chat...).
  Friend: start the game normally, type the code and choose "Join with room code".
          The game waits for the host's save (up to 2 minutes), then load with Continue.
          Your Talion is moved next to the host once you are in the world.
  Alone:  "Play alone" plays as without co-op (nobody can join this time).
  The host must already be in the world when the friend joins.
  Steam invites still work too: if Steam starts the game from an invite, the window is skipped.
  Every 5 seconds both games compare what they show and write the differences to the log: please send both logs.

Uninstall
  Double-click <game>\x64\somcoop\Uninstall.cmd, or use Steam > Properties > Installed Files > Verify integrity.

Log for bug reports: <game>\x64\somcoop\coop\somguard.log (contains both SteamIDs and folder paths).

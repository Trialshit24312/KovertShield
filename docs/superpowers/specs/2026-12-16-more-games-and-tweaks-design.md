# More games and gaming tweaks — design

Status: approved in conversation 2026-12-16 ("lets do those as well as rob run").

## Why

The Performance page writes the best in-game settings for only four games (Fortnite, GTA V/FiveM, Minecraft Java,
Roblox). The owner's own library is much bigger, and the games they play most get nothing. The goal is that the
games people actually play are tuned for their PC, and that the gaming tweaks cover the common, proven wins.

## Goals

1. Best-settings support for 10 more games (Counter-Strike 2 already has it and stays as is): **Valorant, Rainbow Six Siege, Rust, Call of Duty,
   Apex Legends, Red Dead Redemption 2, Cyberpunk 2077, Marvel Rivals, Overwatch, Rob Run.**
2. The "game running" list (used by the in-game boost and by "close games first" checks) covers every game in the
   owner's library, including Rob Run, Garry's Mod, Sea of Thieves, War Thunder, Ready or Not, Dying Light,
   Need for Speed Heat, Fall Guys, Subnautica, VRChat, Enlisted, Where Winds Meet and the rest found on this PC.
3. New tweaks, each showing its expected impact and undoable with one click like today:
   - **Network tuning for online games** (turn off TCP delayed-ACK/Nagle on the active adapters). Impact stated
     honestly: low, and only for games that use TCP.
   - **Per-game GPU pin**: on PCs with two graphics chips (laptops), every detected game is pinned to the
     high-performance GPU in Windows' per-app graphics list (today only FiveM/GTA V are). Windowed-game optimizations
     stay the existing global tweak.
   - **Xbox Game Bar background overlay off** (stop the overlay opening and running in the background), done only
     through settings a normal app may change.

## Non-goals

- No changes to the scan, the cleaner or the look (separate projects).
- No launch-option editing in Steam/Epic, no driver-level (NVIDIA/AMD control panel) game profiles.
- No settings sync to the cloud; no per-user presets beyond what the hardware tier picks.

## Anti-goals (a failure even if it works)

- A game's settings file left broken, or the game resetting to defaults because the file no longer parses.
- Anything that an anti-cheat (Vanguard, Ricochet, BattlEye, Easy Anti-Cheat) could treat as tampering: only the
  user settings files the game's own menu writes are changed, never game files, memory or the install folder's
  binaries.
- Changing a setting the file doesn't already have, unless it's a key the game is known to read.
- Writing while the game is running (games rewrite their settings file on exit).

## Constraints (from the existing feature, unchanged)

- Settings follow the PC: frame cap from the monitor's refresh rate (competitive shooters: twice the refresh, 360
  max), textures from video memory, everything else from the GPU tier (Low/Mid/High/Ultra, `GameSettings.TierOf`).
- Written only while the game is closed; the original file is backed up first, and Undo restores it.
- Only settings that already exist in the file are changed (plus a few known keys per game).
- Documents can be redirected (this PC's Documents is in OneDrive): always resolve the real Documents folder.
- Steam games can live in any library (this PC has libraries on C:, D: and E:): use `GameLibraries`.
- Builds and tests run only in GitHub CI (this PC can't build KovertShield).

## What we found on this PC that shapes the work

- **Rob Run** (a Unity game by Kefir) doesn't save graphics quality on the PC. It keeps only screen settings in the
  registry (`HKCU\Software\Kefir\ROB RUN`: resolution, fullscreen mode, refresh rate). So for Rob Run Kovert Shield
  can set fullscreen mode and the refresh rate, pin it to the high-performance GPU and boost it while running, but
  can't change in-game quality. The page says that plainly.
- **Call of Duty** changes its settings file every year (`options.4.cod23.cst` for MW3, `s.1.0.cod24.txt0` for
  Black Ops 6, both plain text with different layouts). Support the current titles' text files; any file whose
  layout isn't recognised is left alone and the game isn't offered.
- **Apex Legends, Marvel Rivals and Overwatch** aren't installed on this PC, so their support is built from their
  known file layouts and tested against sample files only.
- **Valorant** keeps its graphics settings in `GameUserSettings.ini` (one per Riot account and region; use the newest).
  Valorant also syncs settings with Riot's servers, so a change can be overwritten at the next sign-in; the page says so.

## Approaches

1. **Extend the existing per-game profiles in code (picked).** One detect-and-build function per game, as today,
   plus the file formats the new games need. Fits the existing pattern, tiers and Undo; each game is testable on a
   sample file.
2. **A downloadable rules file per game** (like the tuning rules). Would let new games ship without a release, but
   the per-game logic (tier choices, frame caps, format quirks) is code either way, and it adds an update channel
   to secure. Not worth it for 11 games.
3. **Only Windows-level settings for every game** (GPU pin, priority, boost) and no in-game settings. Simple and
   safe, but drops the part the owner asked for: better in-game settings.

## Design

### Formats to add (alongside Ini, KeyColon, XmlValueAttr, XmlNamedValue, Vdf)

| Format | Games | Shape |
|---|---|---|
| `KeySpaceQuoted` | Rust | `graphics.quality "3"` lines |
| `XmlElement` | RDR2 | `<textureQuality>kSettingLevel_Ultra</textureQuality>` or `<msaa value="0" />` |
| `Json` (Cyberpunk layout) | Cyberpunk 2077 | `data[].group_name` + `options[].name` → `value`, typed |
| `CodText` | Call of Duty | `Name:a.b = "value" // …` (MW3) and `Name@a;b;c = value // …` (BO6) |
| `UnityRegistry` | Rob Run | DWORD values in `HKCU\Software\Kefir\ROB RUN`, names ending in `_h<hash>` |

Existing formats cover the rest (the INI writer gains an "existing keys only" mode that keeps `Key = "value"`
spacing and quotes): Ini (Valorant, Rainbow Six Siege, Overwatch, Marvel Rivals), Vdf (CS2
`cs2_video.txt`, Apex `videoconfig.txt`). A writer never adds a line it doesn't recognise the shape of, keeps
comments, line endings and encoding, and changes nothing if any part of the file can't be parsed.

### Rules for every game

- Competitive shooters (CS2, Valorant, Siege, CoD, Apex, Marvel Rivals, Overwatch, Rust): V-Sync off, frame cap
  `CompetitiveCap(hz)`, motion blur and film effects off, shadows and effects at the tier's competitive level,
  textures from video memory.
- Story games (RDR2, Cyberpunk): frame cap at the refresh rate, quality at the tier's level, upscaler set to quality
  mode on Mid and below where the file has the setting.
- Rob Run: exclusive fullscreen, native resolution, refresh rate at the monitor's maximum.
- Each profile's `Why` names the GPU tier and monitor it was picked for, as today.

### Running-game list

Add the owner's games to `GameOptimizer.GameProcesses` by their real process names (e.g. `ROB RUN`, `gmod`,
`SoTGame`, `aces`, `ReadyOrNot-Win64-Shipping`), and also count as a game any running program whose file is inside
a game library folder (Steam, Epic, Riot, Battle.net, Ubisoft, Rockstar), minus launchers, crash reporters and
anti-cheat helpers, so games added later are seen too.

### Tweaks

- Network tuning: per active adapter, `TcpAckFrequency=1` and `TCPNoDelay=1`; undo deletes exactly what was added.
- Per-game GPU pin: `GpuPreferenceTweak` covers every detected game exe on hybrid-graphics PCs, adding
  `GpuPreference=2;` to any value the user already set for that exe, and undo puts each value back exactly.
- Game Bar overlay: turn off opening the overlay with the controller button and the background overlay activity,
  only through per-user settings. If an approach needs taking ownership of a system key, it's dropped.

### What's left to the builder

The exact keys and values per game and tier (from each game's real files), process names, adapter detection, and
the sample files used as test fixtures.

# More Games and Gaming Tweaks Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Best in-game settings for 10 more games (Valorant, Rainbow Six Siege, Rust, Call of Duty, Apex Legends, RDR2, Cyberpunk 2077, Marvel Rivals, Overwatch, Rob Run), a running-game list that sees every game, and three new tweaks.

**Architecture:** Extend `GameSettings` the way it already works: one builder per game returning a `GameProfile`, one writer per file format, applied only while the game is closed with a backup first. New formats are pure text functions (plus one registry format for Unity), so every game is tested on a sample file.

**Tech Stack:** C# / .NET 10, WPF, xUnit 2.9.2 (`tests/KovertShield.Tests`).

**Spec:** `docs/superpowers/specs/2026-12-16-more-games-and-tweaks-design.md`

## Global Constraints

- Builds and tests run only in GitHub CI (this PC can't build KovertShield): push the branch and read the `build.yml` run. Test command (CI): `dotnet test tests/KovertShield.Tests/KovertShield.Tests.csproj -c Release`. Never put `[bench]` in a commit message.
- RED is seen in CI: a task's tests are pushed and seen failing (compile failure counts) before its implementation is pushed; several tasks' tests may share one RED run.
- Written only while the game is closed; the original is backed up first; Undo restores it.
- Only settings that already exist in the file are changed, except the four games that already add keys (Fortnite and friends keep today's behaviour). Every new profile sets `OnlyExisting = true`.
- A writer that can't parse the file returns it unchanged with 0 changes. Comments, line endings, quoting and spacing of untouched and touched lines are kept.
- Settings follow the PC: `GameSettings.TierOf`, `RefreshHz`, `CompetitiveCap(hz)` (twice the refresh, 360 max), textures from video memory.
- Competitive shooters: V-Sync off, frame cap `CompetitiveCap(hz)`, motion blur / film effects off. Story games: frame cap at `hz` where the file has one.
- Resolve Documents with `Environment.SpecialFolder.MyDocuments` (this PC's is in OneDrive); Steam games through `GameLibraries.Steam()`.
- Never touch game binaries or install-folder files other than a game's own user config (Rust keeps `cfg\client.cfg` there).

## Review Focus

1. A settings file with a UTF-8 BOM or LF-only line endings: written back with the same BOM and endings (games that re-parse strictly reset to defaults otherwise). Test in Task 1.
2. A Call of Duty value outside the file's own `// one of [...]` list or `// a to b` range: that setting is skipped, not written. Test in Task 1.
3. The same key in two INI sections when the profile gives no section (Unreal files repeat some keys): only the first is changed, and the count says 1. Test in Task 1.
4. Cyberpunk option whose `type` is `bool` given "True"/"true", or `int` given "165": written as JSON `true` / number, never a string. Test in Task 1.
5. Undo after a Call of Duty apply that wrote both `txt0` and `txt1`: both files come back. Test in Task 3.

---

### Task 1: New file formats and the "existing keys only" INI mode

**Files:**
- Modify: `src/KovertShield/Core/Tuning/GameSettings.cs`
- Create: `tests/KovertShield.Tests/MoreGamesTests.cs` (class `MoreGamesTests`, same `Pc(...)` helper as `GamePerfTests.cs`)

**Interfaces:**
- Produces: `SettingFormat` gains `KeySpaceQuoted, XmlElement, CyberpunkJson, CodText, UnityRegistry`.
- Produces: `GameProfile` gains init-only `bool OnlyExisting`, `IReadOnlyList<string> Mirrors` (default empty), `string? RegistryKey` (Unity only).
- Produces: `internal static (string, int) KeySpaceQuoted(string text, List<GameSetting> s)`, `XmlElement(...)`, `CyberpunkJson(...)`, `CodText(...)`, and `Ini(string text, List<GameSetting> s, bool onlyExisting = false)`; `ApplyToText` routes the new formats (UnityRegistry returns `(text, 0)`; Task 5 handles it).
- Produces: for `CyberpunkJson`, `GameSetting.Key` is `"<group_name>|<option name>"`, e.g. `"/video/display|MaximumFPS_Value"`.

- [ ] **Step 1: Write the failing tests** in `MoreGamesTests.cs`:
  - `Ini_existing_only_keeps_spacing_and_quotes`: input `"[Render.13]\r\nFrameRateCap = \"300.000000\"\r\nVerticalSyncEnabled = \"1\"\r\n"`, settings `FrameRateCap→"400.000000"`, `VerticalSyncEnabled→"0"`, `Missing→"1"` (no section) → text contains `FrameRateCap = "400.000000"` and `VerticalSyncEnabled = "0"`, no `Missing`, changed == 2.
  - `Ini_key_in_two_sections_changes_the_first_only` (Review Focus 3): `"[A]\nbUseVSync=True\n[B]\nbUseVSync=True\n"`, no section, onlyExisting → exactly one `bUseVSync=False`, changed == 1, LF endings kept.
  - `Bom_and_line_endings_are_kept` (Review Focus 1): for `KeySpaceQuoted` with `"\uFEFFfps.limit \"60\"\nx \"1\"\n"` → result starts with `\uFEFF`, contains no `\r`.
  - `Rust_style_lines`: `"fps.limit \"165\"\ngraphics.af \"1\"\n"`, settings `fps.limit→"360"`, `graphics.dof→"False"` → `fps.limit "360"`, no `graphics.dof`, changed == 1.
  - `Xml_element_sets_text_or_value_attribute`: `<rage><graphics><textureQuality>kSettingLevel_Ultra</textureQuality><msaa value="4" /></graphics></rage>` with `textureQuality→kSettingLevel_High`, `msaa→0` → both changed, changed == 2; applying again → 0.
  - `Cyberpunk_json_types_are_kept` (Review Focus 4): a minimal `{"version":140,"data":[{"group_name":"/video/display","options":[{"name":"VSync","type":"bool","value":true},{"name":"MaximumFPS_Value","type":"int","value":30}]}]}`; settings `"/video/display|VSync"→"False"`, `"/video/display|MaximumFPS_Value"→"165"`, `"/video/display|Nope"→"1"` → parsed JSON has `false` (bool) and `165` (number), changed == 2.
  - `Cod_text_both_layouts_and_allowed_values` (Review Focus 2): text with `VSync@0;55075;7764 = 100% // one of disabled, 100%, 50%, 33%, 25%`, `TextureQuality:0.0 = "2" // 0 to 3`, `ShadowQuality@0;3981;58629 = Very_Low // one of Very_Low, Low, Medium, High, Very_High`; settings `VSync→disabled`, `TextureQuality→5`, `ShadowQuality→Ultra` → line becomes `VSync@0;55075;7764 = disabled // one of …` (comment kept), TextureQuality and ShadowQuality unchanged, changed == 1. A quoted value stays quoted.
  - `Unparseable_file_is_left_alone`: `XmlElement` on `"<rage><unclosed>"` and `CyberpunkJson` on `"{"` → text returned unchanged, changed == 0.

- [ ] **Step 2: Push and see RED.** Run (CI): push `more-games`. Expected: build fails with CS0117/CS1061 on the new members.

- [ ] **Step 3: Implement the formats in `GameSettings.cs`.** Shared rules: detect and keep a leading BOM and the file's line ending (`\r\n` if present, else `\n`); match keys case-insensitively. `KeySpaceQuoted`: a line is `key "value"`; replace the quoted part only. `XmlElement`: first element with that local name anywhere; set its `value` attribute if it has one, else its text; parse failure → unchanged. `CyberpunkJson`: `System.Text.Json.Nodes`; find group by `group_name`, option by `name`; write by the option's `type` (`bool`, `int`/`int_list` → integer, `float` → double, else string); unknown type → skip; write back indented with 4 spaces as the game does. `CodText`: a line is `Name` followed by `@…` or `:…`, then ` = `, value (quoted or not), optional ` // comment`; if the comment is `one of a, b, …` (with or without brackets) the new value must be one of them (case-insensitive); if `x to y`, it must be a number in range; otherwise skip. `Ini(..., onlyExisting: true)`: never adds sections or keys; with a null section, search the whole file and stop at the first match; replace only the value part, keeping the `key<spaces>=<spaces>` prefix and surrounding quotes. `ApplyToText` passes `g.OnlyExisting` to `Ini`.

- [ ] **Step 4: Push and see GREEN.** Expected: all `MoreGamesTests` and the existing `GameSettingsTests` pass.

- [ ] **Step 5: Commit** (with the push above): `git add src/KovertShield/Core/Tuning/GameSettings.cs tests/KovertShield.Tests/MoreGamesTests.cs && git commit -m "Game settings: Rust, RDR2, Cyberpunk and Call of Duty file formats"`

### Task 2: Shooter profiles (Valorant, Rainbow Six Siege, Rust, Apex, Marvel Rivals, Overwatch)

**Files:** Modify `src/KovertShield/Core/Tuning/GameSettings.cs`; Test `tests/KovertShield.Tests/MoreGamesTests.cs`

**Interfaces:**
- Consumes: Task 1 formats, `GameProfile.OnlyExisting`.
- Produces: `internal static GameProfile Valorant(string path, HardwareTier tier, int hz, double vram)`, `RainbowSix(string path, HardwareTier tier, int hz, double vram)`, `Rust(string path, HardwareTier tier, int hz)`, `Apex(string path, HardwareTier tier)`, `MarvelRivals(string path, HardwareTier tier, int hz, double vram)`, `Overwatch(string path, HardwareTier tier, int hz)`. Ids: `valorant`, `r6siege`, `rust`, `apex`, `marvelrivals`, `overwatch`.

Values (`tex(vram)` = `"2"` at ≥6 GB, `"1"` at ≥4, else `"0"`):

| Game | Format | Processes | Settings |
|---|---|---|---|
| Valorant | Ini | `VALORANT-Win64-Shipping` | `sg.ResolutionQuality=100.000000`, `sg.TextureQuality=tex`, `sg.ShadowQuality=0`, `sg.EffectsQuality=0`, `sg.PostProcessQuality=0`, `sg.AntiAliasingQuality` = `2` High+ else `1`, `FrameRateLimit=cap.000000`, `bUseVSync=False` |
| Siege | Ini (sections) | `RainbowSix`, `RainbowSix_Vulkan` | `[DISPLAY] FPSLimit=cap`, `[DISPLAY_SETTINGS] VSync=0`, `[CUSTOM_QUALITY] Texture` = `3` ≥8 GB, `2` ≥6, `1` ≥4, else `0`; `Shadow` = `1` Mid+ else `0`; `LensEffects=0`, `AntiAliasing=0`; `[QUALITY] OverallQualityLevelName=Custom` |
| Rust | KeySpaceQuoted | `RustClient` | `fps.limit=cap`, `graphics.quality` = Low `1`, Mid `3`, High `4`, Ultra `5`; `graphics.af` = `8` Mid+ else `2`; `graphics.dof=False`, `effects.motionblur=False` |
| Apex | Vdf | `r5apex`, `r5apex_dx12` | `setting.mat_vsync_mode=0`, `setting.dvs_enable=0`, `setting.csm_enabled=0`, `setting.ssao_enabled=0`, `setting.particle_cpu_level=0`, `setting.mat_antialias_mode` = `12` Mid+ else `0` |
| Marvel Rivals | Ini | `MarvelRivals-Win64-Shipping`, `Marvel-Win64-Shipping` | as Valorant |
| Overwatch | Ini | `Overwatch` | `FrameRateCap="{min(cap,600)}.000000"`, `VerticalSyncEnabled="0"`, `TripleBufferingEnabled="0"` |

`Why` follows the Fortnite pattern (tier + `hz`). Valorant's ends with: " Valorant syncs settings with Riot's servers, so they can change back after you sign in." Apex's notes that its FPS cap is a launch option, not in this file.

Detection in `Detect` (each guarded by `File.Exists`; newest file when there are several):
- Valorant: `%LOCALAPPDATA%\VALORANT\Saved\Config\*\Windows\GameUserSettings.ini`.
- Siege: `MyDocuments\My Games\Rainbow Six - Siege\*\GameSettings.ini`.
- Rust: `<each GameLibraries.Steam()>\Rust\cfg\client.cfg`.
- Apex: `%USERPROFILE%\Saved Games\Respawn\Apex\local\videoconfig.txt`.
- Marvel Rivals: `%LOCALAPPDATA%\Marvel\Saved\Config\Windows\GameUserSettings.ini`.
- Overwatch: `MyDocuments\Overwatch\Settings\Settings_v0.ini`.

- [ ] **Step 1: Write the failing tests:** one per game, `<Game>_settings_for_a_mid_pc_at_165hz`, each applying the profile (Mid, 165 Hz, 8 GB) to a sample text that contains every key above plus one unrelated line, asserting: the cap line reads `330` (Overwatch `330.000000`), V-Sync off, the unrelated line untouched, and a second apply changes 0. Plus `Newest_file_wins` for a helper `internal static string? Newest(IEnumerable<string> files)` (by last write time; null when empty).
- [ ] **Step 2: Push and see RED.** Expected: CS0117 for the six builders and `Newest`.
- [ ] **Step 3: Implement the six builders, `Newest`, and the detection lines.**
- [ ] **Step 4: Push and see GREEN.**
- [ ] **Step 5: Commit:** `git commit -am "Game settings: Valorant, Siege, Rust, Apex, Marvel Rivals and Overwatch"`

### Task 3: Call of Duty (two copies of the settings file)

**Files:** Modify `src/KovertShield/Core/Tuning/GameSettings.cs`; Test `tests/KovertShield.Tests/MoreGamesTests.cs`

**Interfaces:**
- Consumes: `CodText`, `GameProfile.Mirrors`.
- Produces: `internal static GameProfile CallOfDuty(string path, IReadOnlyList<string> mirrors, HardwareTier tier, bool nvidia)`, id `cod`, processes `cod`, `BlackOps6`, `ModernWarfare`, `cod24-cod`. `ApplyAsync`, `Backup`, `Undo` and `CanUndo` handle `Mirrors`: the same edits are applied to each mirror file; a backup writes `{stamp}-{n}{ext}` for the main file (n = 0) and each mirror (n = 1…); Undo restores every file of the newest stamp and deletes that set.

Settings: `VSync=disabled`, `VSyncInMenu=disabled`, `DepthOfField=false`, `WorldMotionBlur=false`, `WeaponMotionBlur=false`, `ShadowQuality` = `Medium` High+ else `Low`, `ParticleQuality=low`; `NvidiaReflex=Enabled` only when `nvidia`.

Detection: in `MyDocuments\Call of Duty\players`, the newest of `s.1.0.cod24.txt0`/`txt1` is the main file and the other is the mirror; if neither exists, the newest `options.*.cod23.cst` with no mirror. Files whose lines don't parse are skipped by `CodText` (0 changes → "already has these settings").

- [ ] **Step 1: Write the failing tests:** `Cod_settings_respect_the_allowed_values` (Mid, nvidia false: `NvidiaReflex` untouched, ShadowQuality `Low`); `Cod_apply_and_undo_cover_both_copies` (Review Focus 5) — in a temp folder with `txt0` and `txt1`, call `ApplyAsync` then `Undo` on a profile whose state folder is redirected (add `internal static string? StateRootOverride` used by `BackupDir` and the state file, set in the test and cleared in Dispose); assert both files changed after apply and both equal the originals after undo.
- [ ] **Step 2: Push and see RED.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Push and see GREEN.**
- [ ] **Step 5: Commit:** `git commit -am "Game settings: Call of Duty, both settings copies"`

### Task 4: Story games (Red Dead Redemption 2, Cyberpunk 2077)

**Files:** Modify `src/KovertShield/Core/Tuning/GameSettings.cs`; Test `tests/KovertShield.Tests/MoreGamesTests.cs`

**Interfaces:**
- Produces: `internal static GameProfile Rdr2(string path, HardwareTier tier, double vram)` (id `rdr2`, processes `RDR2`, format XmlElement), `Cyberpunk(string path, HardwareTier tier, int hz)` (id `cyberpunk`, processes `Cyberpunk2077`, format CyberpunkJson).

RDR2 (`L(x)` = `kSettingLevel_x`): `textureQuality` = `L(Ultra)` ≥8 GB, `L(High)` ≥6, `L(Medium)` ≥4, else `L(Low)`; `shadowQuality` = Low→`L(Low)`, Mid→`L(Medium)`, High/Ultra→`L(High)`; `reflectionQuality` = `L(Medium)` High+ else `L(Low)`; `waterQuality=L(Medium)`; `volumetricsQuality` = `L(Medium)` High+ else `L(Low)`; `motionBlur=false`; `msaa=0`. Detection: `MyDocuments\Rockstar Games\Red Dead Redemption 2\Settings\system.xml`.

Cyberpunk: `/video/display|VSync` → `UI-Settings-Video-QualitySetting-Off`, `/video/display|MaximumFPS_OnOff=true`, `/video/display|MaximumFPS_Value=hz`, `/graphics/basic|FilmGrain=false`, `/graphics/basic|ChromaticAberration=false`, `/graphics/basic|MotionBlur=Off`, `/graphics/basic|DepthOfField` = `true` High+ else `false`. Detection: `%LOCALAPPDATA%\CD Projekt Red\Cyberpunk 2077\UserSettings.json`.

- [ ] **Step 1: Write the failing tests:** `Rdr2_settings_for_a_low_pc` (Low, 4 GB → `textureQuality` `kSettingLevel_Medium`, `msaa value="0"`, an element not in the list untouched) and `Cyberpunk_caps_at_the_refresh_rate` (High, 180 Hz → `MaximumFPS_Value` is number 180, `MaximumFPS_OnOff` is `true`).
- [ ] **Step 2: Push and see RED.** **Step 3: Implement.** **Step 4: Push and see GREEN.**
- [ ] **Step 5: Commit:** `git commit -am "Game settings: Red Dead Redemption 2 and Cyberpunk 2077"`

### Task 5: Rob Run (Unity settings in the registry)

**Files:** Modify `src/KovertShield/Core/Tuning/GameSettings.cs`; Test `tests/KovertShield.Tests/MoreGamesTests.cs`

**Interfaces:**
- Produces: `internal static GameProfile RobRun(string registryKey, int hz)` — id `robrun`, name `Rob Run`, processes `ROB RUN`, format `UnityRegistry`, `RegistryKey = registryKey`, `ConfigPath = registryKey`. Default key `HKCU\Software\Kefir\ROB RUN`; detected when that key exists.
- Produces: `internal static int ApplyUnity(string registryKey, List<GameSetting> settings)` — for each setting, the first DWORD value whose name starts with `Key + "_h"` is set; returns the count changed; never creates values.
- `ApplyAsync`/`Backup`/`Undo`/`CanUndo` for UnityRegistry: backup is `{stamp}.json` holding name→value of every value the settings would touch; Undo writes them back.

Settings: `Screenmanager Fullscreen mode=0` (exclusive fullscreen), `Screenmanager Resolution Use Native=1`, `Screenmanager Native RefreshRate Numerator=hz`, `Screenmanager Native RefreshRate Denominator=1`. `Why`: "Rob Run doesn't save its graphics quality on your PC, so only the screen mode and refresh rate can be set: exclusive fullscreen at your monitor's {hz} Hz."

- [ ] **Step 1: Write the failing test** `Rob_run_sets_only_existing_unity_values`: create `HKCU\Software\KovertShieldTests\<guid>` with `Screenmanager Fullscreen mode_h3630240806`=1 and `Screenmanager Native RefreshRate Numerator_h4243137005`=60 (DWORD); `ApplyUnity` with `RobRun(key, 180).Settings` → returns 2, values 0 and 180, no new value names; delete the key in Dispose. Plus `Rob_run_apply_and_undo` via `ApplyAsync`/`Undo` with `StateRootOverride` (values back to 1 and 60).
- [ ] **Step 2: Push and see RED.** **Step 3: Implement.** **Step 4: Push and see GREEN.**
- [ ] **Step 5: Commit:** `git commit -am "Game settings: Rob Run screen mode and refresh rate"`

### Task 6: The running-game list sees every game

**Files:** Modify `src/KovertShield/Core/Tuning/GameOptimizer.cs`; Test `tests/KovertShield.Tests/MoreGamesTests.cs`

**Interfaces:**
- Produces: `GameProcesses` gains `"ROB RUN", "gmod", "hl2", "SoTGame", "aces", "ReadyOrNot-Win64-Shipping", "DyingLightGame", "NeedForSpeedHeat", "FallGuys_client_game", "Subnautica", "VRChat", "enlisted", "ContrabandPolice", "WardogsClient-Win64-Shipping", "PokerStarsVR", "ChainedTogether-Win64-Shipping", "Overwatch"` (dedupe).
- Produces: `public static bool IsGameExe(string? exePath, IReadOnlyList<string> libraryRoots)` — true when the file is inside one of `libraryRoots` and its name isn't a helper: names matching `(?i)^(crashpad_handler|UnityCrashHandler(32|64)|CrashReportClient|start_protected_game|EasyAntiCheat.*|BEService.*|.*launcher.*|.*setup.*|unins\d*|steamerrorreporter.*|REDprelauncher|vc_?redist.*)\.exe$`.
- The boost loop picks a game by `GameProcesses` first, then any process for which `IsGameExe(path, roots)` holds (roots from `GameLibraries.All()`, read once per minute).

- [ ] **Step 1: Write the failing tests:** `Game_in_a_library_counts` (`E:\SteamLibrary\steamapps\common\Rob Run\ROB RUN.exe` with root `E:\SteamLibrary\steamapps\common` → true), `Helpers_and_outside_files_do_not` (`…\Rob Run\crashpad_handler.exe` → false, `…\War Thunder\launcher.exe` → false, `C:\Windows\notepad.exe` → false), `Rob_run_is_a_known_game` (`GameProcesses` contains `ROB RUN`).
- [ ] **Step 2: Push and see RED.** **Step 3: Implement.** **Step 4: Push and see GREEN.**
- [ ] **Step 5: Commit:** `git commit -am "Game boost: every game in a game library counts, plus the owner's games"`

### Task 7: Tweaks (network, Game Bar overlay, per-game GPU pin) and the changelog

**Files:** Modify `src/KovertShield/Core/Tuning/Tweaks/TweakCatalog.cs`, `docs/CHANGELOG.md`; Test `tests/KovertShield.Tests/MoreGamesTests.cs`

**Interfaces:**
- Consumes: `GameOptimizer.IsGameExe`, `GameLibraries.All()`.
- Produces: `public sealed class NetworkNoDelayTweak : Tweak` — Id `network-nodelay`, Name "Lower network delay for online games", Impact "Low", category `TweakCategory.Windows`, `SystemWide => true`, Goals Gaming+Streaming; Description says it only helps games that use TCP. For each interface key under `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces` chosen by `internal static IEnumerable<string> ActiveInterfaces(IEnumerable<(string Id, string? DhcpIp, string[]? Ips)> all)` (a non-empty `DhcpIPAddress` other than `0.0.0.0`, or a non-empty `IPAddress` other than `0.0.0.0`), sets `TcpAckFrequency=1`, `TCPNoDelay=1` (DWORD), remembering each prior value through `TweakStore`; revert restores or deletes exactly those.
- Produces: `RegistryTweak("gamebar-overlay-off", "Stop Xbox Game Bar running in the background", …)` with `HKCU\Software\Microsoft\GameBar UseNexusForGameBarEnabled=0`, `HKCU\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications\Microsoft.XboxGamingOverlay_8wekyb3d8bbwe Disabled=1` and `DisabledByUser=1`; Impact "Low", Goals AllButWork.
- `GpuPreferenceTweak`: keeps Id `gpu-pref-fivem` (stored revert data); Name "Run games on the dedicated GPU"; `AppliesTo` = `hw.HybridGraphics`; targets = the FiveM exes plus each `*.exe` up to 4 folders deep under `GameLibraries.All()` for which `IsGameExe` holds and whose file name (without .exe) is in `GameOptimizer.GameProcesses`; writes `internal static string MergeGpuPreference(string? existing)` (replaces any `GpuPreference=n;` with `GpuPreference=2;`, else appends it; keeps everything else).
- Changelog: a top section "## Unreleased (more-games → main, 2026-12-16)" with "### Best settings for 10 more games" naming them, the Rob Run and Valorant caveats, and the three tweaks.

- [ ] **Step 1: Write the failing tests:** `Active_interfaces_have_an_address` (one with DHCP `192.168.1.5`, one with `0.0.0.0`, one with static `10.0.0.2`, one with nothing → the first and third ids), `Gpu_preference_merges` (`null`→`"GpuPreference=2;"`, `"SwapEffectUpgradeEnable=1;"`→`"SwapEffectUpgradeEnable=1;GpuPreference=2;"`, `"GpuPreference=1;SwapEffectUpgradeEnable=1;"`→`"GpuPreference=2;SwapEffectUpgradeEnable=1;"`), `New_tweaks_are_in_the_catalog` (ids `network-nodelay` and `gamebar-overlay-off` present).
- [ ] **Step 2: Push and see RED.** **Step 3: Implement.** **Step 4: Push and see GREEN** — the whole suite and the Windows self-test step pass.
- [ ] **Step 5: Commit:** `git commit -am "Tweaks: network delay, Game Bar background, dedicated GPU for every game; changelog"`

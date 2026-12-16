# Neon Command Center Look Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give Kovert Shield a dark neon "command center" look — glass panels with glowing edges, motion everywhere, a live
glowing map of the PC's internet connections on Home and spark streams while scanning — that pauses in games.

**Architecture:** Palette and glass/glow styles live in `Themes/Dark.xaml` + `Controls/Palette.cs`. A shared `Effects`
switchboard decides when motion runs (Reduce effects setting, game running, window hidden). The live map is split into a
pure model (`Core/NetMap`: connections → nodes/links, end-program rule) with unit tests, and a self-drawing WPF control
(`Controls/NetMapView.cs`) checked through the CI screenshot job.

**Tech Stack:** C# .NET 10 WPF, xUnit 2.9.2; no new packages.

**Spec:** `docs/superpowers/specs/2026-12-16-neon-command-center-design.md` (builds on
`docs/superpowers/specs/2026-12-16-ui-polish-design.md`).

**Precondition:** UI polish plan (`docs/superpowers/plans/2026-12-16-ui-polish.md`) Tasks 3–5 are complete (its own ledger
has their `Task N: complete` lines). Home's status headline/actions (polish Task 5) exist before Task 5 here.

## Global Constraints

- No change to what any feature does; no light theme; fonts stay Space Grotesk (headings) and Manrope (text).
- Red/orange/yellow (`Bad`, `Orange`, `Warn`) appear only for problems; neon accents are cyan, blue, violet, magenta.
  A count of 0 stays grey (`Palette.CountColor`).
- The map shows only real connections; the fixed sample set is used only in `--screenshots` mode.
- All motion stops while a game runs, while the window is minimized/hidden, and with Reduce effects on.
- The map draws at most 30 frames a second; connection data refreshes every 3 seconds, off the UI thread.
- Map limits: 40 programs, 120 servers, busiest first; suspicious nodes are never dropped by the limits.
- Ending a program: never Windows' own processes (Windows folder or session 0), never Kovert Shield, never the game the
  Game Optimizer is boosting; always confirm with "End {name}? Unsaved work in it will be lost."
- Tests run only in GitHub CI: "run the tests" = push the branch and read the `build.yml` run on draft PR #12 (unit
  tests, headless self-test, screenshot job → `ui-screenshots-preview`). Never put `[bench]` in a commit message.

## Review Focus

1. A connection to a flagged server when the PC already has more than 40 busy programs / 120 servers: it must still be
   on the map, red. Test in Task 3.
2. Clicking End on a dot whose program has exited and whose process id now belongs to another program: nothing is
   ended; the user is told it already closed. Test in Task 4.
3. Body text on a glass panel sitting over the brightest part of the map stays readable (contrast like today's). Test in
   Task 1.
4. Reopening Home while a game runs or with Reduce effects on must not restart the map's frame timer. Test in Task 5.
5. A browser with thousands of connections: the map stays within its limits and the refresh stays off the UI thread.
   Test in Task 3.

---

### Task 1: Neon palette, glass panels, glowing buttons

**Files:**
- Modify: `src/KovertShield/Themes/Dark.xaml`, `src/KovertShield/Controls/Palette.cs`
- Modify: `tests/KovertShield.Tests/UiPolishTests.cs` (replace `Theme_has_no_decorative_colours`)
- Create: `tests/KovertShield.Tests/NeonLookTests.cs`

**Interfaces:**
- Produces: theme keys `Accent` (cyan `#2DE2FF`), `Accent2` (violet `#9B6BFF`), new `Magenta` (`#FF4FD8`), `GlowEdge`
  (LinearGradientBrush cyan→violet, ~35% alpha) and `Card` becoming see-through (`#CC0D1020`); `Palette.Accent`,
  `Palette.Accent2`, `Palette.Magenta` with the same values; `Palette.Bg0` (`#05060D`) and `Palette.Card`.
  `Warn`/`Orange`/`Bad`/`Good` keep today's values.

- [ ] **Step 1: Write the failing tests** in `NeonLookTests.cs` (and delete `Theme_has_no_decorative_colours`, whose
  "no cyan" rule the spec replaces):

```csharp
[Fact] public void Accents_are_cool_neon()
{
    foreach (var c in new[] { Palette.Accent, Palette.Accent2, Palette.Magenta })
        Assert.InRange(Hue(c), 180, 320);
}
[Fact] public void Warm_colours_still_mean_problems()
{
    Assert.Equal(Color.FromRgb(0xF2, 0x62, 0x6B), Palette.Bad);
    Assert.Equal(Color.FromRgb(0xF5, 0xB5, 0x44), Palette.Warn);
    Assert.Equal(Color.FromRgb(0xF0, 0x8A, 0x4B), Palette.Orange);
}
[Fact] public void Text_stays_readable_on_glass()   // Review Focus 3: glass over the brightest map glow
{
    var behind = Blend(Palette.Accent, Palette.Bg0, 0.35);          // a glowing link behind the panel
    var panel = Blend(Palette.Card, behind, Palette.Card.A / 255.0);
    Assert.True(Contrast(Palette.Text, panel) >= 7.0);
    Assert.True(Contrast(Palette.Text2, panel) >= 4.5);
}
[Fact] public void Cards_are_glass_with_a_glowing_edge()
{
    var card = ThemeStyle("CardBorder");
    Assert.Equal("{StaticResource Card}", Setter(card, "Background"));
    Assert.Equal("{StaticResource GlowEdge}", Setter(card, "BorderBrush"));
    Assert.True(Palette.Card.A is > 0x99 and < 0xFF);
}
[Fact] public void Main_buttons_glow_on_hover()
{
    var hover = ThemeStyle("PrimaryButton").Descendants().Where(e => e.Name.LocalName == "Trigger")
        .Single(t => t.Attribute("Property")?.Value == "IsMouseOver");
    Assert.Contains(hover.Descendants(), e => e.Attribute("Property")?.Value == "Effect");
}
```
  `Hue`, `Blend` (alpha-over), `Contrast` (WCAG relative luminance), `ThemeStyle(key)`, `Setter(style, prop)` are small
  helpers in the test file (reuse `UiPolishTests`' `Src`/`Hue` pattern).

- [ ] **Step 2: Push; read the CI run.** Expected: the five tests FAIL (`Palette.Magenta` missing → compile error is
  acceptable only if every other existing test is unaffected; otherwise add the `Magenta` field first as a stub).
- [ ] **Step 3: Restyle.** New values in `Dark.xaml` colour block and `Palette.cs`; `CardBorder` background/border as
  tested; `PrimaryButton` IsMouseOver trigger sets a cyan `DropShadowEffect` (BlurRadius 18, ShadowDepth 0, Opacity
  0.6); glow only on hover and focused states — never a permanent `Effect` on cards (WPF effects are costly per element).
  Update the score dial / hero shield colours that read `Palette.Accent`/`Blue` so they use cyan→violet.
- [ ] **Step 4: Push; read the run.** Expected: all tests PASS; screenshot job renders every page; look at
  `01-home.png` and two other pages in `ui-screenshots-preview` and check text is readable.
- [ ] **Step 5: Commit** — `UI: neon palette, glass panels, glowing buttons`.

### Task 2: Effects switchboard and "Reduce effects"

**Files:**
- Create: `src/KovertShield/Controls/Effects.cs`
- Modify: `src/KovertShield/Controls/Controls.cs` (`Motion`), `src/KovertShield/Core/Tuning/Optimizer.cs` (`AppSettings`),
  `src/KovertShield/MainWindow.xaml.cs`, `src/KovertShield/Views/SettingsView.xaml`, `src/KovertShield/ViewModels/SettingsViewModel.cs`, `src/KovertShield/App.xaml.cs`
- Test: `tests/KovertShield.Tests/NeonLookTests.cs`

**Interfaces:**
- Produces:
  - `AppSettings.ReduceEffects : bool?` (null = follow Windows).
  - `Motion.ReducedFrom(bool? setting, bool windowsAnimations) : bool` → `setting ?? !windowsAnimations`.
  - `public static class Effects { bool Paused { get; } bool Active { get; } /* !Motion.Reduced && !Paused */ event EventHandler? Changed; static bool ShouldPause(bool gameRunning, bool windowHidden); void Start(Window w); }`
    — polls `Footprint.GameRunning()` every 3 s on a background timer, watches the window's `StateChanged`/
    `IsVisibleChanged`, raises `Changed` (on the UI thread) only when `Active` flips.
  - `SettingsViewModel.ReduceEffects : bool` (get `Motion.Reduced`; set → `Motion.Reduced`, save `AppSettings.ReduceEffects`, raise `Effects.Changed`).

- [ ] **Step 1: Write the failing tests**

```csharp
[Theory]
[InlineData(null, true, false)] [InlineData(null, false, true)] [InlineData(true, true, true)] [InlineData(false, false, false)]
public void Reduce_effects_follows_windows_until_chosen(bool? setting, bool windowsAnimations, bool reduced) =>
    Assert.Equal(reduced, Motion.ReducedFrom(setting, windowsAnimations));
[Theory]
[InlineData(false, false, false)] [InlineData(true, false, true)] [InlineData(false, true, true)]
public void Motion_pauses_in_games_and_when_hidden(bool game, bool hidden, bool paused) =>
    Assert.Equal(paused, Effects.ShouldPause(game, hidden));
[Fact] public void Reduce_effects_defaults_to_following_windows() => Assert.Null(new AppSettings().ReduceEffects);
[Fact] public void Settings_page_has_reduce_effects() =>
    Assert.Contains("{Binding ReduceEffects", File.ReadAllText(Src("Views/SettingsView.xaml")));
```
- [ ] **Step 2: Push; read the run.** Expected: these FAIL.
- [ ] **Step 3: Implement.** App startup sets `Motion.Reduced = Motion.ReducedFrom(settings.ReduceEffects,
  SystemParameters.ClientAreaAnimation)`; `MainWindow` calls `Effects.Start(this)`. Every looping storyboard started via
  `Motion.Ambient` stops on `Effects.Changed` when `!Effects.Active` and resumes when active again. Settings page: a
  `Switch` "Reduce effects" with the one-line note "Turns off motion and glow." in the Appearance/mode card.
  `--screenshots` mode never starts the game poll (Effects stays active so frames are drawn).
- [ ] **Step 4: Push; read the run.** Expected: PASS; `14-settings.png` shows the switch.
- [ ] **Step 5: Commit** — `UI: Reduce effects setting; motion pauses in games and when hidden`.

### Task 3: Live map model

**Files:**
- Create: `src/KovertShield/Core/NetMap/NetMapModel.cs` (records + builder), `src/KovertShield/Core/NetMap/NetSources.cs` (live + sample sources)
- Test: `tests/KovertShield.Tests/NetMapTests.cs`

**Interfaces:**
- Consumes: `TcpTable.Connection`, `TcpTable.Get()`, `TcpTable.IsPublic(ip)`, `NetworkIntel.Match(ip, port)`, `BigIntel.Ip(ip)` (all in `Core/Security/DataIntel.cs`).
- Produces:
  - `public enum MapNodeKind { ThisPc, Program, Server }`
  - `public sealed record MapNode(string Id, MapNodeKind Kind, string Label, string Detail, bool Suspicious, bool System, int Weight, int Pid = 0, string? Path = null)` — ids `"pc"`, `"p:{pid}"`, `"s:{ip}"`; server `Label` = ip, `Detail` = `"{ip}:{port}[, port…]"`; program `Detail` = path or `"PID {pid}"`.
  - `public sealed record MapLink(string From, string To, bool Suspicious)`
  - `public sealed record MapSnapshot(IReadOnlyList<MapNode> Nodes, IReadOnlyList<MapLink> Links, int HiddenPrograms, int HiddenServers) { bool IsEmpty => Nodes.Count == 1; }`
  - `public interface INetSource { IReadOnlyList<TcpTable.Connection> Connections(); bool IsFlagged(string ip, int port); (string Name, string? Path) Program(int pid); }`
  - `public static class NetMapBuilder { public const int MaxPrograms = 40, MaxServers = 120; public static MapSnapshot Build(INetSource source); }`
  - `public sealed class LiveNetSource : INetSource` (flagged = `NetworkIntel.Match` hit or any `BigIntel.Ip` entry; program name/path cached per pid+start time; access denied → process name, null path) and `public sealed class SampleNetSource : INetSource` (fixed: ~8 programs, ~25 servers, one flagged).

- [ ] **Step 1: Write the failing tests** with a `FakeSource` (list of connections, set of flagged ips, pid→name/path):

```csharp
[Fact] public void Only_established_internet_connections_appear()
{   // loopback, LAN, listening and SYN rows are dropped
    var s = NetMapBuilder.Build(Fake(C(10, "127.0.0.1"), C(10, "192.168.1.5"), C(10, "0.0.0.0", state: 2), C(10, "8.8.8.8")));
    Assert.Equal(new[] { "pc", "p:10", "s:8.8.8.8" }, s.Nodes.Select(n => n.Id));
    Assert.Contains(new MapLink("pc", "p:10", false), s.Links);
    Assert.Contains(new MapLink("p:10", "s:8.8.8.8", false), s.Links);
}
[Fact] public void One_node_per_server_address() { /* two ports to 1.1.1.1 → one "s:1.1.1.1", Detail lists both ports, Weight 2 */ }
[Fact] public void A_flagged_server_turns_it_and_its_program_red()
{   // server and owning program Suspicious; the link Suspicious; another program to a clean server is not
}
[Fact] public void Busiest_first_within_the_limits()
{   // 60 programs, program n has n connections → 40 kept (the 40 busiest), HiddenPrograms == 20; servers ≤ 120
}
[Fact] public void Flagged_nodes_survive_the_limits()            // Review Focus 1
{   // 60 busy programs + one quiet program (1 connection) to a flagged ip → the quiet program and that server are kept, red
}
[Fact] public void Thousands_of_connections_stay_within_limits()  // Review Focus 5
{   // 5,000 connections over 300 programs / 2,000 ips → Programs ≤ 40 (+flagged), Servers ≤ 120 (+flagged)
}
[Fact] public void No_connections_leaves_this_pc_alone() => Assert.True(NetMapBuilder.Build(Fake()).IsEmpty);
[Fact] public void Windows_programs_are_marked_system() { /* path under %WINDIR% or pid 4 → System */ }
```
  Use `TcpTable.Connection(LocalIp, LocalPort, RemoteIp, RemotePort, Pid, State)` with State 5 (established) by default.
- [ ] **Step 2: Push; read the run.** Expected: FAIL (types missing).
- [ ] **Step 3: Implement `NetMapBuilder.Build`** — filter `IsActive && State == 5 && IsPublic(remote)`; group; mark
  flagged; rank programs by connection count (ties by pid), keep top 40 plus any suspicious; servers linked to kept
  programs ranked by weight, keep top 120 plus any suspicious; `pc` first, then programs, then servers.
- [ ] **Step 4: Push; read the run.** Expected: PASS.
- [ ] **Step 5: Commit** — `Live map: model of programs and their internet connections`.

### Task 4: Ending a program safely

**Files:**
- Create: `src/KovertShield/Core/NetMap/EndRule.cs`
- Test: `tests/KovertShield.Tests/NetMapTests.cs`

**Interfaces:**
- Consumes: `MapNode` (Task 3), `GameOptimizer.ActiveGame` (process name being boosted, may be null).
- Produces:
  - `public static string? EndRule.WhyNot(int pid, string name, string? path, int sessionId, int selfPid, string? boostedGame)` — null when allowed, else the plain reason: `"It's part of Windows."` (path under the Windows folder, session 0, or pid ≤ 4), `"That's Kovert Shield itself."`, `"It's the game being boosted."`, `"Kovert Shield can't see this program's file."` (path null).
  - `public static string EndRule.Confirm(string name)` → `$"End {name}? Unsaved work in it will be lost."`
  - `public static bool EndRule.StillSame(int pid, string name, DateTime started, Func<int, (string Name, DateTime Started)?> lookup)` — false when the pid is gone or now another process.
  - `public static FixResult EndRule.End(MapNode program, DateTime started)` — re-checks `StillSame` and `WhyNot`, then `Process.Kill()` (that process only); messages "{name} has already closed." / "{name} was ended."

- [ ] **Step 1: Write the failing tests**

```csharp
[Fact] public void Windows_programs_cannot_be_ended() =>
    Assert.Equal("It's part of Windows.", EndRule.WhyNot(900, "svchost", Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"System32\svchost.exe"), 1, 50, null));
[Fact] public void Session_zero_cannot_be_ended() => Assert.Equal("It's part of Windows.", EndRule.WhyNot(900, "x", @"C:\Apps\x.exe", 0, 50, null));
[Fact] public void Kovert_shield_cannot_end_itself() => Assert.Equal("That's Kovert Shield itself.", EndRule.WhyNot(50, "KovertShield", @"C:\KS\KovertShield.exe", 1, 50, null));
[Fact] public void The_boosted_game_cannot_be_ended() => Assert.Equal("It's the game being boosted.", EndRule.WhyNot(77, "cs2", @"D:\cs2.exe", 1, 50, "cs2"));
[Fact] public void An_ordinary_app_can_be_ended() => Assert.Null(EndRule.WhyNot(77, "chrome", @"C:\Program Files\Google\Chrome\chrome.exe", 1, 50, "cs2"));
[Fact] public void Confirmation_warns_about_unsaved_work() => Assert.Equal("End chrome? Unsaved work in it will be lost.", EndRule.Confirm("chrome"));
[Fact] public void A_reused_process_id_is_not_ended()            // Review Focus 2
{
    var t = new DateTime(2026, 12, 16, 10, 0, 0);
    Assert.False(EndRule.StillSame(77, "chrome", t, _ => ("notepad", t.AddMinutes(5))));
    Assert.False(EndRule.StillSame(77, "chrome", t, _ => null));
    Assert.True(EndRule.StillSame(77, "chrome", t, _ => ("chrome", t)));
}
```
- [ ] **Step 2: Push; read the run.** Expected: FAIL.
- [ ] **Step 3: Implement** as specified; the Windows folder comparison is case-insensitive with a trailing separator.
- [ ] **Step 4: Push; read the run.** Expected: PASS.
- [ ] **Step 5: Commit** — `Live map: safe rule for ending a program`.

### Task 5: The live map on Home

**Files:**
- Create: `src/KovertShield/Controls/NetMapView.cs`, `src/KovertShield/Controls/NetMapLayout.cs`
- Modify: `src/KovertShield/Views/DashboardView.xaml`, `src/KovertShield/ViewModels/DashboardViewModel.cs`, `src/KovertShield/ViewModels/MainViewModel.cs` (screenshot mode → sample source)
- Test: `tests/KovertShield.Tests/NetMapTests.cs`

**Interfaces:**
- Consumes: Tasks 2–4 (`Effects.Active`, `Effects.Changed`, `INetSource`, `NetMapBuilder.Build`, `MapSnapshot`, `EndRule`).
- Produces:
  - `public sealed class NetMapView : FrameworkElement` with DP `Source : INetSource`; draws in `OnRender` (links as
    soft glowing lines, nodes as glowing dots: programs cyan/blue, system programs violet, servers dim blue,
    suspicious red with a pulsing halo, "This PC" bright at centre); empty → "No programs are talking to the internet
    right now."; hidden counts → "+N more" label; tooltip on hover (Label + Detail); right/left click on a program →
    menu "Scan this file" (the Scan page's existing single-file scan entry point) and "End program" (`EndRule.WhyNot`
    disables it with the reason as tooltip; else confirm dialog with `EndRule.Confirm`, then `EndRule.End`).
  - `public static bool NetMapView.WantsFrames(bool effectsActive, bool isVisible, bool hasNodes)` → all three true.
  - `public sealed class NetMapLayout { void Update(MapSnapshot s, Size area); IReadOnlyDictionary<string, Point> Positions { get; } void Step(double dt); }` — "pc" fixed at the centre; a new node starts on its ring (programs inner, servers outer) at an angle from a stable hash of its id; existing ids keep their position on `Update`; `Step` applies a simple spring/repulsion pass and keeps every point inside `area` with an 8 px margin.
  - `DashboardViewModel.MapSource : INetSource` (`LiveNetSource`; `SampleNetSource` when MainViewModel is in screenshot mode).

- [ ] **Step 1: Write the failing tests**

```csharp
[Theory]
[InlineData(true, true, true, true)] [InlineData(false, true, true, false)] [InlineData(true, false, true, false)] [InlineData(true, true, false, false)]
public void Map_draws_frames_only_when_it_should(bool active, bool visible, bool nodes, bool wants) =>   // Review Focus 4
    Assert.Equal(wants, NetMapView.WantsFrames(active, visible, nodes));
[Fact] public void Layout_keeps_nodes_where_they_were()
{
    var l = new NetMapLayout(); var area = new Size(800, 500);
    l.Update(Snap("p:1", "s:1.1.1.1"), area); for (int i = 0; i < 30; i++) l.Step(1 / 30.0);
    var before = l.Positions["p:1"];
    l.Update(Snap("p:1", "p:2", "s:1.1.1.1"), area);
    Assert.Equal(before, l.Positions["p:1"]);
    Assert.Equal(new Point(400, 250), l.Positions["pc"]);
}
[Fact] public void Layout_stays_inside_the_map() { /* 160 nodes, 300 steps → every point within [8, w-8]×[8, h-8] */ }
[Fact] public void Home_has_the_live_map() =>
    Assert.Contains("NetMapView", File.ReadAllText(Src("Views/DashboardView.xaml")));
```
- [ ] **Step 2: Push; read the run.** Expected: FAIL.
- [ ] **Step 3: Implement.** Frame timer: `DispatcherTimer` at 33 ms, started only when `WantsFrames(...)` and
  re-evaluated on `Effects.Changed`, `IsVisibleChanged`, `Loaded`/`Unloaded`; data refresh: every 3 s
  `Task.Run(() => NetMapBuilder.Build(Source))`, then `Layout.Update` on the UI thread. With Reduce effects on, lay out
  once (run `Step` to rest off-screen) and draw a still frame with no halos. Home: the map takes the main area beside
  the status headline and actions from polish Task 5.
- [ ] **Step 4: Push; read the run.** Expected: PASS; `01-home.png` shows the sample map with one red node.
- [ ] **Step 5: Commit** — `Home: live glowing map of programs and their connections`.

### Task 6: Scan sparks and motion everywhere

**Files:**
- Create: `src/KovertShield/Controls/SparkStream.cs`
- Modify: `src/KovertShield/Views/ScanView.xaml`, `src/KovertShield/Views/DashboardView.xaml`, page views whose headline numbers are plain `TextBlock`s, `src/KovertShield/MainWindow.xaml` (page transition)
- Test: `tests/KovertShield.Tests/NeonLookTests.cs`

**Interfaces:**
- Consumes: `ScanViewModel.FilesScanned`, `ScanViewModel.IsScanning`, the scan's flagged count (`Visible.Count` or its findings count), `Effects.Active`, existing `CountText` and `Motion.Reveal`.
- Produces: `public sealed class SparkStream : FrameworkElement` with DPs `Count : int`, `Flagged : int`, `Running : bool`; `public static int SparkStream.SparksFor(int previous, int current, int cap)` → `Math.Clamp(current - previous, 0, cap)` with cap 60 per frame-second.

- [ ] **Step 1: Write the failing tests**

```csharp
[Theory]
[InlineData(0, 10, 60, 10)] [InlineData(10, 5, 60, 0)] [InlineData(0, 5000, 60, 60)]
public void Sparks_follow_the_file_count(int prev, int cur, int cap, int sparks) => Assert.Equal(sparks, SparkStream.SparksFor(prev, cur, cap));
[Fact] public void Scan_page_shows_sparks() => Assert.Contains("SparkStream", File.ReadAllText(Src("Views/ScanView.xaml")));
[Fact] public void Headline_numbers_count_up()
{   // the Home and Scan headline counts (files scanned, threats, issues) use CountText, not a plain TextBlock
    foreach (var f in new[] { "Views/ScanView.xaml", "Views/DashboardView.xaml" }) Assert.Contains("CountText", File.ReadAllText(Src(f)));
}
[Fact] public void Pages_slide_in() => Assert.Contains("Motion.Reveal", File.ReadAllText(Src("MainWindow.xaml")));
```
- [ ] **Step 2: Push; read the run.** Expected: FAIL.
- [ ] **Step 3: Implement.** Sparks: small cyan particles drifting into the progress area, ~1 s life; flagged files add a
  red spark that stays until the scan ends; nothing drawn when `!Effects.Active` or not `Running`. On Home the stream
  overlays the map while a scan started from Home runs. Page content host gets `Motion.Reveal` (fade + 16 px rise).
- [ ] **Step 4: Push; read the run.** Expected: all tests PASS; screenshots of every page render; self-test passes.
- [ ] **Step 5: Commit** — `UI: scan sparks, counting numbers, pages slide in`; add a `docs/CHANGELOG.md` "Unreleased"
  entry for the neon look in the same commit.

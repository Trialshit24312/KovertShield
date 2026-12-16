# Kovert Shield "neon command center" look — design

**Date:** 2026-12-16 · **Status:** approved by the owner ("Okay do it") · **Branch:** ui-polish (draft PR #12), building on
the UI polish work already there.

## Intent
The owner wants Kovert Shield to look like the reference they shared (an Obsidian-style knowledge-graph screen recording):
a dark, dense "command center" with glowing neon networks of connected dots, lots of motion and animation — and still
professional and easy to use. It should impress the moment it opens and feel like a cutting-edge security tool, not a
hobby project. We make our own take on that style; we don't copy Obsidian.

## How this relates to the UI polish design (docs/superpowers/specs/2026-12-16-ui-polish-design.md)
- **Kept:** goals 2–6 of that design (simple top bar, Settings page, three button styles, less text behind "More info",
  cleaner layout with actions in empty panels, Home leads with your status). Its non-goals and anti-goals stay.
- **Replaced:** goal 1 ("one accent colour; quick-action icons one neutral colour") and the "no decoration" rule. The
  palette becomes neon (below). The rule that **red/orange/yellow appear only when something is wrong** stays — neon
  accents are cyan, blue, violet and magenta, never red/orange/yellow. A count of 0 is still grey.
- Tasks 1–2 of the polish plan are committed; Tasks 3–5 (text, layout, Home) still to do and still wanted.

## The approved design
1. **Home — a live map of your PC.** The centrepiece of Home: "This PC" in the middle, running programs that talk to the
   internet as glowing dots around it, each linked by glowing lines to the servers it's connected to. The map moves gently
   (nodes drift and settle; links shimmer). Your programs glow cyan/blue/violet; anything suspicious turns **red and
   pulses**. Hover a dot to see what it is (program name and path, or server address and port); click a program to scan
   its file or end it. Home's status headline and actions (polish Task 5) sit alongside the map.
2. **Scanning shows activity.** While a scan runs, files stream in as small sparks and the counters tick up; anything
   flagged sticks as a red spark. (On the Scan page and on Home while a scan from Home runs.)
3. **The look everywhere.** Near-black background; glass-like panels (slightly see-through) with thin glowing edges;
   neon accents (cyan, violet, magenta); red still means something's wrong. Pages slide/fade in, buttons glow on hover,
   numbers count up when they change.
4. **Easy to use.** The polish layout: one main button per page, short labels, details behind "More info".
5. **Performance.** All animation pauses while a game runs (the Game Optimizer's or the app's existing game detection)
   and while the window is minimized or hidden. A **"Reduce effects"** switch on the Settings page turns off motion and
   glow; it starts on when Windows' own "Animation effects" setting is off.

## Goals / non-goals / anti-goals
- **Goals:** the five points above, across every page.
- **Non-goals:** no change to what any feature does (scans, cleaning, tuning, protection); no light theme; no new fonts
  (Space Grotesk headings, Manrope text stay).
- **Anti-goals (failure even if it "works"):**
  - The animation costs frames in games, or the app feels slower to open or to switch pages.
  - Glow or see-through panels make text hard to read (text keeps its current contrast).
  - Red stops meaning "something is wrong" because neon decoration uses warm colours.
  - The live map shows made-up data. Every dot and link is a real program or connection; with no connections it says so.
  - The map ends a program without the user clicking it (ending a program keeps the app's existing confirmation and
    its rule about which programs may be ended).

## Constraints
- C# .NET 10 WPF; colours, fonts and styles come from Themes/Dark.xaml. Tests run only in GitHub CI (build.yml on the PR,
  including a headless self-test). The CI screenshot job renders every page (published to ui-screenshots-preview); it is
  how the look gets checked. Screenshots are still frames, so animations must have a sensible resting look.
- Live connection data already exists: the TCP connection reader with owning process ids in
  Core/Security/DataIntel.cs (`Get()`), plus the C2-server and reputation lookups there (`FindC2`, `FindListed`) — those
  decide "suspicious". Scan progress comes from ScanViewModel (`FilesScanned` and the results list).
- Open draft PRs touch the same files: #10 (cleaner wording), #11 (games/Performance page data).

## Approaches
- **A. Pure WPF (picked).** Neon palette and glass/glow styles in the theme; page/hover/count-up animations as WPF
  storyboards; the live map as a custom WPF control that draws nodes and links itself with a simple force layout and a
  frame timer that stops when paused. One UI technology, no new dependencies, works in the CI screenshot job.
- B. Embed a web view (WebView2) and draw the map with a JavaScript graph library. Gets a polished graph faster, but adds
  a browser engine (memory, startup time, an install dependency) and a second UI technology to maintain.
- C. Theme and animations only, no live map. Cheapest, but drops the centrepiece of the reference look.
The approach is my call (the owner talked about the result, not the tooling).

## Left to the builder
Exact hues and glow strengths (within the rules above); map layout parameters, node limits and how often connection
data refreshes (keep it cheap — e.g. a few seconds); which programs count as "system" vs "app" for colour; animation
durations; how the spark stream is drawn.

## Calls I made (from the builder check — the owner can overrule any)
- **What turns red:** a connection whose server is on the C2 or reputation lists (`FindC2`/`FindListed`); that server
  node and the program that owns the connection both turn red and pulse. Programs aren't hashed or scanned by the map
  (keeps it cheap); a program a scan already flagged is not tracked here.
- **What appears:** only established connections to public internet addresses (`IsPublic`), grouped one node per remote
  address; LAN, loopback and listen-only sockets are hidden. Limits: about 40 programs and 120 servers, busiest first,
  with "+N more" shown. No connections → the map shows "This PC" alone with "No programs are talking to the internet
  right now."
- **Checking it in CI:** the map reads connections through a small data-source interface. Only the `--screenshots` mode
  (the CI screenshot job) plugs in a fixed sample set so the picture can be checked; the real app always shows real
  data. Map logic (filtering, grouping, limits, red marking) gets unit tests on plain data.
- **Ending a program:** there's no existing "end program" rule, so the map adds one: never Windows' own processes
  (anything in the Windows folder or session 0), never Kovert Shield itself, never the game the Game Optimizer is
  boosting; always a confirmation ("End <name>? Unsaved work in it will be lost.") before it ends.
- **Order:** finish the polish Tasks 3–5 first (text, layout, Home), then the neon theme, then the map and sparks around
  the finished Home.
- **Reduce effects:** extends the existing `Motion.Reduced` switch (Controls/Controls.cs). The first-run default follows
  Windows' "Animation effects"; after the user flips it on Settings, their choice is saved and kept. With it on, the map
  is still shown and still live, laid out once with no motion, glow or sparks.
- **Pausing:** one shared "effects" service checks a few times a second-to-few-seconds for a running game (existing game
  detection) and watches the window state; the map's frame timer and all looping animations stop while paused. The map
  draws at most 30 frames a second.
- **Other open PRs:** as in the polish design — rebase after #10/#11 merge; no special splitting.
- **Weak PCs:** no minimum spec; the guarantee is that motion stops fully in games, when minimized, and with Reduce
  effects on.

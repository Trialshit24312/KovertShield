# Kovert Shield UI polish — design

**Date:** 2026-12-16 · **Status:** approved by the owner ("yes") · **Branch:** ui-polish (from main 77f40e5)

## Intent
Make Kovert Shield look polished and professional, like a security product people trust with their PC rather than a
hobby project. Nothing about what any feature does changes.

## What's wrong today (from screenshots of every page)
- The top bar is crowded: name + version + "by kovert7554", four tabs, the Guard status pill, the Advanced switch and
  three icon buttons.
- Colour is decoration, not meaning: each quick action and its link has its own colour (orange "Check Now", purple
  "Scan Now"); scan result tiles are tinted red/brown/yellow even at 0.
- Long explanations on almost every card and page header (Kovert Guard card: four lines).
- About five button styles; the main action on a page doesn't stand out.
- Setup controls (install location, service install) sit on the everyday Protection page.
- Boxes inside boxes, uneven spacing, large empty panels.

## Goals (the approved design)
1. **Keep the dark theme, one accent colour.** Blue is the only colour for buttons and links. Red, orange and yellow
   appear only when something is actually wrong; a count of 0 is plain grey. Quick-action icons share one neutral colour.
2. **Simpler top bar:** logo and name, the four tabs, one clickable status pill, Settings and Help buttons, window
   controls. Version and author move to Help. The Advanced switch, install location and service install move to a new
   **Settings** page.
3. **Three button styles:** one solid main button per section, outlined buttons for everything else, red only for
   buttons that remove things.
4. **Less text:** one short line under each title; the full explanation behind a small "More info" link.
5. **Cleaner layout:** fewer boxes inside boxes, even spacing, cards in a row the same height, and a helpful action
   wherever a panel is empty ("Recent activity" → "No scans yet" with a Scan button).
6. **Home** leads with one clear status ("You're protected", or what needs attention), then the actions.

Top bar sketch:
```
[🛡 Kovert Shield]   Home  Protect  Optimize  Insight        (● Protected ▾)  ⚙  ?   — ▢ ✕
```

## Non-goals
- No feature, scan, cleaning or tuning behaviour changes; no removed features (moved is fine).
- No light theme, no new fonts (Space Grotesk headings, Manrope text stay).

## Anti-goals
- A setting or action becomes hard to find, or disappears, because it moved.
- Severity colours lose meaning (red must still mean something is wrong).
- Text cut so far that a warning about what an action does (deletes, needs restart) is hidden.

## Constraints
- C# .NET 10 WPF. Nearly all colours, fonts and button styles come from one theme file (Themes/Dark.xaml); views use
  its resources, with a handful of hard-coded colours.
- Tests run only in GitHub CI (build.yml on pull requests, includes a headless self-test). Screenshots of every page
  come from the CI screenshot job (ui-screenshots branch) — the way to check the look.
- Open draft PRs touch the same files: PR #10 (cleaner) edits wording in OptimizerView.xaml, MainWindow.xaml and
  SmartScanViewModel; PR #11 (games) edits the Performance page data. This branch rebases onto main after they merge.

## Approaches
- **A. Restyle through the shared theme, then tidy each page (picked).** Change palette and button/card styles once in
  the theme; then edit each page's layout and text. Consistent, cheapest, and what the code already supports.
- B. Rebuild every page from scratch with a new component library — far more work and risk for the same result.
- C. Theme-only change — fixes colours and buttons but leaves the crowded top bar, long text and misplaced settings.
Owner approved the design as stated; the approach is my call, following the existing structure.

## Left to the builder
Exact colour values, spacing scale, which explanations become "More info", the Settings page layout, and how the
status pill's menu looks — within the goals above.

# Kovert Shield design: "Onyx" (Kovert Shield 2.1)

The look introduced on 2026-12-16. It replaces 2.0's top bar and sub-tabs with a left sidebar, and "Kovert Navy" with a near-black neutral palette (no blue tint in the greys) and quieter shapes and type. The aim is the calm, dense look of current professional dark tools (Linear, Raycast, VS Code): neutral surfaces, one accent, colour only where it means something.

## Where things live

| File | What it holds |
| --- | --- |
| `src/KovertShield/Themes/Dark.xaml` | Every brush and control style used by XAML (`HubTab`, `SubTab`, `IconButton`, `CardButton` included) |
| `src/KovertShield/Controls/Palette.cs` | Colours for things drawn in code: score dials, hero shield, issue donut, spinner, sparklines |
| `src/KovertShield/Controls/Controls.cs` (`Fonts`) | Fonts for things drawn in code |
| `src/KovertShield/Converters/Converters.cs` | Severity colours (keep in step with the files above) |
| `src/KovertShield/Assets/Fonts` | Manrope and Space Grotesk static weights (only Manrope is used since 2.1) (SIL OFL, licences beside them) |
| `src/KovertShield/Assets/kovert.png`, `kovert.ico` | Logo and window/tray icon |

Views should not contain colour literals. Use a theme key; if none fits, add one to `Dark.xaml`.

## Navigation

- A 232 px **left sidebar** holds the logo and version, every page grouped under its hub (Protect, Optimize, Insight; Home stands alone at the top), and at the bottom a small card with real-time status, definition status and the Advanced mode switch. The open page is a raised row with its icon in Kovert blue.
- Pages belong to hubs through `NavItem.Group`; `MainViewModel.SidebarPages` groups them for the sidebar. The older `Hubs`, `SelectedHub` and `HubPages` stay in the view model but no longer drive any view.
- The page area has a 48 px drag strip with the administrator badge, Suggest, Help and the window buttons on the right. There is no top bar and no sub-tab strip.

## Home layout

1. Greeting, with a Kovert Intel chip on the right.
2. The **status stage**: one wide flat card. Left, your protection (real-time, definitions, intel update). Centre, the shield, what it means and the main action (Run Smart Scan, its progress, then Fix everything). Right, the Kovert Score dial with security, performance, privacy and stability tiles.
3. Quick actions as wide clickable rows (two columns) beside a timeline of recent activity.
4. Four insight cards: issues, live performance, privacy, app updates.

## Palette

| Role | Key | Value |
| --- | --- | --- |
| Window | `Bg0` | `#0A0C10` |
| Top bar | `Bg1` / `TitleBarBg` | `#0D1014` |
| Card | `Card` / `CardHover` / `CardInset` | `#111419` / `#171B21` / `#0D1014` |
| Raised (buttons, icon tiles, selected tab) | `Raised` / `RaisedHover` | `#1A1E25` / `#21262E` |
| Lines | `LineSubtle` / `Line` / `LineStrong` | `#171B21` / `#1E232B` / `#2B313B` |
| Text | `Text` / `Text2` / `Text3` | `#E7EAF0` / `#A1A8B5` / `#6C7380` |
| Accent (Kovert blue) | `Accent` / `Accent2` | `#4C8DFF` / `#93B9FF` |
| Primary button fill | `AccentFill` / `AccentFillHover` | `#3374EE` / `#4282F5` |
| Safe | `Good` | `#3FBF8C` |
| Warning | `Warn` / `Orange` | `#E3A740` / `#E2834C` |
| Risk | `Bad` | `#E8565F` |
| Low / info | `InfoBlue` | `#7D8594` |

Soft variants (`AccentSoft`, `GoodSoft`, `WarnSoft`, `OrangeSoft`, `BadSoft`, `InfoSoft`) are the same colour at about 10% opacity, for chips and banners. The old gradient keys (`AccentGradient`, `HeroGradient`, `HeroGlow`, `KovertEdge`, `Honeycomb`, `Tone*`) still exist so nothing breaks, but they are now solid or transparent. Don't use them in new work.

## Layout rules

- **Corners:** cards 10 px, rows and tiles inside cards 8 px, buttons, inputs and icon tiles 6 px, chips 4 px. Nothing is fully round except status dots and dials.
- **Borders, not shadows:** every card has a 1 px `Line` border; inner tiles use `LineSubtle`. No glows, blurs, gradients or decorative stripes.
- **Colour means state:** icons are `Text2` on neutral `Raised` tiles. Green, amber, orange and red are only for safe, warning, high and critical. Blue is for the main action, links, focus and selection.
- **Spacing:** 16 px between cards, 20 px card padding, 24 px page margins inside an 8 px window gutter.
- **Buttons:** `PrimaryButton` (solid `AccentFill`) for the one main action on a screen; default button (`Raised` with a `LineStrong` border) for secondary; `GhostButton` for quiet actions; `DangerButton` for removals; `IconButton` for square icon-only buttons; `CardButton` when a whole row is the button. Every button shows a 1.5 px blue focus ring when reached with the keyboard.
- **Type:** Manrope (bundled) throughout, with tabular numbers. Page titles 22 px SemiBold, section titles 16 px, card titles 13.5–14 px SemiBold, captions 11.5 px. Bold and ExtraBold aren't used. Labels are sentence case, not capitals.
- **Motion:** short and quiet. Pages fade in over 160 ms with a 6 px rise; no idle pulsing or floating. Only the shield's scanning arc moves on its own, and only while a scan runs.
- Page titles stand alone (`PageIcon` is collapsed).

## Checking a change

CI renders every page with `KovertShield.exe --screenshots <dir>`. Builds of `main` publish them to the `ui-screenshots` branch; other branches publish to `ui-screenshots-preview` and to the run's `ui-screenshots` artifact.

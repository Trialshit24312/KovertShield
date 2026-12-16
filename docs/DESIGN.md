# Kovert Shield design: "Kovert Shield 2.0" (Kovert Navy)

The look introduced on 2026-12-15. It replaced "Kovert Carbon" (2026-12-12), which replaced "Obsidian & Gold" (2026-12-10) and "Kovert Midnight". Unlike those, 2.0 changes the layout and navigation, not only the colours.

## Where things live

| File | What it holds |
| --- | --- |
| `src/KovertShield/Themes/Dark.xaml` | Every brush, gradient and control style used by XAML (`HubTab`, `SubTab`, `IconButton`, `CardButton` included) |
| `src/KovertShield/Controls/Palette.cs` | Colours for things drawn in code: score dials, hero shield, issue donut, spinner, sparklines |
| `src/KovertShield/Controls/Controls.cs` (`Fonts`) | Fonts for things drawn in code |
| `src/KovertShield/Converters/Converters.cs` | Severity colours and problem-count colours (`CountBrush`; keep in step with the files above) |
| `src/KovertShield/Assets/Fonts` | Manrope and Space Grotesk static weights (SIL OFL, licences beside them) |
| `src/KovertShield/Assets/kovert.png`, `kovert.ico` | Logo and window/tray icon |

Views should not contain colour literals. Use a theme key; if none fits, add one to `Dark.xaml`.

## Navigation

- No sidebar. A 64 px top bar holds the logo and name, four **hubs** (Home, Protect, Optimize, Insight) in a pill switcher, and on the right the real-time status pill, the Advanced switch, the administrator badge, Suggest and Help.
- Each hub's pages show as underlined **sub-tabs** in a 46 px strip under the top bar (hidden for Home, which has one page). Threat-definition status sits at the right of that strip.
- Pages belong to hubs through `NavItem.Group`. `MainViewModel.Hubs`, `SelectedHub` and `HubPages` drive the switcher; a hub reopens the last page you used in it.

## Home layout

1. Greeting, with a Kovert Intel chip on the right.
2. The **status stage**: one wide card. Left, your protection (real-time, definitions, intel update). Centre, the shield, what it means and the one big action (Run Smart Scan, its progress, then Fix everything). Right, the Kovert Score dial with security, performance, privacy and stability tiles.
3. Quick actions as wide clickable rows (two columns) beside a timeline of recent activity.
4. Four insight cards: issues, live performance, privacy, app updates.

## Palette

| Role | Key | Value |
| --- | --- | --- |
| Window | `Bg0` | `#060A13` |
| Top bar | `Bg1` / `TitleBarBg` | `#09101E` / `#070C17` |
| Card | `Card` / `CardHover` / `CardInset` | `#0E1627` / `#152038` / `#0B1322` |
| Lines | `Line` / `LineStrong` | `#1A2540` / `#26345A` |
| Text | `Text` / `Text2` / `Text3` | `#EEF3FF` / `#9BA9C7` / `#62708F` |
| Accent (Kovert blue) | `Accent` / `Accent2` | `#3D8BFF` / `#8EBDFF` |
| Light accent | `AccentBlue` | `#6AA8FF` |
| Selected tab bar, switches | `AccentGradient` | `#2F74F0` → `#3D8BFF` |
| On the accent | `OnAccent` | white |
| Number tiles | `TileBg` | `#0B1322` |
| Safe | `Good` | `#34D399` |
| Warning | `Warn` / `Orange` | `#F5B544` / `#F08A4B` |
| Risk | `Bad` | `#F2626B` |
| Low / info | `InfoBlue` | `#7C8BA6` |

Soft variants (`AccentSoft`, `GoodSoft`, `WarnSoft`, `BadSoft`) are the same colour at 12–15% opacity, for chip and banner backgrounds.

**One accent colour.** Blue is the only colour for buttons, links and decoration. Green, yellow, orange and red mean a state: they appear only when something is safe or actually wrong. A problem count of 0 is grey (`CountBrush` / `Palette.CountColor`). There are no decorative tones.

## Layout rules

- Cards: 20–22 px corners (26 for the home status stage), 1 px `CardEdge` border, 20–22 px padding. Rows inside cards: 14 px corners.
- Spacing between cards: 18 px. Page margins: 24 px inside an 8 px window gutter.
- Buttons are pills (19 px corners) in **three looks only**: `PrimaryButton` (solid blue, white text) for the one main action of a section; `SecondaryButton` (outlined; also what a Button with no style gets) for everything else; `DangerButton` (red) only for buttons that remove or delete something. `SmallPrimary` / `SmallSecondary` are smaller sizes of the first two. `LinkButton`, `IconButton` and `CardButton` are for links, icons and clickable cards.
- `ChoiceCard`: a whole card as one of several choices (the Scan page's scan types). `PageIcon` / `PageIconGlyph`: the icon tile beside each page title.
- Type: **Space Grotesk** (bundled) for page titles, card titles and big numbers; **Manrope** (bundled) for everything else. Page titles 28 px Bold, card titles 15.5 px Bold, captions 11.5 px.

- Sidebar: pages grouped under Protect, Optimize and Insight (`NavItem.Group`). The selected page is a soft violet pill with a gradient bar on its left.
- Type: Inter (bundled). Page titles 27 px SemiBold, panel titles 14 px SemiBold, captions 11.5 px.

## Checking a change

CI renders every page with `KovertShield.exe --screenshots <dir>`. Builds of `main` publish them to the `ui-screenshots` branch; other branches publish to `ui-screenshots-preview` and to the run's `ui-screenshots` artifact.

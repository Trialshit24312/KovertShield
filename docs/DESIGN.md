# Kovert Shield design: "Aurora" (Kovert Shield 2.1)

The look introduced on 2026-12-16. It replaces 2.0's top bar and sub-tabs with a left sidebar, with a deep navy-black palette, violet and blue accents and soft glows. The aim is the look of current professional dark products: dark surfaces, cards with a light top edge, a violet-to-blue main button and a faint glow behind the page, with colour only where it means something.

## Where things live

| File | What it holds |
| --- | --- |
| `src/KovertShield/Themes/Dark.xaml` | Every brush and control style used by XAML (`HubTab`, `SubTab`, `IconButton`, `CardButton` included) |
| `src/KovertShield/Controls/Palette.cs` | Colours for things drawn in code: score dials, hero shield, issue donut, spinner, sparklines |
| `src/KovertShield/Controls/Controls.cs` (`Fonts`) | Fonts for things drawn in code |
| `src/KovertShield/Converters/Converters.cs` | Severity colours and problem-count colours (`CountBrush`: grey at 0; keep in step with the files above) |
| `src/KovertShield/Assets/Fonts` | Manrope and Space Grotesk static weights (only Manrope is used since 2.1) (SIL OFL, licences beside them) |
| `src/KovertShield/Assets/kovert.png`, `kovert.ico` | Logo and window/tray icon |

Views should not contain colour literals. Use a theme key; if none fits, add one to `Dark.xaml`.

## Navigation

- A 232 px **left sidebar** holds the logo and version, every page grouped under its hub (Protect, Optimize, Insight; Home stands alone at the top), and at the bottom a small card with real-time status, definition status and the Advanced mode switch. The open page has a violet wash and a violet-to-blue bar on its left.
- Pages belong to hubs through `NavItem.Group`; `MainViewModel.SidebarPages` groups them for the sidebar. The older `Hubs`, `SelectedHub` and `HubPages` stay in the view model but no longer drive any view.
- The page area has a 48 px top bar (a drag strip) with the protection status pill (opens Protection), Settings, the Help menu (version, help, what's new, suggest a feature) and the window buttons on the right. There is no sub-tab strip. The sidebar's foot shows the definitions status and a link to Settings, where the mode switch, Kovert Service, install location, permissions and Kovert Intel live.

## Home layout

1. Greeting, with a Kovert Intel chip on the right.
2. The **status stage**: one wide flat card. Left, your protection (real-time, definitions, intel update). Centre, the shield, what it means and the main action (Run Smart Scan, its progress, then Fix everything). Right, the Kovert Score dial with security, performance, privacy and stability tiles.
3. Quick actions as wide clickable rows (two columns) beside a timeline of recent activity.
4. Four insight cards: issues, live performance, privacy, app updates.

## Palette

| Role | Key | Value |
| --- | --- | --- |
| Window | `Bg0` / `TitleBarBg` | `#070817` |
| Sidebar | `SidebarFill` (`Bg1`) | `#0E0F2A` fading to `#090A1C` |
| Card | `CardFill` / `CardEdge` | navy `#11132E` to `#0D0F25`, edge `#3D4279` at the top fading to `#171A38` |
| Card (flat) | `Card` / `CardHover` / `CardInset` | `#0E1027` / `#141634` / `#0A0C21` |
| Raised (icon tiles) | `Raised` / `RaisedHover` | `#171A3A` / `#1F2248` |
| Lines | `LineSubtle` / `Line` / `LineStrong` | `#161936` / `#1C1F42` / `#2B2F5E` |
| Text | `Text` / `Text2` / `Text3` | `#F4F4FF` / `#A7AACB` / `#6E7198` |
| Accent | `Accent` / `Accent2` | violet `#6D5DFC` / `#A9B4FF` |
| Accent fill (primary button, switches, progress) | `AccentGradient` / `AccentFill` | `#7C5CFF` into `#3B82F6` |
| Page glow | `AuroraViolet` / `AuroraBlue` | violet at the top right, blue at the top left, about 12–19% |
| Home status stage | `HeroGradient` / `HeroEdge` / `HeroGlow` | lighter navy, a violet top edge and a violet and blue glow behind the shield |
| Selected sidebar row | `NavSelected` / `NavSelectedEdge` | violet wash fading right, with a violet-to-blue bar on the left |
| Overlays | `Dim` / `DimStrong` | `#C8070817` / `#F2070817` |
| Safe | `Good` | `#3FBF8C` |
| Warning | `Warn` / `Orange` | `#E3A740` / `#E2834C` |
| Risk | `Bad` | `#E8565F` |
| Low / info | `InfoBlue` | `#8489B8` |

Soft variants (`AccentSoft`, `GoodSoft`, `WarnSoft`, `OrangeSoft`, `BadSoft`, `InfoSoft`) are the same colour at about 10% opacity, for chips and banners. Code-drawn dials run `Palette.Accent` (violet) into `Palette.Blue` (`#3B82F6`) when healthy.

**One accent family.** Violet and blue are for buttons, links, selection and the glows. Green, yellow, orange and red mean a state: they appear only when something is safe or actually wrong. A problem count of 0 is grey (`CountBrush` / `Palette.CountColor`). No cyan.

## Layout rules

- **Corners:** cards 12 px, rows and tiles inside cards 8 px, buttons 7 px, inputs and icon tiles 6 px, chips 4 px. Nothing is fully round except status dots and dials.
- **Edges and glows:** every card has a 1 px `CardEdge` border, lighter at the top; inner tiles use `LineSubtle`. Glows are kept to three places: the page glow, the Home status stage and the primary button.
- **Colour means state:** icons are `Text2` on neutral `Raised` tiles. Green, amber, orange and red are only for safe, warning, high and critical. Blue is for the main action, links, focus and selection.
- **Spacing:** 16 px between cards, 20 px card padding, 24 px page margins inside an 8 px window gutter.
- **Buttons:** three looks only. `PrimaryButton` (violet into blue, with a soft glow) for the one main action of a section; `SecondaryButton` (outlined with `LineStrong`; also what a Button with no style gets) for everything else; `DangerButton` (red) only for buttons that remove or delete something. `SmallPrimary` and `SmallSecondary` are the compact sizes.
- **Problem counts:** a count of 0 is grey; only a non-zero count takes its severity colour (`CountBrush`).
- **Type:** Manrope (bundled) throughout, with tabular numbers. Page titles 22 px SemiBold, section titles 16 px, card titles 13.5–14 px SemiBold, captions 11.5 px. Bold and ExtraBold aren't used. Labels are sentence case, not capitals.
- **Motion:** short and quiet. Pages fade in over 160 ms with a 6 px rise; no idle pulsing or floating. Only the shield's scanning arc moves on its own, and only while a scan runs.
- Page titles stand alone (`PageIcon` is collapsed).

## Checking a change

CI renders every page with `KovertShield.exe --screenshots <dir>`. Builds of `main` publish them to the `ui-screenshots` branch; other branches publish to `ui-screenshots-preview` and to the run's `ui-screenshots` artifact.

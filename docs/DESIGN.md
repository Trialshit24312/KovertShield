# Kovert Shield design: "Kovert Carbon"

The look introduced on 2026-12-12. It replaced "Obsidian & Gold" (2026-12-10), which replaced "Kovert Midnight".

## Where the colours live

| File | What it holds |
| --- | --- |
| `src/KovertShield/Themes/Dark.xaml` | Every brush, gradient and control style used by XAML |
| `src/KovertShield/Controls/Palette.cs` | Colours for things drawn in code: score dials, hero shield, issue donut, spinner, sparklines |
| `src/KovertShield/Converters/Converters.cs` | Severity colours and quick-action tones (keep in step with the two files above) |
| `src/KovertShield/Assets/kovert.png`, `kovert.ico` | Logo and window/tray icon |

Views should not contain colour literals. Use a theme key; if none fits, add one to `Dark.xaml`.

## Palette

| Role | Key | Value |
| --- | --- | --- |
| Window | `Bg0` | `#0A0B0F` |
| Sidebar | `Bg1` | `#0D0F14` |
| Card | `Card` / `CardHover` / `CardInset` | `#12141B` / `#1A1D27` / `#0F1117` |
| Lines | `Line` / `LineStrong` | `#222631` / `#2E3341` |
| Text | `Text` / `Text2` / `Text3` | `#F2F4F8` / `#A4AABA` / `#6C7387` |
| Accent (Kovert violet) | `Accent` / `Accent2` | `#8B7CFF` / `#B9B0FF` |
| Kovert blue | `AccentBlue` | `#4F8DFF` |
| Primary gradient | `AccentGradient` | `#7A5CFF` → `#8B7CFF` → `#4F8DFF` |
| On the gradient | `OnAccent` | white |
| Safe | `Good` | `#34D399` |
| Warning | `Warn` / `Orange` | `#F5B544` / `#F08A4B` |
| Risk | `Bad` | `#F2626B` |
| Low / info | `InfoBlue` | `#7C8BA6` |

Soft variants (`AccentSoft`, `GoodSoft`, `WarnSoft`, `BadSoft`) are the same colour at 12–15% opacity, for chip and banner backgrounds.

## Layout rules

- Cards: 14–16 px corners, 1 px `CardEdge` border (a little lighter at the top), 20–22 px padding.
- Spacing between cards: 16–18 px. Page margins: 24 px.
- Sidebar: pages grouped under Protect, Optimize and Insight (`NavItem.Group`). The selected page is a soft violet pill with a gradient bar on its left.
- Buttons: `PrimaryButton` (gradient, white text) for the one main action on a screen, default button for secondary, `GhostButton` for quiet actions, `DangerButton` for removals.
- Type: Inter (bundled). Page titles 27 px SemiBold, panel titles 14 px SemiBold, captions 11.5 px.

## Checking a change

CI renders every page with `KovertShield.exe --screenshots <dir>`. Builds of `main` publish them to the `ui-screenshots` branch; other branches publish to `ui-screenshots-preview` and to the run's `ui-screenshots` artifact.

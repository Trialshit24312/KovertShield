# Changelog

## Unreleased (more-games → main, 2026-12-16)
### Best settings for 10 more games
- **New games on the Performance page:** Valorant, Rainbow Six Siege, Rust, Call of Duty, Apex Legends, Red Dead Redemption 2, Cyberpunk 2077, Marvel Rivals, Overwatch and Rob Run, alongside Fortnite, GTA V/FiveM, Minecraft, Roblox and CS2. Settings follow the PC as before (frame cap from the monitor, textures from video memory, the rest from the graphics card's class). A game's own settings file is changed only while the game is closed, only for settings already in it, with a backup first and one-click Undo. Call of Duty's two settings copies are both changed and both restored, and a value the game's file doesn't list as allowed is never written. Byte-order marks, line endings, quotes and comments are kept.
- **Rob Run** doesn't save its graphics quality on the PC, so only its screen settings are set: exclusive fullscreen at the monitor's refresh rate. **Valorant** syncs settings with Riot's servers, so a change can revert after signing in; the page says so.
- **Game boost** now recognises any game in a Steam, Epic, Riot, Battle.net, Ubisoft or Rockstar library folder (not launchers, installers, crash reporters or anti-cheat helpers), plus Rob Run, Garry's Mod, Sea of Thieves, War Thunder, Ready or Not and more by name.
- **New tweaks:** lower network delay for online games (only helps games that use TCP), stop Xbox Game Bar running in the background, and on two-GPU laptops every game found is pinned to the dedicated GPU (it used to be only FiveM/GTA V).

## Unreleased (cleaner-safety → main, 2026-12-15)
### Junk cleaning takes seconds, and leaves alone what's still in use
- Cleaning temp files and caches takes seconds: they're deleted straight away instead of copied into the Recovery Vault first, and a temp folder is left alone if anything in it changed in the last day, is locked, or belongs to a running program. Shader caches wait until games are closed; Windows Update downloads wait until updates finish. The Recycle Bin is still backed up.

## Unreleased (design-refine → main, 2026-12-16)
### Kovert Shield 2.1 "Aurora": a new layout and a deep navy theme
- **Sidebar navigation.** Every page is now in a left sidebar, grouped under Protect, Optimize and Insight, in place of the top bar's four hubs and the tab strip under it. Definition status and a link to Settings sit at the bottom of the sidebar; the protection status, Settings and Help menu sit top right.
- **Deep navy with violet and blue.** Backgrounds go down to a navy-black #070817. The main button runs violet into blue with a soft glow, cards have a light edge along the top, and a faint violet and blue glow sits behind every page and the Home status. Green, amber, orange and red still only mean safe, warning, high or critical. The cyan partner colour and the rainbow of icon colours are gone.
- **Tidier shapes.** No honeycomb pattern, gradient strips or pulsing button. Corners are consistent (12 px cards, 8 px rows, 7 px buttons), buttons are no longer pills, and the open page in the sidebar has a violet bar.
- **Cleaner home screen.** A smaller flat shield, a normal-sized Run Smart Scan button, card titles without round icon badges, neutral quick-action icons and simpler wording ("Scan", "Check", no greeting: Home opens on where you stand, such as "You're protected").
- **Type:** Manrope everywhere with even-width numbers, and lighter weights (no more Bold or ExtraBold).
- **Scan results:** the five counters are neutral tiles with a small dot that stays grey at 0, and findings lose the coloured stripe down their left edge.
- **Shorter text.** Long explanations are cut to one line, with the rest behind More info. Empty panels offer the next step (Run Smart Scan, Start scan).
- **Settings page.** Advanced mode, Kovert Service, install location, permissions and an About card with Kovert Intel live on one page, opened from the gear.
- **Keyboard:** every button shows a blue focus ring when you reach it with Tab. Tooltips wrap and match the theme.
- Calmer motion: pages fade in faster, and the shield no longer floats or breathes when idle.

## Unreleased (scan-depth → main, 2026-12-16)
### Deeper Full scans, a much bigger malware list, more speed tweaks
- **Every file in your user folders:** a Full scan now checks every file in Downloads, the desktop, Documents, AppData, Temp and the other folders anyone can write to, whatever its extension. A program hidden under a made-up extension is found by its header. Where it counts depends on where it is: in Downloads, the desktop or Documents a program named like something else is treated as disguised, elsewhere an unusual extension counts less. Plug-in formats that hold programs by design (Python's .pyd, Node's .node, GTA's .asi and others) and half-finished downloads only get a hash check, so they can't cause false alarms. Before, only a fixed list of extensions was checked.
- **Shortcuts are read:** .lnk files in user folders are now opened (without running anything) to see what they start. A shortcut that runs hidden or downloading PowerShell, hides its command behind blank space, or carries a payload inside the shortcut file is reported. Ordinary shortcuts are left alone. The real-time guard reads new shortcuts in Downloads too.
- **Scripts in old Windows code pages are checked again:** a VBScript or batch file saved with enough accented or junk characters (not valid UTF-8) was taken for a binary file, which switched off every script check on it. Only real binary data, with its many control bytes, is skipped now.
- **A second opinion for borderline programs:** a Full scan also asks Microsoft Defender about up to 250 unsigned programs in user folders that score just under the suspect line. Brand-new malware often shows no warning sign of its own, and Defender's verdict adds no false alarms of Kovert Shield's own.
- **A much bigger malware hash list:** the daily Kovert Intel build now downloads MalwareBazaar's hash-only export instead of its full spreadsheet. The spreadsheet always stopped part way with "too many requests", so the big list never got MalwareBazaar's million samples. It also asks for 300 malware families instead of 150, with new ones passed around as game cheats and cracks (Raccoon, Arechclient2, XenoRAT, Venom, Umbral and others).
- **New speed tweaks:** stop Edge and Chrome running in the background after you close them, turn off the Widgets board, stop Game Bar's pop-up when a game starts, open menus faster, and turn off see-through windows on built-in graphics.
- The detection benchmark keeps its malware samples between runs and waits out MalwareBazaar's download limit, so the test set no longer shrinks to a handful of samples. It now includes malicious shortcuts.

## Unreleased (scan-speed → main, 2026-12-15)
### Faster scans and fewer false alarms
- **Faster:** the file cache now holds a whole Full scan (250,000 files, up from 60,000), so the next scan reuses every unchanged file's hash, signature check and contents. On the benchmark PC the second scan still redid 140,000 of 192,000 files. Each file's change stamp is read once per scan instead of up to six times, and programs up to 8 MB are hashed from the bytes already read for their contents instead of being read a second time. The cache keeps one copy of repeated strings and empty results. Each scan thread keeps Windows' catalog database open instead of opening it twice for every unsigned file. Big files read in 16 MB pieces reuse one buffer instead of a new one per piece. A signed file's certificate is read once, with its signature check, and kept in the cache: it used to be read again for the blocked-certificate check on every scan, which was more than half of a repeat scan's work. On the benchmark PC a second Full scan now takes 1.5 minutes instead of 13, and the first one reads certificates in half the time.
- **Fewer false alarms:** a single weak YARA hunting rule no longer flags a build script in an admin-only folder (two Qt build scripts in vcpkg). AutoHotkey's own program is no longer called a keylogger: when it has AutoHotkey's name and version details and carries no compiled script, its hotkey and memory APIs are left out. Compiled AutoHotkey programs, the form its malware takes, are checked as before. Three PyCharm files on the newer test PC are no longer flagged: Java archives are no longer matched against Kovert rules written for programs and scripts (its app.jar lists Python package names that a Python-stealer rule looks for), though the scripts inside still are; and a script that looks dangerous in an admin-only folder is checked for its publisher's signature, so JetBrains' signed defender-exclusions.ps1 in Program Files is no longer Critical.
- **Fixed:** the binary-text check from the scan-review fixes skipped scripts padded with zero bytes, so a hidden-window command after megabytes of zeros went unseen. Zero bytes no longer count towards it.
- The full-scan benchmark now reports time, files per second, memory (with a breakdown of what holds it) and where the time goes, and scans a second time to measure the file cache.

## Unreleased (detect → main, 2026-12-15)
### Catches packed malware that no hash list knows yet, recognises AutoHotkey 1.1
- **New check:** an unsigned program in a user folder (Downloads, Temp, AppData) that is built like packed malware is now reported. Kovert Shield looks for seven tricks of crypters and protectors: code that can rewrite itself, starting from the last section, an unusual starting section, encrypted starting code, importing almost nothing, encrypted .NET contents and .NET scramblers such as ConfuserEx. None of about 500 unsigned programs in user folders on the test PC showed any of them; a third of current malware does. One trick makes a packed download Medium, three make it High. Libraries need two.
- **Fewer false alarms:** AutoHotkey 1.1, still used for many older scripts, is now recognised as an official release. GitHub only carries AutoHotkey 2, so Kovert Intel now also records the official zips from autohotkey.com.
- The detection benchmark now records each program's structure (imports, version details, icon, appended data), so checks like this one are tuned on real numbers.

## Unreleased (hash-check → main, 2026-12-15)
### The built-in malware hash list really is built in
- **Fixed:** the 76,671-sample known-malware hash list was being packed into a side file that the program never reads, because the build tool took the ".bin" in its file name for a language code. Your copy only got the list after its first Kovert Intel update. Now a fresh install has it from the first scan.
- The self-test now says where the hash list was loaded from, and the detection benchmark stops if the list is missing, so this can't come back unnoticed.

## Unreleased (redesign-v2 → main, 2026-12-15)
### Kovert Shield 2.0: a completely new look and layout
- **No more sidebar.** A new top bar holds the Kovert logo and four hubs: Home, Protect, Optimize and Insight. Each hub's pages sit in a row of tabs under the top bar, and a hub remembers the page you last opened in it. Pages get the full width of the window.
- **Real-time status, the Advanced switch, administrator status, Suggest and Help** moved into the top bar; threat-definition status sits beside the page tabs. The old status bar is gone.
- **A new home screen.** One wide status card shows your protection on the left, the shield and the one big Run Smart Scan button in the middle, and your Kovert Score with security, performance, privacy and stability on the right. Quick actions are wide rows you can click anywhere on, beside a timeline of recent activity, with issues, live performance, privacy and app updates underneath.
- **New colours: Kovert Navy.** Deep navy surfaces with Kovert blue and a cyan partner, in place of graphite and violet.
- **New typefaces:** Space Grotesk for titles and big numbers, Manrope for everything else, both built into the app (they replace Inter).
- **New logo:** a solid blue shield with a white K on a navy tile.
- Rounder cards and pill-shaped buttons throughout.
- **Scan page:** pick Quick, Full or Custom from three cards with an icon and a one-line summary; results open with five big counters (critical, high, medium, low, fixed); scan phases show as a step-by-step line.
- **Page headers:** every page title has its own icon tile.
- **Clean Up Junk** joins the home quick actions.

## Unreleased (redesign-carbon → main, 2026-12-12)
### A new look: Kovert Carbon
- **New colours everywhere:** cool graphite surfaces, crisp white text and one electric violet accent that fades into Kovert blue, in place of black and gold. Safe, warning and risk colours are brighter, so the state of your PC reads at a glance.
- **New logo and window icon:** a violet-to-blue shield with a white K on a graphite tile.
- **Sidebar in sections:** pages are grouped under Protect, Optimize and Insight. The open page is a soft violet pill, and Kovert Intel sits in its own violet card.
- **Home:** a hero panel with a violet glow and dot grid; quick-action tiles with coloured icon chips and names that no longer get cut off; Recent activity shows the time under each item, so titles have room.
- **Status bar:** real-time protection, definitions and administrator status sit in small rounded chips.
- The title bar is slimmer and shows the version; the close button turns red on hover.
- Every colour now lives in two files, `Themes/Dark.xaml` and `Controls/Palette.cs` (see `docs/DESIGN.md`), so later restyles are quick.

## Unreleased (fp-accuracy → main, 2026-12-12)
### Fewer false alarms on real PCs
- **Context alone can't make a threat.** A file that is only unsigned, in your own folders, starting with Windows, running or talking to the internet now scores at most "below Low" (29). Hidden or Defender-excluded files, packed programs that start themselves, and downloaded lures can still reach Low (39). It takes real evidence (stealer or keylogger behaviour, a disguised system file, a known-bad hash, a rule match) to go higher.
- **Windows' own component stores** (WinSxS, servicing, the .NET native-image and assembly caches) only get a known-malware hash check. Their update delta files looked like fake svchost.exe or lsass.exe, and PowerShell's native image looked like a keylogger, in every Full scan.
- **PowerShell remoting proxy modules** (`remoteIpMoProxy_*.psm1`, which Windows writes to Temp) are no longer read as Defender tampering.
- **Admin tools that malware also abuses** (NSSM, rclone, PuTTY, WinSCP, AnyDesk, TeamViewer, PsExec and similar) score at most 12 from their YARA rule alone; the rest of the file's evidence still counts.
- **Remote-access tools** are matched on their real program names and version info, so mstsc, PuTTY's plink or a game's own "remote" helper aren't reported as RMM software.
- **Resource sections** (icons, images) no longer count as packed code, which cleared high-entropy alarms on GIMP plug-ins and game DLLs.
- **Official open-source builds** of AutoHotkey, x64dbg and dnSpyEx are recognised byte for byte, including the programs inside their release zips.

### Better at catching real malware
- **Many more known-malware hashes, every day.** Besides MalwareBazaar's full dump (which abuse.ch rate limits), the daily intel job now asks MalwareBazaar for the newest 1,000 samples of each of about 150 families (Lumma, Rhadamanthys, DarkGate, WannaCry, NetSupport, ValleyRAT, RedLine, AgentTesla…) and of each Windows file type. The list keeps growing because every run carries the previous hashes over.
- **Blocklisted signers from abuse.ch.** abuse.ch's Code Signing Certificate Blocklist joins ReversingLabs' list, so malware signed with a bought or stolen certificate (common for DarkGate) is reported even though its signature is valid.
- **New research notes with rules:** WannaCry (its own file, service and password names), NetSupport RAT (scripts that secretly install the NetSupport client), plus notes on DarkGate, Rhadamanthys, ValleyRAT and why packed loaders are hard to see.
- **Script droppers:** JavaScript, VBScript, batch and PowerShell files are checked for obfuscation (escape-code walls, `_0x` names, Chr/fromCharCode chains, batch variable slicing, the Windows script encoder, huge base64 blobs) and, after undoing simple tricks, for what they do: download and run, add themselves to startup, `certutil -decode`, AMSI tampering, in-memory .NET loading and shellcode loaders.

### Under the hood
- **Kovert Intel:** the daily intel job retries its push and no longer fails when another job pushed first (the Dec 10 failure).
- **Detection benchmark** (`bench.yml`, `--bench`): installs a gamer's and developer's software on a clean runner, downloads the newest malware from MalwareBazaar (never run), scores everything with and without hash lookups and the context cap, and publishes the numbers to the `bench-reports` branch.

## Unreleased (premium → main, 2026-12-10)
### A brand-new look: Obsidian & Gold
- New colours everywhere: near-black obsidian surfaces, warm ivory text and champagne-gold accents with thin gold lines, in place of the blue Kovert Midnight theme.
- New typeface: **Inter** is built into the app, so every PC shows the same crisp type, whatever fonts it has installed.
- New gold Kovert logo and window icon; the KOVERT · SHIELD wordmark; a quieter sidebar where the open page is marked in gold.
- The Kovert Score and health dials are gold, with fine bezel ticks like a watch face.
- Gold buttons use dark text, and cards have rounder corners and more space.

### NVIDIA and AMD graphics drivers
- **Graphics driver** card (Performance page): compares your GPU's driver with the newest one from NVIDIA (Game Ready) or AMD (Adrenalin). It reads the version the way each maker numbers it: for NVIDIA, 32.0.15.6614 is driver 566.14.
- **Get it** downloads the driver only from NVIDIA's or AMD's own download servers, over HTTPS. Redirects must stay on that maker's servers. Before the installer opens, Kovert Shield checks that:
  - the file carries the maker's valid digital signature;
  - Kovert Shield's own scan finds nothing.
  The maker's installer then runs, so you can choose a clean install.
- Older cards the newest drivers no longer support (such as NVIDIA Kepler and AMD Polaris/Vega) are pointed to the maker's driver page instead. Intel graphics drivers keep coming through Windows Update.
- The newest version numbers come with the signed intel updates (`gpu-drivers.json`), checked daily.

### Best game settings
- **Best game settings** card: for Fortnite, GTA V / FiveM, Minecraft, Roblox and Counter-Strike 2, Kovert Shield picks settings that fit your PC. It goes by your graphics card, its video memory and your monitor's refresh rate, and caps the frame rate at twice your refresh rate.
- **Apply** writes them to the game's own settings file. It refuses while the game is running, and keeps a backup (the last 5) so **Undo** puts your old settings back.
- When you close a supported game you haven't tuned yet, a notification offers its best settings once.

### PC performance checks
- New checks: Windows drive almost full, page file turned off, games installed on a hard disk instead of an SSD (Steam, Epic, Xbox, Riot, Battle.net and Rockstar libraries are found), and memory nearly full.
- The Storage row shows free space.

### Fewer false alarms
- **Windows API names** in a program (keyboard hooks, code injection) only count when the program actually imports them, or can look them up at run time. Go programs such as Docker carry every API name, so their names alone no longer count. Packed programs still count all of them.
- **Admin-installed programs:** files in ProgramData that only administrators can change are no longer treated as sitting in a user-writable folder.
- **DLL side-loading** is only checked for trusted host programs, and .NET libraries are skipped (they can't be side-loaded the same way).
- **Event log alerts:** PowerShell's own Windows modules no longer trip script rules. Medium-level Sigma rules are now Info, or Low if they point at AppData, Temp, Downloads or Public. High-level rules are Medium and critical rules High.

### Lighter on your PC
- While a game is in the foreground, scans slow down, one file at a time. Scheduled scans wait for you to finish playing, for up to 3 hours.
- When the window is hidden in the tray, Kovert Shield runs in Windows' efficiency mode (EcoQoS) at below-normal priority and gives back unused memory.
- The Performance page's input-latency meter only listens while the window has focus.

## Unreleased (main, 2026-12-02)
### Drivers
- **Driver updates** (Performance page → Drivers → Check): newer drivers for your devices from Windows Update only, where every driver is tested and signed through Microsoft's hardware program. Before one installs, Kovert Shield checks that:
  - it's really newer than the device's current driver. Windows Update often offers an older driver than the one your GPU maker's app installed, so those are greyed out and never installed. A higher version number with a much older date is skipped too.
  - it isn't firmware or a BIOS update. Those are left to your PC maker's tool.
  - the device is in this PC.

  Before installing, a restore point is made and the current driver is exported to the Recovery Vault, so restoring that backup puts it back. After installing, every new driver file is checked against LOLDrivers' list of vulnerable and malicious drivers. A match is uninstalled straight away and your previous driver goes back.
- **Old driver versions:** superseded copies of drivers left in Windows' driver store (typically old graphics drivers of about 1 GB each) that no device uses and Windows doesn't need to start. **Remove old versions** exports each one to the Recovery Vault first. Windows itself refuses to remove a driver that's in use.
- Runs as administrator or through the Kovert Service (commands `drivers.scan`, `drivers.install`, `drivers.clean`); the service looks the update or packages up again itself and never takes a file from the app.

### Performance
- **Using your PC right now** (Performance page): the heaviest apps in your session, by memory and CPU measured over one second, with all of each app's processes counted together. **Close** asks the app to close, then ends it if it doesn't. Windows' own processes, security software, anti-cheats and games can't be closed from here.
- **Six new tweaks**, all undoable like the rest:
  - Stop Windows throttling background game helpers (desktops, Gaming).
  - Start your apps without the 10-second sign-in delay.
  - Stop Windows Update uploading update files to other PCs over your connection.
  - Clean temporary files automatically every month. Storage Sense, temp files only: it never empties the Recycle Bin or touches Downloads.
  - Turn off Recall snapshots (Windows 11 24H2 and later).
  - Turn off activity history.
- The power plan shows its name ("High performance plan") instead of powercfg's raw output.
- Windows' built-in display drivers (dated 21 June 2006 by Windows itself) are shown as "Windows built-in driver" rather than as a 20-year-old driver; it's still a warning, since games need the GPU maker's driver.
- Game Optimizer recognises 15 more games, including Roblox, Cyberpunk 2077, Elden Ring, Baldur's Gate 3, PUBG, Rocket League, Genshin Impact, Honkai: Star Rail, Warframe and Destiny 2.
- Long tweak names wrap instead of being cut off.
- **Kovert Shield itself uses about 50 MB less memory** once the YARA rules are loaded. The rule-matching tables are smaller (61 MB instead of 111 MB) at the same scan speed, with identical matches. Measured on 120 MB of real programs.

### Look
- Page titles fade from white into Kovert cyan; the home health gauge is now the **Kovert Score**.
- Counts read naturally everywhere ("1 item", "0 threats stopped", "3 backups") instead of "item(s)".

### From the research vault (waves 8 and 9)
- **ReversingLabs YARA rules:** about 280 family-specific rules (mostly ransomware, plus RATs and stealers such as AsyncRAT, njRAT and WannaCry) join the 2,652 YARA Forge rules. They're MIT-licensed and had 0 false alarms on 142,000 clean files. The engine now understands YARA's `pe.entry_point`, checked against yara-x on 3,228 programs.
- **Signing-certificate blocklist:** 931 code-signing certificates that were stolen, leaked or bought to sign malware. A program signed with one is flagged even when Windows trusts the signature: certificates used for malware are High, leaked company certificates are Medium.
- **Drivers with raw hardware access:** drivers not yet in LOLDrivers are checked for the kernel routines that catalogued vulnerable drivers rely on (the vault's Windows Driver API notes). A driver that offers programs physical-memory plus hardware-bus access, or process killing, is reported as Low, or Medium if it loads from a user-writable folder. Hardware-INF and Microsoft drivers aren't reported.

### Look
- **Kovert Midnight:** a darker ink-navy theme with Kovert blue and the signature Kovert cyan, a honeycomb pattern behind the home hero, a Kovert gradient edge under the title bar, and the KOVERT SHIELD wordmark.
- Layout fixes: the Vulnerabilities card title no longer runs into its status, the issue-severity labels fit, the status bar no longer overlaps when the window is narrow, and the Scan page's Defender option isn't cut off.
- Proper plurals ("1 threat needs your attention", "3 threats need…").

### Fixes
- A newer rule set inside an app update is used instead of an older downloaded copy, until the next intel download brings a newer one.
- Through the Kovert Service, people who aren't administrators only see system-wide backups and their own in the Recovery Vault list, not items taken from another user's profile.
- Kovert Guard's health line now says how many files it re-checked after Windows dropped file events under heavy disk activity.

### New checks
- **PowerShell profiles:** these scripts run every time PowerShell starts, for your account or for every user. The scan flags profiles that download and run code, hide or encode what they run, or match threat rules. Prompt tools like oh-my-posh and starship aren't flagged. A flagged profile can be removed, backed up first.
- **Trusted root certificates:** compared with Microsoft's Trusted Root Program list, read with Windows' own parser.
  - Known-dangerous roots (Superfish, eDellRoot…) are Critical.
  - Unknown roots, which could read your HTTPS traffic, are Medium.
  - Roots from your own dev tools (Fiddler, Burp, mitmproxy, mkcert, the ASP.NET localhost certificate) and from antivirus or company HTTPS inspection are shown for information.

  Any of them can be removed, backed up first.
- **Official open-source releases are recognised:** popular unsigned tools that heuristics often flag (Vencord Installer, yt-dlp, ExplorerPatcher, Bulk Crap Uninstaller…) aren't flagged when the file is byte-for-byte the project's own GitHub release. The list comes from GitHub's release file hashes, refreshed every 6 hours. A modified or repacked copy is scanned normally, and known malware is always flagged.

### Fixes
- The Desktop Window Manager (dwm.exe, part of every Windows PC) was reported as the remote-access tool Teramind, because the public remote-tool list names that file for it. Core Windows programs are no longer matched as remote-access tools. Windows' own remote tools (Quick Assist, Remote Desktop Connection) are still reported when running, since scammers use them.

### No more scan limits
- **Large files are read to the end:**
  - programs, scripts, Electron bundles, archive contents, editor extensions and startup payloads, at any size, in overlapping 16 MB chunks;
  - files padded with filler to slip past scanners are flagged as **inflated**.

  YARA rules still see the file's real header and real size.
- **Every program inside an archive is inspected,** whatever the archive's or the program's size. The only thing that stops it is a disk with less than 2 GB free.
- **Every suspect is double-checked with Microsoft Defender** (it used to be the top 15). The time limit grows with the file's size.
- **The Full scan now covers:**
  - USB drives and SD cards;
  - Windows' component store;
  - every driver file on disk;
  - the whole event log history Windows keeps.
- **Kovert Guard never skips a new file:**
  - no size limit;
  - when thousands arrive at once, or Windows drops file events during heavy disk activity, it catches up on those folders afterwards.
- **Removing an extension or folder backs up every file,** however many there are. This also fixes a bug: removing a browser extension with more than 2,000 files deleted the rest without a backup.
- **Removals are faster:** files are backed up in batches with one disk flush per batch, and an original is never deleted before its backup is on disk.

### Scan coverage and speed
- **Code editor extensions are scanned** (VS Code, Insiders, VSCodium, Cursor, Windsurf). It looks for:
  - code hidden in invisible Unicode characters (the GlassWorm technique);
  - command channels that can't be taken down (Solana blockchain memos, Google Calendar);
  - reading browser passwords, crypto wallets or Discord tokens;
  - decoding hidden code and running it.

  A suspicious extension can be removed, backed up to the Recovery Vault first. Developer extensions that read the npm or GitHub tokens they need aren't flagged.
- **LSA protection check:** warns when Windows' sign-in secrets can be read straight out of memory (how Mimikatz-style stealers work). It checks whether `lsass.exe` is actually protected, not just the registry.
- **Exploitable-driver alerts now say when Memory integrity is off** and point out that drivers like it are often what keeps it from turning on.
- **Faster repeat scans:** unchanged scripts, programs and Electron app bundles aren't read again until the file or the detection rules change. Hash-list matches are still checked on every scan.

### Scan fixes (from a real Quick scan)
- **Fixed:** the saved scan summary always showed 0 for the file cache. It's now saved after every number is filled in.
- **Fixed:** if intel updated during a scan, the summary and its detections could show different intel versions. A scan now uses one version throughout.
- **Fixed:** file detections didn't keep the file's SHA-256, so copies of the same file weren't joined into one History incident.
- **Clearer alerts:**
  - Windows' Code Integrity alerts now say which file Windows blocked and which program tried to load it ("Windows blocked gdrv2.sys from loading"). For a blocked driver they explain that the protection worked.
  - Exploitable-driver alerts now name the company and product the driver came with, and say whether it's loaded right now.
- The scan log records how long each phase took.

### Investigation and reports
- **New History page:** every threat Kovert Shield found, grouped into incidents. Each incident has a timeline of what was detected, what was backed up and done, and which servers the program talked to.
- **Export a report** as a web page (print it to PDF), JSON or a spreadsheet (CSV).
- **Intel sources:** see where verdicts come from, how reliable each source is, and how fresh its data is. Attack-server matches are rated by their source (a Feodo Tracker match is "confirmed", a C2IntelFeeds match "medium"), and servers not seen for 30 days stop matching, so an address now used by someone else isn't flagged.

### Detection
- **Faster repeat scans:** files that haven't changed aren't hashed or signature-checked again (300 system files: 26 s → 0.01 s). A file swapped for another, even with its timestamps put back, is always checked again.
- **Fixed:** a signed program replaced by a different file at the same path could keep its "signed" result until Kovert Shield restarted.
- **Every alert shows how sure Kovert Shield is** (low, medium, high, confirmed match) and which engine/intel version decided it.
- **Kovert Guard shows how fast it reacts** (new files, new programs) and merges repeated alerts. It reports when a burst of files is too large to check, instead of silently falling behind.
- **Connection history** (IPv4 and IPv6, 30 days) on the Network activity card. When a server is added to the attack-server lists later, Kovert Shield checks whether anything on the PC already talked to it.
- **Safer quarantine:** each backed-up item is written and verified on disk before the original is deleted. If Kovert Shield is interrupted, the backup is finished at the next start.

### Security
- **More of Kovert Shield works without administrator rights** when the Kovert Service is installed: Defender switches and exclusions (turning protection off still asks once), removing apps (backed up by the service first), mouse/display/NVIDIA/FiveM tweaks, and removing duplicate files (to the Recycle Bin).
- **Kovert Shield runs without administrator rights** when the Kovert Service is installed: the service does the privileged work, and anything that lowers protection (restoring from the vault, unblocking, turning Web Shield or Guard off) asks for administrator once. Without the service it asks for administrator at startup, as before.
- **Fake antivirus registrations are caught.** Tools like defendnot register a fake antivirus so Windows quietly switches Microsoft Defender off. Kovert Shield now trusts only a validly signed antivirus from a known vendor. It flags anything else (Critical while Defender is off) and can remove it.
- **New checks from the research vault:** script-scanning (AMSI) providers, Secure Boot / TPM 2.0 / Memory Integrity (with which installed games need them), remote-access tools that are running, DLL sideloading next to trusted programs, and known fake game downloads (fake GTA 6 PC installers, RevStealer mod-menu archives).
- **Kovert Service:**
  - Web Shield, firewall blocks, junk cleanup, machine-wide tweaks and updates run in the service.
  - Only the installed copy may ask it to act.
  - Lowering protection (restoring, unblocking, turning Web Shield off) needs administrator.
  - Restores write with your own permissions.
  - It refuses remote pipe clients at the pipe level.
- **Runtime:** .NET 10 LTS (.NET 8 is out of support).
- **Scans, fixes and the Recovery Vault run in the Kovert Service** when it's installed. The app asks for fixes by finding number only, and the service runs them for the signed-in user.
- **Kovert Service watches every user** on the PC: their downloads, desktop, startup entries and browser extensions, even before anyone opens the app.
- **Kovert Service (optional, Protection page).**
  - Runs Kovert Guard's system-wide checks as a Windows service, so they keep working when the app is closed and can't be killed by programs running as the user.
  - The app talks to it over an authenticated, allow-listed pipe.
  - Every request is audit-logged.
- **Signed releases and intel.** Updates and threat-data downloads must carry an ECDSA signature made with Kovert Shield's release key.
- **Recovery Vault**
  - Backups are encrypted with AES-256-GCM.
  - Every restore is integrity-checked, and altered backups are refused.
  - The vault index is HMAC-signed.
- **Native libraries** of the app are unpacked into an admin-only folder, not `%TEMP%`.
- **Start with Windows** runs a protected copy in `C:\Program Files\Kovert Shield`.
- **Kovert Guard** checks its own health every 30 s, restarts failed watchers and says when it's only partly working.
- **Data folder:** locked to SYSTEM/Administrators. Links and files planted by other programs are removed at startup.
- **Quarantine, junk cleanup, restore and extension removal:** these now act through one verified file handle, so they can't be redirected through swapped folder links. In-use files are moved into the locked folder and deleted at restart.
- **winget:** only run from the protected `Program Files\WindowsApps` package, and only if it's Microsoft-signed.
- **ZIP inspection:** extracts into the locked folder instead of `%TEMP%`.
- **PowerShell literals:** escape typographic quotes. Registry keys containing `"` are refused for reg.exe export.
### Fixed
- Kovert Service: standard users couldn't connect (pipe access, and the service check needed rights a user doesn't have); a restricted token could pass as "administrator"; saving settings through the service would have reset them to defaults. All found by the new run-as-a-standard-user CI step before release.
- Kovert Guard's check for lookups of known-bad domains never worked: its data was JSON-encoded twice ("Kovert Guard watch failed").
- Kovert Service: requests no longer leave impersonation tokens on worker threads, which broke later scans and logging.
- Log lines from the service and the app could be lost when both wrote at once. The service now logs to `kovert-service-*.log`, and errors include the exception type and stack.
### Added
- Web Shield also blocks 21,908 Discord / Steam phishing domains. The extension check knows 9,698 malicious extension IDs.
- **Choose where Kovert Shield is installed.** Pick any local NTFS drive (or another admin-only folder) on the first-run screen or the Protection page. You can move it later. The Kovert Service, sign-in task and shortcuts follow it, and the old copy is removed. Folders that a normal program could change (Downloads, Desktop, folders made by your user account, USB, network or FAT drives) are refused, because the Kovert Service runs this exe as SYSTEM.
- Start menu shortcut (and an optional desktop shortcut) on install.
- xUnit test project (30 tests) in CI.
- **Network activity panel:** live connections per program, C2 matching, Block internet / Unblock (Windows Firewall).
- **New threat data:**
  - LOLDrivers malicious/vulnerable driver hashes, with a Drivers scan phase and a Guard re-check.
  - Malicious browser extension IDs, with "Block and remove".
  - abuse.ch Feodo/ThreatFox and C2IntelFeeds C2 servers, with scan and Guard checks.
  - A check that Microsoft's driver blocklist is still on.
- **Intel refresh:**
  - The intel workflow runs every 6 h.
  - The app refreshes intel in the background.
  - MalwareBazaar 48-hour export.
- **Strix workflow:** manual AI security review.
### Changed
- UI animations, faster startup, ReadyToRun publish.

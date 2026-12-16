# Safe, fast junk cleaner — design

Date: 2026-12-15 · Size: small change (the junk cleaner only)

## Intent

Clearing junk takes minutes (5,736 temp files / 833 MB took up to ~3½ min on 2026-12-15; 1,937 Discord cache
files took 61 s on 2026-12-08), because every file is encrypted into the Recovery Vault, read back, and packed
again, one at a time. The owner does not need temp files and caches to be restorable — but clearing them must
never break anything.

## Goals

- Disposable categories clear in seconds: no vault copy, many files deleted at once.
- Nothing that is still in use gets deleted, judged per temp **folder**, not per file.
- The result still says what was freed and what was skipped, and why.

## Non-goals

- Restoring cleared temp files or caches (explicitly not wanted).
- Scan speed, detection, UI restyle — separate projects, later.

## Anti-goals

- An installer, portable app or dev tool running from %TEMP% losing files mid-run.
- A game or Windows Update breaking because its cache/download was cleared under it.
- Following a link out of the folder (the existing verified-handle delete stays).

## Approaches considered

1. **Judge each temp folder as a whole — chosen.** Covers the "program running from temp" case that per-file age misses (extracted files keep old dates).
2. Per-file rules plus shader/Windows Update checks — quicker to build, leaves that gap open.
3. Move to a holding folder, delete later — undo-able, but space isn't freed when you click Clean, which is the point.

## Design

**Which categories skip the vault:** Temporary files (you), Temporary files (Windows), Windows Update downloads,
Crash dumps & error reports, Browser caches, Discord cache, FiveM cache, Shader caches.
**Recycle Bin keeps its vault backup** (it holds the user's own files).

**Folder-as-a-whole rule (temp categories):** files directly in the temp root are judged one by one, as now
(24 h age, skip if locked). Each top-level subfolder of a temp root is one unit, skipped entirely if any of:
- any file or folder in it was written in the last 24 hours;
- any file in it can't be opened for delete (locked/in use);
- a running process's executable, or its working folder, is inside it.

**Shader caches:** wait until no game is running (same "close first" check as Discord/FiveM, using the processes the
Game Optimizer already treats as games, plus any process holding a file in the cache).

**Windows Update downloads:** skipped while the Windows Update or BITS service is downloading/installing, or a restart
is pending to finish updates; the result says why.

**Deleting:** existing verified-handle delete (no link following, `SecureFile.OpenForRemoval` + `DeleteByHandle`),
run on several threads; empty folders left behind are removed. Cancel stops promptly.

**What the user sees:** same Clean button. Per category: "freed X (N files) in T s", plus "skipped K folders still in
use" when that happens, with the reason available. A log line per category as today, without the "Recovery Vault:
saved" line for disposable categories.

## Left to the builder

- Thread count (bounded; deleting is disk-bound).
- How "game is running" is detected, reusing what the Game Optimizer has.
- Exact wording of skip reasons.
- Tests: in-use folder skipped (recent file, locked file, process working folder); old idle folder cleared; Recycle Bin still vaulted; links never followed.

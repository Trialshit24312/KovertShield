# Safe, Fast Junk Cleaner Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Clear temp files and caches in seconds without a Recovery Vault copy, never deleting anything still in use.

**Architecture:** A new `JunkSafety` decides whether a temp subfolder (as a whole) is still in use and whether Windows Update is busy. A new `JunkDelete` removes files several at a time through the existing link-proof handle delete. `JunkCleaner.CleanAsync` uses both for disposable categories and keeps the vault path only for the Recycle Bin.

**Tech Stack:** C# / .NET 10 (WPF app), xUnit 2.9, Win32 via P/Invoke in `Core/Native/SecureFile.cs`, System.Management (WMI) for process command lines.

**Spec:** `docs/superpowers/specs/2026-12-15-safe-fast-junk-cleaner-design.md`

## Global Constraints

- In-use window: anything written in the last **24 hours** makes the whole temp subfolder in use.
- No vault copy for: Temporary files (you), Temporary files (Windows), Windows Update downloads, Crash dumps & error reports, Browser caches, Discord cache, FiveM cache, Shader caches. **Recycle Bin keeps its vault backup.**
- Every delete goes through `SecureFile.OpenForRemoval` + `SecureFile.DeleteByHandle`; enumeration keeps `AttributesToSkip = FileAttributes.ReparsePoint`. Never follow a link.
- Result text per category: `"{Name}: freed {Fmt.Bytes(bytes)} ({n:N0} files) in {seconds:0.0} s"`, then `", {k:N0} folders still in use skipped"` when k > 0, then the existing `", {s:N0} in use skipped"` for loose files when s > 0, then `"."`.
- Build/test needs the .NET 10 SDK (`dotnet-version: 10.0.x` in CI). This PC has only SDK 9.0.321, so run tests in CI (`windows-latest`) or after installing the .NET 10 SDK.
- Test command: `dotnet test tests/KovertShield.Tests/KovertShield.Tests.csproj -c Release --filter "FullyQualifiedName~JunkCleanerTests"`

## Review Focus

1. A temp subfolder that a running program uses as its **working folder** but whose files are all old and unlocked → must be skipped (Task 1 test `Folder_used_as_working_folder_is_in_use`).
2. A **folder link (junction)** inside a temp subfolder pointing at real data elsewhere → the target's files must survive (Task 2 test `Junction_inside_is_not_followed`). The same when the subfolder itself is a junction (Task 3 test `Unit_that_is_a_junction_is_skipped`).
3. A file that **vanishes** between listing and deleting (an app cleaned it itself) → counted as skipped, no error (Task 2 test `Vanished_file_is_skipped_quietly`).
4. **Cancel** during a big clean → stops promptly and reports what was freed so far (Task 2 test `Cancel_stops_promptly`).
5. **Access-denied** subfolders (another user's or the system's temp items) → skipped, never counted as freed, no crash. Enumeration already uses `IgnoreInaccessible = true`; Task 2's delete treats open failures as skipped (covered by the same skip path as item 3).

---

### Task 1: JunkSafety — is this temp folder still in use?

**Files:**
- Create: `src/KovertShield/Core/Tuning/JunkSafety.cs`
- Modify: `src/KovertShield/Core/Native/SecureFile.cs` (add `CanOpenForDelete`)
- Test: `tests/KovertShield.Tests/JunkCleanerTests.cs` (create)

**Interfaces:**
- Produces:
  - `SecureFile.CanOpenForDelete(string path, bool folder) -> bool`: `CreateFileW(path, DELETE, FILE_SHARE_ALL, …, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | (folder ? FILE_FLAG_BACKUP_SEMANTICS : 0))`. False on a sharing violation. A missing path counts as true (nothing to protect). This catches a folder that is some process's working folder, because Windows holds that handle without delete-sharing.
  - `internal readonly record struct RunningProgram(string? ExecutablePath, string? CommandLine)`
  - `JunkSafety.RunningPrograms() -> IReadOnlyList<RunningProgram>`: WMI `SELECT ExecutablePath, CommandLine FROM Win32_Process`. Empty list on failure.
  - `JunkSafety.WhyInUse(string folder, DateTime cutoff, IReadOnlyList<RunningProgram> programs) -> string?`: null means safe to clear. Otherwise it returns one of the exact reasons `"changed in the last 24 hours"`, `"a file in it is in use"`, `"a running program uses it"`. Check order: program use (an exe under the folder, or the folder path appearing in a command line, case-insensitive with a trailing `\`) → the folder or any subfolder not openable for delete → any file or folder (the root included) with LastWriteTime ≥ cutoff → any file not openable for delete. Stop at the first hit. Enumerate with `IgnoreInaccessible = true, AttributesToSkip = ReparsePoint, RecurseSubdirectories = true`.
  - `JunkSafety.UpdateBusyReason(Func<string, bool> processRunning, Func<string, bool> keyExists) -> string?`: returns `"Windows is installing updates"` if any of `TiWorker`, `TrustedInstaller`, `MoUsoCoreWorker`, `wuauclt` is running. Returns `"a restart is needed to finish updates"` if `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired` or `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending` exists. Otherwise null. (Builder's call: the spec's "BITS downloading" is read as Windows Update's own worker processes. A generic BITS job check would block on unrelated downloads.)
  - `JunkSafety.UpdateBusyReason() -> string?`: the same, using `Process.GetProcessesByName(n).Length > 0` and `Reg.KeyExists`.

- [ ] **Step 1: Write the failing tests** in `JunkCleanerTests.cs` (class `JunkCleanerTests`, each test in its own `Path.Combine(Path.GetTempPath(), "kjunk-" + Guid.NewGuid())` folder, deleted in `Dispose`). Helper `Old(path)` sets LastWriteTime to now − 3 days on a file or folder, deepest first.
  - `Old_idle_folder_is_safe`: folder with `a.txt`, `sub\b.txt`, all old → `Assert.Null(JunkSafety.WhyInUse(dir, DateTime.Now.AddHours(-24), []))`.
  - `Recent_file_anywhere_makes_folder_in_use`: same, but `sub\b.txt` written now → `"changed in the last 24 hours"`.
  - `Locked_file_makes_folder_in_use`: all old, `a.txt` held open with `FileShare.Read` → `"a file in it is in use"`.
  - `Exe_inside_folder_makes_folder_in_use`: programs = `[new(dir + @"\setup.exe", null)]` → `"a running program uses it"`.
  - `Command_line_naming_folder_makes_folder_in_use`: programs = `[new(@"C:\x\node.exe", $"node \"{dir}\\build.js\"")]` → `"a running program uses it"`.
  - `Folder_used_as_working_folder_is_in_use`: all old. Start `cmd.exe /c ping -n 30 127.0.0.1 >nul` with `WorkingDirectory = sub`, `CreateNoWindow = true`, then wait 500 ms → result not null. Kill the process in `finally`.
  - `Update_busy_when_installer_runs`: `UpdateBusyReason(n => n == "TiWorker", _ => false)` → `"Windows is installing updates"`.
  - `Update_busy_when_restart_pending`: `UpdateBusyReason(_ => false, k => k.EndsWith(@"Auto Update\RebootRequired"))` → `"a restart is needed to finish updates"`.
  - `Update_idle`: `UpdateBusyReason(_ => false, _ => false)` → null.

- [ ] **Step 2: Run the tests and see them fail.** Run the test command. Expected: compile errors, because `JunkSafety` and `RunningProgram` aren't defined.

- [ ] **Step 3: Implement `SecureFile.CanOpenForDelete` and `JunkSafety`** with the signatures above. Add `FILE_FLAG_BACKUP_SEMANTICS` to the constants if it isn't already declared (`0x02000000`).

- [ ] **Step 4: Run the tests and see them pass.** Run the test command. Expected: the 9 tests pass.

- [ ] **Step 5: Commit**

```bash
git add src/KovertShield/Core/Tuning/JunkSafety.cs src/KovertShield/Core/Native/SecureFile.cs tests/KovertShield.Tests/JunkCleanerTests.cs
git commit -m "Junk cleaner: judge whether a temp folder or Windows Update is still in use"
```

---

### Task 2: JunkDelete — fast, link-proof deletion without the vault

**Files:**
- Create: `src/KovertShield/Core/Tuning/JunkDelete.cs`
- Test: `tests/KovertShield.Tests/JunkCleanerTests.cs`

**Interfaces:**
- Produces:
  - `internal readonly record struct DeleteTally(long Bytes, int Removed, int Skipped)`
  - `JunkDelete.DeleteFilesAsync(IEnumerable<string> files, CancellationToken ct) -> Task<DeleteTally>`: `Parallel.ForEachAsync` with `MaxDegreeOfParallelism = Math.Clamp(Environment.ProcessorCount / 2, 2, 8)`. For each file: `SecureFile.OpenForRemoval` (null → skipped), read the length from the handle's file before deleting, then `DeleteByHandle` (true → removed and bytes added, false → skipped). Use `Interlocked` totals. On cancel, return the totals so far instead of throwing. Wrap `OperationCanceledException` and give back the partial tally.
  - `JunkDelete.RemoveEmptyFolders(string root, bool includeRoot) -> int`: deepest first. Only for folders where `SecureFile.IsDirectFolder` is true and that aren't reparse points. Each `Directory.Delete(dir, recursive: false)` is in its own try/catch. Returns the count removed.

- [ ] **Step 1: Write the failing tests**
  - `Deletes_files_and_counts_bytes`: 20 files × 1,000 bytes → tally `(20_000, 20, 0)`, and the files are gone.
  - `Locked_file_is_skipped`: 3 files, one held with `FileShare.None` → `Removed == 2, Skipped == 1`, and the locked file still exists.
  - `Vanished_file_is_skipped_quietly`: the list includes a path deleted before the call → `Skipped == 1`, no exception.
  - `Junction_inside_is_not_followed`: `target\keep.txt` outside the unit, and the junction `unit\link` → `target` made with `cmd /c mklink /J`. Delete every file from `Directory.EnumerateFiles(unit, "*", new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint })`, then `RemoveEmptyFolders(unit, true)` → `target\keep.txt` still exists.
  - `Removes_empty_folders_deepest_first`: `a\b\c` empty → `RemoveEmptyFolders(root, includeRoot: false) == 3`, and `root` still exists.
  - `Cancel_stops_promptly`: 5,000 small files, with a token cancelled after 50 ms → returns within 5 s with `Removed < 5000`, and no exception.

- [ ] **Step 2: Run the tests and see them fail.** Run the test command. Expected: compile errors, because `JunkDelete` isn't defined.

- [ ] **Step 3: Implement `JunkDelete`** with the signatures above.

- [ ] **Step 4: Run the tests and see them pass.** Run the test command. Expected: all Task 1 and Task 2 tests pass.

- [ ] **Step 5: Commit**

```bash
git add src/KovertShield/Core/Tuning/JunkDelete.cs tests/KovertShield.Tests/JunkCleanerTests.cs
git commit -m "Junk cleaner: delete several files at once through link-proof handles, no vault copy"
```

---

### Task 3: Wire it into the cleaner and the Clean button

**Files:**
- Modify: `src/KovertShield/Core/Tuning/Optimizer.cs` (`JunkCategory`, `JunkCleaner`)
- Modify: `src/KovertShield/ViewModels/OptimizerViewModel.cs` (confirm dialog text)
- Test: `tests/KovertShield.Tests/JunkCleanerTests.cs`

**Interfaces:**
- Consumes: `JunkSafety.WhyInUse`, `JunkSafety.RunningPrograms`, `JunkSafety.UpdateBusyReason()` (Task 1); `JunkDelete.DeleteFilesAsync`, `JunkDelete.RemoveEmptyFolders`, `DeleteTally` (Task 2).
- Produces:
  - New `JunkCategory` init properties: `bool Disposable` (default `true`), `bool JudgeFolders` (default `false`), `bool WaitForUpdate` (default `false`).
  - In `Categories()`: both "Temporary files" entries get `JudgeFolders = true`. "Windows Update downloads" gets `WaitForUpdate = true`. "Shader caches (DirectX)" gets `RequiresClosed = GameOptimizer.GameProcesses`. "Recycle Bin" gets `Disposable = false`.
  - `JunkCleaner.UsesVault(JunkCategory c) -> bool` => `!c.Disposable`.
  - `JunkCleaner.CleanAsync(JunkCategory c, CancellationToken ct = default) -> Task<FixResult>`: same signature as today.
    - `Disposable == false`: the existing vault path, unchanged.
    - Otherwise:
      1. The RequiresClosed check, as today. Its message for shader caches names only the running ones.
      2. If `WaitForUpdate` and `UpdateBusyReason()` is not null, return `FixResult.Fail($"{c.Name}: skipped, {reason}.")`.
      3. Start a `Stopwatch`.
      4. If `JudgeFolders`: for each root, loose files directly in the root go through `c.EnumerateFiles`-style age filtering (non-recursive). Each top-level subfolder is skipped (counted in `foldersSkipped`) if it is a reparse point or `!SecureFile.IsDirectFolder`, or if `WhyInUse(sub, DateTime.Now.AddHours(-24), programs)` is not null. Otherwise all its files go to the delete list and the subfolder is passed to `RemoveEmptyFolders(sub, includeRoot: true)` afterwards. Take `programs` once per clean from `RunningPrograms()`.
      5. If not `JudgeFolders`: delete `c.EnumerateFiles()`, then `RemoveEmptyFolders(root, includeRoot: false)` for each root.
      6. Return `FixResult.Ok` with the exact Global Constraints result text. Log each skipped folder at Info level as `"{c.Name}: kept {folder} ({reason})"`.
  - Confirm text in `OptimizerViewModel`: `$"Clean {Fmt.Bytes(…)}?\n\nTemporary files and caches are deleted straight away; anything still in use is left alone. The Recycle Bin is backed up into the Recovery Vault first (kept {days} days)."`

- [ ] **Step 1: Write the failing tests**
  - `Only_recycle_bin_uses_the_vault`: over `JunkCleaner.Categories()`, `UsesVault` is true exactly for `"Recycle Bin"`.
  - `Temp_clean_keeps_in_use_folders_and_clears_idle_ones`: test root with `idle\x.txt` (old), `busy\y.txt` (new), loose `old.tmp` (old) and loose `new.tmp` (new). `new JunkCategory { Name = "T", Roots = [root], MinAgeHours = 24, JudgeFolders = true }` → `idle` and `old.tmp` are gone, `busy\y.txt` and `new.tmp` remain. The message starts with `"T: freed "`, contains `"(2 files) in "` and contains `", 1 folders still in use skipped"`.
  - `Unit_that_is_a_junction_is_skipped`: root with junction `j` → outside folder holding an old file. After cleaning, the outside file still exists.
  - `Shader_cache_waits_for_games`: `Categories().Single(c => c.Name == "Shader caches (DirectX)").RequiresClosed` contains `"cs2"`.

- [ ] **Step 2: Run the tests and see them fail.** Run the test command. Expected: compile errors, because `JudgeFolders` and `UsesVault` aren't defined.

- [ ] **Step 3: Implement the `JunkCategory`/`JunkCleaner` changes and the confirm text** as specified above.

- [ ] **Step 4: Run all the tests.** Run `dotnet test tests/KovertShield.Tests/KovertShield.Tests.csproj -c Release`. Expected: everything passes, including the existing suites.

- [ ] **Step 5: Commit**

```bash
git add src/KovertShield/Core/Tuning/Optimizer.cs src/KovertShield/ViewModels/OptimizerViewModel.cs tests/KovertShield.Tests/JunkCleanerTests.cs
git commit -m "Junk cleaner: clear temp files and caches without the vault, leaving folders still in use"
```

- [ ] **Step 6: Changelog.** Add an entry under the newest heading in `docs/CHANGELOG.md`: "Cleaning temp files and caches takes seconds: they're deleted straight away instead of copied into the Recovery Vault first, and a temp folder is left alone if anything in it changed in the last day, is locked, or belongs to a running program. Shader caches wait until games are closed; Windows Update downloads wait until updates finish. The Recycle Bin is still backed up." Commit with `git commit -m "Changelog: faster, safer junk cleaning" -- docs/CHANGELOG.md`.

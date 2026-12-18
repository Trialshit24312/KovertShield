using System.IO;
using System.Diagnostics;
using KovertShield.Core.Tuning;
using Xunit;

namespace KovertShield.Tests;

/// <summary>The junk cleaner deletes temp files and caches straight away, so it must leave alone anything still in use.</summary>
public sealed class JunkCleanerTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "kjunk-" + Guid.NewGuid().ToString("N"));
    private readonly List<string> _extra = new();

    public JunkCleanerTests() => Directory.CreateDirectory(_root);

    private readonly List<Process> _procs = new();
    private readonly List<(string Dir, System.Security.AccessControl.FileSystemAccessRule Rule)> _denied = new();

    public void Dispose()
    {
        foreach (var p in _procs) try { p.Kill(entireProcessTree: true); p.WaitForExit(5000); p.Dispose(); } catch { }
        foreach (var (dir, rule) in _denied)
            try { var di = new DirectoryInfo(dir); var acl = di.GetAccessControl(); acl.RemoveAccessRule(rule); di.SetAccessControl(acl); } catch { }
        foreach (var d in _extra.Append(_root))
            try { if (Directory.Exists(d)) Directory.Delete(d, recursive: true); } catch { }
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern uint GetShortPathNameW(string longPath, System.Text.StringBuilder buf, uint len);

    private static string ShortPath(string p)
    {
        var sb = new System.Text.StringBuilder(1024);
        return GetShortPathNameW(p, sb, (uint)sb.Capacity) is > 0 and < 1024 ? sb.ToString() : p;
    }

    /// <summary>Starts a copy of cmd.exe from <paramref name="exe"/> that waits ~30 s, working in another folder.</summary>
    private Process RunFrom(string exe)
    {
        System.IO.File.Copy(Path.Combine(Environment.SystemDirectory, "cmd.exe"), exe, overwrite: true);
        Old(exe);
        var p = Process.Start(new ProcessStartInfo(exe, "/c ping -n 30 127.0.0.1 >nul")
            { WorkingDirectory = Environment.SystemDirectory, CreateNoWindow = true, UseShellExecute = false })!;
        _procs.Add(p);
        Thread.Sleep(500);
        return p;
    }

    private static readonly DateTime Long = DateTime.Now.AddDays(-3);
    private static DateTime Cutoff => DateTime.Now.AddHours(-24);

    private string File(string rel, int bytes = 10)
    {
        var p = Path.Combine(_root, rel);
        Directory.CreateDirectory(Path.GetDirectoryName(p)!);
        System.IO.File.WriteAllBytes(p, new byte[bytes]);
        return p;
    }

    /// <summary>Makes a file, or a folder and everything in it, look untouched for three days (deepest first).</summary>
    private static void Old(string path)
    {
        if (Directory.Exists(path))
        {
            foreach (var f in Directory.EnumerateFiles(path, "*", SearchOption.AllDirectories)) try { System.IO.File.SetLastWriteTime(f, Long); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            foreach (var d in Directory.EnumerateDirectories(path, "*", SearchOption.AllDirectories).OrderByDescending(d => d.Length))
                Directory.SetLastWriteTime(d, Long);
            Directory.SetLastWriteTime(path, Long);
        }
        else System.IO.File.SetLastWriteTime(path, Long);
    }

    private static void Junction(string link, string target)
    {
        using var p = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{link}\" \"{target}\"") { CreateNoWindow = true, UseShellExecute = false })!;
        p.WaitForExit();
        Assert.True(Directory.Exists(link), "couldn't make the junction");
    }

    private string Outside()
    {
        var d = Path.Combine(Path.GetTempPath(), "kjunk-target-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(d);
        _extra.Add(d);
        return d;
    }

    // ------------------------------------------------------------------ Task 1: is a temp folder still in use?

    [Fact]
    public void Old_idle_folder_is_safe()
    {
        var dir = Path.Combine(_root, "idle");
        File(@"idle\a.txt"); File(@"idle\sub\b.txt");
        Old(dir);
        Assert.Null(JunkSafety.WhyInUse(dir, Cutoff, Array.Empty<RunningProgram>()));
    }

    [Fact]
    public void Recent_file_anywhere_makes_folder_in_use()
    {
        var dir = Path.Combine(_root, "busy");
        File(@"busy\a.txt"); File(@"busy\sub\b.txt");
        Old(dir);
        System.IO.File.SetLastWriteTime(Path.Combine(dir, @"sub\b.txt"), DateTime.Now);
        Assert.Equal("changed in the last 24 hours", JunkSafety.WhyInUse(dir, Cutoff, Array.Empty<RunningProgram>()));
    }

    [Fact]
    public void Locked_file_makes_folder_in_use()
    {
        var dir = Path.Combine(_root, "locked");
        var a = File(@"locked\a.txt");
        Old(dir);
        using var hold = new FileStream(a, FileMode.Open, FileAccess.Read, FileShare.Read);
        Assert.Equal("a file in it is in use", JunkSafety.WhyInUse(dir, Cutoff, Array.Empty<RunningProgram>()));
    }

    [Fact]
    public void Exe_inside_folder_makes_folder_in_use()
    {
        var dir = Path.Combine(_root, "setup");
        File(@"setup\setup.exe");
        Old(dir);
        Assert.Equal("a running program uses it",
            JunkSafety.WhyInUse(dir, Cutoff, new[] { new RunningProgram(Path.Combine(dir, "setup.exe"), null) }));
    }

    [Fact]
    public void Command_line_naming_folder_makes_folder_in_use()
    {
        var dir = Path.Combine(_root, "build");
        File(@"build\build.js");
        Old(dir);
        Assert.Equal("a running program uses it",
            JunkSafety.WhyInUse(dir, Cutoff, new[] { new RunningProgram(@"C:\x\node.exe", $"node \"{dir}\\build.js\"") }));
    }

    [Fact]
    public void Folder_used_as_working_folder_is_in_use()
    {
        var dir = Path.Combine(_root, "cwd");
        File(@"cwd\sub\a.txt");
        Old(dir);
        using var p = Process.Start(new ProcessStartInfo("cmd.exe", "/c ping -n 30 127.0.0.1 >nul")
            { WorkingDirectory = Path.Combine(dir, "sub"), CreateNoWindow = true, UseShellExecute = false })!;
        try
        {
            Thread.Sleep(500);
            Assert.NotNull(JunkSafety.WhyInUse(dir, Cutoff, Array.Empty<RunningProgram>()));
        }
        finally { try { p.Kill(entireProcessTree: true); p.WaitForExit(5000); } catch { } }
    }

    [Fact]
    public void Update_busy_when_installer_runs() =>
        Assert.Equal("Windows is installing updates", JunkSafety.UpdateBusyReason(n => n == "TiWorker", _ => false));

    [Fact]
    public void Update_busy_when_restart_pending() =>
        Assert.Equal("a restart is needed to finish updates",
            JunkSafety.UpdateBusyReason(_ => false, k => k.EndsWith(@"Auto Update\RebootRequired", StringComparison.Ordinal)));

    [Fact]
    public void Update_idle() => Assert.Null(JunkSafety.UpdateBusyReason(_ => false, _ => false));

    // ------------------------------------------------------------------ final review: still in use, more ways

    [Fact]
    public void File_open_with_delete_sharing_still_counts_as_in_use()
    {
        // Node, Java NIO and Python's O_TEMPORARY open files sharing delete: still in use.
        var dir = Path.Combine(_root, "node");
        var a = File(@"node\data.bin");
        Old(dir);
        using var hold = new FileStream(a, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        Assert.Equal("a file in it is in use", JunkSafety.WhyInUse(dir, Cutoff, Array.Empty<RunningProgram>()));
    }

    [Fact]
    public void Unreadable_subfolder_counts_as_in_use()
    {
        var dir = Path.Combine(_root, "acl");
        File(@"acl\open\a.txt"); File(@"acl\hidden\b.txt");
        Old(dir);
        var hidden = Path.Combine(dir, "hidden");
        var me = System.Security.Principal.WindowsIdentity.GetCurrent().User!;
        var rule = new System.Security.AccessControl.FileSystemAccessRule(me, System.Security.AccessControl.FileSystemRights.ListDirectory,
            System.Security.AccessControl.AccessControlType.Deny);
        var di = new DirectoryInfo(hidden);
        var acl = di.GetAccessControl();
        acl.AddAccessRule(rule);
        di.SetAccessControl(acl);
        _denied.Add((hidden, rule));
        Assert.NotNull(JunkSafety.WhyInUse(dir, Cutoff, Array.Empty<RunningProgram>()));
    }

    [Fact]
    public async Task Program_running_from_a_temp_folder_keeps_it_whatever_the_path_spelling()
    {
        // The root is spelled one way (short 8.3 names on GitHub runners), the program started the other way.
        var unit = Path.Combine(_root, "setup");
        File(@"setup\payload.cab");
        var shortRoot = ShortPath(_root);
        var longRoot = KovertShield.Core.Native.SecureFile.LongPath(_root);
        RunFrom(Path.Combine(longRoot, @"setup\setup.exe"));   // started by its long name...
        Old(unit);

        var cat = new JunkCategory { Name = "T", Roots = new[] { shortRoot }, MinAgeHours = 24, JudgeFolders = true };   // ...judged by its short one
        await JunkCleaner.CleanAsync(cat);

        Assert.True(System.IO.File.Exists(Path.Combine(unit, "payload.cab")));
    }

    [Fact]
    public async Task Loose_files_beside_a_program_running_from_the_temp_root_are_kept()
    {
        var dat = File("tool.dat"); Old(dat);
        RunFrom(Path.Combine(_root, "tool.exe"));

        var cat = new JunkCategory { Name = "T", Roots = new[] { _root }, MinAgeHours = 24, JudgeFolders = true };
        await JunkCleaner.CleanAsync(cat);

        Assert.True(System.IO.File.Exists(dat));
    }

    [Fact]
    public async Task Other_loose_files_are_still_cleaned_while_a_program_runs_from_temp()
    {
        // A long-running program in Temp (an updater, a CI agent) must not block cleaning everything else there.
        var mine = File("tool.log"); Old(mine);
        var other = File("someone-else.tmp"); Old(other);
        RunFrom(Path.Combine(_root, "tool.exe"));

        var cat = new JunkCategory { Name = "T", Roots = new[] { _root }, MinAgeHours = 24, JudgeFolders = true };
        await JunkCleaner.CleanAsync(cat);

        Assert.True(System.IO.File.Exists(mine));
        Assert.False(System.IO.File.Exists(other));
    }

    [Fact]
    public async Task Loose_file_open_with_delete_sharing_is_kept()
    {
        var log = File("app.log"); Old(log);
        var cat = new JunkCategory { Name = "T", Roots = new[] { _root }, MinAgeHours = 24, JudgeFolders = true };
        using (new FileStream(log, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            await JunkCleaner.CleanAsync(cat);

        // A file marked for deletion lingers until its last handle closes: check after the holder lets go.
        Assert.True(System.IO.File.Exists(log));
    }

    [Fact]
    public async Task Delete_pass_leaves_a_file_changed_after_judging()
    {
        var old = File(@"r\old.bin"); Old(old);
        var touched = File(@"r\touched.bin");   // written "after" the folder was judged
        var t = await JunkDelete.DeleteFilesAsync(new[] { old, touched }, CancellationToken.None, changedBefore: Cutoff);
        Assert.False(System.IO.File.Exists(old));
        Assert.True(System.IO.File.Exists(touched));
        Assert.Equal(1, t.Skipped);
    }

    [Fact]
    public void Empty_folder_reached_through_a_link_is_not_deleted()
    {
        var target = Outside();
        var x = Directory.CreateDirectory(Path.Combine(target, "x")).FullName;
        Junction(Path.Combine(_root, "link"), target);
        Assert.False(KovertShield.Core.Native.SecureFile.DeleteEmptyFolderByHandle(Path.Combine(_root, @"link\x")));
        Assert.True(Directory.Exists(x));

        var plain = Directory.CreateDirectory(Path.Combine(_root, "empty")).FullName;
        Assert.True(KovertShield.Core.Native.SecureFile.DeleteEmptyFolderByHandle(plain));
        Assert.False(Directory.Exists(plain));
    }

    // ------------------------------------------------------------------ Task 2: fast, link-proof deletion

    [Fact]
    public async Task Deletes_files_and_counts_bytes()
    {
        var files = Enumerable.Range(0, 20).Select(i => File($@"d\f{i}.bin", 1000)).ToList();
        var t = await JunkDelete.DeleteFilesAsync(files, CancellationToken.None);
        Assert.Equal(new DeleteTally(20_000, 20, 0), t);
        Assert.All(files, f => Assert.False(System.IO.File.Exists(f)));
    }

    [Fact]
    public async Task Locked_file_is_skipped()
    {
        var files = Enumerable.Range(0, 3).Select(i => File($@"l\f{i}.bin")).ToList();
        using (new FileStream(files[1], FileMode.Open, FileAccess.Read, FileShare.None))
        {
            var t = await JunkDelete.DeleteFilesAsync(files, CancellationToken.None);
            Assert.Equal(2, t.Removed);
            Assert.Equal(1, t.Skipped);
        }
        Assert.True(System.IO.File.Exists(files[1]));
    }

    [Fact]
    public async Task Vanished_file_is_skipped_quietly()
    {
        var gone = File(@"v\gone.bin");
        System.IO.File.Delete(gone);
        var t = await JunkDelete.DeleteFilesAsync(new[] { gone }, CancellationToken.None);
        Assert.Equal(1, t.Skipped);
        Assert.Equal(0, t.Removed);
    }

    [Fact]
    public async Task Junction_inside_is_not_followed()
    {
        var target = Outside();
        var keep = Path.Combine(target, "keep.txt");
        System.IO.File.WriteAllText(keep, "mine");
        var unit = Path.Combine(_root, "unit");
        File(@"unit\junk.tmp");
        Junction(Path.Combine(unit, "link"), target);

        var files = Directory.EnumerateFiles(unit, "*", new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint });
        await JunkDelete.DeleteFilesAsync(files, CancellationToken.None);
        JunkDelete.RemoveEmptyFolders(unit, includeRoot: true);

        Assert.True(System.IO.File.Exists(keep));
    }

    [Fact]
    public void Removes_empty_folders_deepest_first()
    {
        Directory.CreateDirectory(Path.Combine(_root, @"a\b\c"));
        Assert.Equal(3, JunkDelete.RemoveEmptyFolders(_root, includeRoot: false));
        Assert.True(Directory.Exists(_root));
        Assert.False(Directory.Exists(Path.Combine(_root, "a")));
    }

    [Fact]
    public async Task Cancel_stops_promptly()
    {
        var files = Enumerable.Range(0, 5000).Select(i => File($@"c\f{i}.bin", 1)).ToList();
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(50));
        var sw = Stopwatch.StartNew();
        var t = await JunkDelete.DeleteFilesAsync(files, cts.Token);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(5), $"took {sw.Elapsed}");
        Assert.True(t.Removed < 5000, $"removed {t.Removed}");
    }

    // ------------------------------------------------------------------ Task 3: the cleaner itself

    [Fact]
    public void Only_recycle_bin_uses_the_vault()
    {
        foreach (var c in JunkCleaner.Categories())
            Assert.Equal(c.Name == "Recycle Bin", JunkCleaner.UsesVault(c));
    }

    [Fact]
    public async Task Temp_clean_keeps_in_use_folders_and_clears_idle_ones()
    {
        File(@"idle\x.txt"); Old(Path.Combine(_root, "idle"));
        File(@"busy\y.txt");
        var oldTmp = File("old.tmp"); Old(oldTmp);
        var newTmp = File("new.tmp");

        var cat = new JunkCategory { Name = "T", Roots = new[] { _root }, MinAgeHours = 24, JudgeFolders = true };
        var r = await JunkCleaner.CleanAsync(cat);

        Assert.True(r.Success, r.Message);
        Assert.False(Directory.Exists(Path.Combine(_root, "idle")));
        Assert.False(System.IO.File.Exists(oldTmp));
        Assert.True(System.IO.File.Exists(Path.Combine(_root, @"busy\y.txt")));
        Assert.True(System.IO.File.Exists(newTmp));
        Assert.StartsWith("T: freed ", r.Message);
        Assert.Contains("(2 files) in ", r.Message);
        Assert.Contains(", 1 folders still in use skipped", r.Message);
    }

    [Fact]
    public async Task Unit_that_is_a_junction_is_skipped()
    {
        var target = Outside();
        var precious = Path.Combine(target, "precious.txt");
        System.IO.File.WriteAllText(precious, "mine");
        System.IO.File.SetLastWriteTime(precious, Long);
        Directory.SetLastWriteTime(target, Long);
        Junction(Path.Combine(_root, "j"), target);

        var cat = new JunkCategory { Name = "T", Roots = new[] { _root }, MinAgeHours = 24, JudgeFolders = true };
        await JunkCleaner.CleanAsync(cat);

        Assert.True(System.IO.File.Exists(precious));
    }

    [Fact]
    public void Shader_cache_waits_for_games() =>
        Assert.Contains("cs2", JunkCleaner.Categories().Single(c => c.Name == "Shader caches (DirectX)").RequiresClosed);
}

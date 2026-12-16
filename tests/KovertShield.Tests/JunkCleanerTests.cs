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

    public void Dispose()
    {
        foreach (var d in _extra.Append(_root))
            try { if (Directory.Exists(d)) Directory.Delete(d, recursive: true); } catch { }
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
            foreach (var f in Directory.EnumerateFiles(path, "*", SearchOption.AllDirectories)) System.IO.File.SetLastWriteTime(f, Long);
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

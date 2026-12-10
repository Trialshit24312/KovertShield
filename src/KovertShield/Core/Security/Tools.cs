using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;
using KovertShield.Core.Mvvm;
using KovertShield.Core.Native;
using KovertShield.Core.Tuning;
using KovertShield.Core.Util;

namespace KovertShield.Core.Security;

// ============================================================================ webcam / microphone monitor

public sealed class DeviceAccess
{
    public string Device { get; init; } = "";
    public string App { get; init; } = "";
    public string? Path { get; init; }
    public DateTime? LastStart { get; init; }
    public DateTime? LastStop { get; init; }
    public bool InUse { get; init; }
    public string? Signer { get; init; }
    public bool Suspicious { get; init; }

    public string WhenText => InUse ? "Using it RIGHT NOW" : LastStop is { } t ? $"Last used {t:MMM d, h:mm tt}" : LastStart is { } s ? $"Last used {s:MMM d, h:mm tt}" : "Never";
    public string DeviceGlyph => Device == "Camera" ? "" : "";
    public string TrustText => Suspicious ? "Unsigned app in a user folder — check this" : Signer ?? "Store app";
    public int Level => Suspicious ? 3 : InUse ? 2 : 0;
}

/// <summary>Reads Windows' own record of which apps used the camera and microphone (Settings › Privacy uses the same data).</summary>
public static class PrivacyMonitor
{
    private const string Store = @"HKCU\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore";

    public static List<DeviceAccess> Read()
    {
        var list = new List<DeviceAccess>();
        foreach (var (cap, device) in new[] { ("webcam", "Camera"), ("microphone", "Microphone") })
        {
            var root = $@"{Store}\{cap}";
            foreach (var sub in Reg.SubKeys(root).Where(s => s != "NonPackaged"))
                list.Add(Entry(device, $@"{root}\{sub}", sub.Split('_')[0], null));
            foreach (var sub in Reg.SubKeys($@"{root}\NonPackaged"))
            {
                var path = sub.Replace('#', '\\');
                list.Add(Entry(device, $@"{root}\NonPackaged\{sub}", System.IO.Path.GetFileNameWithoutExtension(path), path));
            }
        }
        return list.Where(a => a.LastStart is not null || a.InUse)
                   .OrderByDescending(a => a.InUse).ThenByDescending(a => a.Suspicious).ThenByDescending(a => a.LastStart).ToList();
    }

    private static DeviceAccess Entry(string device, string key, string app, string? path)
    {
        static DateTime? Ft(long? v) => v is > 0 ? DateTime.FromFileTime(v.Value) : null;
        var start = Ft(Reg.GetLong(key, "LastUsedTimeStart"));
        var stopRaw = Reg.GetLong(key, "LastUsedTimeStop");
        var sig = path is not null && File.Exists(path) ? FileTrust.Check(path) : null;
        return new DeviceAccess
        {
            Device = device, App = app, Path = path, LastStart = start, LastStop = Ft(stopRaw),
            InUse = start is not null && stopRaw == 0,
            Signer = sig?.Signer,
            Suspicious = path is not null && sig is { IsTrusted: false } && KnownLocations.IsUserWritable(path),
        };
    }

    public static bool IsDesktopAccessBlocked(string cap) =>
        string.Equals(Reg.GetString($@"{Store}\{cap}\NonPackaged", "Value"), "Deny", StringComparison.OrdinalIgnoreCase);

    /// <summary>Allows/denies all desktop (non-Store) apps — same switch as Settings › Privacy › "Let desktop apps access…".</summary>
    public static Task<FixResult> SetDesktopAccessAsync(string cap, bool allow) =>
        SafeOps.WithVaultAsync($"{(allow ? "Allow" : "Block")} desktop apps: {cap}", "Privacy", "Camera/microphone access", tx =>
            SafeOps.SetRegistryValueAsync(tx, $@"{Store}\{cap}\NonPackaged", "Value", allow ? "Allow" : "Deny", RegistryValueKind.String));
}

// ============================================================================ password leak check

public static class PasswordCheck
{
    /// <summary>
    /// k-anonymity lookup against Have I Been Pwned's Pwned Passwords: only the first 5 characters of the password's
    /// SHA-1 leave the PC, and the response is padded so its size reveals nothing. Returns how many breaches contain it.
    /// </summary>
    public static async Task<int> CountBreachesAsync(string password, CancellationToken ct = default)
    {
        var sha1 = Convert.ToHexString(SHA1.HashData(Encoding.UTF8.GetBytes(password)));
        var prefix = sha1[..5];
        var suffix = sha1[5..];
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(20) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("KovertShield");
        http.DefaultRequestHeaders.Add("Add-Padding", "true");
        var body = await http.GetStringAsync($"https://api.pwnedpasswords.com/range/{prefix}", ct);
        foreach (var line in body.Split('\n'))
        {
            var parts = line.Trim().Split(':');
            if (parts.Length == 2 && parts[0].Equals(suffix, StringComparison.OrdinalIgnoreCase) && int.TryParse(parts[1], out var n) && n > 0)
                return n;
        }
        return 0;
    }

    public static (int score, string label) Strength(string p)
    {
        int score = 0;
        if (p.Length >= 8) score++;
        if (p.Length >= 12) score++;
        if (p.Length >= 16) score++;
        if (p.Any(char.IsUpper) && p.Any(char.IsLower)) score++;
        if (p.Any(char.IsDigit)) score++;
        if (p.Any(c => !char.IsLetterOrDigit(c))) score++;
        return score switch
        {
            <= 2 => (score, "Weak"),
            <= 4 => (score, "Okay"),
            _ => (score, "Strong"),
        };
    }
}

// ============================================================================ installed apps (uninstaller)

public static class InstalledApps
{
    /// <param name="userSid">The user whose Store apps to list (the Kovert Service lists them for the app's user).</param>
    public static async Task<List<BloatItem>> ListAsync(CancellationToken ct = default, string? userSid = null)
    {
        var who = userSid is not null && System.Text.RegularExpressions.Regex.IsMatch(userSid, @"^S-1-5-21(-\d+){4}$") ? $" -User {PowerShell.Q(userSid)}" : "";
        var items = new List<BloatItem>();
        foreach (var root in new[]
                 {
                     @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                     @"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
                     @"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall",
                 })
            foreach (var sub in Reg.SubKeys(root))
            {
                var key = $@"{root}\{sub}";
                var name = Reg.GetString(key, "DisplayName");
                if (string.IsNullOrWhiteSpace(name) || Reg.GetLong(key, "SystemComponent") == 1 || Reg.GetString(key, "ParentKeyName") is not null) continue;
                var cmd = Reg.GetString(key, "QuietUninstallString") ?? Reg.GetString(key, "UninstallString");
                if (string.IsNullOrWhiteSpace(cmd) || items.Any(i => i.Name == name)) continue;
                var size = Reg.GetLong(key, "EstimatedSize") ?? 0;
                items.Add(new BloatItem
                {
                    Name = name, Identity = sub, Kind = BloatKind.Program,
                    Category = Reg.GetString(key, "Publisher") ?? "Unknown publisher",
                    Note = $"{Reg.GetString(key, "DisplayVersion")}{(size > 0 ? $" · {Fmt.Bytes(size * 1024)}" : "")}{(Reg.GetString(key, "InstallDate") is { Length: 8 } d ? $" · installed {d[..4]}-{d[4..6]}-{d[6..]}" : "")}",
                    UninstallCommand = cmd, UninstallKey = key, InstallLocation = Reg.GetString(key, "InstallLocation"),
                });
            }

        var json = await PowerShell.JsonAsync(
            $"Get-AppxPackage{who} | Where-Object {{ -not $_.IsFramework -and -not $_.NonRemovable -and $_.SignatureKind -ne 'System' }} | Select-Object Name,PackageFullName,PackageFamilyName,InstallLocation,Publisher,Version",
            TimeSpan.FromMinutes(1), ct);
        foreach (var p in json.Items())
        {
            var name = p.Str("Name") ?? "";
            if (name.StartsWith("Microsoft.VCLibs") || name.StartsWith("Microsoft.UI.Xaml") || name.StartsWith("Microsoft.NET")) continue;
            items.Add(new BloatItem
            {
                Name = name, Identity = name, Kind = BloatKind.StoreApp, Category = "Store app",
                Note = p.Str("Version") ?? "", FamilyName = p.Str("PackageFamilyName"), FullName = p.Str("PackageFullName"),
                InstallLocation = p.Str("InstallLocation"),
            });
        }
        return items.OrderBy(i => i.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }
}

// ============================================================================ duplicate finder

public sealed class DuplicateFile : ObservableBase
{
    private bool _isSelected;
    public string Path { get; init; } = "";
    public long Size { get; init; }
    public DateTime Modified { get; init; }
    public bool IsSelected { get => _isSelected; set => Set(ref _isSelected, value); }
    public string Name => System.IO.Path.GetFileName(Path);
    public string Folder => System.IO.Path.GetDirectoryName(Path) ?? "";
    public string Info => $"{Fmt.Bytes(Size)} · modified {Modified:MMM d, yyyy}";
}

public sealed class DuplicateGroup
{
    public List<DuplicateFile> Files { get; init; } = new();
    public long Size => Files.FirstOrDefault()?.Size ?? 0;
    public long Wasted => Size * (Files.Count - 1);
    public string Title => $"{Files[0].Name} — {Files.Count} copies · {Fmt.Bytes(Wasted)} wasted";
}

public static class DuplicateFinder
{
    public static string[] DefaultFolders => new[]
    {
        KnownLocations.Downloads, KnownLocations.Desktop, KnownLocations.Documents,
        Environment.GetFolderPath(Environment.SpecialFolder.MyPictures),
        Environment.GetFolderPath(Environment.SpecialFolder.MyVideos),
        Environment.GetFolderPath(Environment.SpecialFolder.MyMusic),
    };

    public static Task<List<DuplicateGroup>> FindAsync(IEnumerable<string> folders, long minSize = 512 * 1024, CancellationToken ct = default) => Task.Run(() =>
    {
        var files = new List<FileInfo>();
        foreach (var f in folders.Where(Directory.Exists).Distinct(StringComparer.OrdinalIgnoreCase))
            foreach (var p in Directory.EnumerateFiles(f, "*", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true }))
            {
                ct.ThrowIfCancellationRequested();
                try { var fi = new FileInfo(p); if (fi.Length >= minSize) files.Add(fi); } catch { }
            }

        var groups = new List<DuplicateGroup>();
        foreach (var bySize in files.GroupBy(f => f.Length).Where(g => g.Count() > 1))
        {
            // Quick check on the first 64 KB, then a full hash for real matches.
            foreach (var byHead in bySize.GroupBy(f => Hash(f.FullName, 64 * 1024)).Where(g => g.Key is not null && g.Count() > 1))
                foreach (var byFull in byHead.GroupBy(f => Hash(f.FullName, long.MaxValue)).Where(g => g.Key is not null && g.Count() > 1))
                {
                    var ordered = byFull.OrderBy(f => f.LastWriteTime).ToList();
                    groups.Add(new DuplicateGroup
                    {
                        // Keep the oldest copy (the original) — pre-select the rest.
                        Files = ordered.Select((f, i) => new DuplicateFile { Path = f.FullName, Size = f.Length, Modified = f.LastWriteTime, IsSelected = i > 0 }).ToList(),
                    });
                }
        }
        return groups.OrderByDescending(g => g.Wasted).ToList();
    }, ct);

    private static string? Hash(string path, long max)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 1 << 16);
            if (max >= fs.Length) return Convert.ToHexString(SHA256.HashData(fs));
            var buf = new byte[max];
            var n = fs.Read(buf, 0, buf.Length);
            return Convert.ToHexString(SHA256.HashData(buf.AsSpan(0, n)));
        }
        catch { return null; }
    }

    [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private struct ShFileOp
    {
        public IntPtr Window;
        public uint Func;
        public string From;
        public string? To;
        public ushort Flags;
        public bool Aborted;
        public IntPtr NameMappings;
        public string? Title;
    }

    [System.Runtime.InteropServices.DllImport("shell32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern int SHFileOperationW(ref ShFileOp op);

    /// <summary>
    /// Running as the user: moves the duplicates to the Windows Recycle Bin (they're the user's own files, so no
    /// administrator and no admin-only vault is needed; Restore in the Recycle Bin puts them back).
    /// </summary>
    public static Task<FixResult> RecycleAsync(IReadOnlyList<DuplicateFile> files) => Task.Run(() =>
    {
        int moved = 0;
        var failed = new List<string>();
        foreach (var f in files)
        {
            const uint Delete = 3;
            const ushort AllowUndo = 0x40, NoConfirmation = 0x10, Silent = 0x4, NoErrorUi = 0x400;
            var op = new ShFileOp { Func = Delete, From = f.Path + "\0\0", Flags = AllowUndo | NoConfirmation | Silent | NoErrorUi };
            if (File.Exists(f.Path) && SHFileOperationW(ref op) == 0 && !op.Aborted && !File.Exists(f.Path)) moved++;
            else failed.Add(System.IO.Path.GetFileName(f.Path));
        }
        Log.Info($"Duplicates: {moved} moved to the Recycle Bin.");
        return failed.Count == 0
            ? FixResult.Ok($"Moved {moved} duplicate file(s) to the Recycle Bin.")
            : FixResult.Fail($"Moved {moved} to the Recycle Bin; couldn't move {string.Join(", ", failed.Take(5))}.");
    });

    public static Task<FixResult> RemoveAsync(IReadOnlyList<DuplicateFile> files) =>
        SafeOps.WithVaultAsync($"Duplicates: {Fmt.Count(files.Count, "file")}", "Junk", "Duplicate files", async tx =>
        {
            var results = new List<FixResult>();
            foreach (var f in files) results.Add(await SafeOps.RemoveFileAsync(tx, f.Path));
            var ok = results.Count(r => r.Success);
            return ok == files.Count
                ? FixResult.Ok($"Removed {Fmt.Count(ok, "duplicate")}, freed {Fmt.Bytes(files.Sum(f => f.Size))}.")
                : FixResult.Fail($"Removed {ok} of {files.Count}; some were in use.");
        });
}

// ============================================================================ scheduled scans

public static class ScheduledScan
{
    public const string TaskName = @"KovertShield\Weekly Quick Scan";
    public static string ResultsFile => Path.Combine(AppPaths.State, "scheduled-scan.json");

    public static async Task<bool> IsEnabledAsync() =>
        (await Proc.RunAsync(Proc.Sys("schtasks.exe"), $"/Query /TN \"{TaskName}\"", TimeSpan.FromSeconds(20))).Ok;

    public static async Task<FixResult> EnableAsync(DayOfWeek day, int hour)
    {
        var exe = Environment.ProcessPath;
        if (exe is null) return FixResult.Fail("Can't find Kovert Shield's exe.");
        var d = day.ToString()[..3].ToUpperInvariant();
        var r = await Proc.RunAsync(Proc.Sys("schtasks.exe"),
            $"/Create /TN \"{TaskName}\" /TR \"\\\"{exe}\\\" --scheduled-scan\" /SC WEEKLY /D {d} /ST {hour:00}:00 /RL HIGHEST /F",
            TimeSpan.FromSeconds(30));
        return r.Ok ? FixResult.Ok($"Weekly quick scan scheduled for {day}s at {hour:00}:00.") : FixResult.Fail(r.Combined);
    }

    public sealed record Result(DateTime FinishedAt, int Critical, int High, int Medium, int Low, List<string> TopFindings);

    /// <summary>Runs a read-only quick scan with no window (started by the scheduled task). Nothing is changed.</summary>
    public static async Task RunHeadlessAsync()
    {
        AppPaths.Ensure();
        // Unattended: never during a game, and below normal priority.
        await Footprint.WaitForNoGameAsync(TimeSpan.FromHours(3));
        try { System.Diagnostics.Process.GetCurrentProcess().PriorityClass = System.Diagnostics.ProcessPriorityClass.BelowNormal; } catch { }
        using var cts = new CancellationTokenSource(TimeSpan.FromHours(1));
        var ctx = new Scanning.ScanContext(new Scanning.ScanOptions { Mode = Scanning.ScanMode.Quick }, null, cts.Token);
        var summary = await new Scanning.ScanEngine().RunAsync(ctx, Scanning.ScanEngine.CreateModules());
        var top = ctx.Findings.Where(f => f.Severity >= Scanning.Severity.Medium)
            .OrderByDescending(f => f.Severity).ThenByDescending(f => f.Score).Take(20)
            .Select(f => $"[{f.Severity}] {f.Title}").ToList();
        var result = new Result(summary.FinishedAt, summary.Critical, summary.High, summary.Medium, summary.Low, top);
        File.WriteAllText(ResultsFile, System.Text.Json.JsonSerializer.Serialize(result));
    }

    public static Result? LoadResult()
    {
        try { return File.Exists(ResultsFile) ? System.Text.Json.JsonSerializer.Deserialize<Result>(File.ReadAllText(ResultsFile)) : null; }
        catch { return null; }
    }

    public static async Task<FixResult> DisableAsync()
    {
        var r = await Proc.RunAsync(Proc.Sys("schtasks.exe"), $"/Delete /TN \"{TaskName}\" /F", TimeSpan.FromSeconds(30));
        return r.Ok ? FixResult.Ok("Scheduled scan turned off.") : FixResult.Fail(r.Combined);
    }
}

using System.Diagnostics;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Win32;
using KovertShield.Core.Mvvm;
using KovertShield.Core.Scanning.Modules;
using KovertShield.Core.Security;
using KovertShield.Core.Util;

namespace KovertShield.Core.Tuning;

// ============================================================================ bloatware

public enum BloatKind { StoreApp, Program }

public sealed class BloatItem : ObservableBase
{
    private bool _isSelected;
    private string _status = "";

    public string Name { get; init; } = "";
    public string Identity { get; init; } = "";
    public BloatKind Kind { get; init; }
    public string Category { get; init; } = "";
    public bool Recommended { get; init; }
    public string Note { get; init; } = "";
    public string? FamilyName { get; init; }
    public string? FullName { get; init; }
    public string? InstallLocation { get; init; }
    public string? UninstallCommand { get; init; }
    public string? UninstallKey { get; init; }

    public bool IsSelected { get => _isSelected; set => Set(ref _isSelected, value); }
    public string Status { get => _status; set => Set(ref _status, value); }
    public string KindText => Kind == BloatKind.StoreApp ? "Store app" : "Program";
    public string RecommendationText => Recommended ? "Safe to remove" : "Optional";
}

public static class BloatCatalog
{
    private sealed record Rule(string Pattern, string Friendly, string Category, bool Safe, string Note);

    private static readonly Rule[] StoreRules =
    {
        new("Microsoft.BingNews", "Microsoft News", "Microsoft extras", true, "News feed app"),
        new("Microsoft.BingWeather", "Weather", "Microsoft extras", false, "Weather app — remove if unused"),
        new("Microsoft.BingFinance", "Money", "Microsoft extras", true, "Discontinued finance app"),
        new("Microsoft.BingSports", "Sports", "Microsoft extras", true, "Discontinued sports app"),
        new("Microsoft.BingSearch", "Bing Search", "Microsoft extras", true, "Bing web search integration"),
        new("Microsoft.GetHelp", "Get Help", "Microsoft extras", true, "Support chat app"),
        new("Microsoft.Getstarted", "Tips", "Microsoft extras", true, "Windows tips app"),
        new("Microsoft.MicrosoftSolitaireCollection", "Solitaire Collection", "Microsoft extras", true, "Ad-supported card games"),
        new("Microsoft.People", "People", "Microsoft extras", true, "Contacts app"),
        new("Microsoft.WindowsFeedbackHub", "Feedback Hub", "Microsoft extras", true, "Sends feedback to Microsoft"),
        new("Microsoft.ZuneVideo", "Movies & TV", "Microsoft extras", true, "Video store app"),
        new("Microsoft.MicrosoftOfficeHub", "Microsoft 365 (Office hub)", "Microsoft extras", true, "Promo launcher for Office subscriptions"),
        new("Microsoft.SkypeApp", "Skype", "Microsoft extras", true, "Skype has been retired"),
        new("Microsoft.549981C3F5F10", "Cortana", "Microsoft extras", true, "Retired assistant"),
        new("Clipchamp.Clipchamp", "Clipchamp", "Microsoft extras", false, "Video editor — remove if unused"),
        new("MicrosoftTeams", "Teams (personal)", "Microsoft extras", true, "Consumer Teams chat"),
        new("Microsoft.Todos", "Microsoft To Do", "Microsoft extras", false, "To-do list"),
        new("Microsoft.PowerAutomateDesktop", "Power Automate", "Microsoft extras", true, "Business automation tool"),
        new("Microsoft.WindowsMaps", "Maps", "Microsoft extras", true, "Offline maps"),
        new("Microsoft.MixedReality.Portal", "Mixed Reality Portal", "Microsoft extras", true, "Only needed for WMR headsets"),
        new("Microsoft.3DBuilder", "3D Builder", "Microsoft extras", true, ""),
        new("Microsoft.Microsoft3DViewer", "3D Viewer", "Microsoft extras", true, ""),
        new("Microsoft.Print3D", "Print 3D", "Microsoft extras", true, ""),
        new("Microsoft.Messaging", "Messaging", "Microsoft extras", true, ""),
        new("Microsoft.OneConnect", "Mobile Plans", "Microsoft extras", true, ""),
        new("Microsoft.Wallet", "Wallet", "Microsoft extras", true, ""),
        new("Microsoft.Office.Sway", "Sway", "Microsoft extras", true, ""),
        new("Microsoft.Windows.DevHome", "Dev Home", "Microsoft extras", true, "Retired developer dashboard"),
        new("MicrosoftCorporationII.QuickAssist", "Quick Assist", "Microsoft extras", true, "Remote-help tool heavily abused by tech-support scammers"),
        new("Microsoft.YourPhone", "Phone Link", "Microsoft extras", false, "Keep if you link your phone"),
        new("Microsoft.OutlookForWindows", "Outlook (new)", "Microsoft extras", false, "Keep if you use it for email"),
        new("Microsoft.Copilot", "Copilot", "Microsoft extras", false, "AI assistant app"),
        new("Microsoft.WindowsSoundRecorder", "Sound Recorder", "Microsoft extras", false, ""),
        new("Microsoft.WindowsAlarms", "Clock", "Microsoft extras", false, ""),
        new("MicrosoftCorporationII.MicrosoftFamily", "Family Safety", "Microsoft extras", false, "Keep if you use parental controls"),
        new("king.com.", "Candy Crush & King games", "Promoted apps", true, "Auto-installed promo games"),
        new("BytedancePte.Ltd.TikTok", "TikTok", "Promoted apps", true, "Auto-installed promo"),
        new("Facebook.", "Facebook / Instagram", "Promoted apps", true, "Auto-installed promo"),
        new("Disney.", "Disney+", "Promoted apps", false, "Keep if you subscribe"),
        new("SpotifyAB.SpotifyMusic", "Spotify", "Promoted apps", false, "Keep if you use it"),
        new("AmazonVideo.PrimeVideo", "Prime Video", "Promoted apps", false, "Keep if you subscribe"),
        new("Amazon.com.Amazon", "Amazon", "Promoted apps", true, "Shopping promo"),
        new("4DF9E0F8.Netflix", "Netflix", "Promoted apps", false, "Keep if you subscribe"),
        new("7EE7776C.LinkedInforWindows", "LinkedIn", "Promoted apps", true, ""),
        new("Duolingo", "Duolingo", "Promoted apps", false, ""),
        new("AdobeSystemsIncorporated.AdobePhotoshopExpress", "Photoshop Express", "Promoted apps", true, ""),
        new("Flipboard.Flipboard", "Flipboard", "Promoted apps", true, ""),
        new("ShazamEntertainmentLtd.Shazam", "Shazam", "Promoted apps", true, ""),
        new("ClearChannelRadioDigital.iHeartRadio", "iHeartRadio", "Promoted apps", true, ""),
        new("PandoraMediaInc", "Pandora", "Promoted apps", true, ""),
        new("Twitter", "Twitter / X", "Promoted apps", false, ""),
        new("5A894077.McAfeeSecurity", "McAfee (Store)", "Trialware", true, "Preinstalled antivirus trial — Microsoft Defender already protects you"),
        new("E046963F.LenovoCompanion", "Lenovo Vantage", "PC maker tools", false, "Controls battery/fan modes on some Lenovo laptops"),
        new("B9ECED6F.ArmouryCrate", "Armoury Crate", "PC maker tools", false, "Controls fans/RGB on ASUS — keep if you use it"),
        new("AD2F1837.HP", "HP apps", "PC maker tools", false, "HP utilities"),
        new("DellInc.", "Dell apps", "PC maker tools", false, "Dell utilities"),
        new("AcerIncorporated.", "Acer apps", "PC maker tools", false, "Acer utilities"),
    };

    private sealed record ProgramRule(string Match, string Category, bool Safe, string Note);

    private static readonly ProgramRule[] ProgramRules =
    {
        new("McAfee", "Trialware", true, "Preinstalled trial antivirus; conflicts with Defender and slows boot. Keep only if you paid for it."),
        new("Norton", "Trialware", false, "Keep only if you paid for it — Microsoft Defender covers you otherwise."),
        new("WildTangent", "Trialware", true, "Preinstalled game ads"),
        new("Booking.com", "Trialware", true, "Preinstalled shortcut promo"),
        new("Driver Booster", "Potentially unwanted", true, "Driver updater — use Windows Update / your GPU vendor instead"),
        new("Driver Easy", "Potentially unwanted", true, "Driver updater bundleware"),
        new("Driver Support", "Potentially unwanted", true, "Scareware-style driver tool"),
        new("Advanced SystemCare", "Potentially unwanted", true, "Bundled 'PC optimizer'"),
        new("Restoro", "Potentially unwanted", true, "Scareware PC repair tool"),
        new("Reimage", "Potentially unwanted", true, "Scareware PC repair tool"),
        new("Segurazo", "Potentially unwanted", true, "Rogue antivirus"),
        new("ByteFence", "Potentially unwanted", true, "Bundled rogue security tool"),
        new("OneLaunch", "Potentially unwanted", true, "Adware launcher/browser"),
        new("Wave Browser", "Potentially unwanted", true, "Browser hijacker"),
        new("WebAdvisor", "Trialware", true, "McAfee browser add-on"),
        new("PC App Store", "Potentially unwanted", true, "Bundleware"),
        new("Hola", "Potentially unwanted", true, "Peer-to-peer 'free VPN' that resells your bandwidth"),
        new("HP JumpStart", "PC maker tools", true, "HP onboarding promos"),
        new("HP Documentation", "PC maker tools", true, ""),
        new("HP Support Assistant", "PC maker tools", false, "Driver/BIOS updates for HP — optional"),
        new("Dell SupportAssist", "PC maker tools", false, "Driver/BIOS updates for Dell — optional"),
        new("Dell Digital Delivery", "PC maker tools", true, ""),
        new("Acer Jumpstart", "PC maker tools", true, ""),
        new("Acer Care Center", "PC maker tools", false, ""),
        new("CyberLink Power2Go", "PC maker tools", true, "Old disc-burning trial"),
        new("CyberLink PowerDVD", "PC maker tools", false, "DVD player trial"),
        new("ExpressVPN", "Trialware", false, "Preinstalled VPN trial — keep if you subscribe"),
    };

    /// <param name="userSid">The user whose Store apps to list (the Kovert Service lists them for the app's user).</param>
    public static async Task<List<BloatItem>> ScanAsync(CancellationToken ct = default, string? userSid = null)
    {
        var items = new List<BloatItem>();
        var who = userSid is not null && System.Text.RegularExpressions.Regex.IsMatch(userSid, @"^S-1-5-21(-\d+){4}$") ? $" -User {PowerShell.Q(userSid)}" : "";
        var json = await PowerShell.JsonAsync(
            $"Get-AppxPackage{who} | Where-Object {{ -not $_.IsFramework -and -not $_.NonRemovable }} | Select-Object Name,PackageFullName,PackageFamilyName,InstallLocation",
            TimeSpan.FromMinutes(1), ct);
        foreach (var p in json.Items())
        {
            var name = p.Str("Name") ?? "";
            var rule = StoreRules.FirstOrDefault(r => name.StartsWith(r.Pattern, StringComparison.OrdinalIgnoreCase) ||
                                                      (r.Pattern.Length >= 7 && name.Contains(r.Pattern, StringComparison.OrdinalIgnoreCase)));
            if (rule is null || items.Any(i => i.Identity == name)) continue;
            items.Add(new BloatItem
            {
                Name = rule.Friendly, Identity = name, Kind = BloatKind.StoreApp, Category = rule.Category,
                Recommended = rule.Safe, Note = rule.Note, IsSelected = rule.Safe,
                FamilyName = p.Str("PackageFamilyName"), FullName = p.Str("PackageFullName"), InstallLocation = p.Str("InstallLocation"),
            });
        }

        foreach (var root in new[]
                 {
                     @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                     @"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
                     @"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall",
                 })
            foreach (var sub in Reg.SubKeys(root))
            {
                var key = $@"{root}\{sub}";
                var display = Reg.GetString(key, "DisplayName");
                if (string.IsNullOrWhiteSpace(display) || Reg.GetLong(key, "SystemComponent") == 1) continue;
                var rule = ProgramRules.FirstOrDefault(r => display.Contains(r.Match, StringComparison.OrdinalIgnoreCase));
                if (rule is null) continue;
                var cmd = Reg.GetString(key, "QuietUninstallString") ?? Reg.GetString(key, "UninstallString");
                if (string.IsNullOrWhiteSpace(cmd) || items.Any(i => i.Name == display)) continue;
                items.Add(new BloatItem
                {
                    Name = display, Identity = sub, Kind = BloatKind.Program, Category = rule.Category, Recommended = rule.Safe,
                    Note = rule.Note, IsSelected = rule.Safe, UninstallCommand = cmd, UninstallKey = key,
                    InstallLocation = Reg.GetString(key, "InstallLocation"),
                });
            }
        return items.OrderByDescending(i => i.Recommended).ThenBy(i => i.Category).ThenBy(i => i.Name).ToList();
    }

    public static Task<FixResult> RemoveAsync(BloatItem item, CancellationToken ct = default) =>
        SafeOps.WithVaultAsync($"Bloatware: {item.Name}", "Bloatware", item.Note, async tx =>
        {
            await BackupAsync(item, tx, ct);
            return await UninstallAsync(item, ct);
        });

    /// <summary>
    /// Running as the user: the Kovert Service backs the app up into the Recovery Vault (finding it in its own list by ID,
    /// never running anything the app sends), then the app removes it as the user — the way Windows' own Apps page does:
    /// Store apps come off for this user, and a program's uninstaller asks for administrator itself if it needs to.
    /// </summary>
    public static async Task<FixResult> RemoveAsUserAsync(BloatItem item, CancellationToken ct = default)
    {
        var backup = await Ipc.ServiceActions.ActAsync("apps.backup", new { kind = item.Kind.ToString(), identity = item.Identity }, 30 * 60_000);
        if (!backup.Success) return FixResult.Fail($"{item.Name} wasn't removed: the backup failed ({backup.Message}).");
        return await UninstallAsync(item, ct);
    }

    /// <summary>Records the app in a vault transaction: Store app identity, or a program's registration and files.</summary>
    public static async Task BackupAsync(BloatItem item, VaultTransaction tx, CancellationToken ct = default)
    {
        if (item.Kind == BloatKind.StoreApp)
        {
            tx.AddAppx(item.Identity, item.FamilyName, item.InstallLocation, item.FullName);
            return;
        }
        // Desktop program: keep a copy of its files and registration; its own uninstaller removes them.
        if (item.UninstallKey is not null) await tx.AddRegistryKeyAsync(item.UninstallKey, ct);
        if (!string.IsNullOrWhiteSpace(item.InstallLocation) && Directory.Exists(item.InstallLocation))
        {
            long total = 0;
            foreach (var f in Directory.EnumerateFiles(item.InstallLocation, "*", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = 0 }))
            {
                total += new FileInfo(f).Length;
                if (total > 2L * 1024 * 1024 * 1024) { tx.AddNote("Install folder larger than 2 GB — only partially copied."); break; }
                var rec = await tx.AddFileAsync(f, ct);
                if (rec is not null) rec.StillPresent = true; // the uninstaller removes it, not us
            }
        }
        tx.AddNote($"Uninstalled with: {item.UninstallCommand}. Restoring puts the files and registration back; for a clean reinstall, download it from the vendor.");
    }

    /// <summary>Removes the app: a Store app for the current user, or a program through its own uninstaller.</summary>
    public static async Task<FixResult> UninstallAsync(BloatItem item, CancellationToken ct = default)
    {
        if (item.Kind == BloatKind.StoreApp)
        {
            var r = await PowerShell.RunAsync($"Get-AppxPackage -Name {PowerShell.Q(item.Identity)} | Remove-AppxPackage", TimeSpan.FromMinutes(5), ct);
            return r.Ok ? FixResult.Ok($"Removed {item.Name}.") : FixResult.Fail($"{item.Name}: {PowerShell.FirstLine(r.Error)}");
        }
        var cmd = item.UninstallCommand!;
        var (exe, _) = CommandLine.Parse(cmd);
        if (exe is null) return FixResult.Fail("Uninstaller not found.");
        var args = cmd.StartsWith('"') ? cmd[(cmd.IndexOf('"', 1) + 1)..].Trim() : cmd.Length > exe.Length ? cmd[exe.Length..].Trim() : "";
        if (Path.GetFileName(exe).Equals("MsiExec.exe", StringComparison.OrdinalIgnoreCase))
            args = args.Replace("/I", "/X", StringComparison.OrdinalIgnoreCase) + " /passive /norestart";
        try
        {
            using var p = Process.Start(new ProcessStartInfo(exe, args) { UseShellExecute = true });
            if (p is not null) await p.WaitForExitAsync(ct);
            return FixResult.Ok($"{item.Name}: uninstaller finished.");
        }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223) { return FixResult.Fail($"{item.Name}: the uninstaller wasn't allowed to run."); }
        catch (Exception ex) { return FixResult.Fail($"{item.Name}: {ex.Message}"); }
    }
}

// ============================================================================ junk cleaner

public sealed class JunkCategory : ObservableBase
{
    private bool _isSelected = true;
    private long _bytes;
    private int _files;
    private string _status = "";

    public string Name { get; init; } = "";
    public string Description { get; init; } = "";
    public string[] Roots { get; init; } = Array.Empty<string>();
    public string Pattern { get; init; } = "*";
    public bool Recurse { get; init; } = true;
    public double MinAgeHours { get; init; }
    public string[] RequiresClosed { get; init; } = Array.Empty<string>();
    public bool DefaultSelected { get; init; } = true;
    /// <summary>Temp files and caches: deleted straight away, no Recovery Vault copy. False only for the Recycle Bin.</summary>
    public bool Disposable { get; init; } = true;
    /// <summary>Temp folders: each top-level subfolder is cleared whole or not at all (see <see cref="JunkSafety.WhyInUse"/>).</summary>
    public bool JudgeFolders { get; init; }
    /// <summary>Windows Update downloads: wait while updates install or a restart is pending.</summary>
    public bool WaitForUpdate { get; init; }

    public bool IsSelected { get => _isSelected; set => Set(ref _isSelected, value); }
    public long Bytes { get => _bytes; set { if (Set(ref _bytes, value)) OnPropertyChanged(nameof(SizeText)); } }
    public int Files { get => _files; set { if (Set(ref _files, value)) OnPropertyChanged(nameof(SizeText)); } }
    public string Status { get => _status; set => Set(ref _status, value); }
    public string SizeText => Files == 0 ? "Clean" : $"{Fmt.Bytes(Bytes)} · {Files:N0} files";

    public IEnumerable<string> EnumerateFiles()
    {
        var cutoff = DateTime.Now.AddHours(-MinAgeHours);
        foreach (var root in Roots)
        {
            if (!Directory.Exists(root)) continue;
            IEnumerable<string> files;
            try
            {
                files = Directory.EnumerateFiles(root, Pattern, new EnumerationOptions
                {
                    RecurseSubdirectories = Recurse, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint,
                });
            }
            catch { continue; }
            foreach (var f in files)
            {
                DateTime t;
                try { t = File.GetLastWriteTime(f); } catch { continue; }
                if (MinAgeHours <= 0 || t < cutoff) yield return f;
            }
        }
    }
}

public static class JunkCleaner
{
    public static List<JunkCategory> Categories()
    {
        var local = KnownLocations.LocalAppData;
        var roaming = KnownLocations.AppData;
        var win = KnownLocations.WinDir;
        var list = new List<JunkCategory>
        {
            new() { Name = "Temporary files (you)", Description = "Leftovers from installers and apps, older than 24 hours.", Roots = new[] { KnownLocations.Temp }, MinAgeHours = 24, JudgeFolders = true },
            new() { Name = "Temporary files (Windows)", Description = "System temp folder, older than 24 hours.", Roots = new[] { Path.Combine(win, "Temp") }, MinAgeHours = 24, JudgeFolders = true },
            new() { Name = "Windows Update downloads", Description = "Already-installed update packages.", Roots = new[] { Path.Combine(win, @"SoftwareDistribution\Download") }, MinAgeHours = 72, WaitForUpdate = true },
            new() { Name = "Crash dumps & error reports", Description = "Memory dumps and Windows Error Reporting archives.",
                Roots = new[] { Path.Combine(local, "CrashDumps"), Path.Combine(win, "Minidump"), Path.Combine(KnownLocations.ProgramData, @"Microsoft\Windows\WER\ReportArchive"), Path.Combine(KnownLocations.ProgramData, @"Microsoft\Windows\WER\ReportQueue") } },
            new() { Name = "Browser caches", Description = "Chrome, Edge, Brave and Opera GX cached web files (not passwords, history or cookies). Close browsers first.",
                Roots = BrowserCacheRoots(local, roaming), RequiresClosed = new[] { "chrome", "msedge", "brave", "opera" } },
            new() { Name = "Discord cache", Description = "Cached images and code. Close Discord first.",
                Roots = new[] { Path.Combine(roaming, @"discord\Cache"), Path.Combine(roaming, @"discord\Code Cache"), Path.Combine(roaming, @"discord\GPUCache") }, RequiresClosed = new[] { "Discord" } },
            new() { Name = "FiveM cache", Description = "Downloaded server assets. Fixes many crashes/texture bugs; servers re-download what they need. Keeps your settings and keybinds.",
                Roots = new[] { Path.Combine(local, @"FiveM\FiveM.app\data\cache"), Path.Combine(local, @"FiveM\FiveM.app\data\server-cache"), Path.Combine(local, @"FiveM\FiveM.app\data\server-cache-priv") },
                RequiresClosed = new[] { "FiveM", "FiveM_GTAProcess" }, DefaultSelected = false },
            new() { Name = "Shader caches (DirectX)", Description = "Rebuilds automatically. Only clear if a game stutters after a driver update.",
                Roots = new[] { Path.Combine(local, "D3DSCache"), Path.Combine(local, @"NVIDIA\DXCache"), Path.Combine(local, @"AMD\DxCache") },
                RequiresClosed = GameOptimizer.GameProcesses, DefaultSelected = false },
            new() { Name = "Recycle Bin", Description = "Files you already deleted.", Roots = RecycleRoots(), Disposable = false },
        };
        foreach (var c in list) c.IsSelected = c.DefaultSelected;
        return list;
    }

    private static string[] BrowserCacheRoots(string local, string roaming)
    {
        var roots = new List<string>();
        foreach (var profileRoot in new[]
                 {
                     Path.Combine(local, @"Google\Chrome\User Data"), Path.Combine(local, @"Microsoft\Edge\User Data"),
                     Path.Combine(local, @"BraveSoftware\Brave-Browser\User Data"),
                 })
        {
            if (!Directory.Exists(profileRoot)) continue;
            foreach (var profile in Directory.EnumerateDirectories(profileRoot))
                foreach (var c in new[] { @"Cache\Cache_Data", "Code Cache", "GPUCache" })
                    roots.Add(Path.Combine(profile, c));
        }
        roots.Add(Path.Combine(roaming, @"Opera Software\Opera GX Stable\Cache"));
        roots.Add(Path.Combine(local, @"Opera Software\Opera GX Stable\Cache"));
        return roots.ToArray();
    }

    private static string[] RecycleRoots()
    {
        string sid;
        try { sid = WindowsIdentity.GetCurrent().User?.Value ?? ""; } catch { sid = ""; }
        if (sid.Length == 0) return Array.Empty<string>();
        return DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed && d.IsReady)
            .Select(d => Path.Combine(d.RootDirectory.FullName, "$Recycle.Bin", sid)).ToArray();
    }

    public static Task AnalyzeAsync(IEnumerable<JunkCategory> cats, CancellationToken ct = default) => Task.Run(() =>
    {
        foreach (var c in cats)
        {
            long bytes = 0; int files = 0;
            foreach (var f in c.EnumerateFiles())
            {
                ct.ThrowIfCancellationRequested();
                try { bytes += new FileInfo(f).Length; files++; } catch { }
            }
            c.Bytes = bytes;
            c.Files = files;
        }
    }, ct);

    /// <summary>Only the Recycle Bin is copied into the Recovery Vault: it holds the user's own files.</summary>
    public static bool UsesVault(JunkCategory c) => !c.Disposable;

    public static async Task<FixResult> CleanAsync(JunkCategory c, CancellationToken ct = default)
    {
        var running = c.RequiresClosed.Where(n => { var ps = Process.GetProcessesByName(n); foreach (var p in ps) p.Dispose(); return ps.Length > 0; }).ToList();
        if (running.Count > 0)
            return FixResult.Fail($"Close {string.Join(", ", running)} first.");

        if (!UsesVault(c)) return await CleanDisposableAsync(c, ct);

        long freed = 0; int removed = 0, skipped = 0;
        var result = await SafeOps.WithVaultAsync($"Cleanup: {c.Name}", "Junk", c.Description, async tx =>
        {
            foreach (var f in c.EnumerateFiles().ToList())
            {
                ct.ThrowIfCancellationRequested();
                long len;
                try { len = new FileInfo(f).Length; } catch { skipped++; continue; }
                // Through a verified handle: temp folders are user-writable, so a folder could be swapped for a link mid-cleanup.
                if (await SafeOps.RemoveJunkFileAsync(tx, f, ct)) { freed += len; removed++; }
                else skipped++;
            }
            return FixResult.Ok($"{c.Name}: freed {Fmt.Bytes(freed)} ({removed:N0} files{(skipped > 0 ? $", {skipped:N0} in use skipped" : "")}).");
        });
        c.Bytes = Math.Max(0, c.Bytes - freed);
        c.Files = Math.Max(0, c.Files - removed);
        return result;
    }

    /// <summary>
    /// Temp files and caches: deleted straight away, several at a time, through link-proof handles. In temp folders each
    /// top-level subfolder is cleared whole or left whole: see <see cref="JunkSafety.WhyInUse"/>.
    /// </summary>
    private static async Task<FixResult> CleanDisposableAsync(JunkCategory c, CancellationToken ct)
    {
        if (c.WaitForUpdate && JunkSafety.UpdateBusyReason() is { } busy)
            return FixResult.Fail($"{c.Name}: skipped, {busy}.");

        var clock = Stopwatch.StartNew();
        var tally = new DeleteTally();
        int foldersKept = 0;

        if (c.JudgeFolders)
        {
            var looseCutoff = DateTime.Now.AddHours(-c.MinAgeHours);
            var programs = JunkSafety.RunningPrograms();
            var programsAt = Stopwatch.StartNew();
            IReadOnlyList<RunningProgram> Fresh()
            {
                // A folder is judged and then deleted at once; programs started since the last look must count.
                if (programsAt.Elapsed > TimeSpan.FromSeconds(5)) { programs = JunkSafety.RunningPrograms(); programsAt.Restart(); }
                return programs;
            }

            foreach (var root in c.Roots)
            {
                if (!Directory.Exists(root)) continue;

                // Loose files directly in the temp folder: old enough, not in use, and not a running program's own data.
                var looseProgs = Fresh();
                {
                    var loose = new List<string>();
                    try
                    {
                        foreach (var f in Directory.EnumerateFiles(root, "*", new EnumerationOptions { IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint }))
                        {
                            DateTime t;
                            try { t = File.GetLastWriteTime(f); } catch { continue; }
                            if ((c.MinAgeHours <= 0 || t < looseCutoff) && !JunkSafety.UsedByProgram(f, looseProgs) && !JunkSafety.BelongsToProgramBeside(f, looseProgs)) loose.Add(f);
                        }
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
                    tally += await JunkDelete.DeleteFilesAsync(loose, ct, c.MinAgeHours > 0 ? looseCutoff : null);
                }

                List<string> subs;
                try { subs = Directory.EnumerateDirectories(root, "*", new EnumerationOptions { IgnoreInaccessible = true, AttributesToSkip = 0 }).ToList(); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { continue; }

                // Each folder: judged, then deleted straight away, so nothing can start using it in between.
                foreach (var sub in subs)
                {
                    if (ct.IsCancellationRequested) break;
                    var cutoff = DateTime.Now.AddHours(-24);
                    string? why;
                    try
                    {
                        why = new DirectoryInfo(sub).Attributes.HasFlag(FileAttributes.ReparsePoint) || !Native.SecureFile.IsDirectFolder(sub, out _)
                            ? "it's a link to another folder"
                            : JunkSafety.WhyInUse(sub, cutoff, Fresh());
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { why = JunkSafety.Unreadable; }
                    if (why is not null)
                    {
                        foldersKept++;
                        Log.Info($"{c.Name}: kept {sub} ({why})");
                        continue;
                    }
                    try
                    {
                        var files = Directory.EnumerateFiles(sub, "*", new EnumerationOptions
                            { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint }).ToList();
                        tally += await JunkDelete.DeleteFilesAsync(files, ct, cutoff);
                        JunkDelete.RemoveEmptyFolders(sub, includeRoot: true);
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
                }
            }
        }
        else
        {
            tally = await JunkDelete.DeleteFilesAsync(c.EnumerateFiles(), ct);
            foreach (var root in c.Roots) JunkDelete.RemoveEmptyFolders(root, includeRoot: false);
        }

        c.Bytes = Math.Max(0, c.Bytes - tally.Bytes);
        c.Files = Math.Max(0, c.Files - tally.Removed);
        var msg = $"{c.Name}: freed {Fmt.Bytes(tally.Bytes)} ({tally.Removed:N0} files) in {clock.Elapsed.TotalSeconds:0.0} s"
                  + (foldersKept > 0 ? $", {foldersKept:N0} folders still in use skipped" : "")
                  + (tally.Skipped > 0 ? $", {tally.Skipped:N0} in use skipped" : "")
                  + ".";
        return FixResult.Ok(msg);
    }
}

// ============================================================================ startup apps

public sealed class StartupApp : ObservableBase
{
    private bool _enabled;

    public string Name { get; init; } = "";
    public string Command { get; init; } = "";
    public string Source { get; init; } = "";
    public string? Publisher { get; init; }
    public string ApprovedKey { get; init; } = "";
    public string ApprovedName { get; init; } = "";

    public bool Enabled
    {
        get => _enabled;
        set
        {
            if (!Set(ref _enabled, value)) return;
            StartupApps.SetEnabled(this, value);
        }
    }

    internal void LoadEnabled(bool v) { _enabled = v; OnPropertyChanged(nameof(Enabled)); }
    public string PublisherText => Publisher ?? "Unknown publisher";
}

/// <summary>Enables/disables startup apps exactly like Task Manager does (StartupApproved flags) — nothing is deleted.</summary>
public static class StartupApps
{
    private const string Approved = @"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";

    public static List<StartupApp> List()
    {
        var list = new List<StartupApp>();
        void FromKey(string runKey, string approvedKey, string source)
        {
            foreach (var (name, value) in Reg.Values(runKey))
            {
                var cmd = value?.ToString() ?? "";
                if (cmd.Length == 0) continue;
                var (exe, _) = CommandLine.Parse(cmd);
                var app = new StartupApp
                {
                    Name = name, Command = cmd, Source = source, ApprovedKey = approvedKey, ApprovedName = name,
                    Publisher = exe is not null && File.Exists(exe) ? Native.FileTrust.Check(exe).Signer : null,
                };
                app.LoadEnabled(IsEnabled(approvedKey, name));
                list.Add(app);
            }
        }

        FromKey(@"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", $@"HKCU\{Approved}\Run", "You");
        FromKey(@"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", $@"HKLM\{Approved}\Run", "All users");
        FromKey(@"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", $@"HKLM\{Approved}\Run32", "All users (32-bit)");

        foreach (var (dir, hive) in new[] { (KnownLocations.UserStartup, "HKCU"), (KnownLocations.CommonStartup, "HKLM") })
        {
            if (!Directory.Exists(dir)) continue;
            foreach (var f in Directory.EnumerateFiles(dir))
            {
                var file = Path.GetFileName(f);
                if (file.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                var app = new StartupApp
                {
                    Name = Path.GetFileNameWithoutExtension(f), Command = f, Source = "Startup folder",
                    ApprovedKey = $@"{hive}\{Approved}\StartupFolder", ApprovedName = file,
                };
                app.LoadEnabled(IsEnabled(app.ApprovedKey, file));
                list.Add(app);
            }
        }
        return list.OrderBy(a => a.Name).ToList();
    }

    private static bool IsEnabled(string key, string name)
    {
        return Reg.Get(key, name) is not byte[] b || b.Length == 0 || (b[0] & 1) == 0;
    }

    public static void SetEnabled(StartupApp app, bool enabled)
    {
        var data = new byte[12];
        data[0] = enabled ? (byte)0x02 : (byte)0x03;
        if (!enabled) BitConverter.GetBytes(DateTime.Now.ToFileTime()).CopyTo(data, 4);
        if (Reg.Set(app.ApprovedKey, app.ApprovedName, data, RegistryValueKind.Binary))
            Log.Info($"Startup app {(enabled ? "enabled" : "disabled")}: {app.Name}");
        else
            Log.Warn($"Could not change startup state of {app.Name}.");
    }
}

// ============================================================================ app settings

public sealed class AppSettings
{
    public int VaultRetentionDays { get; set; } = 30;
    public bool CreateRestorePoint { get; set; } = true;
    public string Goal { get; set; } = nameof(TuningGoal.Gaming);
    public bool AdvancedMode { get; set; }
    public bool OnboardingDone { get; set; }
    public bool GameOptimizerOn { get; set; }
    public bool GuardOn { get; set; } = true;
    public bool GuardFiles { get; set; } = true;
    public bool GuardProcesses { get; set; } = true;
    public bool GuardStartup { get; set; } = true;
    public bool GuardAutoBlock { get; set; } = true;
    public bool KeepRunningInTray { get; set; } = true;
    public bool AutoInstallUpdates { get; set; } = true;

    public static AppSettings Load()
    {
        try
        {
            if (File.Exists(AppPaths.SettingsFile))
                return JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(AppPaths.SettingsFile)) ?? new();
        }
        catch { }
        return new();
    }

    /// <summary>
    /// Set by the app when it runs without administrator rights: saves go to the Kovert Service (settings live in the
    /// admin-only data folder). Returns true when it took the save.
    /// </summary>
    public static Func<AppSettings, bool>? SaveHook { get; set; }

    /// <summary>True if <paramref name="next"/> switches off any Kovert Guard protection that <paramref name="current"/> has on.</summary>
    public static bool LowersProtection(AppSettings current, AppSettings next) =>
        (current.GuardOn && !next.GuardOn) || (current.GuardFiles && !next.GuardFiles) || (current.GuardProcesses && !next.GuardProcesses)
        || (current.GuardStartup && !next.GuardStartup) || (current.GuardAutoBlock && !next.GuardAutoBlock);

    public AppSettings Clone() => JsonSerializer.Deserialize<AppSettings>(JsonSerializer.Serialize(this))!;

    public void CopyFrom(AppSettings other)
    {
        foreach (var p in typeof(AppSettings).GetProperties().Where(p => p.CanRead && p.CanWrite))
            p.SetValue(this, p.GetValue(other));
    }

    public void Save()
    {
        if (SaveHook is { } hook && hook(this)) return;
        WriteFile();
    }

    /// <summary>Writes settings.json (administrators and the Kovert Service only).</summary>
    public void WriteFile()
    {
        try
        {
            Directory.CreateDirectory(AppPaths.State);
            File.WriteAllText(AppPaths.SettingsFile, JsonSerializer.Serialize(this, new JsonSerializerOptions { WriteIndented = true }));
        }
        catch { }
    }
}

public static class RestorePoint
{
    private static bool _createdThisSession;

    /// <summary>Creates one Windows restore point per session before the first batch of changes.</summary>
    public static async Task<FixResult> EnsureAsync(string description = "Kovert Shield changes")
    {
        if (_createdThisSession) return FixResult.Ok("Restore point already created this session.");
        var r = await PowerShell.RunAsync(
            $"Checkpoint-Computer -Description {PowerShell.Q(description)} -RestorePointType MODIFY_SETTINGS",
            TimeSpan.FromMinutes(5));
        if (r.Ok)
        {
            _createdThisSession = true;
            Log.Success("Windows restore point created.");
            return FixResult.Ok("Restore point created.");
        }
        var msg = PowerShell.FirstLine(r.Error);
        Log.Warn("Restore point not created (System Restore may be off, or one was made in the last 24h): " + msg);
        return FixResult.Fail(msg);
    }
}

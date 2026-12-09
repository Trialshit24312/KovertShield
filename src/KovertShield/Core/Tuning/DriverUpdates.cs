using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using KovertShield.Core.Security;
using KovertShield.Core.Util;

namespace KovertShield.Core.Tuning;

public enum DriverOfferStatus { Ready, NotNewer, Firmware, NoDevice }

/// <summary>A driver Windows Update offers for a device in this PC, next to the driver the device has now.</summary>
public sealed record DriverOffer(
    string UpdateId, string Title, string Class, string HardwareId, string Provider, string? Model,
    DateTime? Date, string? Version, long SizeBytes,
    string? Device, string? CurrentVersion, DateTime? CurrentDate, string? CurrentInf, string? CurrentProvider)
{
    public DriverOfferStatus Status => DriverUpdates.Evaluate(this);
    public bool CanInstall => Status == DriverOfferStatus.Ready;
    public string DeviceText => Device ?? Model ?? Title;
    public string ChangeText =>
        $"{CurrentVersion ?? "unknown"}{(CurrentDate is { } c ? $" ({c:MMM yyyy})" : "")} → {Version ?? "new"}{(Date is { } d ? $" ({d:MMM yyyy})" : "")}";
    public string StatusText => Status switch
    {
        DriverOfferStatus.Ready => "Newer, Microsoft-signed",
        DriverOfferStatus.NotNewer => "Not newer than yours — skipped",
        DriverOfferStatus.Firmware => "Firmware — install from your PC maker",
        _ => "Device not found — skipped",
    };
    public string SizeText => SizeBytes > 0 ? Fmt.Bytes(SizeBytes) : "";
}

/// <summary>A driver package in Windows' driver store (oemNN.inf) and whether a device uses it.</summary>
public sealed record DriverPackage(string Inf, string OriginalPath, string Provider, string Class, string Version, DateTime? Date,
    bool BootCritical, bool InUse, long Bytes = 0)
{
    public string Name => Path.GetFileName(OriginalPath);
    public string Folder => Path.GetDirectoryName(OriginalPath) ?? "";
    public string Text => $"{Provider} · {Class} · {Version}{(Date is { } d ? $" ({d:MMM yyyy})" : "")} · {Fmt.Bytes(Bytes)}";
}

/// <summary>
/// Driver updates from Windows Update only — every driver there is tested and signed through Microsoft's hardware
/// program (WHQL). Before one is installed: it must be newer than the device's current driver, firmware/BIOS is never
/// installed from here, a restore point is made and the current driver is exported to the Recovery Vault. After: every
/// new .sys file is checked against LOLDrivers' vulnerable/malicious driver hashes, and a match is rolled back at once.
/// Old versions of drivers left in the driver store (superseded, unused, not needed to boot) can be removed, backed up first.
/// </summary>
public static class DriverUpdates
{
    private static string BackupRoot => Path.Combine(AppPaths.Root, "DriverBackups");
    private static string Repository => Path.Combine(Environment.SystemDirectory, "DriverStore", "FileRepository");
    private static string PnpUtil => Path.Combine(Environment.SystemDirectory, "pnputil.exe");
    private static readonly Regex VersionInTitle = new(@"(\d+\.\d+\.\d+(?:\.\d+)?)\s*$");

    // ------------------------------------------------------------------ deciding

    public static DriverOfferStatus Evaluate(DriverOffer o)
    {
        if (o.Class.Equals("Firmware", StringComparison.OrdinalIgnoreCase)
            || Regex.IsMatch(o.Title, @"\b(firmware|bios|uefi)\b", RegexOptions.IgnoreCase))
            return DriverOfferStatus.Firmware;
        if (o.Device is null) return DriverOfferStatus.NoDevice;
        return IsNewer(o.Version, o.Date, o.CurrentVersion, o.CurrentDate) ? DriverOfferStatus.Ready : DriverOfferStatus.NotNewer;
    }

    /// <summary>
    /// Newer by version when both are known (driver versions only compare within one vendor's numbering, which is the
    /// case for the same device), otherwise by date. Windows Update often offers an older driver than the one a GPU
    /// maker's app installed: that must never "update" it.
    /// </summary>
    public static bool IsNewer(string? version, DateTime? date, string? currentVersion, DateTime? currentDate)
    {
        if (System.Version.TryParse(version, out var v) && System.Version.TryParse(currentVersion, out var cur))
            return v > cur && (date is null || currentDate is null || date >= currentDate.Value.AddDays(-1));
        if (date is { } d && currentDate is { } c) return d.Date > c.Date;
        return currentVersion is null && currentDate is null; // device has no driver at all
    }

    /// <summary>
    /// Superseded packages: a newer package with the same INF name from the same provider exists, no device uses this
    /// one, and Windows doesn't need it to start.
    /// </summary>
    public static List<DriverPackage> OldPackages(IEnumerable<DriverPackage> all)
    {
        var old = new List<DriverPackage>();
        foreach (var g in all.GroupBy(p => (p.Name.ToLowerInvariant(), p.Provider.ToLowerInvariant(), p.Class.ToLowerInvariant())))
        {
            var list = g.ToList();
            if (list.Count < 2) continue;
            var keep = list.OrderByDescending(p => System.Version.TryParse(p.Version, out var v) ? v : new Version(0, 0))
                           .ThenByDescending(p => p.Date ?? DateTime.MinValue).First();
            old.AddRange(list.Where(p => p != keep && !p.InUse && !p.BootCritical));
        }
        return old;
    }

    // ------------------------------------------------------------------ reading

    public static async Task<List<DriverOffer>> SearchAsync(CancellationToken ct = default)
    {
        const string script = """
            $ErrorActionPreference = 'Stop'
            $session = New-Object -ComObject Microsoft.Update.Session
            $searcher = $session.CreateUpdateSearcher()
            $res = $searcher.Search("IsInstalled=0 and Type='Driver' and IsHidden=0")
            $ents = @(Get-CimInstance Win32_PnPEntity | Select-Object DeviceID, Name, HardwareID, CompatibleID)
            $sig = @{}
            Get-CimInstance Win32_PnPSignedDriver | ForEach-Object { if ($_.DeviceID) { $sig[$_.DeviceID] = $_ } }
            $out = @(foreach ($u in $res.Updates) {
                $hw = $u.DriverHardwareID
                $dev = $ents | Where-Object { ($_.HardwareID -contains $hw) -or ($_.CompatibleID -contains $hw) } | Select-Object -First 1
                $d = if ($dev) { $sig[$dev.DeviceID] } else { $null }
                [pscustomobject]@{
                    id = $u.Identity.UpdateID; title = $u.Title; cls = $u.DriverClass; hwid = $hw; provider = $u.DriverProvider
                    model = $u.DriverModel; size = [int64]$u.MaxDownloadSize
                    date = if ($u.DriverVerDate) { ([datetime]$u.DriverVerDate).ToString('yyyy-MM-dd') } else { $null }
                    device = if ($dev) { $dev.Name } else { $null }
                    curVersion = if ($d) { $d.DriverVersion } else { $null }
                    curDate = if ($d -and $d.DriverDate) { ([datetime]$d.DriverDate).ToString('yyyy-MM-dd') } else { $null }
                    curInf = if ($d) { $d.InfName } else { $null }
                    curProvider = if ($d) { $d.DriverProviderName } else { $null }
                }
            })
            ConvertTo-Json -InputObject $out -Depth 3 -Compress
            """;
        var r = await PowerShell.RunAsync(script, TimeSpan.FromMinutes(6), ct);
        if (!r.Ok) throw new InvalidOperationException("Windows Update didn't answer: " + PowerShell.FirstLine(r.Error));
        return ParseOffers(r.Output);
    }

    internal static List<DriverOffer> ParseOffers(string json)
    {
        var list = new List<DriverOffer>();
        var text = json.Trim();
        if (text.Length == 0) return list;
        using var doc = JsonDocument.Parse(text);
        var items = doc.RootElement.ValueKind == JsonValueKind.Array ? doc.RootElement.EnumerateArray().ToList() : new List<JsonElement> { doc.RootElement };
        foreach (var e in items.Where(i => i.ValueKind == JsonValueKind.Object))
        {
            string? S(string n) => e.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
            DateTime? D(string n) => DateTime.TryParse(S(n), out var d) ? d : null;
            var title = S("title") ?? "";
            list.Add(new DriverOffer(S("id") ?? "", title, S("cls") ?? "", S("hwid") ?? "", S("provider") ?? "", S("model"),
                D("date"), VersionInTitle.Match(title) is { Success: true } m ? m.Groups[1].Value : null,
                e.TryGetProperty("size", out var sz) && sz.TryGetInt64(out var b) ? b : 0,
                S("device"), S("curVersion"), D("curDate"), S("curInf"), S("curProvider")));
        }
        return list.Where(o => o.UpdateId.Length > 0).ToList();
    }

    public static async Task<List<DriverPackage>> PackagesAsync(CancellationToken ct = default)
    {
        const string script = """
            $ErrorActionPreference = 'Stop'
            $inuse = @{}
            Get-CimInstance Win32_PnPSignedDriver | ForEach-Object { if ($_.InfName) { $inuse[$_.InfName.ToLower()] = $true } }
            $p = @(Get-WindowsDriver -Online | ForEach-Object {
                [pscustomobject]@{
                    inf = $_.Driver; path = $_.OriginalFileName; provider = $_.ProviderName; cls = $_.ClassName; version = "$($_.Version)"
                    date = if ($_.Date) { ([datetime]$_.Date).ToString('yyyy-MM-dd') } else { $null }
                    boot = [bool]$_.BootCritical; inuse = $inuse.ContainsKey("$($_.Driver)".ToLower())
                }
            })
            ConvertTo-Json -InputObject $p -Depth 3 -Compress
            """;
        var r = await PowerShell.RunAsync(script, TimeSpan.FromMinutes(3), ct);
        if (!r.Ok) throw new InvalidOperationException("Couldn't read the driver store: " + PowerShell.FirstLine(r.Error));
        return ParsePackages(r.Output).Select(p => p with { Bytes = FolderSize(p.Folder) }).ToList();
    }

    internal static List<DriverPackage> ParsePackages(string json)
    {
        var list = new List<DriverPackage>();
        var text = json.Trim();
        if (text.Length == 0) return list;
        using var doc = JsonDocument.Parse(text);
        var items = doc.RootElement.ValueKind == JsonValueKind.Array ? doc.RootElement.EnumerateArray().ToList() : new List<JsonElement> { doc.RootElement };
        foreach (var e in items.Where(i => i.ValueKind == JsonValueKind.Object))
        {
            string S(string n) => e.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
            bool B(string n) => e.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.True;
            if (!Regex.IsMatch(S("inf"), @"^oem\d+\.inf$", RegexOptions.IgnoreCase)) continue; // only third-party packages
            list.Add(new DriverPackage(S("inf"), S("path"), S("provider"), S("cls"), S("version"),
                DateTime.TryParse(S("date"), out var d) ? d : null, B("boot"), B("inuse")));
        }
        return list;
    }

    private static long FolderSize(string dir)
    {
        try
        {
            if (!dir.StartsWith(Repository, StringComparison.OrdinalIgnoreCase) || !Directory.Exists(dir)) return 0;
            return new DirectoryInfo(dir).EnumerateFiles("*", SearchOption.AllDirectories).Sum(f => f.Length);
        }
        catch { return 0; }
    }

    // ------------------------------------------------------------------ installing

    public static async Task<FixResult> InstallAsync(string updateId, CancellationToken ct = default)
    {
        if (!AppInfo.IsAdmin) return FixResult.Fail("Installing drivers needs administrator rights or the Kovert Service.");
        if (!Regex.IsMatch(updateId, "^[0-9a-fA-F-]{36}$")) return FixResult.Fail("That isn't a Windows Update driver.");

        // Never trust the request: look the update up again and re-check it.
        var offer = (await SearchAsync(ct)).FirstOrDefault(o => o.UpdateId.Equals(updateId, StringComparison.OrdinalIgnoreCase));
        if (offer is null) return FixResult.Fail("Windows Update no longer offers that driver.");
        if (!offer.CanInstall) return FixResult.Fail($"{offer.DeviceText}: {offer.StatusText}.");

        await RestorePoint.EnsureAsync("Kovert Shield driver update");
        var before = RepositoryFolders();
        string? exported = null;
        var outcome = await SafeOps.WithVaultAsync($"Driver update: {offer.DeviceText}", "Drivers", $"Before installing {offer.Title}", async tx =>
        {
            if (offer.CurrentInf is { } cur && Regex.IsMatch(cur, @"^oem\d+\.inf$", RegexOptions.IgnoreCase))
                exported = await BackupPackageAsync(tx, cur, reinstall: true, ct);

            var install = await PowerShell.RunAsync($$"""
                $ErrorActionPreference = 'Stop'
                $session = New-Object -ComObject Microsoft.Update.Session
                $r = $session.CreateUpdateSearcher().Search("UpdateID='{{updateId}}'")
                if ($r.Updates.Count -eq 0) { throw 'Windows Update no longer offers that driver.' }
                $u = $r.Updates.Item(0)
                if (-not $u.EulaAccepted) { $u.AcceptEula() }
                $c = New-Object -ComObject Microsoft.Update.UpdateColl
                [void]$c.Add($u)
                $dl = $session.CreateUpdateDownloader(); $dl.Updates = $c; $d = $dl.Download()
                $in = $session.CreateUpdateInstaller(); $in.Updates = $c; $ir = $in.Install()
                ConvertTo-Json -Compress -InputObject ([pscustomobject]@{ download = [int]$d.ResultCode; result = [int]$ir.ResultCode; reboot = [bool]$ir.RebootRequired })
                """, TimeSpan.FromMinutes(20), ct);
            if (!install.Ok) return FixResult.Fail("Windows Update couldn't install it: " + PowerShell.FirstLine(install.Error));
            using var res = JsonDocument.Parse(install.Output.Trim());
            var code = res.RootElement.GetProperty("result").GetInt32();
            var reboot = res.RootElement.GetProperty("reboot").GetBoolean();
            if (code is not (2 or 3)) return FixResult.Fail($"Windows Update reported the install as failed (result {code}).");

            // Check what actually landed in the driver store.
            var added = RepositoryFolders().Except(before, StringComparer.OrdinalIgnoreCase).ToList();
            var bad = BadDriverFiles(added);
            if (bad.Count > 0)
            {
                await RollBackAsync(added, exported, ct);
                Log.Warn($"Driver update {offer.Title} rolled back: {string.Join(", ", bad)}");
                return FixResult.Fail($"Rolled back: the new driver contains a file on the vulnerable-driver list ({string.Join(", ", bad)}). Your previous driver is back.");
            }
            Log.Success($"Driver installed: {offer.Title} for {offer.DeviceText}.");
            return FixResult.Ok($"{offer.DeviceText} updated to {offer.Version ?? "the new driver"}.{(reboot ? " Restart your PC to finish." : "")}");
        });
        DeleteExport(exported); // the vault has its own copy; restoring it puts the files back here first
        return outcome;
    }

    private static void DeleteExport(string? dir)
    {
        try { if (dir is not null && dir.StartsWith(BackupRoot, StringComparison.OrdinalIgnoreCase) && Directory.Exists(dir)) Directory.Delete(dir, true); }
        catch (Exception ex) { Log.Warn("Driver backup folder not removed: " + ex.Message); }
    }

    private static HashSet<string> RepositoryFolders()
    {
        try { return Directory.EnumerateDirectories(Repository).ToHashSet(StringComparer.OrdinalIgnoreCase); }
        catch { return new(StringComparer.OrdinalIgnoreCase); }
    }

    /// <summary>.sys files in new driver-store folders whose SHA-256 is in LOLDrivers (vulnerable or malicious drivers).</summary>
    internal static List<string> BadDriverFiles(IEnumerable<string> folders)
    {
        var bad = new List<string>();
        foreach (var dir in folders)
        {
            IEnumerable<string> files;
            try { files = Directory.EnumerateFiles(dir, "*.sys", SearchOption.AllDirectories).ToList(); } catch { continue; }
            foreach (var f in files)
            {
                try
                {
                    using var s = File.OpenRead(f);
                    var sha = Convert.ToHexString(SHA256.HashData(s));
                    if (DriverIntel.Lookup(sha) is { } hit) bad.Add($"{Path.GetFileName(f)} ({(hit.Malicious ? "malicious" : "vulnerable")})");
                }
                catch { }
            }
        }
        return bad;
    }

    /// <summary>Removes the just-added packages and puts the exported previous driver back.</summary>
    private static async Task RollBackAsync(List<string> addedFolders, string? exported, CancellationToken ct)
    {
        var packages = await PackagesAsync(ct);
        foreach (var p in packages.Where(p => addedFolders.Any(f => p.Folder.Equals(f, StringComparison.OrdinalIgnoreCase))))
            await Proc.RunAsync(PnpUtil, $"/delete-driver {p.Inf} /uninstall /force");
        if (exported is not null)
            await Proc.RunAsync(PnpUtil, $"/add-driver \"{Path.Combine(exported, "*.inf")}\" /subdirs /install");
    }

    // ------------------------------------------------------------------ old versions

    public static async Task<FixResult> RemoveOldAsync(IReadOnlyCollection<string> infs, CancellationToken ct = default)
    {
        if (!AppInfo.IsAdmin) return FixResult.Fail("Removing drivers needs administrator rights or the Kovert Service.");
        // Re-check against the live driver store: only superseded, unused, non-boot packages can go.
        var old = OldPackages(await PackagesAsync(ct)).ToDictionary(p => p.Inf, StringComparer.OrdinalIgnoreCase);
        var targets = infs.Where(old.ContainsKey).Select(i => old[i]).ToList();
        if (targets.Count == 0) return FixResult.Fail("None of those are old, unused driver versions any more.");

        long freed = 0;
        int removed = 0;
        var failed = new List<string>();
        var exports = new List<string>();
        var result = await SafeOps.WithVaultAsync($"Old drivers: {Fmt.Count(targets.Count, "package")}", "Drivers", "Superseded driver versions no device uses", async tx =>
        {
            foreach (var p in targets)
            {
                ct.ThrowIfCancellationRequested();
                var dir = await BackupPackageAsync(tx, p.Inf, reinstall: false, ct);
                if (dir is null) { failed.Add($"{p.Name} (backup failed)"); continue; }
                exports.Add(dir);
                // Without /force pnputil refuses a package that is still in use, so a mistake here can't remove a live driver.
                var r = await Proc.RunAsync(PnpUtil, $"/delete-driver {p.Inf}");
                if (r.Ok) { removed++; freed += p.Bytes; }
                else failed.Add($"{p.Name} ({PowerShell.FirstLine(r.Combined)})");
            }
            return removed > 0 || failed.Count == 0 ? FixResult.Ok("") : FixResult.Fail("");
        });
        foreach (var d in exports) DeleteExport(d);
        var msg = $"Removed {Fmt.Count(removed, "old driver version")}, freed {Fmt.Bytes(freed)}." +
                  (failed.Count > 0 ? $" Kept {string.Join(", ", failed.Take(5))}." : "") + " Backed up in the Recovery Vault.";
        return removed > 0 ? FixResult.Ok(msg) : FixResult.Fail(result.Success ? msg : result.Message + " " + msg);
    }

    /// <summary>
    /// Exports a driver package (pnputil /export-driver) and puts its files in the vault, with a restore step that adds
    /// it back to the driver store (and installs it on matching devices when <paramref name="reinstall"/>).
    /// </summary>
    private static async Task<string?> BackupPackageAsync(VaultTransaction tx, string inf, bool reinstall, CancellationToken ct)
    {
        var dir = Path.Combine(BackupRoot, Path.GetFileNameWithoutExtension(inf) + "-" + DateTime.Now.ToString("yyyyMMddHHmmss"));
        Directory.CreateDirectory(dir);
        var r = await Proc.RunAsync(PnpUtil, $"/export-driver {inf} \"{dir}\"");
        var files = Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories).ToList();
        if (!r.Ok || !files.Any(f => f.EndsWith(".inf", StringComparison.OrdinalIgnoreCase))) { DeleteExport(dir); return null; }
        foreach (var f in files)
            if (await tx.AddFileAsync(f, ct) is null) return null;
        tx.AddRestoreScript($"Add driver {inf} back to Windows",
            $"& {PowerShell.Q(PnpUtil)} /add-driver {PowerShell.Q(Path.Combine(dir, "*.inf"))} /subdirs{(reinstall ? " /install" : "")}");
        return dir;
    }
}

using Microsoft.Win32;
using KovertShield.Core.Security;
using KovertShield.Core.Util;

namespace KovertShield.Core.Scanning.Modules;

/// <summary>
/// Kernel drivers checked against LOLDrivers. A malicious driver owns Windows outright; a vulnerable one is a
/// legitimate, signed driver with a hole that cheats, rootkits and ransomware load to get kernel access and
/// kill antivirus ("bring your own vulnerable driver"). Also checks Microsoft's own vulnerable-driver blocklist.
/// </summary>
public sealed class DriverModule : IScanModule
{
    public string Name => "Drivers";
    public string Description => "Malicious and exploitable kernel drivers (LOLDrivers)";

    public const string ServicesKey = @"HKLM\SYSTEM\CurrentControlSet\Services";
    public const string CiConfigKey = @"HKLM\SYSTEM\CurrentControlSet\Control\CI\Config";

    /// <param name="Loaded">Running right now (null if unknown).</param>
    /// <param name="Vendor">Company and product from the file's version information, to say which app it came with.</param>
    public sealed record DriverFile(string Path, string? Service, int Start, bool? Loaded = null, string? Vendor = null);

    /// <summary>Names of driver services that are running now (null if Windows wouldn't say).</summary>
    private static HashSet<string>? RunningDrivers()
    {
        try
        {
            return System.ServiceProcess.ServiceController.GetDevices()
                .Where(s => { try { return s.Status == System.ServiceProcess.ServiceControllerStatus.Running; } catch { return false; } })
                .Select(s => s.ServiceName).ToHashSet(StringComparer.OrdinalIgnoreCase);
        }
        catch { return null; }
    }

    /// <summary>"ENE Technology Inc. · ENE RGB HID" from the driver's version resource.</summary>
    public static string? VendorOf(string path)
    {
        try
        {
            var v = System.Diagnostics.FileVersionInfo.GetVersionInfo(path);
            var parts = new[] { v.CompanyName, v.ProductName ?? v.FileDescription }
                .Select(x => x?.Trim()).Where(x => !string.IsNullOrEmpty(x)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            return parts.Count == 0 ? null : string.Join(" · ", parts);
        }
        catch { return null; }
    }

    public Task RunAsync(ScanContext ctx) => Task.Run(() =>
    {
        ctx.Report("Kernel drivers");
        var drivers = Enumerate();
        var running = RunningDrivers();
        bool? hvci = null;
        try { hvci = PlatformSecurity.Read().Hvci; } catch { }
        foreach (var d in drivers)
        {
            ctx.Token.ThrowIfCancellationRequested();
            var sha = PeAnalyzer.Sha256(d.Path);
            if (DriverIntel.Lookup(sha) is null) continue;
            // Only for matches: which app it came with, and whether it's loaded now.
            var detail = d with { Loaded = d.Service is null ? false : running?.Contains(d.Service), Vendor = VendorOf(d.Path) };
            if (Check(detail, sha, hvci) is { } f) ctx.Add(f);
        }
        Log.Info($"Drivers: checked {drivers.Count} against {DriverIntel.Count:N0} LOLDrivers hashes.");

        ctx.Report("Vulnerable driver blocklist");
        if (CheckBlocklist() is { } b) ctx.Add(b);
    }, ctx.Token);

    /// <summary>Every driver registered as a service, plus any other .sys file in System32\drivers.</summary>
    public static List<DriverFile> Enumerate()
    {
        var list = new List<DriverFile>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using (var services = Reg.Open(ServicesKey))
        {
            foreach (var name in services?.GetSubKeyNames() ?? Array.Empty<string>())
            {
                try
                {
                    using var k = services!.OpenSubKey(name);
                    if (k?.GetValue("Type") is not int type || (type & 0x3) == 0) continue; // 1 = kernel driver, 2 = file-system driver
                    var path = ResolveImagePath(k.GetValue("ImagePath") as string ?? $@"System32\drivers\{name}.sys");
                    if (path is null || !File.Exists(path) || !seen.Add(path)) continue;
                    list.Add(new DriverFile(path, name, k.GetValue("Start") is int s ? s : 3));
                }
                catch { }
            }
        }
        try
        {
            foreach (var f in Directory.EnumerateFiles(Path.Combine(KnownLocations.System32, "drivers"), "*.sys"))
                if (seen.Add(f)) list.Add(new DriverFile(f, null, 4));
        }
        catch { }
        return list;
    }

    /// <summary>Turns a driver ImagePath (\SystemRoot\..., System32\..., \??\C:\...) into a normal path.</summary>
    public static string? ResolveImagePath(string raw)
    {
        var p = Environment.ExpandEnvironmentVariables(raw.Trim().Trim('"'));
        var win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (p.StartsWith(@"\??\", StringComparison.Ordinal)) p = p[4..];
        if (p.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)) p = Path.Combine(win, p[12..]);
        else if (p.StartsWith(@"System32\", StringComparison.OrdinalIgnoreCase) || p.StartsWith(@"SysWOW64\", StringComparison.OrdinalIgnoreCase)) p = Path.Combine(win, p);
        else if (p.StartsWith(@"\Windows\", StringComparison.OrdinalIgnoreCase)) p = Path.Combine(Path.GetPathRoot(win) ?? @"C:\", p[1..]);
        return Path.IsPathRooted(p) && p.Length > 3 ? p : null;
    }

    /// <param name="memoryIntegrity">Whether Memory integrity (HVCI) is on, if known: it's what stops exploitable drivers being abused.</param>
    public static Finding? Check(DriverFile d, string? sha256, bool? memoryIntegrity = null)
    {
        if (DriverIntel.Lookup(sha256) is not { } hit) return null;
        var file = Path.GetFileName(d.Path);
        var product = string.IsNullOrWhiteSpace(hit.Product) ? null : hit.Product;
        var active = d.Service is not null && d.Start != 4;
        var reasons = new List<string>
        {
            $"SHA-256 matches {(hit.Malicious ? "a malicious" : "a vulnerable")} driver in LOLDrivers ({hit.Name})",
            d.Service is null ? "Not registered as a service (not loaded)" : $"Service \"{d.Service}\" — {StartText(d.Start)}",
        };
        if (product is not null) reasons.Add("Ships with: " + product);
        if (d.Vendor is not null) reasons.Add("Made by: " + d.Vendor + " — update or uninstall that app to remove it");
        if (d.Loaded is { } loaded) reasons.Add(loaded ? "Loaded right now" : "Installed but not loaded right now");
        if (memoryIntegrity == false && !hit.Malicious)
            reasons.Add("Memory integrity is off, so Windows won't stop this driver being abused — and drivers like this are often what keeps Memory integrity from turning on");
        if (KnownLocations.IsUserWritable(d.Path)) reasons.Add("Loaded from a user-writable folder — normal drivers live in System32\\drivers or Program Files");

        if (hit.Malicious)
            return new Finding
            {
                Key = $"driver:{sha256}".ToLowerInvariant(), Area = ScanArea.Startup, Severity = Severity.Critical, Score = 100,
                ConfidenceOverride = Confidence.Confirmed,
                Sha256 = sha256,
                Title = $"Known malicious driver: {file}",
                Detail = "This kernel driver matches a sample catalogued as malware. Drivers run with full control of Windows, so it can hide files, " +
                         "switch off security tools and survive reboots. Disable it, restart the PC, then run a Full scan.",
                Location = d.Path, Reasons = reasons, Fix = DisableFix(d, file, quarantine: true),
            };

        var userPath = KnownLocations.IsUserWritable(d.Path);
        // Loaded now beats "would load at start"; installed but never loaded matters less.
        var sev = userPath ? Severity.High : active || d.Loaded == true ? Severity.Medium : Severity.Low;
        return new Finding
        {
            Key = $"driver:{sha256}".ToLowerInvariant(), Area = ScanArea.Startup, Severity = sev, Score = sev switch { Severity.High => 70, Severity.Medium => 45, _ => 30 },
            ConfidenceOverride = Confidence.Confirmed, // certain it's that driver; the severity says how much it matters
            Title = $"Exploitable driver installed: {file}",
            Sha256 = sha256,
            Detail = $"{(product ?? d.Vendor ?? "An app on this PC")} installed a driver with known security holes. Malware and game cheats load drivers like this to get " +
                     "kernel access and switch off antivirus (\"bring your own vulnerable driver\"). If you still use that app, update it — newer versions usually " +
                     "ship a fixed driver. If you don't recognise it, disable it.",
            Location = d.Path, Reasons = reasons, Fix = active || d.Service is null ? DisableFix(d, file, quarantine: d.Service is null) : null,
        };
    }

    private static string StartText(int start) => start switch
    {
        0 => "loads at boot", 1 => "loads with the system", 2 => "starts automatically", 3 => "starts on demand", 4 => "disabled", _ => $"start type {start}",
    };

    private static FixAction DisableFix(DriverFile d, string file, bool quarantine) =>
        d.Service is not null
            ? new FixAction("Disable driver", ct => SafeOps.WithVaultAsync($"Driver {file}", "Threat", "LOLDrivers match", async tx =>
            {
                var r = await SafeOps.SetRegistryValueAsync(tx, $@"{ServicesKey}\{d.Service}", "Start", 4, RegistryValueKind.DWord, ct);
                return r.Success ? FixResult.Ok($"{file} is disabled. Restart the PC to unload it.") : r;
            }))
            : new FixAction(quarantine ? "Quarantine" : "Remove", ct => SafeOps.WithVaultAsync($"Driver {file}", "Threat", "LOLDrivers match",
                tx => SafeOps.RemoveFileAsync(tx, d.Path, ct)));

    /// <summary>Windows 11 blocks known-bad drivers by default. Cheat guides and some malware switch that off.</summary>
    public static Finding? CheckBlocklist()
    {
        if (Reg.GetLong(CiConfigKey, "VulnerableDriverBlocklistEnable") is not 0) return null;
        return new Finding
        {
            Key = "driver:ms-blocklist-off", Area = ScanArea.Settings, Severity = Severity.Medium, Score = 45,
            Title = "Microsoft's vulnerable driver blocklist is turned off",
            Detail = "Windows normally refuses to load drivers that are known to be exploitable. Someone set it to allow them — game-cheat and " +
                     "\"anti-cheat bypass\" guides do this so their kernel driver can load. Turn it back on unless you need it off for something specific.",
            Location = $@"{CiConfigKey}\VulnerableDriverBlocklistEnable", Reasons = new[] { "VulnerableDriverBlocklistEnable = 0" },
            Fix = new FixAction("Turn back on", ct => SafeOps.WithVaultAsync("Vulnerable driver blocklist", "Settings", "Re-enable Microsoft's driver blocklist", async tx =>
            {
                var r = await SafeOps.SetRegistryValueAsync(tx, CiConfigKey, "VulnerableDriverBlocklistEnable", 1, RegistryValueKind.DWord, ct);
                return r.Success ? FixResult.Ok("Blocklist turned back on. Restart the PC for it to take effect.") : r;
            })),
        };
    }
}

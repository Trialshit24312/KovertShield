using System.Diagnostics;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using KovertShield.Core.Native;
using KovertShield.Core.Security;

namespace KovertShield.Core.Tuning;

/// <summary>The newest official driver for one GPU maker, from Kovert Intel (gpu-drivers.json, refreshed every 6 hours).</summary>
public sealed record GpuDriverRelease(string Version, string? Date, string Url, string? NotebookUrl, string? Size, string? Page, string? Name);

/// <summary>One graphics card, the driver it has and the newest one its maker offers.</summary>
public sealed record GpuDriverStatus(string Gpu, GpuVendor Vendor, string? Installed, GpuDriverRelease? Latest, bool UpdateAvailable, string Text, string? Page, bool Laptop)
{
    public bool CanInstall => UpdateAvailable && Latest is not null;
    public string DownloadUrl => Laptop && Latest?.NotebookUrl is { } nb ? nb : Latest?.Url ?? "";
    public string ButtonText => Vendor switch { GpuVendor.Nvidia => "Get NVIDIA driver", GpuVendor.Amd => "Get AMD driver", _ => "Open driver page" };
}

/// <summary>
/// NVIDIA and AMD driver updates straight from the GPU maker. Kovert Shield only downloads from the maker's own
/// download server (us.download.nvidia.com, drivers.amd.com) over HTTPS, then checks before running anything:
/// the installer's digital signature must be valid and belong to NVIDIA or AMD, and Kovert Shield's own scan (YARA,
/// blocklisted certificates, hash lists) must find nothing. The maker's installer then runs normally, where its
/// "clean installation" / "factory reset" option removes the old driver. Intel graphics drivers come through
/// Windows Update (the Drivers list above) or Intel's own page.
/// </summary>
public static class GpuDrivers
{
    private sealed class DataFile
    {
        public string Built { get; set; } = "";
        public Dictionary<string, Rel> Nvidia { get; set; } = new();
        public Dictionary<string, Rel> Amd { get; set; } = new();
    }
    private sealed class Rel
    {
        public string Version { get; set; } = "";
        public string? Date { get; set; }
        public string Url { get; set; } = "";
        public string? NotebookUrl { get; set; }
        public string? MinimalUrl { get; set; }
        public string? Size { get; set; }
        public string? Page { get; set; }
        public string? Name { get; set; }
    }

    // Downloads are allowed from these hosts only, over HTTPS.
    private static readonly Dictionary<GpuVendor, string[]> Hosts = new()
    {
        [GpuVendor.Nvidia] = new[] { "us.download.nvidia.com", "international.download.nvidia.com" },
        [GpuVendor.Amd] = new[] { "drivers.amd.com" },
    };
    private static readonly Dictionary<GpuVendor, string[]> Signers = new()
    {
        [GpuVendor.Nvidia] = new[] { "NVIDIA Corporation" },
        [GpuVendor.Amd] = new[] { "Advanced Micro Devices" },
    };
    public const string NvidiaPage = "https://www.nvidia.com/en-us/drivers/";
    public const string AmdPage = "https://www.amd.com/en/support/download/drivers.html";
    public const string IntelPage = "https://www.intel.com/content/www/us/en/download-center/home.html";

    private static Lazy<DataFile?> _data = new(() => KovertIntel.LoadJson<DataFile>("gpu-drivers.json"));
    public static void Reset() => _data = new(() => KovertIntel.LoadJson<DataFile>("gpu-drivers.json"));

    public static GpuDriverRelease? LatestNvidia()
    {
        var gr = _data.Value?.Nvidia.GetValueOrDefault("gameReady");
        return gr is null || gr.Version.Length == 0 ? null : new(gr.Version, gr.Date, gr.Url, gr.NotebookUrl, gr.Size, NvidiaPage, gr.Name);
    }

    public static GpuDriverRelease? LatestAmd()
    {
        var a = _data.Value?.Amd.GetValueOrDefault("adrenalin");
        return a is null || a.Version.Length == 0 ? null : new(a.Version, a.Date, a.Url, null, a.Size, a.Page ?? AmdPage, "AMD Software: Adrenalin Edition");
    }

    /// <summary>Windows reports NVIDIA's driver as e.g. 32.0.15.6614; NVIDIA calls it 566.14 (the last five digits).</summary>
    public static string? NvidiaVersion(string windowsVersion)
    {
        var digits = new string(windowsVersion.Where(char.IsDigit).ToArray());
        if (digits.Length < 5 || windowsVersion.Count(c => c == '.') < 3) return null;
        var last = digits[^5..];
        return $"{int.Parse(last[..3])}.{last[3..]}";
    }

    /// <summary>The Adrenalin version AMD writes next to its display driver (Windows' own version number doesn't map to it).</summary>
    public static string? AmdVersion()
    {
        try
        {
            using var cls = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}");
            if (cls is not null)
                foreach (var sub in cls.GetSubKeyNames().Where(n => Regex.IsMatch(n, @"^\d{4}$")))
                {
                    using var k = cls.OpenSubKey(sub);
                    if (k?.GetValue("RadeonSoftwareVersion") is string v && v.Length > 0) return v;
                }
            using var cn = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\AMD\CN");
            if (cn?.GetValue("RadeonSoftwareVersion") is string v2 && v2.Length > 0) return v2;
        }
        catch { }
        return null;
    }

    internal static bool Older(string? installed, string latest)
    {
        static int[] Parts(string v) => v.Split('.', '-').Select(p => int.TryParse(p, out var n) ? n : 0).ToArray();
        if (installed is null) return false;
        var a = Parts(installed); var b = Parts(latest);
        for (int i = 0; i < Math.Max(a.Length, b.Length); i++)
        {
            var x = i < a.Length ? a[i] : 0; var y = i < b.Length ? b[i] : 0;
            if (x != y) return x < y;
        }
        return false;
    }

    public static List<GpuDriverStatus> Check(HardwareProfile hw) => Check(hw.Gpus, hw.IsLaptop, LatestNvidia(), LatestAmd(), AmdVersion);

    internal static List<GpuDriverStatus> Check(IEnumerable<GpuInfo> gpus, bool laptop, GpuDriverRelease? nvidia, GpuDriverRelease? amd, Func<string?> amdVersion)
    {
        var list = new List<GpuDriverStatus>();
        foreach (var g in gpus)
        {
            switch (g.Vendor)
            {
                case GpuVendor.Nvidia:
                {
                    var have = g.InboxDriver ? null : NvidiaVersion(g.DriverVersion);
                    // Very old cards (Kepler and older) aren't covered by the current driver branch.
                    var legacy = Regex.IsMatch(g.Name, @"\bG(T|TX)\s?(6|7)\d\d\b") && !Regex.IsMatch(g.Name, @"GTX\s?7[5-9]0");
                    if (nvidia is null || legacy)
                        list.Add(new(g.Name, g.Vendor, have, null, false, legacy ? "An older card: NVIDIA's newest drivers don't support it; its last driver is on NVIDIA's page." : "Couldn't look up NVIDIA's newest driver yet.", NvidiaPage, laptop));
                    else if (have is null || Older(have, nvidia.Version))
                        list.Add(new(g.Name, g.Vendor, have, nvidia, true,
                            have is null ? $"No NVIDIA driver installed — {nvidia.Version} is available." : $"{have} → {nvidia.Version}{(nvidia.Date is { Length: > 0 } d ? $" ({d})" : "")}", NvidiaPage, laptop));
                    else
                        list.Add(new(g.Name, g.Vendor, have, nvidia, false, $"Up to date ({have}).", NvidiaPage, laptop));
                    break;
                }
                case GpuVendor.Amd:
                {
                    var discrete = g.IsDiscrete || g.Name.Contains("Radeon", StringComparison.OrdinalIgnoreCase);
                    if (!discrete) goto default;
                    var have = amdVersion();
                    // Polaris/Vega (RX 400/500, Vega) moved to a separate support branch in 2023.
                    var legacy = Regex.IsMatch(g.Name, @"RX\s?(4|5)\d0\b|Vega", RegexOptions.IgnoreCase);
                    if (amd is null || legacy)
                        list.Add(new(g.Name, g.Vendor, have, null, false, legacy ? "An older Radeon: it uses AMD's separate driver branch — get it from AMD's page." : "Couldn't look up AMD's newest driver yet.", AmdPage, laptop));
                    else if (have is null || Older(have, amd.Version))
                        list.Add(new(g.Name, g.Vendor, have, amd, true, have is null ? $"AMD Software isn't installed — Adrenalin {amd.Version} is available." : $"{have} → {amd.Version}", amd.Page, laptop));
                    else
                        list.Add(new(g.Name, g.Vendor, have, amd, false, $"Up to date (Adrenalin {have}).", amd.Page, laptop));
                    break;
                }
                default:
                    if (g.Vendor == GpuVendor.Intel)
                        list.Add(new(g.Name, g.Vendor, g.DriverVersion, null, false, "Intel graphics drivers come through Windows Update (Check above) or Intel's driver page.", IntelPage, laptop));
                    break;
            }
        }
        return list;
    }

    /// <summary>Only HTTPS URLs on the maker's own download host.</summary>
    internal static bool AllowedUrl(GpuVendor vendor, string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var u) && u.Scheme == Uri.UriSchemeHttps
        && Hosts.TryGetValue(vendor, out var hosts) && hosts.Contains(u.Host, StringComparer.OrdinalIgnoreCase)
        && u.AbsolutePath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase);

    internal static bool SignedByVendor(GpuVendor vendor, SignatureInfo sig) =>
        sig.IsTrusted && sig.Signer is { } s && Signers.TryGetValue(vendor, out var names)
        && names.Any(n => s.Contains(n, StringComparison.OrdinalIgnoreCase));

    /// <summary>Downloads the maker's installer, checks it, and starts it (Windows asks for permission).</summary>
    public static async Task<FixResult> DownloadAndRunAsync(GpuDriverStatus s, IProgress<(long Done, long Total)>? progress = null, CancellationToken ct = default)
    {
        if (!s.CanInstall) return FixResult.Fail("No newer driver to install.");
        var url = s.DownloadUrl;
        if (!AllowedUrl(s.Vendor, url)) return FixResult.Fail("That download isn't on the GPU maker's own server, so Kovert Shield won't fetch it.");

        var dir = Path.Combine(AppPaths.Temp, "gpu-driver");
        Directory.CreateDirectory(dir);
        var file = Path.Combine(dir, Path.GetFileName(new Uri(url).AbsolutePath));
        try
        {
            using var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = true, MaxAutomaticRedirections = 3 }) { Timeout = TimeSpan.FromHours(1) };
            http.DefaultRequestHeaders.UserAgent.ParseAdd("Mozilla/5.0 (Windows NT 10.0; Win64; x64) KovertShield/" + AppInfo.VersionText);
            if (s.Vendor == GpuVendor.Amd) http.DefaultRequestHeaders.Referrer = new Uri("https://www.amd.com/"); // AMD's server requires it
            using var resp = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);
            if (!resp.IsSuccessStatusCode) return FixResult.Fail($"The download failed ({(int)resp.StatusCode}). Try again later or use the maker's page.");
            // A redirect may only lead to another server of the same maker.
            var final = resp.RequestMessage?.RequestUri;
            var domain = s.Vendor == GpuVendor.Nvidia ? ".nvidia.com" : ".amd.com";
            if (final is null || final.Scheme != Uri.UriSchemeHttps || !final.Host.EndsWith(domain, StringComparison.OrdinalIgnoreCase))
                return FixResult.Fail("The download was redirected away from the GPU maker's servers, so Kovert Shield stopped.");
            var total = resp.Content.Headers.ContentLength ?? -1;
            await using (var src = await resp.Content.ReadAsStreamAsync(ct))
            await using (var dst = new FileStream(file, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 20))
            {
                var buf = new byte[1 << 20];
                long done = 0; int n; var last = Environment.TickCount64;
                while ((n = await src.ReadAsync(buf, ct)) > 0)
                {
                    await dst.WriteAsync(buf.AsMemory(0, n), ct);
                    done += n;
                    if (Environment.TickCount64 - last > 250) { progress?.Report((done, total)); last = Environment.TickCount64; }
                }
                progress?.Report((done, total));
            }

            var verdict = Verify(s.Vendor, file);
            if (verdict is not null) { TryDelete(file); return FixResult.Fail(verdict); }

            Log.Success($"{s.Vendor} driver {s.Latest!.Version} downloaded and verified: {file}");
            Process.Start(new ProcessStartInfo(file) { UseShellExecute = true, WorkingDirectory = dir });
            return FixResult.Ok($"Verified {s.Latest.Name ?? "driver"} {s.Latest.Version} (signed by {(s.Vendor == GpuVendor.Nvidia ? "NVIDIA" : "AMD")}, nothing found by the scan) and opened its installer. " +
                (s.Vendor == GpuVendor.Nvidia ? "Choose \"Perform a clean installation\" to remove the old driver." : "Choose \"Factory Reset\" to remove the old driver."));
        }
        catch (OperationCanceledException) { TryDelete(file); return FixResult.Fail("Download cancelled."); }
        catch (Exception ex) { TryDelete(file); return FixResult.Fail("The driver couldn't be downloaded: " + ex.Message); }
    }

    /// <summary>Null when the installer is the maker's own and clean; otherwise why it was refused.</summary>
    internal static string? Verify(GpuVendor vendor, string file)
    {
        var sig = FileTrust.Check(file);
        if (!SignedByVendor(vendor, sig))
            return $"The downloaded installer isn't validly signed by {(vendor == GpuVendor.Nvidia ? "NVIDIA" : "AMD")} (signer: {sig.Signer ?? "none"}) — deleted, nothing was run.";
        var ev = new Scanning.FileEvidence(file);
        var ctx = new Scanning.ScanContext(new Scanning.ScanOptions { Mode = Scanning.ScanMode.Custom, CustomPath = Path.GetDirectoryName(file), UpdateDefinitions = false, VerifyWithDefender = false }, null, CancellationToken.None);
        Scanning.FileAnalyzer.Analyze(ctx, ev);
        var score = Scanning.FileAnalyzer.Score(ev);
        if (score >= 30 || ev.SignalsSnapshot().Any(x => x.Kind is Scanning.SignalKind.KnownBad or Scanning.SignalKind.BlockedCertificate))
            return $"Kovert Shield's scan flagged the downloaded installer (score {score}) — deleted, nothing was run.";
        return null;
    }

    private static void TryDelete(string f) { try { if (File.Exists(f)) File.Delete(f); } catch { } }
}

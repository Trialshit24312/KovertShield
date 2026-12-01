using System.Text;
using System.Text.RegularExpressions;
using KovertShield.Core.Security;
using KovertShield.Core.Util;

namespace KovertShield.Core.Guard;

/// <summary>
/// Web Shield: blocks known malware-distribution and phishing domains for every browser and app
/// by adding a clearly marked section to the Windows hosts file. The list comes from Kovert Intel
/// (abuse.ch URLhaus + ThreatFox and phishing domains via curbengh/malware-filter, refreshed daily). Turning it off removes only our section.
/// </summary>
public static class WebShield
{
    public const string BeginMarker = "# >>> Kovert Shield Web Shield — malicious domains, managed automatically >>>";
    public const string EndMarker = "# <<< Kovert Shield Web Shield <<<";

    public static string HostsPath => Path.Combine(KnownLocations.System32, @"drivers\etc\hosts");
    public static string BlocklistPath => Path.Combine(KovertIntel.LocalDir, "web", "blocklist.txt");

    private static readonly Regex DomainRx = new(@"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", RegexOptions.Compiled);

    /// <summary>Shared platforms that malware is sometimes hosted on — blocking them would break normal use.</summary>
    private static readonly string[] NeverBlock =
    {
        "microsoft.com", "windows.com", "windowsupdate.com", "live.com", "office.com", "office.net", "msn.com", "bing.com", "azureedge.net",
        "windows.net", "sharepoint.com", "onedrive.com", "1drv.ms", "google.com", "googleapis.com", "googleusercontent.com", "gstatic.com",
        "youtube.com", "github.com", "githubusercontent.com", "github.io", "gitlab.com", "bitbucket.org", "discord.com", "discordapp.com",
        "discordapp.net", "discord.gg", "dropbox.com", "dropboxusercontent.com", "mediafire.com", "mega.nz", "amazonaws.com", "cloudfront.net",
        "akamaihd.net", "cloudflare.com", "pages.dev", "workers.dev", "steamcommunity.com", "steampowered.com", "fivem.net", "cfx.re",
        "apple.com", "icloud.com", "facebook.com", "instagram.com", "twitter.com", "x.com", "telegram.org", "t.me", "nvidia.com", "amd.com",
        "adobe.com", "mozilla.org", "anthropic.com", "claude.ai", "openai.com", "chatgpt.com", "abuse.ch",
    };

    public static bool IsSafeToBlock(string domain) =>
        DomainRx.IsMatch(domain) && !NeverBlock.Any(s => domain == s || domain.EndsWith("." + s, StringComparison.Ordinal));

    public static List<string> LoadList()
    {
        try
        {
            if (!File.Exists(BlocklistPath)) return new();
            return File.ReadLines(BlocklistPath)
                .Select(l => l.Split('#')[0].Trim().ToLowerInvariant())
                .Where(IsSafeToBlock)
                .Distinct()
                .Take(60_000)
                .ToList();
        }
        catch { return new(); }
    }

    public static bool IsEnabled
    {
        get
        {
            try { return File.Exists(HostsPath) && File.ReadLines(HostsPath).Any(l => l.Trim() == BeginMarker); }
            catch { return false; }
        }
    }

    public static int BlockedCount
    {
        get
        {
            try
            {
                var inside = false;
                var n = 0;
                foreach (var raw in File.ReadLines(HostsPath))
                {
                    var l = raw.Trim();
                    if (l == BeginMarker) inside = true;
                    else if (l == EndMarker) inside = false;
                    else if (inside && l.StartsWith("0.0.0.0 ")) n++;
                }
                return n;
            }
            catch { return 0; }
        }
    }

    /// <summary>True when the line lives inside our managed section (the hosts-file scan skips these).</summary>
    public static HashSet<string> ManagedLines()
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            var inside = false;
            foreach (var raw in File.ReadLines(HostsPath))
            {
                var l = raw.Trim();
                if (l == BeginMarker) inside = true;
                else if (l == EndMarker) inside = false;
                else if (inside) set.Add(l);
            }
        }
        catch { }
        return set;
    }

    private static List<string> WithoutSection(IEnumerable<string> lines)
    {
        var keep = new List<string>();
        var inside = false;
        foreach (var raw in lines)
        {
            var l = raw.Trim();
            if (l == BeginMarker) { inside = true; continue; }
            if (l == EndMarker) { inside = false; continue; }
            if (!inside) keep.Add(raw);
        }
        while (keep.Count > 0 && keep[^1].Trim().Length == 0) keep.RemoveAt(keep.Count - 1);
        return keep;
    }

    private static async Task WriteHostsAsync(List<string> lines)
    {
        var text = string.Join("\r\n", lines) + "\r\n";
        for (int attempt = 0; ; attempt++)
        {
            try
            {
                File.SetAttributes(HostsPath, FileAttributes.Normal);
                await File.WriteAllTextAsync(HostsPath, text, new UTF8Encoding(false));
                break;
            }
            catch (IOException) when (attempt < 5) { await Task.Delay(400); } // DNS client briefly locks the file
        }
        await Proc.RunAsync(Proc.Sys("ipconfig.exe"), "/flushdns", TimeSpan.FromSeconds(20));
    }

    public static async Task<FixResult> EnableAsync(bool backupToVault = true)
    {
        var domains = LoadList();
        if (domains.Count == 0)
        {
            await KovertIntel.UpdateAsync();
            domains = LoadList();
        }
        if (domains.Count == 0)
            return FixResult.Fail("The malicious-domain list hasn't been downloaded yet. Check your connection and try again after the next Kovert Intel update.");

        try
        {
            var current = File.Exists(HostsPath) ? await File.ReadAllLinesAsync(HostsPath) : Array.Empty<string>();
            if (backupToVault)
            {
                var r = await SafeOps.WithVaultAsync("Web Shield on (hosts file backup)", "Security", "Hosts file before Web Shield added its block list", async tx =>
                    await tx.AddFileAsync(HostsPath) is null ? FixResult.Fail("Could not back up the hosts file.") : FixResult.Ok("backed up"));
                if (!r.Success) return r;
            }
            var lines = WithoutSection(current);
            lines.Add("");
            lines.Add(BeginMarker);
            lines.Add($"# {domains.Count:N0} domains · updated {DateTime.Now:yyyy-MM-dd HH:mm} · source: abuse.ch URLhaus/ThreatFox + phishing lists via Kovert Intel");
            lines.AddRange(domains.Select(d => "0.0.0.0 " + d));
            lines.Add(EndMarker);
            await WriteHostsAsync(lines);
            return FixResult.Ok($"Web Shield is on — {domains.Count:N0} malicious domains blocked for every browser and app.");
        }
        catch (UnauthorizedAccessException)
        {
            return FixResult.Fail("Windows blocked the change to the hosts file. Run Kovert Shield as administrator (if Defender quarantined the edit, allow it in Protection history).");
        }
        catch (Exception ex) { return FixResult.Fail("Couldn't update the hosts file: " + ex.Message); }
    }

    public static async Task<FixResult> DisableAsync()
    {
        try
        {
            if (!IsEnabled) return FixResult.Ok("Web Shield is already off.");
            var lines = WithoutSection(await File.ReadAllLinesAsync(HostsPath));
            await WriteHostsAsync(lines);
            return FixResult.Ok("Web Shield is off — the block list was removed from the hosts file. Your own entries were left untouched.");
        }
        catch (Exception ex) { return FixResult.Fail("Couldn't update the hosts file: " + ex.Message); }
    }

    /// <summary>After an intel update: refresh the block list in place if Web Shield is on.</summary>
    public static async Task RefreshIfEnabledAsync()
    {
        if (!IsEnabled) return;
        var want = LoadList();
        if (want.Count == 0 || want.Count == BlockedCount) return;
        var r = await EnableAsync(backupToVault: false);
        if (r.Success) Log.Info(r.Message);
    }
}

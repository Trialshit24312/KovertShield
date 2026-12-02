using KovertShield.Core.Util;
using Microsoft.Win32;

namespace KovertShield.Core.Security;

/// <summary>Per-program internet blocking through Windows Firewall rules named "Kovert Shield block - …".</summary>
public static class AppFirewall
{
    public const string Prefix = "Kovert Shield block - ";
    private const string RulesKey = @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";

    public static string RuleName(string exe) => Prefix + Path.GetFileName(exe) + " (" + Stable(exe) + ")";

    /// <summary>Short, stable id per path so two programs with the same file name get separate rules.</summary>
    private static string Stable(string path) =>
        Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(path.ToLowerInvariant())))[..8];

    /// <summary>Program paths that have a Kovert Shield block rule (read straight from the firewall's registry store — instant).</summary>
    public static HashSet<string> BlockedApps()
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            using var k = Registry.LocalMachine.OpenSubKey(RulesKey);
            foreach (var name in k?.GetValueNames() ?? Array.Empty<string>())
            {
                if (k!.GetValue(name) is not string rule || !rule.Contains("|Name=" + Prefix, StringComparison.Ordinal)) continue;
                var app = Field(rule, "App");
                if (app is not null) set.Add(Environment.ExpandEnvironmentVariables(app));
            }
        }
        catch { }
        return set;
    }

    private static string? Field(string rule, string key)
    {
        var tag = "|" + key + "=";
        var i = rule.IndexOf(tag, StringComparison.OrdinalIgnoreCase);
        if (i < 0) return null;
        i += tag.Length;
        var j = rule.IndexOf('|', i);
        return j < 0 ? rule[i..] : rule[i..j];
    }

    public static bool CanBlock(string? exe) =>
        exe is not null && Path.IsPathRooted(exe) && File.Exists(exe)
        && !SafeOps.IsProtectedSystemFile(exe)
        && !string.Equals(exe, Environment.ProcessPath, StringComparison.OrdinalIgnoreCase);

    public static async Task<FixResult> BlockAsync(string exe, CancellationToken ct = default)
    {
        if (!CanBlock(exe)) return FixResult.Fail("Windows system programs can't be blocked from here — it would break networking.");
        var name = RuleName(exe);
        foreach (var dir in new[] { "out", "in" })
        {
            var r = await Proc.RunAsync(Proc.Sys("netsh.exe"),
                $"advfirewall firewall add rule name=\"{name}\" dir={dir} action=block program=\"{exe}\" enable=yes profile=any",
                TimeSpan.FromSeconds(20), ct);
            if (r.ExitCode != 0) return FixResult.Fail("Windows Firewall refused the rule: " + (r.Output + r.Error).Trim());
        }
        Log.Info($"Firewall: blocked {exe}");
        return FixResult.Ok($"{Path.GetFileName(exe)} can no longer reach the internet. Undo it any time from Protection → Network activity.");
    }

    public static async Task<FixResult> UnblockAsync(string exe, CancellationToken ct = default)
    {
        var r = await Proc.RunAsync(Proc.Sys("netsh.exe"), $"advfirewall firewall delete rule name=\"{RuleName(exe)}\"", TimeSpan.FromSeconds(20), ct);
        Log.Info($"Firewall: unblocked {exe} ({r.ExitCode})");
        return r.ExitCode == 0 || !BlockedApps().Contains(exe)
            ? FixResult.Ok($"{Path.GetFileName(exe)} can use the internet again.")
            : FixResult.Fail("Couldn't remove the firewall rule: " + (r.Output + r.Error).Trim());
    }
}

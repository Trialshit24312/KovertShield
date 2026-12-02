using System.Text.RegularExpressions;
using KovertShield.Core.Util;

namespace KovertShield.Core.Security;

public sealed class DefenderStatus
{
    public bool Available { get; set; }
    public bool RealTime { get; set; }
    public bool Antivirus { get; set; }
    public bool Behavior { get; set; }
    public bool Ioav { get; set; }
    public bool TamperProtected { get; set; }
    public int SignatureAgeDays { get; set; }
    public string? SignatureVersion { get; set; }
    public string? RunningMode { get; set; }
    public bool IsPassive => RunningMode is not null && !RunningMode.Contains("Normal", StringComparison.OrdinalIgnoreCase);
}

public sealed class DefenderPrefs
{
    public List<string> ExclusionPath { get; set; } = new();
    public List<string> ExclusionProcess { get; set; } = new();
    public List<string> ExclusionExtension { get; set; } = new();
    public List<string> ExclusionIpAddress { get; set; } = new();
    public long MapsReporting { get; set; } = -1;
    public long PuaProtection { get; set; } = -1;
    public long NetworkProtection { get; set; } = -1;
    public long ControlledFolderAccess { get; set; } = -1;
    public long SubmitSamplesConsent { get; set; } = -1;
    public bool ExclusionsReadable { get; set; } = true;
}

/// <summary>An antivirus registered with Windows Security Center. <paramref name="ProductExe"/> is the signed program it claims to be.</summary>
public sealed record AvProduct(string Name, bool Enabled, string? ProductExe = null, string? InstanceGuid = null)
{
    /// <summary>Microsoft Defender's own registration.</summary>
    public bool IsDefender =>
        string.Equals(InstanceGuid, PostureIntel.Data.WscDefenderGuid, StringComparison.OrdinalIgnoreCase)
        || (ProductExe?.StartsWith("windowsdefender:", StringComparison.OrdinalIgnoreCase) ?? false)
        || (ProductExe is null && Name.Contains("Defender", StringComparison.OrdinalIgnoreCase));
}

public static class Defender
{
    public static async Task<DefenderStatus> GetStatusAsync(CancellationToken ct = default)
    {
        var s = new DefenderStatus();
        var j = await PowerShell.JsonAsync(
            "Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,BehaviorMonitorEnabled,IoavProtectionEnabled,IsTamperProtected,AntivirusSignatureAge,AntivirusSignatureVersion,@{n='AMRunningMode';e={[string]$_.AMRunningMode}}",
            TimeSpan.FromSeconds(60), ct);
        if (j is null) return s;
        var e = j.Value;
        s.Available = true;
        s.Antivirus = e.Bool("AntivirusEnabled") ?? false;
        s.RealTime = e.Bool("RealTimeProtectionEnabled") ?? false;
        s.Behavior = e.Bool("BehaviorMonitorEnabled") ?? false;
        s.Ioav = e.Bool("IoavProtectionEnabled") ?? false;
        s.TamperProtected = e.Bool("IsTamperProtected") ?? false;
        s.SignatureAgeDays = (int)(e.Long("AntivirusSignatureAge") ?? 0);
        s.SignatureVersion = e.Str("AntivirusSignatureVersion");
        s.RunningMode = e.Str("AMRunningMode");
        return s;
    }

    public static async Task<DefenderPrefs> GetPrefsAsync(CancellationToken ct = default)
    {
        var p = new DefenderPrefs();
        var j = await PowerShell.JsonAsync(
            "Get-MpPreference | Select-Object ExclusionPath,ExclusionProcess,ExclusionExtension,ExclusionIpAddress,MAPSReporting,PUAProtection,EnableNetworkProtection,EnableControlledFolderAccess,SubmitSamplesConsent",
            TimeSpan.FromSeconds(60), ct);
        if (j is null) return p;
        var e = j.Value;
        static List<string> Clean(List<string> l) => l.Where(x => !x.StartsWith("N/A", StringComparison.OrdinalIgnoreCase)).ToList();
        var raw = e.Strings("ExclusionPath");
        p.ExclusionsReadable = !raw.Any(x => x.StartsWith("N/A", StringComparison.OrdinalIgnoreCase));
        p.ExclusionPath = Clean(raw);
        p.ExclusionProcess = Clean(e.Strings("ExclusionProcess"));
        p.ExclusionExtension = Clean(e.Strings("ExclusionExtension"));
        p.ExclusionIpAddress = Clean(e.Strings("ExclusionIpAddress"));
        p.MapsReporting = e.Long("MAPSReporting") ?? -1;
        p.PuaProtection = e.Long("PUAProtection") ?? -1;
        p.NetworkProtection = e.Long("EnableNetworkProtection") ?? -1;
        p.ControlledFolderAccess = e.Long("EnableControlledFolderAccess") ?? -1;
        p.SubmitSamplesConsent = e.Long("SubmitSamplesConsent") ?? -1;
        return p;
    }

    public static async Task<List<AvProduct>> GetAvProductsAsync(CancellationToken ct = default)
    {
        var j = await PowerShell.JsonAsync(
            "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | Select-Object displayName,productState,pathToSignedProductExe,instanceGuid",
            TimeSpan.FromSeconds(45), ct);
        return j.Items()
            .Select(e => new AvProduct(e.Str("displayName") ?? "Unknown", (((e.Long("productState") ?? 0) >> 12) & 0xF) == 1,
                                       e.Str("pathToSignedProductExe"), e.Str("instanceGuid")))
            .ToList();
    }

    public static async Task<FixResult> UpdateSignaturesAsync(CancellationToken ct = default)
    {
        var r = await PowerShell.RunAsync("Update-MpSignature", TimeSpan.FromMinutes(10), ct);
        return r.Ok ? FixResult.Ok("Microsoft Defender definitions are up to date.")
                    : FixResult.Fail("Defender definition update failed: " + PowerShell.FirstLine(r.Error));
    }

    public static string? FindMpCmdRun()
    {
        try
        {
            var platform = Path.Combine(KnownLocations.ProgramData, @"Microsoft\Windows Defender\Platform");
            if (Directory.Exists(platform))
            {
                var latest = Directory.GetDirectories(platform)
                    .Select(d => Path.Combine(d, "MpCmdRun.exe"))
                    .Where(File.Exists)
                    .OrderByDescending(f => File.GetLastWriteTime(f))
                    .FirstOrDefault();
                if (latest is not null) return latest;
            }
            var pf = Path.Combine(KnownLocations.ProgramFiles, @"Windows Defender\MpCmdRun.exe");
            return File.Exists(pf) ? pf : null;
        }
        catch { return null; }
    }

    private static readonly Regex ThreatRx = new(@"Threat\s*:\s*(?<t>.+)", RegexOptions.IgnoreCase);

    /// <summary>Asks Microsoft Defender to scan one file (no auto-remediation). Returns threat name if detected.</summary>
    public static async Task<(bool? detected, string? threat)> ScanFileAsync(string mpcmdrun, string file, CancellationToken ct)
    {
        var r = await Proc.RunAsync(mpcmdrun, $"-Scan -ScanType 3 -File \"{file}\" -DisableRemediation", TimeSpan.FromMinutes(3), ct);
        if (r.ExitCode == 2)
        {
            var m = ThreatRx.Match(r.Output);
            return (true, m.Success ? m.Groups["t"].Value.Trim() : "Malware");
        }
        if (r.ExitCode == 0) return (false, null);
        return (null, null);
    }

    public static async Task<FixResult> RunAsync(string psCommand, string okMessage, CancellationToken ct = default)
    {
        var r = await PowerShell.RunAsync(psCommand, TimeSpan.FromMinutes(2), ct);
        if (r.Ok) return FixResult.Ok(okMessage);
        var err = PowerShell.FirstLine(r.Error);
        if (err.Contains("0x800106ba") || err.Contains("tamper", StringComparison.OrdinalIgnoreCase))
            err += " — Tamper Protection may be blocking this; change it in Windows Security instead.";
        return FixResult.Fail(err);
    }
}

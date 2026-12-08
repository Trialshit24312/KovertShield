using System.Management;
using KovertShield.Core.Scanning;
using KovertShield.Core.Util;

namespace KovertShield.Core.Security;

/// <summary>What the firmware and Windows report about boot and memory protection. Null = couldn't tell.</summary>
/// <param name="LsaProtection">LSA runs as a protected process (RunAsPPL), so other programs can't read its memory.</param>
public sealed record PlatformState(bool? Uefi, bool? SecureBoot, bool? Tpm2, bool? TpmPresent, bool? Vbs, bool? Hvci, bool? DmaProtection, int Build, bool? LsaProtection = null)
{
    public string Describe() =>
        $"UEFI {F(Uefi)}, Secure Boot {F(SecureBoot)}, TPM 2.0 {F(Tpm2)}, VBS {F(Vbs)}, Memory Integrity {F(Hvci)}, DMA protection {F(DmaProtection)}, LSA protection {F(LsaProtection)}, build {Build}";
    private static string F(bool? b) => b switch { true => "on", false => "off", null => "unknown" };
}

/// <summary>
/// Secure Boot / TPM / VBS / Memory Integrity, and which installed anti-cheats would refuse to start because of them.
/// Kovert Shield never changes firmware settings; it explains what to switch on. Research: vault note
/// "Anti-Cheat Readiness Check" and data pack posture/anticheat_requirements.json.
/// </summary>
public static class PlatformSecurity
{
    private const string SecureBootState = @"HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State";

    /// <summary>Install markers for anti-cheats with platform requirements (paths from the vault's gaming software reference).</summary>
    private static readonly (string Id, Func<string[]> Paths)[] Markers =
    {
        ("vanguard", () => new[] { @"C:\Program Files\Riot Vanguard\vgc.exe", @"C:\Program Files\Riot Vanguard\vgk.sys" }),
        ("ricochet", () => new[] { @"C:\ProgramData\Activision\Call of Duty", @"C:\ProgramData\Battle.net_components\randgridauks" }),
        ("javelin", () => new[] { @"C:\Program Files\EA\AC" }),
        ("faceit", () => new[] { @"C:\Program Files\FACEIT AC", Path.Combine(KnownLocations.LocalAppData, "FACEIT") }),
    };

    public static List<PostureIntel.AntiCheat> InstalledAntiCheats()
    {
        var all = PostureIntel.Data.Anticheats;
        return Markers.Where(m => m.Paths().Any(p => File.Exists(p) || Directory.Exists(p)))
            .Select(m => all.FirstOrDefault(a => a.Id == m.Id))
            .Where(a => a is not null).Select(a => a!).ToList();
    }

    public static PlatformState Read()
    {
        bool? uefi = null, secureBoot = null, tpm2 = null, tpmPresent = null, vbs = null, hvci = null, dma = null;
        try
        {
            uefi = Reg.KeyExists(SecureBootState);
            if (uefi == true) secureBoot = Reg.GetLong(SecureBootState, "UEFISecureBootEnabled") == 1;
        }
        catch { }
        try
        {
            using var s = new ManagementObjectSearcher(@"root\cimv2\Security\MicrosoftTpm", "SELECT IsEnabled_InitialValue, IsActivated_InitialValue, SpecVersion FROM Win32_Tpm");
            var tpm = s.Get().Cast<ManagementObject>().FirstOrDefault();
            tpmPresent = tpm is not null;
            if (tpm is not null)
                tpm2 = tpm["IsEnabled_InitialValue"] is true && tpm["IsActivated_InitialValue"] is true
                       && (tpm["SpecVersion"]?.ToString() ?? "").TrimStart().StartsWith("2.0", StringComparison.Ordinal);
            else tpm2 = false;
        }
        catch { }
        try
        {
            using var s = new ManagementObjectSearcher(@"root\Microsoft\Windows\DeviceGuard",
                "SELECT VirtualizationBasedSecurityStatus, SecurityServicesRunning, AvailableSecurityProperties FROM Win32_DeviceGuard");
            var dg = s.Get().Cast<ManagementObject>().FirstOrDefault();
            if (dg is not null)
            {
                vbs = Convert.ToInt64(dg["VirtualizationBasedSecurityStatus"] ?? 0) == 2;
                hvci = Numbers(dg["SecurityServicesRunning"]).Contains(2);
                dma = Numbers(dg["AvailableSecurityProperties"]).Contains(3);
            }
        }
        catch { }
        return new PlatformState(uefi, secureBoot, tpm2, tpmPresent, vbs, hvci, dma, Environment.OSVersion.Version.Build, ReadLsaProtection());
    }

    private static List<long> Numbers(object? o) => o is Array a ? a.Cast<object>().Select(x => Convert.ToInt64(x)).ToList() : new();

    /// <summary>Security findings for the platform, worded for the anti-cheats actually installed.</summary>
    public const string LsaKey = @"HKLM\SYSTEM\CurrentControlSet\Control\Lsa";

    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetProcessInformation(IntPtr process, int infoClass, out uint info, int size);
    [System.Runtime.InteropServices.DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr h);

    /// <summary>
    /// Whether LSA is actually running protected: asks Windows for lsass.exe's protection level (Windows 11 can turn it
    /// on by default without any registry value). Falls back to RunAsPPL / RunAsPPLBoot (1 or 2 = on).
    /// </summary>
    public static bool? ReadLsaProtection()
    {
        try
        {
            foreach (var p in System.Diagnostics.Process.GetProcessesByName("lsass"))
            {
                using (p)
                {
                    var h = OpenProcess(0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */, false, p.Id);
                    if (h == IntPtr.Zero) continue;
                    try
                    {
                        // ProcessProtectionLevelInfo (7): PROTECTION_LEVEL_NONE (0xFFFFFFFE) means unprotected.
                        if (GetProcessInformation(h, 7, out var level, 4)) return level != 0xFFFFFFFE;
                    }
                    finally { CloseHandle(h); }
                }
            }
        }
        catch { }
        try
        {
            var ppl = Reg.GetLong(LsaKey, "RunAsPPL");
            var boot = Reg.GetLong(LsaKey, "RunAsPPLBoot");
            return ppl is 1 or 2 || boot is 1 or 2;
        }
        catch { return null; }
    }

    public static List<Finding> Check(PlatformState s, IReadOnlyList<PostureIntel.AntiCheat> installed)
    {
        var findings = new List<Finding>();
        string GamesNeeding(Func<PostureIntel.AntiCheat, string?> req)
        {
            var games = installed.Where(a => req(a) == "required").SelectMany(a => a.Games).Distinct().ToList();
            return games.Count == 0 ? "" : $" {string.Join(", ", games)} won't start without it.";
        }

        if (s.Uefi == false)
            findings.Add(Make("set:platform:legacy-boot", Severity.Low, 25, "This PC starts in old (legacy BIOS) mode",
                "Legacy boot can't use Secure Boot, so boot-level malware (bootkits) can load before Windows." + GamesNeeding(a => a.SecureBoot) +
                " Switching needs the disk converted to GPT (Microsoft's MBR2GPT tool) and UEFI mode turned on in your BIOS. Back up first; " +
                "Kovert Shield doesn't change firmware or disk layout for you.", s));
        else if (s.SecureBoot == false)
        {
            var games = GamesNeeding(a => a.SecureBoot);
            findings.Add(Make("set:platform:secureboot", games.Length > 0 ? Severity.Medium : Severity.Low, games.Length > 0 ? 50 : 35,
                "Secure Boot is off",
                "Secure Boot stops boot-level malware (bootkits) from loading before Windows and your antivirus." + games +
                " Turn it on in your PC's BIOS/UEFI setup (usually the Boot or Security tab → Secure Boot → Enabled, with Windows UEFI mode). " +
                "Kovert Shield never changes firmware settings for you.", s));
        }

        if (s.Tpm2 == false)
        {
            var games = GamesNeeding(a => a.Tpm2);
            findings.Add(Make("set:platform:tpm", games.Length > 0 ? Severity.Medium : Severity.Low, games.Length > 0 ? 45 : 25,
                s.TpmPresent == true ? "The TPM security chip isn't ready (needs TPM 2.0, enabled)" : "No TPM 2.0 security chip is turned on",
                "The TPM protects BitLocker keys and Windows Hello, and lets games check your PC hasn't been tampered with." + games +
                " Most PCs from the last few years have one: enable it in the BIOS (often called fTPM on AMD or PTT on Intel).", s));
        }

        if (s.Hvci == false)
        {
            var conditional = installed.Where(a => a.Hvci is "required" or "conditional").SelectMany(a => a.Games).Distinct().ToList();
            findings.Add(new Finding
            {
                Key = "set:platform:hvci", Area = ScanArea.Settings, Severity = Severity.Low, Score = 30,
                Title = "Memory Integrity (core isolation) is off",
                Detail = "Memory Integrity stops malicious and vulnerable drivers from taking over Windows' kernel." +
                         (conditional.Count > 0 ? $" Anti-cheat for {string.Join(", ", conditional)} can require it." : "") +
                         " If Windows refuses to turn it on, it lists the old drivers in the way; update or remove those first.",
                Reasons = new[] { s.Describe() },
                Fix = new FixAction("Open Core isolation", _ => Scanning.Modules.SettingsModule.OpenUri("windowsdefender://coreisolation")),
            });
        }

        if (s.LsaProtection == false)
            findings.Add(new Finding
            {
                Key = "set:platform:lsa-ppl", Area = ScanArea.Settings, Severity = Severity.Low, Score = 30,
                Title = "LSA protection is off",
                Detail = "Windows keeps sign-in secrets (password hashes, Kerberos tickets, saved credentials) in the LSA process. With LSA protection off, " +
                         "a program running as administrator can read them straight out of memory — what Mimikatz-style credential stealers do. " +
                         "Turn it on in Windows Security → Device security → Core isolation → Local Security Authority protection, then restart. " +
                         "Old smart-card or password-filter plugins can stop loading; Windows shows a notice if one is blocked.",
                Location = LsaKey + @"\RunAsPPL",
                Reasons = new[] { "lsass.exe isn't running as a protected process", s.Describe() },
                Fix = new FixAction("Open Core isolation", _ => Scanning.Modules.SettingsModule.OpenUri("windowsdefender://coreisolation")),
            });
        return findings;
    }

    private static Finding Make(string key, Severity sev, int score, string title, string detail, PlatformState s) => new()
    {
        Key = key, Area = ScanArea.Settings, Severity = sev, Score = score, Title = title, Detail = detail, Reasons = new[] { s.Describe() },
    };
}

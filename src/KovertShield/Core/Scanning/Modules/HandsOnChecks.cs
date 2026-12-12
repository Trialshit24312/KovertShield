using System.Diagnostics;
using KovertShield.Core.Native;
using KovertShield.Core.Security;

namespace KovertShield.Core.Scanning.Modules;

/// <summary>
/// Checks for "hands-on" attacks the research vault added in December 2026:
/// remote-access tools (LOLRMM), DLL sideloading next to a trusted program (HijackLibs), and known fake game
/// downloads (fake GTA 6 PC installers, RevStealer mod-menu archives).
/// </summary>
public static class HandsOnChecks
{
    internal static Func<string, SignatureInfo> Trust = FileTrust.Check;
    /// <summary>A file's version text (company, product…); replaceable in tests.</summary>
    internal static Func<string, string?>? VersionText;

    // ------------------------------------------------------------------ remote-access tools

    public sealed record RunningProgram(string FileName, string? Path);

    public static List<RunningProgram> Running()
    {
        var list = new List<RunningProgram>();
        foreach (var p in Process.GetProcesses())
        {
            using (p)
            {
                if (p.Id == Environment.ProcessId || p.Id <= 4) continue;
                string? path = null;
                try { path = ProcessUtil.ImagePath(p.Id); } catch { }
                var name = path is not null ? System.IO.Path.GetFileName(path) : p.ProcessName + ".exe";
                list.Add(new RunningProgram(name, path));
            }
        }
        return list;
    }

    /// <summary>One finding per remote-access tool that's running. Fine if you use it; scammers make victims install these.</summary>
    public static List<Finding> CheckRemoteAccessTools(IReadOnlyList<RunningProgram>? running = null)
    {
        running ??= Running();
        var findings = new List<Finding>();
        foreach (var g in running.Select(r => (r, tool: RmmIntel.ByFile(r.FileName)))
                     .Where(x => x.tool is not null && RmmIntel.Confirmed(x.tool, x.r.FileName, x.r.Path, VersionText))
                     .GroupBy(x => x.tool!.Name))
        {
            var tool = g.First().tool!;
            var paths = g.Select(x => x.r.Path).Where(p => p is not null).Select(p => p!).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            var portable = paths.FirstOrDefault(KnownLocations.IsUserWritable);
            var reasons = new List<string> { $"{tool.Name} is a remote-access tool ({(string.IsNullOrEmpty(tool.Category) ? "remote control" : tool.Category)}, listed by LOLRMM)" };
            reasons.AddRange(paths.Select(p => "Running: " + p));
            if (portable is not null) reasons.Add("It runs from a folder any program can write to — a portable copy, not an installed one");
            findings.Add(new Finding
            {
                Key = $"hunt:rmm:{tool.Name}".ToLowerInvariant(), Area = ScanArea.Heuristics,
                Severity = portable is not null ? Severity.Medium : Severity.Low, Score = portable is not null ? 50 : 20,
                Title = $"Remote-access tool running: {tool.Name}",
                Detail = $"{tool.Name} lets someone see and control this PC over the internet. That's fine if you use it yourself or for support from " +
                         "someone you know. Scammers who call or message about \"a problem with your PC\", a refund or a prize ask victims to " +
                         "install exactly these tools. If you didn't start it, close it, uninstall it and change your passwords.",
                Location = paths.FirstOrDefault(), Reasons = reasons,
                Fix = portable is not null && AppFirewall.CanBlock(portable)
                    ? new FixAction("Block its internet access", ct => AppFirewall.BlockAsync(portable, ct))
                    : null,
            });
        }
        return findings;
    }

    // ------------------------------------------------------------------ sideloading + fake game downloads

    /// <summary>Folders normal programs can write to, where sideloading kits and fake installers land.</summary>
    public static IEnumerable<string> UserFolders() => new[]
    {
        KnownLocations.Downloads, KnownLocations.Desktop, KnownLocations.Documents, KnownLocations.AppData, KnownLocations.LocalAppData,
        KnownLocations.Temp, @"C:\Users\Public",
    }.Where(Directory.Exists).Distinct(StringComparer.OrdinalIgnoreCase);

    private static readonly string[] SkipParts =
        { @"\Packages\", @"\node_modules\", @"\.git\", @"\User Data\", @"\Code Cache\", @"\GPUCache\", @"\CrashDumps\", @"\WinGet\" };

    public static List<Finding> CheckSideloadingAndLures(IEnumerable<string>? roots = null, CancellationToken ct = default)
    {
        var findings = new List<Finding>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var opts = new EnumerationOptions
        {
            RecurseSubdirectories = true, MaxRecursionDepth = 3, IgnoreInaccessible = true,
            AttributesToSkip = FileAttributes.ReparsePoint | FileAttributes.Offline | (FileAttributes)0x400000 /* recall on data access (cloud placeholder) */,
        };
        foreach (var root in roots ?? UserFolders())
        {
            var count = 0;
            IEnumerable<string> files;
            try { files = Directory.EnumerateFiles(root, "*", opts); }
            catch { continue; }
            try
            {
                foreach (var f in files)
                {
                    ct.ThrowIfCancellationRequested();
                    if (++count > 60_000) break;
                    if (SkipParts.Any(s => f.Contains(s, StringComparison.OrdinalIgnoreCase)) || !seen.Add(f)) continue;
                    var name = Path.GetFileName(f);
                    if (GamingIntel.IsLureFile(name)) findings.Add(LureFinding(f));
                    else if (name.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) && SideloadIntel.Lookup(name) is { } s && SideloadFinding(f, s) is { } sf)
                        findings.Add(sf);
                }
            }
            catch (OperationCanceledException) { throw; }
            catch { /* folder vanished mid-scan */ }
        }
        return findings;
    }

    internal static Finding? SideloadFinding(string dllPath, SideloadDll s)
    {
        var dir = Path.GetDirectoryName(dllPath)!;
        var host = s.Hosts.Select(h => Path.Combine(dir, h)).FirstOrDefault(File.Exists);
        if (host is null) return null;
        var dllSig = Trust(dllPath);
        if (dllSig.IsTrusted) return null; // shipped together by the vendor
        var hostSig = Trust(host);
        var (sev, score) = hostSig.IsMicrosoft ? (Severity.Critical, 90) : hostSig.IsTrusted ? (Severity.High, 80) : (Severity.Medium, 55);
        var dllName = Path.GetFileName(dllPath);
        return new Finding
        {
            Key = $"hunt:sideload:{dllPath}".ToLowerInvariant(), Area = ScanArea.Heuristics, Severity = sev, Score = score,
            Title = $"DLL sideloading: {Path.GetFileName(host)} would load an unsigned {dllName}",
            Detail = $"{Path.GetFileName(host)} is a {(hostSig.IsTrusted ? "trusted, signed" : "known")} program that loads {dllName} from its own folder. " +
                     "Malware copies such a program next to its own DLL so it runs under a trusted name and slips past antivirus. " +
                     (hostSig.IsMicrosoft ? "Here a Windows program was copied out of the Windows folder, which normal software never does. " : "") +
                     "Quarantine the DLL, then run a Full scan.",
            Location = dllPath,
            Reasons = new List<string>
            {
                $"{dllName} is a known sideloading target for {Path.GetFileName(host)} (HijackLibs{(string.IsNullOrEmpty(s.Vendor) ? "" : ", " + s.Vendor)})",
                $"{host}: {hostSig.Describe()}",
                $"{dllPath}: {dllSig.Describe()}",
                "It's in a folder any program can write to",
            },
            Fix = new FixAction("Quarantine the DLL", ct => SafeOps.WithVaultAsync(dllName, "Threat", "DLL sideloading", tx => SafeOps.RemoveFileAsync(tx, dllPath, ct))),
        };
    }

    private static Finding LureFinding(string path)
    {
        var name = Path.GetFileName(path);
        return new Finding
        {
            Key = $"hunt:lure:{path}".ToLowerInvariant(), Area = ScanArea.Heuristics, Severity = Severity.High, Score = 75,
            Title = $"Known fake game download: {name}",
            Detail = "This exact file name is used by fake game downloads that install password stealers: fake \"GTA 6 for PC\" installers and " +
                     "GTA mod-menu archives (YimMenu, Cherax) spread by the RevStealer campaign. If you ran it, change your passwords from another " +
                     "device and log out of Discord and Steam everywhere.",
            Location = path,
            Reasons = new[] { "File name matches a known Q4 2026 gamer lure (Kovert Shield research vault: RevStealer, fake GTA 6 PC)" },
            Fix = new FixAction("Quarantine", ct => SafeOps.WithVaultAsync(name, "Threat", "Fake game download", tx => SafeOps.RemoveFileAsync(tx, path, ct))),
        };
    }
}

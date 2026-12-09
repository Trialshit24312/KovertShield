using System.Diagnostics;

namespace KovertShield.Core.Tuning;

/// <summary>One app (all of its processes together) and what it's using right now.</summary>
public sealed record AppUse(string Name, string Title, int Processes, double CpuPercent, long MemoryBytes, bool CanEnd, string? Why)
{
    public string CpuText => CpuPercent < 0.5 ? "idle" : $"{CpuPercent:0}% CPU";
    public string MemoryText => Security.Fmt.Bytes(MemoryBytes);
    public string ProcessesText => Processes == 1 ? "1 process" : $"{Processes} processes";
}

/// <summary>
/// "What's using my PC right now": every process in this session sampled twice, grouped by app, heaviest first.
/// Windows' own processes, security software, anti-cheats and games can't be ended from here.
/// </summary>
public static class ResourceUse
{
    private static readonly HashSet<string> NeverEnd = new(StringComparer.OrdinalIgnoreCase)
    {
        "explorer", "dwm", "csrss", "winlogon", "wininit", "services", "lsass", "smss", "svchost", "sihost", "ctfmon", "fontdrvhost",
        "taskhostw", "RuntimeBroker", "ShellExperienceHost", "StartMenuExperienceHost", "SearchHost", "TextInputHost", "audiodg",
        "SecurityHealthSystray", "SecurityHealthService", "MsMpEng", "NisSrv", "MpDefenderCoreService", "conhost", "System", "Idle",
        "Registry", "Memory Compression", "spoolsv", "dllhost", "WmiPrvSE", "LockApp", "ApplicationFrameHost", "SystemSettings",
        "KovertShield", "EasyAntiCheat", "EasyAntiCheat_EOS", "BEService",
        "vgc", "vgtray", "FACEIT", "faceitservice", "GameBar", "GameBarFTServer",
    };

    public static async Task<List<AppUse>> SampleAsync(int top = 8, CancellationToken ct = default)
    {
        var session = Process.GetCurrentProcess().SessionId;
        var first = new Dictionary<int, TimeSpan>();
        foreach (var p in Process.GetProcesses())
        {
            using (p)
            {
                try { if (p.SessionId == session) first[p.Id] = p.TotalProcessorTime; } catch { }
            }
        }
        var sw = Stopwatch.StartNew();
        await Task.Delay(1000, ct).ConfigureAwait(false);
        var elapsed = sw.Elapsed.TotalMilliseconds * Environment.ProcessorCount;

        var groups = new Dictionary<string, (int Count, double CpuMs, long Mem, string? Title)>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in Process.GetProcesses())
        {
            using (p)
            {
                try
                {
                    if (p.SessionId != session || !first.TryGetValue(p.Id, out var before)) continue;
                    var cpu = (p.TotalProcessorTime - before).TotalMilliseconds;
                    var mem = p.PrivateMemorySize64;
                    string? title = null;
                    try { title = p.MainModule?.FileVersionInfo.FileDescription; } catch { }
                    groups.TryGetValue(p.ProcessName, out var g);
                    groups[p.ProcessName] = (g.Count + 1, g.CpuMs + Math.Max(0, cpu), g.Mem + mem, g.Title ?? (string.IsNullOrWhiteSpace(title) ? null : title));
                }
                catch { }
            }
        }
        return Rank(groups.Select(kv => new AppUse(kv.Key, kv.Value.Title ?? kv.Key, kv.Value.Count,
                elapsed > 0 ? kv.Value.CpuMs / elapsed * 100 : 0, kv.Value.Mem, CanEnd(kv.Key), WhyNot(kv.Key))), top);
    }

    /// <summary>Heaviest first: memory in GB counts like 10% CPU, so a busy app and a huge one both rise to the top.</summary>
    public static List<AppUse> Rank(IEnumerable<AppUse> apps, int top) =>
        apps.Where(a => a.Name is not ("Idle" or "System"))
            .OrderByDescending(a => a.CpuPercent + a.MemoryBytes / (double)(1L << 30) * 10)
            .Take(top).ToList();

    public static bool CanEnd(string name) =>
        !NeverEnd.Contains(name) && !GameOptimizer.GameProcesses.Contains(name, StringComparer.OrdinalIgnoreCase);

    private static string? WhyNot(string name) =>
        NeverEnd.Contains(name) ? "Part of Windows, your security or an anti-cheat"
        : GameOptimizer.GameProcesses.Contains(name, StringComparer.OrdinalIgnoreCase) ? "A game — close it from the game"
        : null;

    /// <summary>Closes every process of an app in this session: politely first (like clicking X), then forcefully.</summary>
    public static async Task<int> EndAsync(string name)
    {
        if (!CanEnd(name)) return 0;
        var session = Process.GetCurrentProcess().SessionId;
        var procs = Process.GetProcessesByName(name).Where(p => { try { return p.SessionId == session; } catch { return false; } }).ToList();
        foreach (var p in procs) { try { p.CloseMainWindow(); } catch { } }
        await Task.Delay(1500).ConfigureAwait(false);
        int ended = 0;
        foreach (var p in procs)
        {
            using (p)
            {
                try
                {
                    if (!p.HasExited) { p.Kill(); p.WaitForExit(3000); }
                    ended++;
                }
                catch { }
            }
        }
        return ended;
    }
}

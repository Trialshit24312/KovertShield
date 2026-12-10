using System.Diagnostics;
using KovertShield.Core.Native;
using KovertShield.Core.Security;
using KovertShield.Core.Util;

namespace KovertShield.Core.Scanning.Modules;

/// <summary>Scans running processes, their command lines, loaded DLLs and network activity.</summary>
public sealed class MemoryModule : IScanModule
{
    public string Name => "Memory & processes";
    public string Description => "Running programs, loaded DLLs, command lines, network";

    private static readonly HashSet<string> NoImageOk = new(StringComparer.OrdinalIgnoreCase)
        { "System", "Idle", "System Idle Process", "Registry", "Memory Compression", "Secure System", "vmmem", "vmmemWSL", "MemCompression" };

    public async Task RunAsync(ScanContext ctx)
    {
        ctx.Report("Listing processes");
        var json = await PowerShell.JsonAsync(
            "Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine",
            TimeSpan.FromMinutes(1), ctx.Token);
        var procs = json.Items().Select(e => new
        {
            Pid = (int)(e.Long("ProcessId") ?? 0),
            Parent = (int)(e.Long("ParentProcessId") ?? 0),
            Name = e.Str("Name") ?? "",
            Path = e.Str("ExecutablePath"),
            Cmd = e.Str("CommandLine"),
        }).Where(p => p.Pid > 4).ToList();

        if (procs.Count == 0)
        {
            foreach (var p in Process.GetProcesses())
            {
                using (p) procs.Add(new { Pid = p.Id, Parent = 0, Name = p.ProcessName + ".exe", Path = ProcessUtil.ImagePath(p.Id), Cmd = (string?)null });
            }
        }

        var self = Environment.ProcessId;
        procs.RemoveAll(p => p.Pid == self || p.Parent == self); // our own PowerShell/reg helpers
        var net = NetTable.ActiveInternetConnectionsByPid();
        int i = 0;
        foreach (var p in procs)
        {
            ctx.Token.ThrowIfCancellationRequested();
            ctx.Report(p.Name, ++i * 100.0 / procs.Count);
            var path = p.Path ?? ProcessUtil.ImagePath(p.Pid);

            if (string.IsNullOrEmpty(path))
                continue; // protected/system process we can't open

            if (!File.Exists(path) && !NoImageOk.Contains(p.Name))
            {
                var pid = p.Pid;
                ctx.Add(new Finding
                {
                    Key = $"mem:nofile:{path}".ToLowerInvariant(), Area = ScanArea.Memory, Severity = Severity.High,
                    Title = $"{p.Name} is running from a file that was deleted",
                    Detail = "Malware often deletes its own file after starting to avoid scanners.",
                    Location = path,
                    Fix = new FixAction("Stop process", _ => Task.FromResult(Kill(pid))),
                });
                continue;
            }

            // Process hollowing: a signed .NET Framework tool started with no arguments is a husk running someone else's code.
            if (CommandLine.IsDotNetFrameworkTool(path) && CommandLine.HasNoArguments(p.Cmd, path))
            {
                var pid = p.Pid;
                var parent = procs.FirstOrDefault(x => x.Pid == p.Parent);
                var parentPath = parent?.Path ?? (p.Parent > 0 ? ProcessUtil.ImagePath(p.Parent) : null);
                var hasNet = net.ContainsKey(p.Pid);
                var reasons = new List<string> { $"{p.Name} is a .NET Framework build/registration tool, but it's running with no arguments" };
                if (hasNet) reasons.Add($"It has {Fmt.Count(net[p.Pid], "active internet connection")} — these tools never need the internet");
                if (parentPath is not null) reasons.Add($"Started by {parentPath}");
                else reasons.Add("The program that started it has already exited (typical of loaders)");
                if (parentPath is not null && KnownLocations.IsUserWritable(parentPath))
                {
                    reasons.Add("…which lives in a user-writable folder");
                    ctx.Evidence.Add(parentPath, SignalKind.Injection, 45, $"Started {p.Name} empty to hollow it out (process hollowing loader)");
                }
                ctx.Add(new Finding
                {
                    Key = $"mem:hollow:{p.Name}:{p.Pid}".ToLowerInvariant(), Area = ScanArea.Memory,
                    Severity = hasNet || parentPath is null || KnownLocations.IsUserWritable(parentPath ?? "") ? Severity.Critical : Severity.High, Score = hasNet ? 95 : 75,
                    Title = $"Hijacked Windows tool: {p.Name} is running hidden malware (process hollowing)",
                    Detail = "Stealers and RATs (AgentTesla, Snake Keylogger, XWorm, Lumma…) start a trusted Microsoft program and swap its code for their own, so the " +
                             "malware looks like Windows. Stop it, then run a Full scan to remove the loader that started it.",
                    Location = path, Reasons = reasons,
                    Fix = new FixAction("Stop process", _ => Task.FromResult(Kill(pid))),
                });
                continue;
            }

            var ev = ctx.Evidence.For(path);
            ev.AddPid(p.Pid);
            ev.Add(new Signal(SignalKind.Running, W.Running, "Currently running"));
            if (net.TryGetValue(p.Pid, out var conns))
                ev.Add(new Signal(SignalKind.Network, W.Network, $"Has {Fmt.Count(conns, "active internet connection")}"));

            var sus = CommandLine.Suspicious(p.Cmd);
            if (sus.Count > 0 && !(p.Cmd ?? "").Contains("KovertShield", StringComparison.OrdinalIgnoreCase))
            {
                var pid = p.Pid;
                var (_, payload) = CommandLine.Parse(p.Cmd);
                var target = payload is not null && File.Exists(payload) ? payload : path;
                ctx.Evidence.Add(target, SignalKind.SuspiciousCommandLine, W.SuspiciousCmd, "Running with: " + string.Join("; ", sus));
                ctx.Evidence.For(target).AddPid(pid);
                if (target == path && FileTrust.Check(path).IsMicrosoft)
                {
                    // e.g. powershell.exe itself — the command line is the threat, not the file.
                    ctx.Add(new Finding
                    {
                        Key = $"mem:cmd:{p.Name}:{(p.Cmd ?? "").GetHashCode()}", Area = ScanArea.Memory,
                        Severity = sus.Count >= 2 ? Severity.High : Severity.Medium,
                        Title = $"{p.Name} is running a suspicious command",
                        Detail = Trim(p.Cmd, 300), Location = path, Reasons = sus,
                        Fix = new FixAction("Stop process", _ => Task.FromResult(Kill(pid))),
                    });
                }
            }

            // DLL side-loading: unsigned DLLs from user-writable folders inside other programs.
            // Side-loading abuses a *signed* program: an unsigned app loading its own unsigned DLLs is judged by its .exe.
            if ((!KnownLocations.IsWindowsDir(path) || KnownLocations.IsUserWritable(path)) && FileTrust.Check(path).IsTrusted)
                InspectModules(ctx, p.Pid, p.Name);
        }
    }

    private static void InspectModules(ScanContext ctx, int pid, string procName)
    {
        try
        {
            using var proc = Process.GetProcessById(pid);
            foreach (ProcessModule m in proc.Modules)
            {
                var f = m.FileName;
                if (string.IsNullOrEmpty(f) || !KnownLocations.IsUserWritable(f)) continue;
                if (!f.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)) continue;
                var sig = FileTrust.Check(f);
                if (sig.IsTrusted) continue;
                // .NET assemblies (NuGet packages, analyzers, plugins) are loaded by the runtime, not by the DLL search
                // order that side-loading abuses.
                if (IsManagedAssembly(f)) continue;
                ctx.Evidence.Add(f, SignalKind.SideloadedDll, W.SideloadedDll, $"Unsigned DLL loaded into {procName} (PID {pid})");
                ctx.Evidence.For(f).AddPid(pid);
            }
        }
        catch { /* access denied / process exited */ }
    }

    internal static bool IsManagedAssembly(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var pe = new System.Reflection.PortableExecutable.PEReader(fs);
            return pe.PEHeaders.CorHeader is not null;
        }
        catch { return false; }
    }

    private static FixResult Kill(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            p.Kill(true);
            return FixResult.Ok($"Stopped process {pid}.");
        }
        catch (ArgumentException) { return FixResult.Ok("Process already exited."); }
        catch (Exception ex) { return FixResult.Fail(ex.Message); }
    }

    private static string Trim(string? s, int n) => s is null ? "" : s.Length <= n ? s : s[..n] + "…";
}

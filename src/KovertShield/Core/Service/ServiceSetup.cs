using KovertShield.Core.Security;
using KovertShield.Core.Util;
using Microsoft.Win32;

namespace KovertShield.Core.Service;

/// <summary>Installs, updates and removes the Kovert Service (Windows service "KovertShield", LocalSystem).</summary>
public static class ServiceSetup
{
    public const string Name = "KovertShield";
    private const string Key = @"SYSTEM\CurrentControlSet\Services\" + Name;

    public static bool IsInstalled
    {
        get
        {
            using var k = Registry.LocalMachine.OpenSubKey(Key);
            return k is not null;
        }
    }

    /// <summary>RUNNING, STOPPED, START_PENDING… or NOT_INSTALLED.</summary>
    public static async Task<string> StateAsync()
    {
        if (!IsInstalled) return "NOT_INSTALLED";
        var r = await Proc.RunAsync(Proc.Sys("sc.exe"), $"query {Name}", TimeSpan.FromSeconds(15));
        // "        STATE              : 4  RUNNING "
        var m = System.Text.RegularExpressions.Regex.Match(r.Output, @"STATE\s*:\s*\d+\s+([A-Z_]+)");
        return m.Success ? m.Groups[1].Value : "UNKNOWN";
    }

    private static async Task<FixResult> Sc(string args)
    {
        var r = await Proc.RunAsync(Proc.Sys("sc.exe"), args, TimeSpan.FromSeconds(30));
        return r.Ok ? FixResult.Ok(r.Output.Trim()) : FixResult.Fail($"sc {args.Split(' ')[0]}: {r.Combined.Trim()}");
    }

    private static async Task<bool> WaitForAsync(string state, TimeSpan timeout)
    {
        var until = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < until)
        {
            if (await StateAsync() == state) return true;
            await Task.Delay(500);
        }
        return false;
    }

    /// <summary>
    /// Copies Kovert Shield into Program Files (admin-only), registers the service to run that copy as LocalSystem at
    /// boot, restarts it on failure, and points its .NET native-library extraction at the locked runtime folder.
    /// </summary>
    public static async Task<FixResult> InstallAsync()
    {
        if (!AppInfo.IsAdmin) return FixResult.Fail("Installing the service needs administrator rights.");
        var (ok, exe, msg) = Installer.EnsureInstalled();
        if (!ok) return FixResult.Fail(msg);
        var bin = $"binPath= \"\\\"{exe}\\\" --service\"";
        var r = IsInstalled
            ? await Sc($"config {Name} {bin} start= auto")
            : await Sc($"create {Name} {bin} start= auto DisplayName= \"Kovert Shield\"");
        if (!r.Success) return r;
        await Sc($"description {Name} \"Kovert Shield real-time protection (Kovert Guard) and privileged actions for the Kovert Shield app.\"");
        await Sc($"failure {Name} reset= 86400 actions= restart/5000/restart/15000/restart/60000");
        await Sc($"failureflag {Name} 1"); // also restart after a deliberate stop with an error code (used after updates)
        try
        {
            using var k = Registry.LocalMachine.OpenSubKey(Key, writable: true);
            k?.SetValue("Environment", new[] { "DOTNET_BUNDLE_EXTRACT_BASE_DIR=" + Path.Combine(AppPaths.Root, "Runtime") }, RegistryValueKind.MultiString);
        }
        catch (Exception ex) { Log.Warn("Couldn't set the service environment: " + ex.Message); }
        var restart = await RestartAsync();
        AuditLog.Write("service.install", "setup", "info", restart.Success ? "Kovert Service installed and running" : "Kovert Service installed; start failed: " + restart.Message,
            new Dictionary<string, string?> { ["exe"] = exe });
        return restart.Success ? FixResult.Ok("Kovert Service is installed and running.") : restart;
    }

    public static async Task<FixResult> RestartAsync()
    {
        if (!IsInstalled) return FixResult.Fail("Kovert Service isn't installed.");
        if (await StateAsync() is "RUNNING" or "START_PENDING")
        {
            await Sc($"stop {Name}");
            await WaitForAsync("STOPPED", TimeSpan.FromSeconds(30));
        }
        var r = await Sc($"start {Name}");
        if (!r.Success && !r.Message.Contains("1056")) return r; // 1056 = already running
        return await WaitForAsync("RUNNING", TimeSpan.FromSeconds(30))
            ? FixResult.Ok("Kovert Service is running.")
            : FixResult.Fail("Kovert Service didn't start — see the Windows event log.");
    }

    public static async Task<FixResult> UninstallAsync()
    {
        if (!IsInstalled) return FixResult.Ok("Kovert Service wasn't installed.");
        await Sc($"stop {Name}");
        await WaitForAsync("STOPPED", TimeSpan.FromSeconds(30));
        var r = await Sc($"delete {Name}");
        AuditLog.Write("service.uninstall", "setup", "info", r.Success ? "Kovert Service removed" : "Remove failed: " + r.Message);
        return r.Success ? FixResult.Ok("Kovert Service was removed. Kovert Guard runs inside the app again.") : r;
    }
}

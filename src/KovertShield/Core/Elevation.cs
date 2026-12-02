using System.ComponentModel;
using System.Diagnostics;
using System.Text.Json;
using System.Text.RegularExpressions;
using KovertShield.Core.Ipc;
using KovertShield.Core.Native;

namespace KovertShield.Core;

/// <summary>
/// Stage 2.5: the app runs as the user. The few things that still need administrator rights get one UAC prompt each:
/// <list type="bullet">
/// <item>protection-lowering service commands (restore from the vault, unblock, Web Shield off, switching Guard off) go
/// through a short-lived elevated helper (<c>--elevated-call</c>) that sends that one command and exits;</item>
/// <item>features not yet moved into the service offer to restart the app as administrator.</item>
/// </list>
/// </summary>
public static class Elevation
{
    /// <summary>The only commands the elevated helper will send.</summary>
    public static readonly string[] HelperCommands = { "vault.restore", "vault.delete", "vault.purge", "webshield.off", "firewall.unblock", "settings.set" };

    public static string ResultDir => Path.Combine(AppPaths.UserData, "Elevated");

    public static Task<JsonElement?> CallElevatedAsync(string cmd, object? args, int timeoutMs) => Task.FromResult<JsonElement?>(null);
    public static Task<int> RunHelperAsync(string[] args) => Task.FromResult(2);

    /// <summary>Raised to restart the app as administrator (the app shuts down only if the new copy actually started).</summary>
    public static event Func<ProcessStartInfo, bool>? RestartRequested;

    /// <summary>Restarts the app elevated. False if the user said no to the prompt (or nothing handled the request).</summary>
    public static bool RestartAsAdmin() =>
        Environment.ProcessPath is { } exe && RestartRequested?.Invoke(new ProcessStartInfo(exe, "--elevated-restart")
        {
            UseShellExecute = true, Verb = "runas", WorkingDirectory = Path.GetDirectoryName(exe)!,
        }) == true;
}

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

    /// <summary>App side: run one refused command again through the elevated helper (one UAC prompt).</summary>
    public static async Task<JsonElement?> CallElevatedAsync(string cmd, object? args, int timeoutMs)
    {
        if (!HelperCommands.Contains(cmd)) throw new IpcException(IpcServer.NeedsAdmin);
        var token = Guid.NewGuid().ToString("N");
        Directory.CreateDirectory(ResultDir);
        var argsFile = Path.Combine(ResultDir, token + ".args.json");
        await File.WriteAllBytesAsync(argsFile, JsonSerializer.SerializeToUtf8Bytes(args, IpcProtocol.Json));
        var psi = new ProcessStartInfo(Installer.InstalledExe, $"--elevated-call {cmd} {token}")
        {
            UseShellExecute = true, Verb = "runas", WorkingDirectory = Installer.InstallDir,
        };
        Process? p;
        try { p = Process.Start(psi); }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            try { File.Delete(argsFile); } catch { }
            throw new IpcException("Administrator access wasn't allowed, so nothing was changed.");
        }
        if (p is null) throw new IpcException("Couldn't start the administrator helper.");
        using (p)
        using (var cts = new CancellationTokenSource(timeoutMs + 120_000))
        {
            try { await p.WaitForExitAsync(cts.Token); }
            catch (OperationCanceledException) { throw new IpcException("The administrator helper didn't finish in time."); }
        }
        var file = Path.Combine(ResultDir, token + ".json");
        if (!File.Exists(file))
            throw new IpcException("The administrator helper finished without a result. If a different account approved the prompt, refresh to see the change.");
        try
        {
            using var doc = JsonDocument.Parse(await File.ReadAllTextAsync(file));
            var root = doc.RootElement;
            if (!root.GetProperty("ok").GetBoolean()) throw new IpcException(root.GetProperty("error").GetString() ?? "The service refused the request.");
            return root.TryGetProperty("data", out var d) && d.ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined) ? d.Clone() : null;
        }
        finally
        {
            try { File.Delete(file); } catch { }
            try { File.Delete(argsFile); } catch { }
        }
    }

    private static readonly Regex TokenRx = new("^[0-9a-f]{32}$", RegexOptions.Compiled);

    /// <summary>
    /// Helper side (elevated): <c>--elevated-call &lt;command&gt; &lt;token&gt;</c>. The arguments are in the app's own
    /// folder (<c>&lt;token&gt;.args.json</c>), read only through a link-free path.
    /// </summary>
    public static async Task<int> RunHelperAsync(string[] args)
    {
        if (args.Length < 3 || !HelperCommands.Contains(args[1]) || !TokenRx.IsMatch(args[2]) || !AppInfo.IsAdmin) return 2;
        JsonElement? request;
        try
        {
            if (!SecureFile.IsDirectFolder(ResultDir, out _)) return 2;
            var argsFile = new FileInfo(Path.Combine(ResultDir, args[2] + ".args.json"));
            if (!argsFile.Exists || argsFile.Attributes.HasFlag(FileAttributes.ReparsePoint) || argsFile.Length > 64 * 1024) return 2;
            var bytes = await File.ReadAllBytesAsync(argsFile.FullName);
            using var doc = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 16 });
            request = doc.RootElement.ValueKind == JsonValueKind.Null ? null : doc.RootElement.Clone();
        }
        catch { return 2; }

        object result;
        try
        {
            var data = await ServiceClient.CallDirectAsync(args[1], request, 15 * 60_000);
            result = new { ok = true, data };
        }
        catch (Exception ex) { result = new { ok = false, error = ex.Message }; }
        return WriteResult(args[2], result) ? 0 : 3;
    }

    /// <summary>An elevated write into the user's folder: no links on the way, and never over an existing file.</summary>
    private static bool WriteResult(string token, object result)
    {
        try
        {
            Directory.CreateDirectory(ResultDir);
            if (!SecureFile.IsDirectFolder(ResultDir, out _)) return false;
            using var fs = new FileStream(Path.Combine(ResultDir, token + ".json"), FileMode.CreateNew, FileAccess.Write, FileShare.None);
            JsonSerializer.Serialize(fs, result, IpcProtocol.Json);
            return true;
        }
        catch { return false; }
    }

    /// <summary>Raised to restart the app as administrator (the app shuts down only if the new copy actually started).</summary>
    public static event Func<ProcessStartInfo, bool>? RestartRequested;

    /// <summary>Restarts the app elevated. False if the user said no to the prompt (or nothing handled the request).</summary>
    public static bool RestartAsAdmin() =>
        Environment.ProcessPath is { } exe && RestartRequested?.Invoke(new ProcessStartInfo(exe, "--elevated-restart")
        {
            UseShellExecute = true, Verb = "runas", WorkingDirectory = Path.GetDirectoryName(exe)!,
        }) == true;
}

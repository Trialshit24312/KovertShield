using System.Diagnostics;
using System.Text;
using System.Text.Json;

namespace KovertShield.Core.Util;

public sealed record ProcResult(int ExitCode, string Output, string Error)
{
    public bool Ok => ExitCode == 0;
    public string Combined => string.IsNullOrWhiteSpace(Error) ? Output : $"{Output}\n{Error}".Trim();
}

/// <summary>Runs external tools (reg.exe, powercfg, schtasks, MpCmdRun) without a console window.</summary>
public static class Proc
{
    public static async Task<ProcResult> RunAsync(string file, string args, TimeSpan? timeout = null, CancellationToken ct = default)
    {
        var psi = new ProcessStartInfo(file, args)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        Process? p;
        try { p = Process.Start(psi); }
        catch (Exception ex) { return new ProcResult(-1, "", ex.Message); }
        if (p is null) return new ProcResult(-1, "", "Process failed to start");

        using (p)
        {
            var outTask = p.StandardOutput.ReadToEndAsync();
            var errTask = p.StandardError.ReadToEndAsync();
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeout ?? TimeSpan.FromMinutes(2));
            try { await p.WaitForExitAsync(cts.Token); }
            catch (OperationCanceledException)
            {
                try { p.Kill(true); } catch { }
                ct.ThrowIfCancellationRequested();
                return new ProcResult(-1, "", "Timed out");
            }
            return new ProcResult(p.ExitCode, (await outTask).Trim(), (await errTask).Trim());
        }
    }

    public static string Sys(string exe) => Path.Combine(Environment.SystemDirectory, exe);
}

/// <summary>Windows PowerShell 5.1 bridge (Defender, CIM, AppX, firewall cmdlets).</summary>
public static class PowerShell
{
    private static string Exe => Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");

    public static Task<ProcResult> RunAsync(string script, TimeSpan? timeout = null, CancellationToken ct = default)
    {
        var full = "$ProgressPreference='SilentlyContinue';$ErrorActionPreference='Stop';" +
                   "[Console]::OutputEncoding=[Text.Encoding]::UTF8;" + script;
        var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(full));
        return Proc.RunAsync(Exe, $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {encoded}", timeout, ct);
    }

    /// <summary>Runs a script block and returns its output converted to JSON.</summary>
    public static async Task<JsonElement?> JsonAsync(string script, TimeSpan? timeout = null, CancellationToken ct = default)
    {
        var r = await RunAsync($"& {{ {script} }} | ConvertTo-Json -Depth 6 -Compress", timeout, ct);
        if (string.IsNullOrWhiteSpace(r.Output))
        {
            if (!r.Ok && !string.IsNullOrWhiteSpace(r.Error)) Log.Warn($"PowerShell: {FirstLine(r.Error)}");
            return null;
        }
        try
        {
            using var doc = JsonDocument.Parse(r.Output);
            return doc.RootElement.Clone();
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>
    /// PowerShell single-quoted literal. PowerShell also ends single-quoted strings at the typographic quotes
    /// ‘ ’ ‚ ‛ (U+2018–U+201B), so those are doubled too — otherwise a file or registry name containing one could
    /// break out and run code as administrator.
    /// </summary>
    public static string Q(string value)
    {
        var sb = new StringBuilder(value.Length + 2).Append('\'');
        foreach (var c in value)
        {
            sb.Append(c);
            if (c is '\'' or '\u2018' or '\u2019' or '\u201A' or '\u201B') sb.Append(c);
        }
        return sb.Append('\'').ToString();
    }

    public static string FirstLine(string s) => s.Split('\n', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault()?.Trim() ?? s;
}

public static class JsonExt
{
    public static IEnumerable<JsonElement> Items(this JsonElement? e)
    {
        if (e is null) yield break;
        if (e.Value.ValueKind == JsonValueKind.Array)
        {
            foreach (var x in e.Value.EnumerateArray()) yield return x;
        }
        else if (e.Value.ValueKind == JsonValueKind.Object) yield return e.Value;
    }

    public static IEnumerable<JsonElement> Items(this JsonElement e, string name)
    {
        if (e.ValueKind != JsonValueKind.Object || !e.TryGetProperty(name, out var v)) yield break;
        if (v.ValueKind == JsonValueKind.Array)
        {
            foreach (var x in v.EnumerateArray()) yield return x;
        }
        else if (v.ValueKind == JsonValueKind.Object) yield return v;
    }

    public static string? Str(this JsonElement e, string name)
    {
        if (e.ValueKind != JsonValueKind.Object || !e.TryGetProperty(name, out var v)) return null;
        return v.ValueKind switch
        {
            JsonValueKind.String => v.GetString(),
            JsonValueKind.Null or JsonValueKind.Undefined => null,
            _ => v.ToString(),
        };
    }

    public static long? Long(this JsonElement e, string name)
    {
        if (e.ValueKind != JsonValueKind.Object || !e.TryGetProperty(name, out var v)) return null;
        return v.ValueKind switch
        {
            JsonValueKind.Number when v.TryGetInt64(out var l) => l,
            JsonValueKind.Number => (long)v.GetDouble(),
            JsonValueKind.String when long.TryParse(v.GetString(), out var l) => l,
            JsonValueKind.True => 1,
            JsonValueKind.False => 0,
            _ => null,
        };
    }

    public static bool? Bool(this JsonElement e, string name)
    {
        if (e.ValueKind != JsonValueKind.Object || !e.TryGetProperty(name, out var v)) return null;
        return v.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            JsonValueKind.Number => v.GetDouble() != 0,
            JsonValueKind.String when bool.TryParse(v.GetString(), out var b) => b,
            _ => null,
        };
    }

    public static List<string> Strings(this JsonElement e, string name)
    {
        var list = new List<string>();
        if (e.ValueKind != JsonValueKind.Object || !e.TryGetProperty(name, out var v)) return list;
        if (v.ValueKind == JsonValueKind.Array)
        {
            foreach (var x in v.EnumerateArray())
                if (x.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(x.GetString()))
                    list.Add(x.GetString()!);
        }
        else if (v.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(v.GetString()))
            list.Add(v.GetString()!);
        return list;
    }
}

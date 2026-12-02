using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace KovertShield.Core.Ipc;

/// <summary>Wire format: one JSON object per line. Requests name an allow-listed command; responses carry data or an error.</summary>
public static class IpcProtocol
{
    public const string PipeName = "KovertShield";
    public const int MaxMessage = 4 * 1024 * 1024;
    public static readonly TimeSpan IdleTimeout = TimeSpan.FromSeconds(15);
    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern bool GetNamedPipeClientProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out uint pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern bool GetNamedPipeServerProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out uint pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern bool ProcessIdToSessionId(uint pid, out uint session);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [DllImport("advapi32.dll", SetLastError = true)]
    internal static extern bool RevertToSelf();

    /// <summary>
    /// The user a process runs as, read from its own token. The service identifies callers this way instead of
    /// impersonating them over the pipe: an impersonation token left on a thread-pool thread makes every later file
    /// open, DLL load and assembly load on that thread fail ("required impersonation level was not provided").
    /// </summary>
    internal static (string? Sid, string? Name) UserOf(uint pid)
    {
        const uint QueryLimited = 0x1000, TokenQuery = 0x0008;
        var proc = OpenProcess(QueryLimited, false, pid);
        if (proc == IntPtr.Zero) return (null, null);
        try
        {
            if (!OpenProcessToken(proc, TokenQuery, out var token)) return (null, null);
            try
            {
                using var id = new System.Security.Principal.WindowsIdentity(token);
                string? name = null;
                try { name = id.Name; } catch { }
                return (id.User?.Value, name);
            }
            finally { CloseHandle(token); }
        }
        finally { CloseHandle(proc); }
    }

    /// <summary>Reads newline-terminated messages from one connection, refusing anything longer than <see cref="MaxMessage"/>.</summary>
    internal sealed class LineReader(Stream s)
    {
        private readonly byte[] _buf = new byte[64 * 1024];
        private int _start, _end;

        public async Task<string?> ReadLineAsync(CancellationToken ct)
        {
            var line = new MemoryStream();
            while (true)
            {
                if (_start == _end)
                {
                    _start = 0;
                    _end = await s.ReadAsync(_buf, ct);
                    if (_end == 0) return line.Length == 0 ? null : Encoding.UTF8.GetString(line.ToArray());
                }
                var nl = Array.IndexOf(_buf, (byte)'\n', _start, _end - _start);
                var stop = nl < 0 ? _end : nl;
                line.Write(_buf, _start, stop - _start);
                if (line.Length > MaxMessage) throw new InvalidDataException("Message too large.");
                _start = nl < 0 ? _end : nl + 1;
                if (nl >= 0) return Encoding.UTF8.GetString(line.ToArray());
            }
        }
    }

    internal static async Task WriteLineAsync(Stream s, object value, CancellationToken ct)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(value, Json);
        if (bytes.Length > MaxMessage) throw new InvalidDataException("Response too large.");
        await s.WriteAsync(bytes, ct);
        await s.WriteAsync("\n"u8.ToArray(), ct);
        await s.FlushAsync(ct);
    }

    private static readonly Dictionary<(string, long, DateTime), string> HashCache = new();

    /// <summary>SHA-256 of a file, cached by (path, size, modified time) — the exe is ~100 MB.</summary>
    internal static string? HashOf(string? path)
    {
        if (path is null) return null;
        try
        {
            var fi = new FileInfo(path);
            if (!fi.Exists) return null;
            var key = (path.ToLowerInvariant(), fi.Length, fi.LastWriteTimeUtc);
            lock (HashCache) if (HashCache.TryGetValue(key, out var h)) return h;
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var hash = Convert.ToHexString(SHA256.HashData(fs));
            lock (HashCache) HashCache[key] = hash;
            return hash;
        }
        catch { return null; }
    }
}

public sealed class IpcRequest
{
    public int Id { get; set; }
    public string Cmd { get; set; } = "";
    public JsonElement? Args { get; set; }
}

public sealed class IpcResponse
{
    public int Id { get; set; }
    public bool Ok { get; set; }
    public JsonElement? Data { get; set; }
    public string? Error { get; set; }
}

public sealed record IpcCaller(int Pid, string? Image, string? UserSid, string? UserName);

public sealed class IpcException(string message) : Exception(message);

/// <summary>
/// The service side of the pipe. Only callers whose program is byte-for-byte Kovert Shield itself are served, and they
/// can only run the registered (allow-listed) commands. Every connection and command is written to the audit log.
/// </summary>
public sealed class IpcServer : IDisposable
{
    private readonly Dictionary<string, Func<JsonElement?, IpcCaller, Task<object?>>> _handlers = new(StringComparer.Ordinal);
    private readonly CancellationTokenSource _cts = new();
    private readonly string _ownExe;
    private int _first = 1;

    public IpcServer(string ownExe) => _ownExe = ownExe;

    public void Handle(string cmd, Func<JsonElement?, IpcCaller, Task<object?>> handler) => _handlers[cmd] = handler;

    private readonly TaskCompletionSource _firstCreated = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public void Start()
    {
        _ = Task.Run(() => AcceptLoopAsync(_cts.Token));
        for (int i = 0; i < 3; i++)
            _ = Task.Run(async () => { await _firstCreated.Task; await AcceptLoopAsync(_cts.Token); });
    }

    public void Dispose() => _cts.Cancel();

    private static PipeSecurity Security()
    {
        var sec = new PipeSecurity();
        sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
        sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.InteractiveSid, null), PipeAccessRights.ReadWrite, AccessControlType.Allow));
        return sec;
    }

    private async Task AcceptLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            NamedPipeServerStream pipe;
            try
            {
                // The very first instance claims the name: if another program already created a pipe with our name
                // (squatting, to impersonate the service), this fails instead of silently sharing it.
                var options = PipeOptions.Asynchronous | (Interlocked.Exchange(ref _first, 0) == 1 ? PipeOptions.FirstPipeInstance : 0);
                pipe = NamedPipeServerStreamAcl.Create(IpcProtocol.PipeName, PipeDirection.InOut, 8, PipeTransmissionMode.Byte, options, 0, 0, Security());
                _firstCreated.TrySetResult();
            }
            catch (Exception ex)
            {
                AuditLog.Write("ipc.pipe-error", "service", "high", "Couldn't create the service pipe: " + ex.Message);
                Log.Error("Kovert Service pipe", ex);
                try { await Task.Delay(5000, ct); } catch { return; }
                continue;
            }
            using (pipe)
            {
                try
                {
                    await pipe.WaitForConnectionAsync(ct);
                    await ServeAsync(pipe, ct);
                }
                catch (OperationCanceledException) { return; }
                catch (Exception ex) { Log.Warn("Kovert Service connection: " + ex.Message); }
            }
        }
    }

    private async Task ServeAsync(NamedPipeServerStream pipe, CancellationToken ct)
    {
        IpcProtocol.GetNamedPipeClientProcessId(pipe.SafePipeHandle, out var pid);
        var image = Native.ProcessUtil.ImagePath((int)pid);
        var trusted = image is not null && IpcProtocol.HashOf(image) is { } h && h == IpcProtocol.HashOf(_ownExe);

        using var idle = CancellationTokenSource.CreateLinkedTokenSource(ct);
        idle.CancelAfter(IpcProtocol.IdleTimeout);
        var reader = new IpcProtocol.LineReader(pipe);
        var first = await reader.ReadLineAsync(idle.Token);
        if (first is null) return;

        // Identity of the user on the other end, from the (verified) client process's own token.
        IpcProtocol.RevertToSelf(); // belt and braces: never handle a request with someone else's token
        var (sid, name) = IpcProtocol.UserOf(pid);
        var caller = new IpcCaller((int)pid, image, sid, name);

        if (!trusted)
        {
            AuditLog.Write("ipc.rejected", "service", "high", "Refused a connection from a program that isn't Kovert Shield",
                new Dictionary<string, string?> { ["pid"] = pid.ToString(), ["image"] = image, ["user"] = name });
            await IpcProtocol.WriteLineAsync(pipe, new IpcResponse { Ok = false, Error = "unauthorized" }, ct);
            return;
        }

        var line = first;
        while (line is not null)
        {
            IpcResponse resp;
            IpcRequest? req = null;
            try
            {
                req = JsonSerializer.Deserialize<IpcRequest>(line, IpcProtocol.Json) ?? throw new InvalidDataException("Empty request.");
                if (!_handlers.TryGetValue(req.Cmd, out var handler)) throw new IpcException($"Unknown command \"{req.Cmd}\".");
                var data = await handler(req.Args, caller);
                resp = new IpcResponse { Id = req.Id, Ok = true, Data = data is null ? null : JsonSerializer.SerializeToElement(data, IpcProtocol.Json) };
            }
            catch (Exception ex) when (ex is IpcException or JsonException or InvalidDataException or ArgumentException or KeyNotFoundException)
            {
                resp = new IpcResponse { Id = req?.Id ?? 0, Ok = false, Error = ex.Message };
            }
            if (req is not null && req.Cmd is not ("ping" or "status" or "events.list"))
                AuditLog.Write("ipc.command", "service", "info", req.Cmd,
                    new Dictionary<string, string?> { ["user"] = name, ["ok"] = resp.Ok.ToString(), ["error"] = resp.Error });
            await IpcProtocol.WriteLineAsync(pipe, resp, ct);

            idle.CancelAfter(IpcProtocol.IdleTimeout);
            try { line = await reader.ReadLineAsync(idle.Token); }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return; }
        }
    }
}

/// <summary>
/// The UI side. Connects only to the genuine service: the pipe's server must be running in session 0 (services only)
/// from the protected Program Files copy of Kovert Shield.
/// </summary>
public static class ServiceClient
{
    private static int _nextId;

    public static async Task<JsonElement?> CallAsync(string cmd, object? args = null, int timeoutMs = 8000, CancellationToken ct = default)
    {
        using var pipe = new NamedPipeClientStream(".", IpcProtocol.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeoutMs);
        await pipe.ConnectAsync(timeoutMs, cts.Token);
        VerifyServer(pipe);
        var id = Interlocked.Increment(ref _nextId);
        await IpcProtocol.WriteLineAsync(pipe, new { id, cmd, args }, cts.Token);
        var line = await new IpcProtocol.LineReader(pipe).ReadLineAsync(cts.Token) ?? throw new IpcException("The service closed the connection.");
        var resp = JsonSerializer.Deserialize<IpcResponse>(line, IpcProtocol.Json) ?? throw new IpcException("Empty response.");
        if (!resp.Ok) throw new IpcException(resp.Error ?? "The service refused the request.");
        return resp.Data;
    }

    public static async Task<T?> CallAsync<T>(string cmd, object? args = null, int timeoutMs = 8000, CancellationToken ct = default)
    {
        var data = await CallAsync(cmd, args, timeoutMs, ct);
        return data is { } d ? d.Deserialize<T>(IpcProtocol.Json) : default;
    }

    private static void VerifyServer(NamedPipeClientStream pipe)
    {
        if (!IpcProtocol.GetNamedPipeServerProcessId(pipe.SafePipeHandle, out var pid)) throw new IpcException("Can't identify the service.");
        if (!IpcProtocol.ProcessIdToSessionId(pid, out var session) || session != 0)
            throw new IpcException("The pipe isn't owned by a Windows service — refusing to talk to it.");
        var image = Native.ProcessUtil.ImagePath((int)pid);
        if (!string.Equals(image, Installer.InstalledExe, StringComparison.OrdinalIgnoreCase))
            throw new IpcException($"The pipe is served by {image ?? "an unknown program"}, not Kovert Shield's service.");
    }

    /// <summary>True if the service answers (and is the genuine one). Never throws.</summary>
    public static async Task<bool> IsAvailableAsync(int timeoutMs = 1500)
    {
        try { await CallAsync("ping", null, timeoutMs); return true; }
        catch { return false; }
    }
}

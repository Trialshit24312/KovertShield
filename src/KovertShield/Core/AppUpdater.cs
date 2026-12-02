using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using KovertShield.Core.Mvvm;
using KovertShield.Core.Security;

namespace KovertShield.Core;

/// <summary>What the newest published build is (version.json, published next to KovertShield.exe on every release).</summary>
public sealed record UpdateInfo(Version Version, string Sha256, long Size, string Notes, DateTime Published, string DownloadUrl)
{
    public string VersionText => $"v{Version.Major}.{Version.Minor}.{Version.Build}";
}

/// <summary>
/// In-app updates. Every build that passes CI is published as the "latest" GitHub release with KovertShield.exe and a
/// version.json manifest (version + SHA-256). The app checks it on start and every few hours, downloads the new exe,
/// verifies its SHA-256, swaps it in place and restarts — keeping the old exe until the new one has started.
/// </summary>
public sealed class AppUpdater : ObservableBase
{
    public static AppUpdater Instance { get; } = new();

    private UpdateInfo? _available;
    private string _status = "";
    private bool _busy;
    private double _progress;

    public static string ManifestUrl => $"https://github.com/{AppInfo.GitHubOwner}/{AppInfo.GitHubRepo}/releases/download/latest/version.json";
    public static string ExeUrl => $"https://github.com/{AppInfo.GitHubOwner}/{AppInfo.GitHubRepo}/releases/download/latest/KovertShield.exe";

    public UpdateInfo? Available { get => _available; private set { if (Set(ref _available, value)) { OnPropertyChanged(nameof(HasUpdate)); OnPropertyChanged(nameof(Headline)); } } }
    public bool HasUpdate => Available is not null;
    public string Status { get => _status; private set => Set(ref _status, value); }
    public bool Busy { get => _busy; private set => Set(ref _busy, value); }
    public double Progress { get => _progress; private set => Set(ref _progress, value); }
    public string Headline => Available is null ? "" : $"Kovert Shield {Available.VersionText} is ready to install";
    public DateTime? LastChecked { get; private set; }

    private static HttpClient NewClient(TimeSpan timeout)
    {
        var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = true }) { Timeout = timeout };
        http.DefaultRequestHeaders.UserAgent.ParseAdd($"KovertShield/{AppInfo.VersionText}");
        return http;
    }

    /// <summary>Looks for a newer build. Returns it (and sets <see cref="Available"/>) or null when up to date / offline.</summary>
    public async Task<UpdateInfo?> CheckAsync(CancellationToken ct = default)
    {
        try
        {
            using var http = NewClient(TimeSpan.FromSeconds(20));
            var stamp = "?t=" + DateTime.UtcNow.Ticks;
            var json = await http.GetByteArrayAsync(ManifestUrl + stamp, ct);
            string? sig = null;
            try { sig = await http.GetStringAsync(ManifestUrl + ".sig" + stamp, ct); } catch (HttpRequestException) { }
            // Only a manifest signed with Kovert Shield's release key is trusted: it carries the SHA-256 of the exe.
            if (!ReleaseSignature.Verify(json, sig))
            {
                Log.Warn("Update check: version.json isn't signed with Kovert Shield's release key — ignored.");
                Ui.Post(() => { Available = null; Status = "The published update isn't signed, so it was ignored."; });
                return null;
            }
            using var doc = JsonDocument.Parse(json);
            var r = doc.RootElement;
            if (!Version.TryParse(r.GetProperty("version").GetString(), out var v)) return null;
            var info = new UpdateInfo(v,
                r.GetProperty("sha256").GetString() ?? "",
                r.TryGetProperty("size", out var sz) ? sz.GetInt64() : 0,
                r.TryGetProperty("notes", out var n) ? n.GetString() ?? "" : "",
                r.TryGetProperty("published", out var p) && DateTime.TryParse(p.GetString(), out var pd) ? pd : DateTime.UtcNow,
                r.TryGetProperty("url", out var u) && u.GetString() is { Length: > 0 } url ? url : ExeUrl);
            LastChecked = DateTime.Now;
            var newer = IsNewer(info.Version, AppInfo.Version) ? info : null;
            Ui.Post(() =>
            {
                Available = newer;
                Status = newer is null ? $"You're up to date ({AppInfo.VersionText})." : $"{info.VersionText} is available (you have {AppInfo.VersionText}).";
            });
            return newer;
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            Log.Info("Update check skipped: " + ex.Message);
            Ui.Post(() => Status = "Couldn't check for updates (offline?).");
            return null;
        }
    }

    public static bool IsNewer(Version candidate, Version current) =>
        new Version(candidate.Major, candidate.Minor, Math.Max(0, candidate.Build)) > new Version(current.Major, current.Minor, Math.Max(0, current.Build));

    /// <summary>Downloads, verifies and installs the update, then restarts Kovert Shield. Returns only on failure.</summary>
    public async Task<FixResult> InstallAsync(bool startInBackground = false, CancellationToken ct = default)
    {
        var info = Available ?? await CheckAsync(ct);
        if (info is null) return FixResult.Ok("Kovert Shield is already up to date.");
        var exe = Environment.ProcessPath;
        if (exe is null || !exe.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            return FixResult.Fail("This copy can't update itself (not running as KovertShield.exe).");
        if (info.Sha256.Length != 64) return FixResult.Fail("The update has no checksum, so it wasn't installed.");

        Ui.Post(() => { Busy = true; Progress = 0; Status = $"Downloading {info.VersionText}…"; });
        var dir = Path.GetDirectoryName(exe)!;
        var staged = Path.Combine(AppPaths.Temp, $"KovertShield-{info.Version}.exe");
        try
        {
            Directory.CreateDirectory(AppPaths.Temp);
            using (var http = NewClient(TimeSpan.FromMinutes(10)))
            using (var resp = await http.GetAsync(info.DownloadUrl, HttpCompletionOption.ResponseHeadersRead, ct))
            {
                resp.EnsureSuccessStatusCode();
                var total = resp.Content.Headers.ContentLength ?? info.Size;
                await using var src = await resp.Content.ReadAsStreamAsync(ct);
                await using var dst = File.Create(staged);
                var buf = new byte[1 << 16];
                long read = 0;
                int n;
                while ((n = await src.ReadAsync(buf, ct)) > 0)
                {
                    await dst.WriteAsync(buf.AsMemory(0, n), ct);
                    read += n;
                    if (total > 0) { var pct = read * 100.0 / total; Ui.Post(() => Progress = pct); }
                }
            }

            Ui.Post(() => Status = "Verifying…");
            string hash;
            await using (var fs = File.OpenRead(staged)) hash = Convert.ToHexString(await SHA256.HashDataAsync(fs, ct));
            if (!hash.Equals(info.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                File.Delete(staged);
                return Done(FixResult.Fail("The download didn't match its checksum, so it was thrown away. Nothing changed."));
            }

            // Swap: Windows lets a running exe be renamed (not overwritten). Keep the old one until the new one runs.
            var old = Path.Combine(dir, Path.GetFileNameWithoutExtension(exe) + ".old.exe");
            if (File.Exists(old)) File.Delete(old);
            File.Move(exe, old);
            try { File.Move(staged, exe); }
            catch
            {
                File.Move(old, exe); // put the original back
                throw;
            }

            if (InService)
            {
                // Inside the Kovert Service: the caller restarts the service on the new exe once it has answered.
                Log.Success($"Kovert Service updated Kovert Shield {AppInfo.VersionText} → {info.VersionText}.");
                return FixResult.Ok($"Updated to {info.VersionText}.");
            }

            // The Kovert Service only talks to a byte-identical copy of the app, so bring it to the same version.
            if (Service.ServiceSetup.IsInstalled)
            {
                Ui.Post(() => Status = "Updating the Kovert Service…");
                if (!Installer.IsInstalledCopy) Installer.EnsureInstalled();
                var sr = await Service.ServiceSetup.RestartAsync();
                if (!sr.Success) Log.Warn("Kovert Service restart after update: " + sr.Message);
            }

            Log.Success($"Updated Kovert Shield {AppInfo.VersionText} → {info.VersionText}; restarting.");
            Ui.Post(() => Status = "Restarting…");
            Restarting?.Invoke(new ProcessStartInfo(exe, startInBackground ? "--after-update --background" : "--after-update")
            {
                UseShellExecute = true,
                WorkingDirectory = dir,
            });
            return FixResult.Ok($"Updated to {info.VersionText}.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            try { if (File.Exists(staged)) File.Delete(staged); } catch { }
            return Done(FixResult.Fail("Update failed: " + ex.Message));
        }

        FixResult Done(FixResult r)
        {
            Ui.Post(() => { Busy = false; Status = r.Message; });
            (r.Success ? (Action<string>)Log.Success : Log.Warn)(r.Message);
            return r;
        }
    }

    /// <summary>Raised with the start info for the new exe; the app shuts down cleanly, then starts it.</summary>
    public event Action<ProcessStartInfo>? Restarting;

    /// <summary>True in the Kovert Service process (no window to restart; the service manager restarts the service).</summary>
    public static bool InService { get; set; }

    /// <summary>After the Kovert Service installed an update: close this window and open the new installed copy.</summary>
    public void RestartIntoInstalled(bool background = false) =>
        Restarting?.Invoke(new ProcessStartInfo(Installer.InstalledExe, background ? "--after-update --background" : "--after-update")
        {
            UseShellExecute = true,
            WorkingDirectory = Installer.InstallDir,
        });

    /// <summary>Called on start: removes the previous exe left behind by an update.</summary>
    public static void CleanupOldVersion()
    {
        try
        {
            var exe = Environment.ProcessPath;
            if (exe is null) return;
            var old = Path.Combine(Path.GetDirectoryName(exe)!, Path.GetFileNameWithoutExtension(exe) + ".old.exe");
            for (int i = 0; i < 10 && File.Exists(old); i++)
            {
                try { File.Delete(old); }
                catch { Thread.Sleep(500); }
            }
        }
        catch { }
    }
}

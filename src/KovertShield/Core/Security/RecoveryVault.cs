using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using KovertShield.Core.Util;

namespace KovertShield.Core.Security;

public sealed record FixResult(bool Success, string Message)
{
    public static FixResult Ok(string message) => new(true, message);
    public static FixResult Fail(string message) => new(false, message);
}

public enum VaultItemKind { File, RegistryKey, ScheduledTask, AppxPackage, RestoreScript, Note }

public sealed class VaultRecord
{
    public VaultItemKind Kind { get; set; }
    /// <summary>Original path, registry key, task name, package name, or description.</summary>
    public string Original { get; set; } = "";
    /// <summary>Entry inside the zip holding the (scrambled) payload, if any.</summary>
    public string? ZipEntry { get; set; }
    /// <summary>Kind-specific data (attributes, PowerShell restore script, AppX install location...).</summary>
    public Dictionary<string, string> Data { get; set; } = new();
    public long Bytes { get; set; }
    public string? Sha256 { get; set; }
    /// <summary>"aesgcm-1" for encrypted items; null for items saved by versions before December 2026 (XOR-scrambled).</summary>
    public string? Format { get; set; }
    /// <summary>True when the original couldn't be removed (it was only copied).</summary>
    public bool StillPresent { get; set; }
}

public sealed class VaultEntry
{
    public string Id { get; set; } = "";
    public DateTime CreatedAt { get; set; }
    public string Label { get; set; } = "";
    public string Category { get; set; } = "";
    public string Reason { get; set; } = "";
    public string ZipFile { get; set; } = "";
    public bool Restored { get; set; }
    public DateTime? RestoredAt { get; set; }
    public List<VaultRecord> Records { get; set; } = new();

    [JsonIgnore] public long OriginalBytes => Records.Sum(r => r.Bytes);
    [JsonIgnore] public string ZipPath => Path.Combine(AppPaths.Vault, ZipFile);
    [JsonIgnore] public long ZipBytes => File.Exists(ZipPath) ? new FileInfo(ZipPath).Length : 0;
    [JsonIgnore] public string Summary => $"{Records.Count} item(s) · {Fmt.Bytes(OriginalBytes)}";
    [JsonIgnore] public string CreatedText => CreatedAt.ToString("MMM d, yyyy  h:mm tt");
    [JsonIgnore] public string StatusText => Restored ? $"Restored {RestoredAt:MMM d}" : "Backed up";
}

/// <summary>
/// The Recovery Vault. Every change Kovert Shield makes (removing malware, bloatware, junk,
/// registry keys, tasks, exclusions, settings) is first written into a per-action zip.
/// File payloads are encrypted with AES-256-GCM (<see cref="VaultCrypto"/>) and stored as *.kvault, so nothing inside
/// the zip can run, open or import itself, and any change to a backup is detected before it's restored. The index is
/// protected with an HMAC so edits made outside Kovert Shield are noticed.
/// </summary>
public static class RecoveryVault
{
    private static readonly object IndexLock = new();
    private static readonly byte[] Key = "KOVERT-SHIELD::RECOVERY-VAULT::INERT"u8.ToArray();
    private static readonly JsonSerializerOptions JsonOpts = new() { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };

    private static string IndexPath => Path.Combine(AppPaths.Vault, "index.json");
    private static string MacPath => IndexPath + ".mac";

    /// <summary>True if an index that failed its integrity check was set aside during this session.</summary>
    public static bool IndexTampered { get; private set; }

    /// <summary>No MAC yet (index from an older version) is accepted; it gets one on the next save.</summary>
    private static bool IndexMacMatches(byte[] bytes)
    {
        if (!File.Exists(MacPath)) return true;
        try { return File.ReadAllText(MacPath).Trim().Equals(VaultCrypto.IndexMac(bytes), StringComparison.OrdinalIgnoreCase); }
        catch (System.Security.Cryptography.CryptographicException ex)
        {
            Log.Warn("Couldn't check the vault index signature: " + ex.Message);
            return true;
        }
    }

    public static event Action? Changed;

    /// <summary>For changes made elsewhere (by the Kovert Service).</summary>
    public static void NotifyChanged() => Changed?.Invoke();

    public static VaultTransaction Begin(string label, string category, string reason) =>
        new(label, category, reason);

    /// <summary>
    /// For changes to the user's own session made while the app runs as the user (mouse, display, NVIDIA, FiveM): the
    /// admin-only vault isn't writable, and the tweak keeps its own exact undo data, so only the notes are kept (in the log).
    /// </summary>
    public static VaultTransaction BeginNotesOnly(string label, string category, string reason) =>
        new(label, category, reason, notesOnly: true);

    /// <summary>Set by the app when it runs as the user (the vault folder is administrators-only): lists via the Kovert Service.</summary>
    public static Func<List<VaultEntry>>? ListHook { get; set; }

    public static List<VaultEntry> List()
    {
        if (ListHook is { } hook)
        {
            try { return hook(); }
            catch (Exception ex) { Log.Warn("Couldn't list the Recovery Vault through the Kovert Service: " + ex.Message); return new(); }
        }
        lock (IndexLock)
        {
            try
            {
                if (!File.Exists(IndexPath)) return new();
                var bytes = File.ReadAllBytes(IndexPath);
                if (!IndexMacMatches(bytes))
                {
                    var stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss");
                    File.Move(IndexPath, Path.Combine(AppPaths.Vault, $"index.tampered-{stamp}.json"));
                    try { File.Move(MacPath, Path.Combine(AppPaths.Vault, $"index.tampered-{stamp}.mac")); } catch { }
                    IndexTampered = true;
                    Log.Error($"Recovery Vault index was changed outside Kovert Shield; set it aside as index.tampered-{stamp}.json and started a new one.");
                    return new();
                }
                return JsonSerializer.Deserialize<List<VaultEntry>>(bytes, JsonOpts) ?? new();
            }
            catch (Exception ex)
            {
                Log.Error("Vault index unreadable", ex);
                return new();
            }
        }
    }

    internal static void Save(Func<List<VaultEntry>, List<VaultEntry>> mutate)
    {
        lock (IndexLock)
        {
            var list = mutate(List());
            Directory.CreateDirectory(AppPaths.Vault);
            var tmp = IndexPath + ".tmp";
            var bytes = JsonSerializer.SerializeToUtf8Bytes(list, JsonOpts);
            File.WriteAllBytes(tmp, bytes);
            string? mac = null;
            try { mac = VaultCrypto.IndexMac(bytes); }
            catch (System.Security.Cryptography.CryptographicException ex) { Log.Warn("Couldn't sign the vault index: " + ex.Message); }
            File.Move(tmp, IndexPath, true);
            if (mac is not null) File.WriteAllText(MacPath, mac);
        }
        Changed?.Invoke();
    }

    public static long TotalBytes() =>
        Directory.Exists(AppPaths.Vault)
            ? new DirectoryInfo(AppPaths.Vault).EnumerateFiles("*.kvz").Sum(f => f.Length)
            : 0;

    public static FixResult Delete(string id)
    {
        var entry = List().FirstOrDefault(e => e.Id == id);
        if (entry is null) return FixResult.Fail("Backup not found.");
        try { if (File.Exists(entry.ZipPath)) File.Delete(entry.ZipPath); }
        catch (Exception ex) { return FixResult.Fail(ex.Message); }
        Save(l => { l.RemoveAll(e => e.Id == id); return l; });
        return FixResult.Ok($"Deleted backup \"{entry.Label}\".");
    }

    public static int PurgeOlderThan(int days)
    {
        var cutoff = DateTime.Now.AddDays(-days);
        var old = List().Where(e => e.CreatedAt < cutoff).ToList();
        foreach (var e in old) Delete(e.Id);
        return old.Count;
    }

    // ---------------------------------------------------------------- scrambling

    internal static async Task ScrambleCopyAsync(Stream src, Stream dst, CancellationToken ct)
    {
        var buf = new byte[1 << 16];
        long pos = 0;
        int n;
        while ((n = await src.ReadAsync(buf, ct)) > 0)
        {
            for (int i = 0; i < n; i++) buf[i] ^= Key[(pos + i) % Key.Length];
            pos += n;
            await dst.WriteAsync(buf.AsMemory(0, n), ct);
        }
    }

    // ---------------------------------------------------------------- restore

    public static async Task<FixResult> RestoreAsync(string id, CancellationToken ct = default)
    {
        var entry = List().FirstOrDefault(e => e.Id == id);
        if (entry is null) return FixResult.Fail("Backup not found.");
        if (!File.Exists(entry.ZipPath)) return FixResult.Fail("Backup archive is missing from the vault folder.");

        var problems = new List<string>();
        int restored = 0;
        var work = Path.Combine(AppPaths.Temp, "restore-" + entry.Id);
        Directory.CreateDirectory(work);
        try
        {
            using var zip = ZipFile.OpenRead(entry.ZipPath);
            foreach (var rec in entry.Records)
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    var ok = rec.Kind switch
                    {
                        VaultItemKind.File => await RestoreFileAsync(zip, rec, entry.Id, ct),
                        VaultItemKind.RegistryKey => await RestoreRegistryAsync(zip, rec, entry.Id, work, ct),
                        VaultItemKind.ScheduledTask => await RestoreTaskAsync(zip, rec, entry.Id, work, ct),
                        VaultItemKind.AppxPackage => await RestoreAppxAsync(rec, ct),
                        VaultItemKind.RestoreScript => await RestoreScriptAsync(rec, ct),
                        _ => true,
                    };
                    if (ok) restored++;
                    else problems.Add(rec.Original);
                }
                catch (Exception ex)
                {
                    problems.Add($"{rec.Original} ({ex.Message})");
                }
            }
        }
        finally
        {
            try { Directory.Delete(work, true); } catch { }
        }

        Save(l =>
        {
            var e = l.FirstOrDefault(x => x.Id == id);
            if (e is not null) { e.Restored = true; e.RestoredAt = DateTime.Now; }
            return l;
        });

        if (problems.Count == 0)
            return FixResult.Ok($"Restored {restored} item(s) from \"{entry.Label}\".");
        return FixResult.Fail($"Restored {restored} item(s); {problems.Count} need attention: {string.Join("; ", problems.Take(5))}");
    }

    /// <summary>
    /// Decrypts a backup into Kovert Shield's locked temp folder, checks it against the SHA-256 recorded when it was
    /// backed up, and only then copies it to <paramref name="target"/>. A damaged or altered backup is never restored.
    /// </summary>
    private static async Task<bool> ExtractAsync(ZipArchive zip, VaultRecord rec, string entryId, string target, CancellationToken ct)
    {
        var e = rec.ZipEntry is null ? null : zip.GetEntry(rec.ZipEntry);
        if (e is null) return false;
        Directory.CreateDirectory(AppPaths.Temp);
        var tmp = Path.Combine(AppPaths.Temp, "restore-" + Guid.NewGuid().ToString("N") + ".part");
        try
        {
            string sha;
            await using (var src = e.Open())
            await using (var dst = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                sha = rec.Format == VaultCrypto.Format
                    ? await VaultCrypto.DecryptAsync(src, dst, entryId + "/" + rec.ZipEntry, ct)
                    : await LegacyDescrambleAsync(src, dst, ct);
            if (rec.Sha256 is not null && !sha.Equals(rec.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                Log.Warn($"Vault backup of {rec.Original} doesn't match its recorded SHA-256 — not restored.");
                return false;
            }
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            File.Copy(tmp, target, overwrite: true); // a copy (not a move) takes the destination folder's permissions
            return true;
        }
        catch (System.Security.Cryptography.CryptographicException ex)
        {
            Log.Warn($"Vault backup of {rec.Original} failed its integrity check ({ex.Message}) — not restored.");
            return false;
        }
        finally
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
        }
    }

    /// <summary>Backups made before AES-GCM: XOR-scrambled; integrity comes from the recorded SHA-256.</summary>
    private static async Task<string> LegacyDescrambleAsync(Stream src, Stream dst, CancellationToken ct)
    {
        using var sha = System.Security.Cryptography.IncrementalHash.CreateHash(System.Security.Cryptography.HashAlgorithmName.SHA256);
        var buf = new byte[1 << 16];
        long pos = 0;
        int n;
        while ((n = await src.ReadAsync(buf, ct)) > 0)
        {
            for (int i = 0; i < n; i++) buf[i] ^= Key[(pos + i) % Key.Length];
            pos += n;
            sha.AppendData(buf, 0, n);
            await dst.WriteAsync(buf.AsMemory(0, n), ct);
        }
        return Convert.ToHexString(sha.GetHashAndReset());
    }

    private static async Task<bool> RestoreFileAsync(ZipArchive zip, VaultRecord rec, string entryId, CancellationToken ct)
    {
        var target = rec.Original;
        // Never write through a folder link someone swapped in after the file was quarantined.
        var parent = Path.GetDirectoryName(target)!;
        Directory.CreateDirectory(parent);
        if (!Native.SecureFile.IsDirectFolder(parent, out var real))
        {
            Log.Warn($"Restore of {target} refused: the folder now leads to {real ?? "an unknown place"} through a link.");
            return false;
        }
        if (File.Exists(target))
        {
            if (rec.StillPresent || new FileInfo(target).Length == rec.Bytes) return true; // already there
            File.Move(target, target + ".kovert-conflict-" + DateTime.Now.ToString("yyyyMMddHHmmss"));
        }
        if (!await ExtractAsync(zip, rec, entryId, target, ct)) return false;
        if (rec.Data.TryGetValue("attributes", out var a) && int.TryParse(a, out var attrs))
            try { File.SetAttributes(target, (FileAttributes)attrs); } catch { }
        if (rec.Data.TryGetValue("modified", out var m) && DateTime.TryParse(m, out var mt))
            try { File.SetLastWriteTime(target, mt); } catch { }
        return true;
    }

    private static async Task<bool> RestoreRegistryAsync(ZipArchive zip, VaultRecord rec, string entryId, string work, CancellationToken ct)
    {
        var tmp = Path.Combine(work, Guid.NewGuid().ToString("N") + ".reg");
        if (!await ExtractAsync(zip, rec, entryId, tmp, ct)) return false;
        var r = await Proc.RunAsync(Proc.Sys("reg.exe"), $"import \"{tmp}\"", TimeSpan.FromSeconds(60), ct);
        return r.Ok;
    }

    private static async Task<bool> RestoreTaskAsync(ZipArchive zip, VaultRecord rec, string entryId, string work, CancellationToken ct)
    {
        var tmp = Path.Combine(work, Guid.NewGuid().ToString("N") + ".xml");
        if (!await ExtractAsync(zip, rec, entryId, tmp, ct)) return false;
        var r = await Proc.RunAsync(Proc.Sys("schtasks.exe"), $"/Create /TN \"{rec.Original}\" /XML \"{tmp}\" /F", TimeSpan.FromSeconds(60), ct);
        return r.Ok;
    }

    private static async Task<bool> RestoreAppxAsync(VaultRecord rec, CancellationToken ct)
    {
        rec.Data.TryGetValue("installLocation", out var loc);
        rec.Data.TryGetValue("familyName", out var pfn);
        var name = rec.Original;
        var script = $@"
$done = $false
$loc = {PowerShell.Q(loc ?? "")}
if ($loc -and (Test-Path (Join-Path $loc 'AppxManifest.xml'))) {{
  try {{ Add-AppxPackage -Register (Join-Path $loc 'AppxManifest.xml') -DisableDevelopmentMode; $done = $true }} catch {{}}
}}
if (-not $done) {{
  foreach ($p in @(Get-AppxPackage -AllUsers -Name {PowerShell.Q(name)})) {{
    try {{ Add-AppxPackage -Register (Join-Path $p.InstallLocation 'AppxManifest.xml') -DisableDevelopmentMode; $done = $true; break }} catch {{}}
  }}
}}
if ($done) {{ 'OK' }} else {{ 'STORE' }}";
        var r = await PowerShell.RunAsync(script, TimeSpan.FromMinutes(5), ct);
        if (r.Output.Contains("OK")) return true;
        if (!string.IsNullOrEmpty(pfn))
        {
            try { Process.Start(new ProcessStartInfo($"ms-windows-store://pdp/?PFN={pfn}") { UseShellExecute = true }); } catch { }
            Log.Warn($"{name}: Windows had already cleaned up its files, so the Microsoft Store was opened to reinstall it.");
        }
        return false;
    }

    private static async Task<bool> RestoreScriptAsync(VaultRecord rec, CancellationToken ct)
    {
        if (!rec.Data.TryGetValue("script", out var script) || string.IsNullOrWhiteSpace(script)) return true;
        var r = await PowerShell.RunAsync(script, TimeSpan.FromMinutes(3), ct);
        return r.Ok;
    }
}

/// <summary>Builds one vault zip. Dispose without Commit discards it.</summary>
public sealed class VaultTransaction : IAsyncDisposable
{
    private readonly VaultEntry _entry;
    private readonly string _tmpPath;
    private readonly FileStream _stream;
    private readonly ZipArchive _zip;
    private int _counter;
    private bool _committed;

    /// <summary>Records notes only; files, registry keys and tasks aren't backed up (see <see cref="RecoveryVault.BeginNotesOnly"/>).</summary>
    public bool IsNotesOnly { get; }

    internal VaultTransaction(string label, string category, string reason, bool notesOnly = false)
    {
        IsNotesOnly = notesOnly;
        var id = $"{DateTime.Now:yyyyMMdd-HHmmss}-{Guid.NewGuid().ToString("N")[..6]}";
        if (notesOnly)
        {
            _entry = new VaultEntry { Id = id, CreatedAt = DateTime.Now, Label = label, Category = category, Reason = reason };
            _tmpPath = "";
            _stream = null!;
            _zip = null!;
            return;
        }
        AppPaths.Ensure();
        _entry = new VaultEntry
        {
            Id = id,
            CreatedAt = DateTime.Now,
            Label = label,
            Category = category,
            Reason = reason,
            ZipFile = id + ".kvz",
        };
        _tmpPath = Path.Combine(AppPaths.Vault, _entry.ZipFile + ".tmp");
        _stream = new FileStream(_tmpPath, FileMode.Create, FileAccess.ReadWrite, FileShare.None);
        _zip = new ZipArchive(_stream, ZipArchiveMode.Create, leaveOpen: true);
    }

    public string Id => _entry.Id;
    public int Count => _entry.Records.Count;
    public IReadOnlyList<VaultRecord> Records => _entry.Records;

    private string NextEntryName(string folder) => $"{folder}/{Interlocked.Increment(ref _counter):D5}.kvault";

    /// <summary>Encrypts one payload into the zip (AES-256-GCM, bound to this backup and entry name).</summary>
    private async Task<(string name, long bytes, string sha)> WriteScrambledAsync(string folder, Stream source, CancellationToken ct)
    {
        var name = NextEntryName(folder);
        var ze = _zip.CreateEntry(name, CompressionLevel.NoCompression); // ciphertext doesn't compress
        await using var dst = ze.Open();
        var (bytes, sha) = await VaultCrypto.EncryptAsync(source, dst, _entry.Id + "/" + name, ct);
        return (name, bytes, sha);
    }

    /// <summary>Copies a file into the vault (scrambled). Returns the record, or null if unreadable.</summary>
    public Task<VaultRecord?> AddFileAsync(string path, CancellationToken ct = default) => AddFileAsync(path, null, ct);

    /// <summary>
    /// Same, but reads through an already-verified handle, so the backup is of exactly the file that's about to be
    /// deleted (no chance of a link swap between backing up and deleting).
    /// </summary>
    public async Task<VaultRecord?> AddFileAsync(string path, Native.SecureFile.Verified? verified, CancellationToken ct = default)
    {
        if (IsNotesOnly) return null;
        try
        {
            var fi = new FileInfo(path);
            if (!fi.Exists) return null;
            await using var src = verified?.OpenRead() ?? new FileStream(path, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete, 1 << 16, FileOptions.SequentialScan);
            var (name, bytes, sha) = await WriteScrambledAsync("files", src, ct);
            var rec = new VaultRecord
            {
                Kind = VaultItemKind.File,
                Original = fi.FullName,
                ZipEntry = name,
                Format = VaultCrypto.Format,
                Bytes = bytes,
                Sha256 = sha,
                Data =
                {
                    ["attributes"] = ((int)fi.Attributes).ToString(),
                    ["modified"] = fi.LastWriteTime.ToString("o"),
                },
            };
            _entry.Records.Add(rec);
            return rec;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>Exports a registry key (with all values and subkeys) into the vault.</summary>
    public async Task<bool> AddRegistryKeyAsync(string fullKey, CancellationToken ct = default)
    {
        if (IsNotesOnly) return false;
        if (fullKey.Contains('"')) return false; // would break out of reg.exe's quoted argument
        fullKey = Reg.Physical(fullKey); // the user's own hive when the service works for them
        var tmp = Path.Combine(AppPaths.Temp, Guid.NewGuid().ToString("N") + ".reg");
        try
        {
            var r = await Proc.RunAsync(Proc.Sys("reg.exe"), $"export \"{fullKey}\" \"{tmp}\" /y", TimeSpan.FromSeconds(60), ct);
            if (!r.Ok || !File.Exists(tmp)) return false;
            await using var src = File.OpenRead(tmp);
            var (name, bytes, sha) = await WriteScrambledAsync("registry", src, ct);
            _entry.Records.Add(new VaultRecord { Kind = VaultItemKind.RegistryKey, Original = fullKey, ZipEntry = name, Format = VaultCrypto.Format, Bytes = bytes, Sha256 = sha });
            return true;
        }
        finally
        {
            try { File.Delete(tmp); } catch { }
        }
    }

    public async Task<bool> AddScheduledTaskAsync(string taskName, string xmlFile, CancellationToken ct = default)
    {
        if (IsNotesOnly) return false;
        try
        {
            await using var src = File.OpenRead(xmlFile);
            var (name, bytes, sha) = await WriteScrambledAsync("tasks", src, ct);
            _entry.Records.Add(new VaultRecord { Kind = VaultItemKind.ScheduledTask, Original = taskName, ZipEntry = name, Format = VaultCrypto.Format, Bytes = bytes, Sha256 = sha });
            return true;
        }
        catch { return false; }
    }

    public void AddAppx(string packageName, string? familyName, string? installLocation, string? fullName)
    {
        _entry.Records.Add(new VaultRecord
        {
            Kind = VaultItemKind.AppxPackage,
            Original = packageName,
            Data =
            {
                ["familyName"] = familyName ?? "",
                ["installLocation"] = installLocation ?? "",
                ["fullName"] = fullName ?? "",
            },
        });
    }

    /// <summary>Records a PowerShell script that undoes a change (Defender setting, service mode...).</summary>
    public void AddRestoreScript(string description, string script) =>
        _entry.Records.Add(new VaultRecord { Kind = VaultItemKind.RestoreScript, Original = description, Data = { ["script"] = script } });

    public void AddNote(string note) =>
        _entry.Records.Add(new VaultRecord { Kind = VaultItemKind.Note, Original = note });

    public async Task<string> CommitAsync()
    {
        if (IsNotesOnly)
        {
            foreach (var r in _entry.Records) Log.Info($"{_entry.Label}: {r.Original}");
            _committed = true;
            return _entry.Id;
        }
        var manifest = _zip.CreateEntry("manifest.json", CompressionLevel.Optimal);
        await using (var w = new StreamWriter(manifest.Open()))
            await w.WriteAsync(JsonSerializer.Serialize(_entry, new JsonSerializerOptions { WriteIndented = true }));
        var readme = _zip.CreateEntry("README.txt");
        await using (var w = new StreamWriter(readme.Open()))
            await w.WriteAsync("Kovert Shield Recovery Vault backup.\r\nFiles in this archive are encrypted (*.kvault) and cannot run.\r\nOpen Kovert Shield > Recovery Vault > Restore to put them back.\r\n");
        _zip.Dispose();
        await _stream.DisposeAsync();
        File.Move(_tmpPath, _entry.ZipPath, true);
        _committed = true;
        RecoveryVault.Save(l => { l.Insert(0, _entry); return l; });
        Log.Info($"Recovery Vault: saved \"{_entry.Label}\" ({_entry.Summary}).");
        return _entry.Id;
    }

    public async ValueTask DisposeAsync()
    {
        if (_committed || IsNotesOnly) return;
        try { _zip.Dispose(); } catch { }
        try { await _stream.DisposeAsync(); } catch { }
        try { File.Delete(_tmpPath); } catch { }
    }
}

public static class Fmt
{
    public static string Bytes(long b) => b switch
    {
        >= 1L << 30 => $"{b / (double)(1L << 30):0.0} GB",
        >= 1L << 20 => $"{b / (double)(1L << 20):0.0} MB",
        >= 1L << 10 => $"{b / 1024.0:0} KB",
        _ => $"{b} B",
    };
}

using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using KovertShield.Core.Native;
using Microsoft.Win32.SafeHandles;

namespace KovertShield.Core.Scanning;

/// <summary>
/// What a file is right now, read from one handle: its size, write and change times, NTFS file ID and update sequence
/// number (USN). The USN changes with every change to the file and can't be set back by a program, so a file that was
/// swapped and had its timestamps put back still gets a new stamp. Only stamps with a USN are trusted for caching.
/// </summary>
public readonly record struct FileStamp(long Size, long LastWrite, long ChangeTime, string FileId, long Usn)
{
    /// <summary>The volume keeps a change journal, so the stamp can't be faked by resetting timestamps.</summary>
    public bool Strong => Usn > 0 && FileId.Length > 0;

    private const uint FileReadAttributes = 0x80, Synchronize = 0x100000, ShareAll = 7, OpenExisting = 3, BackupSemantics = 0x02000000;
    private const int FileBasicInfo = 0, FileStandardInfo = 1, FileIdInfo = 18;
    private const uint FsctlReadFileUsnData = 0x000900EB;

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle h, int cls, byte[] info, int size);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(SafeFileHandle h, uint code, IntPtr inBuf, int inSize, byte[] outBuf, int outSize, out int returned, IntPtr overlapped);

    public static FileStamp? Read(string path)
    {
        try
        {
            using var h = CreateFileW(@"\\?\" + Path.GetFullPath(path), FileReadAttributes | Synchronize, ShareAll, IntPtr.Zero, OpenExisting, BackupSemantics, IntPtr.Zero);
            if (h.IsInvalid) return null;
            var basic = new byte[40];
            var std = new byte[24];
            if (!GetFileInformationByHandleEx(h, FileBasicInfo, basic, basic.Length) || !GetFileInformationByHandleEx(h, FileStandardInfo, std, std.Length)) return null;
            if (std[21] != 0) return null; // a folder
            var id = new byte[24];
            var fileId = GetFileInformationByHandleEx(h, FileIdInfo, id, id.Length) ? Convert.ToHexString(id) : "";
            long usn = 0;
            var rec = new byte[1024];
            if (DeviceIoControl(h, FsctlReadFileUsnData, IntPtr.Zero, 0, rec, rec.Length, out var got, IntPtr.Zero) && got >= 32)
                usn = BitConverter.ToUInt16(rec, 4) >= 3 && got >= 48 ? BitConverter.ToInt64(rec, 40) : BitConverter.ToInt64(rec, 24);
            return new FileStamp(BitConverter.ToInt64(std, 8), BitConverter.ToInt64(basic, 16), BitConverter.ToInt64(basic, 24), fileId, usn);
        }
        catch { return null; }
    }
}

/// <summary>
/// Remembers each file's SHA-256 and signature check until the file changes, so a second scan doesn't hash and verify
/// every unchanged file again. Entries are tied to a strong <see cref="FileStamp"/>; anything else is never cached.
/// Saved only where non-administrators can't write it (the service's or an elevated app's state folder), so it can't
/// be used to make a file look checked.
/// </summary>
public static class FileCache
{
    /// <param name="ContentKey">Analyzer and rules version the <paramref name="Content"/> signals were worked out with.</param>
    /// <param name="Content">What reading the file found (rule, YARA and behaviour signals); empty for a clean file.</param>
    public sealed record Entry(FileStamp Stamp, string? Sha256, SignatureInfo? Signature, long SignatureCheckedUtcTicks,
        string? ContentKey = null, IReadOnlyList<Signal>? Content = null);

    /// <summary>Bump to throw away every saved entry (a change to how signatures or hashes are worked out).</summary>
    public const int FormatVersion = 3; // 3: signing certificate serial and subject
    /// <summary>
    /// Enough for a whole Full scan: the Dec 15 2026 benchmark PC had 192,000 files to check, and with room for only
    /// 60,000 a second scan found 55,000 of them still remembered and worked out the rest again (13 minutes, not 3).
    /// </summary>
    public const int MaxEntries = 250_000;
    /// <summary>Certificates can be revoked after the fact: signature results are re-checked after a week.</summary>
    public static readonly TimeSpan SignatureLifetime = TimeSpan.FromDays(7);

    private static readonly ConcurrentDictionary<string, Entry> Map = new(StringComparer.OrdinalIgnoreCase);
    private static long _hits, _misses, _uncacheable, _contentHits, _contentMisses;
    private static int _dirty;
    private static bool _loaded;
    private static readonly object LoadLock = new();

    public static long Hits => Interlocked.Read(ref _hits);
    public static long Misses => Interlocked.Read(ref _misses);
    /// <summary>Files on volumes without a change journal (or unreadable): always checked from scratch.</summary>
    public static long Uncacheable => Interlocked.Read(ref _uncacheable);
    public static int Count => Map.Count;
    /// <summary>Files whose contents didn't need reading again (unchanged since the last scan with the same rules).</summary>
    public static long ContentHits => Interlocked.Read(ref _contentHits);
    public static long ContentMisses => Interlocked.Read(ref _contentMisses);

    /// <summary>Swapped out by unit tests.</summary>
    internal static Func<string, FileStamp?> StampOf = FileStamp.Read;

    private static string CachePath => Path.Combine(AppPaths.State, "file-cache.bin");
    /// <summary>Unit tests turn saving and loading off.</summary>
    internal static bool? PersistOverride { get; set; }
    private static bool CanPersist => PersistOverride ?? AppInfo.IsAdmin;

    public static void Clear()
    {
        Map.Clear();
        Interlocked.Exchange(ref _hits, 0);
        Interlocked.Exchange(ref _misses, 0);
        Interlocked.Exchange(ref _uncacheable, 0);
        Interlocked.Exchange(ref _contentHits, 0);
        Interlocked.Exchange(ref _contentMisses, 0);
        Interlocked.Exchange(ref _dirty, 1);
    }

    public static void ClearSignatures()
    {
        foreach (var (k, v) in Map.ToArray()) Map.TryUpdate(k, v with { Signature = null }, v);
    }

    /// <summary>SHA-256 of the file, from the cache when the file hasn't changed since it was last hashed.</summary>
    public static string? Sha256(string path, Func<string, string?> compute)
    {
        EnsureLoaded();
        var before = Stamp(path);
        if (before is not { Strong: true } s) { Interlocked.Increment(ref _uncacheable); using (ScanProfile.Time(ScanProfile.Stage.Hash)) return compute(path); }
        if (Map.TryGetValue(path, out var e) && e.Stamp == s && e.Sha256 is not null) { Interlocked.Increment(ref _hits); return e.Sha256; }
        Interlocked.Increment(ref _misses);
        string? sha;
        using (ScanProfile.Time(ScanProfile.Stage.Hash)) sha = InScope(path) && _fileHash is { } known ? known : compute(path);
        // Only remember it if nothing changed while it was being read.
        if (sha is not null && Fresh(path) == s) Put(path, s, e is not null && e.Stamp == s ? e with { Sha256 = sha } : new Entry(s, sha, null, 0));
        return sha;
    }

    /// <summary>Signature check result, from the cache when the file hasn't changed and the result is under a week old.</summary>
    public static SignatureInfo Signature(string path, Func<string, SignatureInfo> check)
    {
        EnsureLoaded();
        var before = Stamp(path);
        if (before is not { Strong: true } s) { Interlocked.Increment(ref _uncacheable); using (ScanProfile.Time(ScanProfile.Stage.Signature)) return check(path); }
        var now = DateTime.UtcNow.Ticks;
        if (Map.TryGetValue(path, out var e) && e.Stamp == s && e.Signature is not null && now - e.SignatureCheckedUtcTicks < SignatureLifetime.Ticks)
        {
            Interlocked.Increment(ref _hits);
            return e.Signature;
        }
        Interlocked.Increment(ref _misses);
        SignatureInfo sig;
        using (ScanProfile.Time(ScanProfile.Stage.Signature)) sig = check(path);
        if (sig.State != TrustState.Unknown && Fresh(path) == s)
        {
            sig = sig with { Signer = Shared(sig.Signer) };
            Put(path, s, e is not null && e.Stamp == s ? e with { Signature = sig, SignatureCheckedUtcTicks = now } : new Entry(s, null, sig, now));
        }
        return sig;
    }

    /// <summary>
    /// What reading the file's contents found, from the cache when the file hasn't changed and the analyzer and rules
    /// (<paramref name="key"/>) are the same as last time. Hash-list matches aren't part of this: they're checked on
    /// every scan with the cached hash, because those lists change several times a day.
    /// </summary>
    public static IReadOnlyList<Signal> Content(string path, string key, Func<IReadOnlyList<Signal>> analyze)
    {
        EnsureLoaded();
        var before = Stamp(path);
        if (before is not { Strong: true } s) { using (ScanProfile.Time(ScanProfile.Stage.Content)) return analyze(); }
        if (Map.TryGetValue(path, out var e) && e.Stamp == s && e.ContentKey == key && e.Content is not null)
        {
            Interlocked.Increment(ref _contentHits);
            return e.Content;
        }
        Interlocked.Increment(ref _contentMisses);
        IReadOnlyList<Signal> result;
        using (ScanProfile.Time(ScanProfile.Stage.Content)) result = analyze();
        if (Fresh(path) == s)
        {
            IReadOnlyList<Signal> list = result.Count == 0 ? Array.Empty<Signal>() : result.ToList(); // most files: nothing found, one shared empty list
            key = Shared(key)!;
            Put(path, s, e is not null && e.Stamp == s ? e with { ContentKey = key, Content = list } : new Entry(s, null, null, 0, key, list));
        }
        return result;
    }

    // One file's analysis looks the file up three times (hash, signature, contents); each lookup used to open the file
    // and read its stamp again. Inside OneFile the stamp read before the first lookup is reused by the others. A stamp
    // read *after* working something out (to see the file didn't change meanwhile) is always fresh.
    [ThreadStatic] private static string? _filePath;
    [ThreadStatic] private static FileStamp? _fileStamp;
    [ThreadStatic] private static bool _fileStampRead;
    [ThreadStatic] private static string? _fileHash;

    /// <summary>Scope for analysing one file on this thread: its stamp is read once for all lookups.</summary>
    public static FileScope OneFile(string path)
    {
        _filePath = path; _fileStamp = null; _fileStampRead = false; _fileHash = null;
        return default;
    }

    /// <summary>
    /// The SHA-256 of the file being analysed, worked out from bytes already in memory (a program read whole for its
    /// contents), so the hash lookup doesn't open and read the file a second time. Only inside <see cref="OneFile"/>.
    /// </summary>
    public static void KnownHash(string path, string sha)
    {
        if (InScope(path)) _fileHash = sha;
    }

    public readonly struct FileScope : IDisposable
    {
        public void Dispose() { _filePath = null; _fileStamp = null; _fileStampRead = false; _fileHash = null; }
    }

    private static bool InScope(string path) => _filePath is { } p && string.Equals(p, path, StringComparison.OrdinalIgnoreCase);

    private static FileStamp? Stamp(string path)
    {
        if (_fileStampRead && InScope(path)) return _fileStamp;
        return Fresh(path);
    }

    private static FileStamp? Fresh(string path)
    {
        FileStamp? s;
        using (ScanProfile.Time(ScanProfile.Stage.Stamp)) s = StampOf(path);
        if (InScope(path)) { _fileStamp = s; _fileStampRead = true; }
        return s;
    }

    // Tens of thousands of entries carry the same few strings (the content key, "Microsoft Windows" and other signers):
    // keep one copy of each instead of one per file.
    private static readonly ConcurrentDictionary<string, string> Strings = new(StringComparer.Ordinal);

    private static string? Shared(string? s)
    {
        if (s is null) return null;
        if (Strings.TryGetValue(s, out var one)) return one;
        if (Strings.Count >= 4096) return s;
        return Strings.GetOrAdd(s, s);
    }

    private static void Put(string path, FileStamp s, Entry e)
    {
        if (Map.Count >= MaxEntries && !Map.ContainsKey(path))
        {
            // Full: drop a random tenth rather than tracking use order on every hit.
            foreach (var k in Map.Keys.Take(MaxEntries / 10).ToList()) Map.TryRemove(k, out _);
        }
        Map[path] = e;
        Interlocked.Exchange(ref _dirty, 1);
    }

    private static void EnsureLoaded()
    {
        if (_loaded) return;
        lock (LoadLock)
        {
            if (_loaded) return;
            _loaded = true;
            if (!CanPersist) return;
            try
            {
                if (File.Exists(CachePath))
                    using (var fs = File.OpenRead(CachePath))
                        foreach (var (k, v) in Read(fs)) Map.TryAdd(k, v);
            }
            catch (Exception ex) { Log.Warn("File cache unreadable, starting a new one: " + ex.Message); Map.Clear(); }
        }
    }

    /// <summary>Writes the cache if it changed. Called after scans and from Kovert Guard every few minutes.</summary>
    public static void Save()
    {
        if (!CanPersist || !_loaded || Interlocked.Exchange(ref _dirty, 0) == 0) return;
        try
        {
            Directory.CreateDirectory(AppPaths.State);
            var tmp = CachePath + ".tmp";
            using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
                Write(fs, Map.ToArray());
            File.Move(tmp, CachePath, true);
        }
        catch (Exception ex) { Log.Warn("Couldn't save the file cache: " + ex.Message); }
    }

    internal static void Write(Stream s, IEnumerable<KeyValuePair<string, Entry>> entries)
    {
        using var w = new BinaryWriter(s, System.Text.Encoding.UTF8, leaveOpen: true);
        var list = entries.ToList();
        w.Write("KVFC");
        w.Write(FormatVersion);
        w.Write(list.Count);
        foreach (var (path, e) in list)
        {
            w.Write(path);
            w.Write(e.Stamp.Size); w.Write(e.Stamp.LastWrite); w.Write(e.Stamp.ChangeTime); w.Write(e.Stamp.FileId); w.Write(e.Stamp.Usn);
            w.Write(e.Sha256 ?? "");
            w.Write(e.Signature is not null);
            if (e.Signature is { } sig)
            {
                w.Write((int)sig.State); w.Write(sig.Signer ?? ""); w.Write(sig.IsMicrosoft); w.Write(sig.ViaCatalog);
                w.Write(sig.CertSerial ?? ""); w.Write(sig.CertSubject ?? "");
                w.Write(e.SignatureCheckedUtcTicks);
            }
            w.Write(e.ContentKey ?? "");
            var content = e.Content ?? Array.Empty<Signal>();
            w.Write(e.Content is null ? -1 : content.Count);
            foreach (var c in content) { w.Write((int)c.Kind); w.Write(c.Weight); w.Write(c.Reason); }
        }
    }

    internal static List<KeyValuePair<string, Entry>> Read(Stream s)
    {
        var list = new List<KeyValuePair<string, Entry>>();
        using var r = new BinaryReader(s, System.Text.Encoding.UTF8, leaveOpen: true);
        if (r.ReadString() != "KVFC" || r.ReadInt32() != FormatVersion) return list;
        var count = r.ReadInt32();
        if (count < 0 || count > MaxEntries) return list;
        for (int i = 0; i < count; i++)
        {
            var path = r.ReadString();
            var stamp = new FileStamp(r.ReadInt64(), r.ReadInt64(), r.ReadInt64(), r.ReadString(), r.ReadInt64());
            var sha = r.ReadString();
            SignatureInfo? sig = null;
            long checkedAt = 0;
            if (r.ReadBoolean())
            {
                var state = (TrustState)r.ReadInt32();
                var signer = r.ReadString();
                sig = new SignatureInfo(state, signer.Length == 0 ? null : Shared(signer), r.ReadBoolean(), r.ReadBoolean());
                var serial = r.ReadString(); var subject = r.ReadString();
                if (serial.Length > 0) sig = sig with { CertSerial = serial, CertSubject = subject.Length == 0 ? null : Shared(subject) };
                checkedAt = r.ReadInt64();
            }
            var contentKey = r.ReadString();
            var n = r.ReadInt32();
            IReadOnlyList<Signal>? content = null;
            if (n >= 0)
            {
                if (n > 200) return new(); // not something this code wrote
                var signals = n == 0 ? null : new List<Signal>(n);
                for (int j = 0; j < n; j++) signals!.Add(new Signal((SignalKind)r.ReadInt32(), r.ReadInt32(), r.ReadString()));
                content = signals ?? (IReadOnlyList<Signal>)Array.Empty<Signal>();
            }
            list.Add(new(path, new Entry(stamp, sha.Length == 0 ? null : sha, sig, checkedAt, contentKey.Length == 0 ? null : Shared(contentKey), content)));
        }
        return list;
    }
}

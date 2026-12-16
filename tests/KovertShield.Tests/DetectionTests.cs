using System.IO;
using KovertShield.Core;
using KovertShield.Core.Guard;
using KovertShield.Core.Native;
using KovertShield.Core.Scanning;
using KovertShield.Core.Security;
using Xunit;

namespace KovertShield.Tests;

/// <summary>Milestone 3: file cache, bounded/deduplicated alerts, latency metrics, detections, network history.</summary>
[Collection("static-state")]
public class FileCacheTests : IDisposable
{
    private readonly Dictionary<string, FileStamp?> _stamps = new(StringComparer.OrdinalIgnoreCase);
    private int _computed;

    public FileCacheTests()
    {
        FileCache.PersistOverride = false;
        FileCache.StampOf = p => _stamps.TryGetValue(p, out var s) ? s : null;
        FileCache.Clear();
    }

    public void Dispose()
    {
        FileCache.StampOf = FileStamp.Read;
        FileCache.Clear();
    }

    private string? Hash(string p) { _computed++; return "H" + _computed; }

    private static FileStamp Strong(long usn) => new(100, 1, 2, "ID", usn);

    [Fact]
    public void Unchanged_file_is_hashed_once()
    {
        _stamps[@"C:\a.exe"] = Strong(5);
        Assert.Equal("H1", FileCache.Sha256(@"C:\a.exe", Hash));
        Assert.Equal("H1", FileCache.Sha256(@"C:\a.exe", Hash));
        Assert.Equal(1, _computed);
    }

    [Fact]
    public void Changed_usn_means_a_fresh_hash_even_with_the_same_size_and_times()
    {
        _stamps[@"C:\a.exe"] = Strong(5);
        FileCache.Sha256(@"C:\a.exe", Hash);
        _stamps[@"C:\a.exe"] = Strong(6); // swapped, timestamps put back
        Assert.Equal("H2", FileCache.Sha256(@"C:\a.exe", Hash));
    }

    [Fact]
    public void Weak_stamps_are_never_cached()
    {
        _stamps[@"D:\b.exe"] = new FileStamp(100, 1, 2, "ID", 0); // no change journal on that drive
        FileCache.Sha256(@"D:\b.exe", Hash);
        FileCache.Sha256(@"D:\b.exe", Hash);
        Assert.Equal(2, _computed);
    }

    [Fact]
    public void One_file_reads_its_stamp_once_when_everything_is_cached()
    {
        var reads = 0;
        _stamps[@"C:\d.exe"] = Strong(7);
        FileCache.StampOf = p => { reads++; return _stamps.TryGetValue(p, out var s) ? s : null; };
        SignatureInfo Signed(string _) => new(TrustState.Signed, "Contoso", false, false);
        // First scan: works everything out (a stamp before and after each, to see the file didn't change meanwhile).
        using (FileCache.OneFile(@"C:\d.exe"))
        {
            FileCache.Signature(@"C:\d.exe", Signed);
            FileCache.Sha256(@"C:\d.exe", Hash);
            FileCache.Content(@"C:\d.exe", "k", () => Array.Empty<Signal>());
        }
        Assert.Equal(4, reads); // one before, then one after each of the three
        reads = 0;
        // Next scan: all three come from the cache with a single stamp read.
        using (FileCache.OneFile(@"C:\d.exe"))
        {
            Assert.True(FileCache.Signature(@"C:\d.exe", Signed).IsTrusted);
            Assert.Equal("H1", FileCache.Sha256(@"C:\d.exe", Hash));
            FileCache.Content(@"C:\d.exe", "k", () => throw new InvalidOperationException("should be cached"));
        }
        Assert.Equal(1, reads);
        // Outside a scope every lookup reads the stamp, and a changed file is never served from the cache.
        _stamps[@"C:\d.exe"] = Strong(8);
        reads = 0;
        Assert.Equal("H2", FileCache.Sha256(@"C:\d.exe", Hash));
        Assert.Equal(2, reads);
    }

    [Fact]
    public void A_hash_worked_out_from_bytes_in_memory_is_used_without_reading_the_file()
    {
        _stamps[@"C:\e.exe"] = Strong(5);
        using (FileCache.OneFile(@"C:\e.exe"))
        {
            FileCache.KnownHash(@"C:\e.exe", "FROMMEMORY");
            FileCache.KnownHash(@"C:\other.exe", "WRONGFILE"); // only the file being analysed
            Assert.Equal("FROMMEMORY", FileCache.Sha256(@"C:\e.exe", Hash));
        }
        Assert.Equal(0, _computed);
        Assert.Equal("FROMMEMORY", FileCache.Sha256(@"C:\e.exe", Hash)); // cached like any other hash
        // Outside the scope the offer is gone.
        _stamps[@"C:\e.exe"] = Strong(6);
        Assert.Equal("H1", FileCache.Sha256(@"C:\e.exe", Hash));
    }

    [Fact]
    public void Swapped_signed_file_is_checked_again()
    {
        var calls = 0;
        SignatureInfo Check(string _) { calls++; return calls == 1 ? new(TrustState.Signed, "Contoso", false, false) : new(TrustState.Unsigned, null, false, false); }
        _stamps[@"C:\setup.exe"] = Strong(10);
        Assert.True(FileCache.Signature(@"C:\setup.exe", Check).IsTrusted);
        Assert.True(FileCache.Signature(@"C:\setup.exe", Check).IsTrusted); // cached
        _stamps[@"C:\setup.exe"] = Strong(11);
        Assert.False(FileCache.Signature(@"C:\setup.exe", Check).IsTrusted);
        Assert.Equal(2, calls);
    }

    [Fact]
    public void A_file_changed_while_being_read_is_not_cached()
    {
        _stamps[@"C:\c.exe"] = Strong(1);
        FileCache.Sha256(@"C:\c.exe", p => { _stamps[p] = Strong(2); return "partial"; });
        _stamps[@"C:\c.exe"] = Strong(2);
        Assert.Equal("H1", FileCache.Sha256(@"C:\c.exe", Hash));
    }

    [Fact]
    public void Saved_cache_round_trips()
    {
        var entries = new Dictionary<string, FileCache.Entry>
        {
            [@"C:\x.dll"] = new(Strong(9), "ABC", new SignatureInfo(TrustState.Signed, "Microsoft Windows", true, true), 123),
            [@"C:\y.exe"] = new(Strong(3), "DEF", null, 0),
            [@"C:\z.exe"] = new(Strong(4), "GHI", new SignatureInfo(TrustState.Signed, "Contoso", false, false)
                { CertSerial = "0A1B2C", CertSubject = "CN=Contoso, O=Contoso" }, 456),
        };
        var ms = new MemoryStream();
        FileCache.Write(ms, entries);
        ms.Position = 0;
        var back = FileCache.Read(ms).ToDictionary(x => x.Key, x => x.Value);
        Assert.Equal(entries[@"C:\x.dll"], back[@"C:\x.dll"]);
        Assert.Equal(entries[@"C:\y.exe"], back[@"C:\y.exe"]);
        Assert.Equal(entries[@"C:\z.exe"], back[@"C:\z.exe"]);   // the signing certificate is kept, so it isn't read again
        Assert.Equal("0A1B2C", back[@"C:\z.exe"].Signature!.CertSerial);
    }

    [Fact]
    public void Cache_from_another_format_is_ignored()
    {
        var ms = new MemoryStream();
        using (var w = new BinaryWriter(ms, System.Text.Encoding.UTF8, true)) { w.Write("KVFC"); w.Write(FileCache.FormatVersion + 1); w.Write(1); }
        ms.Position = 0;
        Assert.Empty(FileCache.Read(ms));
    }
}

public class GuardQueueTests
{
    [Fact]
    public void Repeats_within_the_window_are_merged()
    {
        var now = new DateTime(2026, 12, 7, 12, 0, 0, DateTimeKind.Utc);
        var keys = new RecentKeys(TimeSpan.FromMinutes(10), 100, () => now);
        Assert.True(keys.TryAdd("File|C:\\x.exe"));
        Assert.False(keys.TryAdd("file|c:\\X.exe"));
        now = now.AddMinutes(11);
        Assert.True(keys.TryAdd("File|C:\\x.exe"));
    }

    [Fact]
    public void Recent_keys_stay_within_capacity()
    {
        var t = DateTime.UtcNow;
        var keys = new RecentKeys(TimeSpan.FromHours(1), 50, () => t = t.AddMilliseconds(1));
        for (int i = 0; i < 500; i++) keys.TryAdd("k" + i);
        Assert.True(keys.Count <= 50);
        Assert.True(keys.TryAdd("k0")); // the oldest went first
        Assert.False(keys.TryAdd("k499"));
    }

    [Fact]
    public void Latency_percentiles()
    {
        var w = new LatencyWindow(100);
        for (int i = 1; i <= 100; i++) w.Add(TimeSpan.FromMilliseconds(i));
        var s = w.Stats();
        Assert.Equal(100, s.Samples);
        Assert.Equal(50, s.P50Ms);
        Assert.Equal(95, s.P95Ms);
        Assert.Equal(100, s.MaxMs);
        for (int i = 0; i < 100; i++) w.Add(TimeSpan.FromSeconds(1)); // window rolls over
        Assert.Equal(1000, w.Stats().P50Ms);
        Assert.Equal(200, w.Stats().Total);
    }

    [Fact]
    public void Metrics_count_drops_and_peaks()
    {
        var m = new GuardMetrics();
        m.QueueSize(10);
        m.QueueSize(4);
        m.Drop();
        m.Suppress();
        m.Files.Add(TimeSpan.FromMilliseconds(400));
        var s = m.Snapshot(3);
        Assert.Equal(10, s.QueuePeak);
        Assert.Equal(3, s.QueueDepth);
        Assert.Equal(1, s.Dropped);
        Assert.Equal(1, s.Suppressed);
        Assert.Contains("400 ms", GuardMetrics.Describe(s));
        Assert.Contains("deferred", GuardMetrics.Describe(s));
        Assert.Equal("", GuardMetrics.Describe(new GuardMetrics().Snapshot(0)));
    }
}

public class DetectionResultTests
{
    [Theory]
    [InlineData(95, Confidence.High)]
    [InlineData(70, Confidence.Medium)]
    [InlineData(20, Confidence.Low)]
    public void Confidence_from_score(int score, Confidence expected) => Assert.Equal(expected, EngineInfo.FromScore(score));

    [Fact]
    public void Known_sample_is_confirmed()
    {
        var ev = new FileEvidence(@"C:\Users\a\Downloads\x.exe");
        ev.Add(new Signal(SignalKind.Unsigned, 10, "Not signed"));
        Assert.Equal(Confidence.Low, ev.ConfidenceFor(30));
        ev.Add(new Signal(SignalKind.KnownBad, 100, "SHA-256 matches a known malware sample"));
        Assert.Equal(Confidence.Confirmed, ev.ConfidenceFor(30));
        var ev2 = new FileEvidence("y") { DefenderThreat = "Trojan:Win32/Test" };
        Assert.Equal(Confidence.Confirmed, ev2.ConfidenceFor(0));
    }

    [Fact]
    public void Finding_and_guard_event_map_to_one_shape()
    {
        var f = new Finding { Key = "file:c:\\x.exe", Area = ScanArea.Heuristics, Severity = Severity.High, Score = 72, Title = "Likely malicious: x.exe", Location = @"C:\x.exe", Reasons = new[] { "a" } };
        var d = Detection.From(f, DateTime.Now);
        Assert.Equal("scan", d.Source);
        Assert.Equal(Confidence.Medium, d.Confidence);
        Assert.Equal(EngineInfo.Version, d.Engine);

        var g = new GuardEvent { Kind = GuardKind.File, Severity = Severity.Critical, Score = 100, Title = "t", Path = @"C:\y.exe", Confidence = Confidence.Confirmed, LatencyMs = 1200 };
        var d2 = Detection.From(g);
        Assert.Equal("guard", d2.Source);
        Assert.Equal(Confidence.Confirmed, d2.Confidence);
        Assert.Equal(1200, d2.LatencyMs);
        Assert.Equal(Confidence.Medium, new GuardEvent { Score = 65 }.Confidence);
    }

    [Fact]
    public void Detection_log_keeps_medium_and_up_newest_first_and_rotates()
    {
        var dir = Path.Combine(Path.GetTempPath(), "kovert-det-" + Guid.NewGuid().ToString("N"));
        DetectionLog.FolderOverride = dir;
        try
        {
            Detection D(int i, Severity s) => new($"id{i}", "guard", "File", s, 70, Confidence.Medium, $"t{i}", "", null, null, new[] { "r" }, "e", "a", DateTime.Now, null);
            DetectionLog.Append(D(0, Severity.Low));
            DetectionLog.Append(D(1, Severity.Medium));
            DetectionLog.Append(D(2, Severity.Critical));
            var list = DetectionLog.Read();
            Assert.Equal(new[] { "id2", "id1" }, list.Select(x => x.Id));

            var big = new string('x', 4000);
            for (int i = 0; i < 700; i++) DetectionLog.Append(D(i + 10, Severity.High) with { Detail = big });
            Assert.True(new FileInfo(DetectionLog.FilePath).Length <= DetectionLog.MaxBytes);
            Assert.True(File.Exists(Path.Combine(dir, "detections.1.jsonl")));
            Assert.Equal("id709", DetectionLog.Read(1)[0].Id);
        }
        finally
        {
            DetectionLog.FolderOverride = null;
            try { Directory.Delete(dir, true); } catch { }
        }
    }
}

[Collection("static-state")]
public class NetworkHistoryTests : IDisposable
{
    public NetworkHistoryTests()
    {
        NetworkHistory.InMemoryOnly = true;
        NetworkHistory.ResetForTest();
    }

    public void Dispose() => NetworkHistory.ResetForTest();

    [Theory]
    [InlineData("8.8.8.8", true)]
    [InlineData("2606:4700:4700::1111", true)]
    [InlineData("::ffff:1.1.1.1", true)]
    [InlineData("10.1.2.3", false)]
    [InlineData("172.20.0.1", false)]
    [InlineData("192.168.1.1", false)]
    [InlineData("100.70.0.1", false)]
    [InlineData("127.0.0.1", false)]
    [InlineData("::1", false)]
    [InlineData("fe80::1", false)]
    [InlineData("fd12:3456::1", false)]
    [InlineData("0.0.0.0", false)]
    [InlineData("239.1.1.1", false)]
    [InlineData("not an ip", false)]
    public void Public_addresses(string ip, bool expected) => Assert.Equal(expected, TcpTable.IsPublic(ip));

    [Fact]
    public void Records_internet_connections_only_and_counts_repeats()
    {
        var conns = new List<TcpTable.Connection>
        {
            new("192.168.1.5", 50000, "203.0.113.9", 443, 1234, 5),
            new("::", 50001, "2001:db8:1::5", 8443, 1234, 5),
            new("192.168.1.5", 50002, "192.168.1.1", 53, 1234, 5),   // LAN
            new("0.0.0.0", 445, "0.0.0.0", 0, 4, 2),                 // listening
        };
        Assert.Equal(2, NetworkHistory.Record(conns, _ => @"C:\Apps\app.exe"));
        Assert.Equal(0, NetworkHistory.Record(conns, _ => @"C:\Apps\app.exe"));
        var recent = NetworkHistory.Recent();
        Assert.Equal(2, recent.Count);
        Assert.All(recent, r => Assert.Equal(2, r.Seen));
        Assert.Contains(recent, r => r.RemoteIp == "2001:db8:1::5");
    }

    [Fact]
    public void Retro_hunt_flags_each_match_once()
    {
        NetworkHistory.Record(new[] { new TcpTable.Connection("10.0.0.2", 50000, "198.51.100.7", 4444, 99, 5) }, _ => @"C:\Users\a\AppData\Roaming\x.exe");
        Assert.Empty(NetworkHistory.RetroHunt((_, _) => null));
        C2Server? Listed(string ip, int port) => ip == "198.51.100.7" ? new C2Server(ip, port, "AsyncRAT", "threatfox") : null;
        var hits = NetworkHistory.RetroHunt(Listed);
        Assert.Single(hits);
        Assert.Equal("AsyncRAT", hits[0].Server.Family);
        Assert.Empty(NetworkHistory.RetroHunt(Listed));
        Assert.NotNull(NetworkHistory.Recent()[0].Flag);
    }

    [Fact]
    public void Old_records_expire()
    {
        var t0 = new DateTime(2026, 10, 1, 0, 0, 0, DateTimeKind.Utc);
        NetworkHistory.Record(new[] { new TcpTable.Connection("10.0.0.2", 1, "203.0.113.1", 443, 50, 5) }, _ => "a", t0);
        NetworkHistory.Record(new[] { new TcpTable.Connection("10.0.0.2", 1, "203.0.113.2", 443, 50, 5) }, _ => "a", t0.AddDays(31));
        Assert.Single(NetworkHistory.Recent());
        Assert.Equal("203.0.113.2", NetworkHistory.Recent()[0].RemoteIp);
    }
}

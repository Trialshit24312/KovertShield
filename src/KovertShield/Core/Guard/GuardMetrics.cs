using System.Collections.Concurrent;

namespace KovertShield.Core.Guard;

/// <summary>
/// Remembers keys for a while so the same thing isn't reported twice: an alert repeated within the window is dropped,
/// and the oldest keys go first when it's full. Thread-safe.
/// </summary>
public sealed class RecentKeys
{
    private readonly ConcurrentDictionary<string, long> _seen = new(StringComparer.OrdinalIgnoreCase);
    private readonly TimeSpan _window;
    private readonly int _capacity;
    private readonly Func<DateTime> _now;

    public RecentKeys(TimeSpan window, int capacity, Func<DateTime>? now = null)
    {
        _window = window;
        _capacity = Math.Max(1, capacity);
        _now = now ?? (() => DateTime.UtcNow);
    }

    public int Count => _seen.Count;

    /// <summary>True the first time a key is seen within the window (and records it); false for a repeat.</summary>
    public bool TryAdd(string key)
    {
        var now = _now().Ticks;
        if (_seen.TryGetValue(key, out var at) && now - at < _window.Ticks) return false;
        _seen[key] = now;
        if (_seen.Count > _capacity) Trim(now);
        return true;
    }

    public void Clear() => _seen.Clear();

    private void Trim(long now)
    {
        foreach (var (k, at) in _seen.ToArray())
            if (now - at >= _window.Ticks) _seen.TryRemove(k, out _);
        var over = _seen.Count - _capacity;
        if (over > 0)
            foreach (var (k, _) in _seen.ToArray().OrderBy(x => x.Value).Take(over)) _seen.TryRemove(k, out _);
    }
}

/// <summary>A bounded window of timings with percentiles.</summary>
public sealed class LatencyWindow
{
    private readonly double[] _samples;
    private int _next, _count;
    private long _total;
    private readonly object _lock = new();

    public LatencyWindow(int size = 500) => _samples = new double[Math.Max(1, size)];

    public long Total => Interlocked.Read(ref _total);

    public void Add(TimeSpan t)
    {
        lock (_lock)
        {
            _samples[_next] = Math.Max(0, t.TotalMilliseconds);
            _next = (_next + 1) % _samples.Length;
            _count = Math.Min(_count + 1, _samples.Length);
        }
        Interlocked.Increment(ref _total);
    }

    public LatencyStats Stats()
    {
        double[] s;
        lock (_lock) s = _samples.Take(_count).ToArray();
        if (s.Length == 0) return new LatencyStats(Total, 0, 0, 0, 0);
        Array.Sort(s);
        double P(double q) => s[Math.Clamp((int)Math.Ceiling(q * s.Length) - 1, 0, s.Length - 1)];
        return new LatencyStats(Total, s.Length, (int)Math.Round(P(0.5)), (int)Math.Round(P(0.95)), (int)Math.Round(s[^1]));
    }
}

/// <summary>Total checks, how many timings are in the window, and median / 95th percentile / worst, in milliseconds.</summary>
public sealed record LatencyStats(long Total, int Samples, int P50Ms, int P95Ms, int MaxMs);

/// <summary>How fast Kovert Guard reaches a verdict, and what it had to drop or merge to keep up.</summary>
public sealed record GuardMetricsDto(
    LatencyStats Files, LatencyStats Processes, LatencyStats Detections,
    int QueueDepth, int QueuePeak, int QueueLimit, long Dropped, long Suppressed, long CacheHits, long CacheMisses, long CaughtUp = 0);

public sealed class GuardMetrics
{
    /// <summary>
    /// Files waiting for a check. Beyond this, the file's folder goes on a catch-up list and is looked through once
    /// there's room, so nothing is lost and memory stays bounded.
    /// </summary>
    public const int QueueLimit = 5000;

    /// <summary>From the first sign of a new file (or a program starting) to the verdict, for every check.</summary>
    public LatencyWindow Files { get; } = new();
    public LatencyWindow Processes { get; } = new();
    /// <summary>Same, only for checks that raised an alert.</summary>
    public LatencyWindow Detections { get; } = new();

    private long _dropped, _suppressed, _lastDropTicks, _caughtUp;
    private int _queuePeak;

    /// <summary>Files that arrived while the queue was full (checked later by the catch-up pass).</summary>
    public long Dropped => Interlocked.Read(ref _dropped);
    public long Suppressed => Interlocked.Read(ref _suppressed);
    /// <summary>When a file was last dropped because the queue was full (for the health check).</summary>
    public DateTime LastDropUtc => new(Interlocked.Read(ref _lastDropTicks), DateTimeKind.Utc);

    public void Drop()
    {
        Interlocked.Increment(ref _dropped);
        Interlocked.Exchange(ref _lastDropTicks, DateTime.UtcNow.Ticks);
    }

    public void Suppress() => Interlocked.Increment(ref _suppressed);

    /// <summary>Files found again by the catch-up pass (after a full queue or events Windows dropped).</summary>
    public void CaughtUp(int n) => Interlocked.Add(ref _caughtUp, n);
    public long CaughtUpCount => Interlocked.Read(ref _caughtUp);

    public void QueueSize(int depth)
    {
        int peak;
        while (depth > (peak = Volatile.Read(ref _queuePeak)) && Interlocked.CompareExchange(ref _queuePeak, depth, peak) != peak) { }
    }

    public GuardMetricsDto Snapshot(int depth) => new(
        Files.Stats(), Processes.Stats(), Detections.Stats(), depth, Volatile.Read(ref _queuePeak), QueueLimit, Dropped, Suppressed,
        Scanning.FileCache.Hits, Scanning.FileCache.Misses, CaughtUpCount);

    /// <summary>One line for the Guard page, e.g. "New files checked in 0.4 s (95% within 1.2 s)".</summary>
    public static string Describe(GuardMetricsDto? m)
    {
        if (m is null || m.Files.Samples == 0) return "";
        static string S(int ms) => ms < 1000 ? $"{ms} ms" : $"{ms / 1000.0:0.0} s";
        var text = $"New files checked in {S(m.Files.P50Ms)} on average (95% within {S(m.Files.P95Ms)})";
        if (m.Processes.Samples > 0) text += $" · new programs in {S(m.Processes.P50Ms)}";
        if (m.Dropped > 0) text += $" · {m.Dropped:N0} deferred during bursts and checked afterwards";
        if (m.CaughtUp > 0) text += $" · {m.CaughtUp:N0} re-checked after Windows dropped file events";
        return text;
    }
}

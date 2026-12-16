using System.Collections.Concurrent;
using System.Diagnostics;

namespace KovertShield.Core.Scanning;

/// <summary>
/// Where a scan's time goes, for tuning speed: thread time spent in each kind of work (summed over all scan threads,
/// so it can be more than the scan's own length) and the wall time of each step of the file scan. Costs two clock
/// reads per measured call. Read by the benchmark's full-scan report and written to the log after every scan.
/// </summary>
public static class ScanProfile
{
    /// <summary>Embedded, Catalog and Certificate are parts of Signature (the embedded-signature check, the Windows
    /// catalog lookup for files without one, and reading the signer's certificate). ProgramRead, Yara, Rules and
    /// Indicators are parts of Content (reading and parsing a program, YARA, Kovert rules, the indicator lists).</summary>
    public enum Stage { Stamp, Hash, Signature, Content, Archive, Defender, Embedded, Catalog, Certificate, ProgramRead, Yara, Rules, Indicators }

    private static readonly long[] Ticks = new long[Enum.GetValues<Stage>().Length];
    private static readonly long[] Calls = new long[Ticks.Length];
    private static readonly ConcurrentDictionary<string, long> Walls = new();

    public static void Reset()
    {
        for (int i = 0; i < Ticks.Length; i++) { Interlocked.Exchange(ref Ticks[i], 0); Interlocked.Exchange(ref Calls[i], 0); }
        Walls.Clear();
    }

    public static Timer Time(Stage stage) => new(stage, Stopwatch.GetTimestamp());

    /// <summary>Records how long one step of the scan took from start to end (not summed over threads).</summary>
    public static void Wall(string step, TimeSpan elapsed) => Walls.AddOrUpdate(step, elapsed.Ticks, (_, v) => v + elapsed.Ticks);

    public static TimeSpan Total(Stage stage) => TimeSpan.FromSeconds(Interlocked.Read(ref Ticks[(int)stage]) / (double)Stopwatch.Frequency);
    public static long Count(Stage stage) => Interlocked.Read(ref Calls[(int)stage]);
    public static IReadOnlyDictionary<string, TimeSpan> WallTimes => Walls.ToDictionary(k => k.Key, v => TimeSpan.FromTicks(v.Value));

    /// <summary>One line for the log.</summary>
    public static string Line() =>
        string.Join(", ", Walls.Select(w => $"{w.Key} {TimeSpan.FromTicks(w.Value).TotalSeconds:0.0}s")) + "; thread time: " +
        string.Join(", ", Enum.GetValues<Stage>().Select(s => $"{s} {Total(s).TotalSeconds:0.0}s/{Count(s):N0}"));

    public readonly struct Timer(Stage stage, long started) : IDisposable
    {
        public void Dispose()
        {
            Interlocked.Add(ref Ticks[(int)stage], Stopwatch.GetTimestamp() - started);
            Interlocked.Increment(ref Calls[(int)stage]);
        }
    }
}

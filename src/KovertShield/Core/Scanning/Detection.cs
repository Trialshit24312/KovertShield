using System.Text.Json;
using System.Text.Json.Serialization;
using KovertShield.Core.Guard;
using KovertShield.Core.Security;

namespace KovertShield.Core.Scanning;

/// <summary>How sure Kovert Shield is that something is malicious, separate from how bad it would be.</summary>
public enum Confidence
{
    /// <summary>Weak signals only: worth a look.</summary>
    Low,
    /// <summary>Several signals agree.</summary>
    Medium,
    /// <summary>Strong behaviour or many signals.</summary>
    High,
    /// <summary>Matched a known sample, a known attack server, or Microsoft Defender named it.</summary>
    Confirmed,
}

/// <summary>Which detection engine and data produced a result, so old results can be told apart from new ones.</summary>
public static class EngineInfo
{
    public static string Version => $"{AppInfo.Version.Major}.{AppInfo.Version.Minor}.{AppInfo.Version.Build}/intel-{KovertIntel.Version}";

    public static Confidence FromScore(int score) => score switch
    {
        >= 85 => Confidence.High,
        >= 60 => Confidence.Medium,
        _ => Confidence.Low,
    };
}

/// <summary>
/// One result in one shape, whether it came from a scan (<see cref="Finding"/>) or from Kovert Guard
/// (<see cref="GuardEvent"/>). Written to the detection log, sent over the pipe and used for history.
/// </summary>
public sealed record Detection(
    string Id, string Source, string Category, Severity Severity, int Score, Confidence Confidence,
    string Title, string Detail, string? Path, string? Sha256, IReadOnlyList<string> Evidence,
    string Engine, string Action, DateTime Time, int? LatencyMs)
{
    public static Detection From(Finding f, DateTime time, string? engine = null) => new(
        f.Key, "scan", f.Area.ToString(), f.Severity, f.Score, f.Confidence, f.Title, f.Detail, f.Location, f.Sha256,
        f.Reasons, engine ?? EngineInfo.Version, f.Status.ToString(), time, null);

    public static Detection From(GuardEvent e) => new(
        $"guard:{e.Kind}:{e.Path ?? e.Title}", "guard", e.Kind.ToString(), e.Severity, e.Score, e.Confidence, e.Title, e.Detail, e.Path, e.Sha256,
        e.Reasons, EngineInfo.Version, e.Action, e.Time, e.LatencyMs);
}

/// <summary>
/// Every detection worth keeping (medium and above), one JSON line each, in the state folder. Kept to about 2 MB:
/// the previous file is kept as detections.1.jsonl. History and reports read from here.
/// </summary>
public static class DetectionLog
{
    public const long MaxBytes = 2 * 1024 * 1024;
    private static readonly object Gate = new();
    private static readonly JsonSerializerOptions Opts = new() { Converters = { new JsonStringEnumConverter() } };

    /// <summary>Set by unit tests; otherwise the state folder (administrators only), or the user's own folder when running as the user.</summary>
    internal static string? FolderOverride { get; set; }
    private static string Folder => FolderOverride ?? (AppInfo.IsAdmin ? AppPaths.State : AppPaths.UserState);
    public static string FilePath => Path.Combine(Folder, "detections.jsonl");

    public static void Append(Detection d)
    {
        if (d.Severity < Severity.Medium) return;
        try
        {
            var line = JsonSerializer.Serialize(d, Opts) + "\n";
            lock (Gate)
            {
                Directory.CreateDirectory(Folder);
                var fi = new FileInfo(FilePath);
                if (fi.Exists && fi.Length + line.Length > MaxBytes)
                    File.Move(FilePath, Path.Combine(Folder, "detections.1.jsonl"), true);
                File.AppendAllText(FilePath, line);
            }
        }
        catch (Exception ex) { Log.Warn("Couldn't write the detection log: " + ex.Message); }
    }

    /// <summary>The newest detections first (both files), up to <paramref name="max"/>. Unreadable lines are skipped.</summary>
    public static List<Detection> Read(int max = 500) => ReadFrom(Folder, max);

    /// <summary>Same, from another folder (the user's own log when the app also reads the service's).</summary>
    public static List<Detection> ReadFrom(string folder, int max = 500)
    {
        var list = new List<Detection>();
        lock (Gate)
            foreach (var file in new[] { Path.Combine(folder, "detections.jsonl"), Path.Combine(folder, "detections.1.jsonl") })
            {
                if (list.Count >= max || !File.Exists(file)) continue;
                try
                {
                    foreach (var line in File.ReadAllLines(file).Reverse())
                    {
                        if (list.Count >= max) break;
                        try { if (JsonSerializer.Deserialize<Detection>(line, Opts) is { } d) list.Add(d); } catch (JsonException) { }
                    }
                }
                catch (IOException) { }
            }
        return list;
    }
}

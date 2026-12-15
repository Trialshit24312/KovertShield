using KovertShield.Core.Security;

namespace KovertShield.Core.Scanning;

/// <summary>
/// Reads a file of any size in overlapping chunks, so large files are checked all the way through instead of being
/// skipped. Malware is often inflated with filler (hundreds of MB of zeros) to get past scanners that stop at a size
/// limit (MITRE T1027.001), and stealers bundle themselves into big Electron and Python packages.
/// </summary>
public static class Chunked
{
    public const int ChunkBytes = 16 * 1024 * 1024;
    /// <summary>Patterns that cross a chunk boundary are still seen whole.</summary>
    public const int Overlap = 256 * 1024;
    /// <summary>Put in front of every chunk, so YARA conditions on the file header ("starts with MZ") still work.</summary>
    public const int HeaderBytes = 64 * 1024;
    /// <summary>Files bigger than this with mostly filler get the "inflated" signal.</summary>
    public const long InflatedThreshold = 64L * 1024 * 1024;

    public sealed record Window(byte[] Buffer, long Offset, int HeaderLength);

    /// <summary>
    /// Windows over [<paramref name="from"/>, <paramref name="to"/>) of the file. With <paramref name="withHeader"/>, each
    /// buffer starts with the file's first <see cref="HeaderBytes"/> bytes, then the window. Full-size windows share one
    /// buffer (a 1 GB file used to cost 64 fresh 16 MB arrays), so use each window before asking for the next and keep
    /// no reference to its buffer.
    /// </summary>
    public static IEnumerable<Window> Windows(string path, long from, long to, bool withHeader)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 20, FileOptions.SequentialScan);
        to = Math.Min(to, fs.Length);
        from = Math.Max(0, from);
        var header = Array.Empty<byte>();
        if (withHeader && from > 0)
        {
            header = new byte[(int)Math.Min(HeaderBytes, fs.Length)];
            fs.ReadExactly(header, 0, header.Length);
        }
        byte[]? full = null;
        for (long pos = from; pos < to; pos += ChunkBytes - Overlap)
        {
            var len = (int)Math.Min(ChunkBytes, to - pos);
            var buf = len == ChunkBytes ? full ??= new byte[header.Length + len] : new byte[header.Length + len];
            header.CopyTo(buf, 0);
            fs.Seek(pos, SeekOrigin.Begin);
            fs.ReadExactly(buf, header.Length, len);
            yield return new Window(buf, pos, header.Length);
            if (pos + len >= to) yield break;
        }
    }

    /// <summary>Bytes of a window that are filler: 64 KB blocks with (almost) no information (Shannon entropy &lt; 0.5).</summary>
    public static long FillerBytes(ReadOnlySpan<byte> data)
    {
        long filler = 0;
        const int block = 64 * 1024;
        for (int i = 0; i + block <= data.Length; i += block)
            if (PeAnalyzer.Entropy(data.Slice(i, block)) < 0.5) filler += block;
        return filler;
    }

    /// <summary>
    /// The same rule can hit in several chunks with different matched text: keep one signal per rule (the strongest),
    /// so a big file isn't scored higher just for being big.
    /// </summary>
    public static List<Signal> OnePerRule(IEnumerable<Signal> signals) =>
        signals.GroupBy(s => (s.Kind, Key: RuleKey(s.Reason)))
            .Select(g => g.OrderByDescending(s => s.Weight).First())
            .ToList();

    private static string RuleKey(string reason)
    {
        // "YARA rule NAME: …", "Kovert Intel rule "TITLE" (…)", "Script behaviour: …"
        var cut = reason.IndexOfAny(new[] { ':', '(' });
        return cut > 0 ? reason[..cut] : reason;
    }

    public static Signal Inflated(long fileBytes, long fillerBytes) =>
        new(SignalKind.Inflated, 25, $"Inflated to {fileBytes / (1024 * 1024):N0} MB, {Math.Min(100, fillerBytes * 100 / Math.Max(1, fileBytes))}% of it filler — " +
                                     "a trick to make scanners with a size limit skip the file");
}

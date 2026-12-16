using System.IO;
using System.Text;
using KovertShield.Core.Scanning;
using KovertShield.Core.Scanning.Modules;
using Xunit;

namespace KovertShield.Tests;

/// <summary>Large files are read all the way through, in overlapping chunks.</summary>
public class NoLimitsTests
{
    private static string Temp(string name) => Path.Combine(Path.GetTempPath(), "kovert-nolimits-" + Guid.NewGuid().ToString("N") + "-" + name);

    [Fact]
    public void Windows_cover_the_whole_file_with_overlap_and_header()
    {
        var path = Temp("big.bin");
        var size = Chunked.ChunkBytes * 2 + 12345;
        var data = new byte[size];
        for (int i = 0; i < size; i++) data[i] = (byte)(i % 251);
        File.WriteAllBytes(path, data);
        try
        {
            var windows = Chunked.Windows(path, 0, size, withHeader: false).ToList();
            Assert.Equal(0, windows[0].Offset);
            Assert.Equal(size, windows[^1].Offset + windows[^1].Buffer.Length);
            for (int i = 1; i < windows.Count; i++)
                Assert.Equal(windows[i - 1].Offset + windows[i - 1].Buffer.Length - Chunked.Overlap, windows[i].Offset);

            var withHeader = Chunked.Windows(path, Chunked.ChunkBytes, size, withHeader: true).First();
            Assert.Equal(Chunked.HeaderBytes, withHeader.HeaderLength);
            Assert.Equal(data[0], withHeader.Buffer[0]);                               // starts with the file's header
            Assert.Equal(data[Chunked.ChunkBytes], withHeader.Buffer[Chunked.HeaderBytes]); // then the window
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void Each_window_holds_its_own_part_of_the_file_while_it_is_used()
    {
        // Full-size windows share one buffer, so each must be filled afresh before it is handed out.
        var path = Temp("reuse.bin");
        var size = Chunked.ChunkBytes * 3 + 777;
        var data = new byte[size];
        new Random(7).NextBytes(data);
        File.WriteAllBytes(path, data);
        try
        {
            int count = 0;
            foreach (var w in Chunked.Windows(path, 0, size, withHeader: false))
            {
                Assert.True(w.Buffer.AsSpan().SequenceEqual(data.AsSpan((int)w.Offset, w.Buffer.Length)), $"window at {w.Offset}");
                count++;
            }
            Assert.True(count >= 4);
            foreach (var w in Chunked.Windows(path, Chunked.ChunkBytes, size, withHeader: true))
            {
                Assert.True(w.Buffer.AsSpan(0, w.HeaderLength).SequenceEqual(data.AsSpan(0, w.HeaderLength)));
                Assert.True(w.Buffer.AsSpan(w.HeaderLength).SequenceEqual(data.AsSpan((int)w.Offset, w.Buffer.Length - w.HeaderLength)));
            }
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void Filler_is_measured()
    {
        Assert.Equal(4 * 64 * 1024, Chunked.FillerBytes(new byte[4 * 64 * 1024]));
        var noise = new byte[64 * 1024];
        new Random(1).NextBytes(noise);
        Assert.Equal(0, Chunked.FillerBytes(noise));
    }

    [Fact]
    public void Same_rule_in_several_chunks_counts_once()
    {
        var s = Chunked.OnePerRule(new[]
        {
            new Signal(SignalKind.IntelRule, 40, "YARA rule Stealer_X: steals things — matched a"),
            new Signal(SignalKind.IntelRule, 55, "YARA rule Stealer_X: steals things — matched b"),
            new Signal(SignalKind.IntelRule, 30, "Kovert Intel rule \"Y\" (z)"),
        });
        Assert.Equal(2, s.Count);
        Assert.Contains(s, x => x.Weight == 55);
    }

    private static string Invisible(int n) => string.Concat(Enumerable.Range(0, n).Select(i => char.ConvertFromUtf32(0xFE00 + i % 16)));

    [Fact]
    public void Invisible_run_across_a_chunk_boundary_and_markers_deep_in_a_big_file_are_found()
    {
        var path = Temp("bundle.js");
        // ~40 MB of ordinary code, an invisible run straddling the first chunk boundary, a C2 marker near the end.
        var filler = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("function f(a){return a+1;}\n", 1000)));
        using (var fs = File.Create(path))
        {
            var boundary = Chunked.ChunkBytes - 600; // the run starts 600 bytes before the first window ends
            while (fs.Length + filler.Length < boundary) fs.Write(filler);
            fs.Write(new byte[boundary - fs.Length]);
            fs.Write(Encoding.UTF8.GetBytes(Invisible(400)));
            while (fs.Length < 40L * 1024 * 1024) fs.Write(filler);
            fs.Write(Encoding.UTF8.GetBytes("fetch('https://api.mainnet-beta.solana.com').then(r => r.getSignaturesForAddress(memo));"));
        }
        try
        {
            var traits = EditorExtensionModule.AnalyzeFile(path);
            var inv = Assert.Single(traits, t => t.Kind == "invisible");
            Assert.Contains("400 invisible", inv.Reason);
            Assert.Contains(traits, t => t.Kind == "solana");
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void Invisible_runs_report_edges()
    {
        var all = EditorExtensionModule.InvisibleRuns(Encoding.UTF8.GetBytes(Invisible(10)));
        Assert.True(all.All);
        Assert.Equal((10, 10, 10), (all.Longest, all.Leading, all.Trailing));
        var mixed = EditorExtensionModule.InvisibleRuns(Encoding.UTF8.GetBytes(Invisible(3) + "x" + Invisible(7) + "y" + Invisible(2)));
        Assert.False(mixed.All);
        Assert.Equal((7, 3, 2), (mixed.Longest, mixed.Leading, mixed.Trailing));
    }
}

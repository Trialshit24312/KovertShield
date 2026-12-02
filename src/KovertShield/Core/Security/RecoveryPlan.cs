using System.Text.RegularExpressions;
using KovertShield.Core.Scanning;

namespace KovertShield.Core.Security;

public sealed record RecoveryStep(int Number, string Title, string Detail, string? Url, string? UrlLabel);

/// <summary>
/// After a stealer, keylogger, RAT or paste-and-run hit, removing the file isn't the end: the passwords, cookies and
/// tokens are already gone. Stolen session cookies keep working after a password change until you sign out everywhere,
/// and a seed phrase can't be "changed" at all. This builds the to-do list in the right order.
/// </summary>
public static class RecoveryPlan
{
    private static readonly Regex CredentialTheft = new(
        @"stealer|steal|token|cookie|password|credential|keylog|keystroke|webhook|telegram|exfil|wallet|inject|hollow|remote access|\bRAT\b|" +
        @"pasted|clickfix|filefix|extension not from|forced to install|PWS:|TrojanSpy|Spy:|Backdoor|Infostealer|Stealer|Lumma|Vidar|RedLine|StealC|Agent ?Tesla|XWorm|AsyncRAT|njRAT|Quasar|Snake",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex Wallet = new(@"wallet|seed|metamask|exodus|crypto|clipper", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex Discord = new(@"discord", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex Browser = new(@"extension|cookie|browser|chrome|edge|brave", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public static bool IsCredentialThreat(Finding f) =>
        f.Severity >= Severity.High && f.Area is not ScanArea.Settings and not ScanArea.Updates and not ScanArea.Cleanup && f.Status != FindingStatus.Ignored &&
        CredentialTheft.IsMatch(f.Title + "\n" + f.Detail + "\n" + string.Join("\n", f.Reasons));

    public static List<RecoveryStep> Build(IEnumerable<Finding> findings)
    {
        var hits = findings.Where(IsCredentialThreat).ToList();
        if (hits.Count == 0) return new();
        var text = string.Join("\n", hits.Select(f => f.Title + "\n" + f.Detail + "\n" + string.Join("\n", f.Reasons)));
        var steps = new List<(string, string, string?, string?)>
        {
            ("Finish cleaning this PC first",
             "Fix the threats below, restart, then run a Full scan. Until it comes back clean, don't sign in to anything important on this PC.", null, null),
            ("Change passwords — from your phone or another device",
             "Start with your email (it can reset everything else), then Discord, Steam/Epic/Roblox/FiveM, banking and anything that reused the same password. Use a different password for each.",
             null, null),
            ("Sign out every other session",
             "Stolen cookies keep working after a password change until those sessions are signed out. Google: Security → Your devices. Microsoft: Recent activity. Discord: Settings → Devices → Log out all known devices. Steam: Steam Guard → Deauthorize all other devices. Roblox: Settings → Security → Log out of all other sessions.",
             "https://myaccount.google.com/device-activity", "Google devices"),
            ("Turn on two-factor sign-in with an authenticator app",
             "Codes from an app (not SMS) stop someone who has your password. Do it for email, Discord, Steam and Microsoft at least.",
             "https://account.microsoft.com/security", "Microsoft security"),
            ("Check your email for hidden changes",
             "Attackers add forwarding rules, recovery phone numbers or app passwords so they can get back in. Remove anything you don't recognise.", null, null),
        };
        if (Discord.IsMatch(text))
            steps.Add(("Check Discord's Authorized Apps",
                "Settings → Authorized Apps and Connections: remove anything you don't use. Warn friends if your account sent strange links or files.", null, null));
        if (Browser.IsMatch(text))
            steps.Add(("Clean up your browser",
                "Remove extensions you didn't install yourself, then clear cookies (or sign out of all sites) so stolen sessions can't be reused.", null, null));
        if (Wallet.IsMatch(text))
            steps.Add(("Move your crypto to a brand-new wallet",
                "If a wallet or seed phrase was on this PC, assume it's known. Create a new wallet with a new seed phrase on a clean device and move funds now — changing a password doesn't help.",
                null, null));
        steps.Add(("Keep an eye out for a few weeks",
            "Watch for login alerts, new devices on your accounts and messages you didn't send. Kovert Guard keeps watching this PC in the meantime.", null, null));
        return steps.Select((s, i) => new RecoveryStep(i + 1, s.Item1, s.Item2, s.Item3, s.Item4)).ToList();
    }
}

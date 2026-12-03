using System.Text.RegularExpressions;

namespace KovertShield.Core.Security;

/// <summary>A MITRE ATT&amp;CK technique (or a malware family note) a finding maps to; opens the research note.</summary>
public sealed record AttackRef(string Id, string Name)
{
    public string Label => Id.StartsWith('T') ? $"{Id} · {Name}" : Name;
}

/// <summary>
/// Maps what Kovert Shield found to MITRE ATT&amp;CK techniques and known malware families, using the notes in
/// Kovert Intel (imported from the SCOUT/CIPHER vault). Turns "suspicious file" into "this is how attackers use it".
/// </summary>
public static class Attack
{
    private static readonly (Regex Rx, string[] Ids)[] Rules =
    {
        (Rx(@"\\Run(Once)?\b|run key|startup folder|start(s)? with windows|auto-?start|new startup item"), new[] { "T1547.001" }),
        (Rx(@"scheduled task"), new[] { "T1053.005" }),
        (Rx(@"windows service|as a service|service binary|driver service"), new[] { "T1543.003" }),
        (Rx(@"\bwmi\b.*(subscription|consumer|filter)|eventconsumer"), new[] { "T1546.003" }),
        (Rx(@"image file execution|\bifeo\b|debugger hijack"), new[] { "T1546.012" }),
        (Rx(@"appinit"), new[] { "T1546.010" }),
        (Rx(@"winlogon|userinit"), new[] { "T1547.004" }),
        (Rx(@"uac bypass|ms-settings|fodhelper|computerdefaults"), new[] { "T1548.002" }),
        (Rx(@"masquerad|disguised as|pretend|lookalike|look-alike|fake (windows|system)"), new[] { "T1036.005" }),
        (Rx(@"double extension"), new[] { "T1036.007" }),
        (Rx(@"right-to-left"), new[] { "T1036.002" }),
        (Rx(@"program disguised with"), new[] { "T1036.008" }),
        (Rx(@"file is hidden|hidden folder|marked as a system file"), new[] { "T1564.001" }),
        (Rx(@"hidden window"), new[] { "T1564.003" }),
        (Rx(@"packed|obfuscat|entropy"), new[] { "T1027.002" }),
        (Rx(@"base64|encoded"), new[] { "T1027" }),
        (Rx(@"keystroke|keylog|getasynckeystate|setwindowshookex"), new[] { "T1056.001" }),
        (Rx(@"inject|writeprocessmemory|createremotethread"), new[] { "T1055" }),
        (Rx(@"browser password|login data|saved passwords|credential"), new[] { "T1555.003" }),
        (Rx(@"cookie|session token|discord token|token (grabber|stealer)|steam session|telegram session"), new[] { "T1539" }),
        (Rx(@"wallet"), new[] { "T1005" }),
        (Rx(@"webhook|telegram bot|exfiltrat"), new[] { "T1567" }),
        (Rx(@"clipboard"), new[] { "T1115" }),
        (Rx(@"changes microsoft defender|hidden from microsoft defender|defender exclusion|exclusion|tamper|set-mppreference|add-mppreference|amsi|disables? (real-time|defender)"), new[] { "T1685" }),
        (Rx(@"shadow cop|recovery \(ransomware|windows backups"), new[] { "T1490" }),
        (Rx(@"powershell"), new[] { "T1059.001" }),
        (Rx(@"\bcmd\.exe|windows command shell|batch script|\.bat\b|\.cmd\b"), new[] { "T1059.003" }),
        (Rx(@"vbscript|\.vbs\b|wscript|cscript"), new[] { "T1059.005" }),
        (Rx(@"javascript|\.js\b|jscript"), new[] { "T1059.007" }),
        (Rx(@"mshta"), new[] { "T1218.005" }),
        (Rx(@"regsvr32"), new[] { "T1218.010" }),
        (Rx(@"rundll32"), new[] { "T1218.011" }),
        (Rx(@"certutil"), new[] { "T1105", "T1140" }),
        (Rx(@"bitsadmin|bits job"), new[] { "T1197" }),
        (Rx(@"downloads (content|files) from the internet|downloader"), new[] { "T1105" }),
        (Rx(@"side-?load"), new[] { "T1574.001" }),
        (Rx(@"signature is invalid|tampered signature"), new[] { "T1553.002" }),
        (Rx(@"hosts file"), new[] { "T1565.001" }),
        (Rx(@"anti-?(debug|analysis|vm)|sandbox|virtual machine check"), new[] { "T1497" }),
        (Rx(@"remote desktop|\brdp\b"), new[] { "T1021.001" }),
        (Rx(@"smbv1"), new[] { "T1210" }),
        (Rx(@"crypto-?miner|xmrig|mining"), new[] { "T1496" }),
        (Rx(@"hollow"), new[] { "T1055.012", "T1055" }),
        (Rx(@"pasted into|paste-and-run|clickfix|filefix|crashfix"), new[] { "T1204.004" }),
        (Rx(@"starts a python script"), new[] { "T1059.006" }),
        (Rx(@"starts a (javascript|lua|java|autoit|autohotkey|script) script|own copy of"), new[] { "T1059" }),
        (Rx(@"named like a cheat|downloaded archive"), new[] { "T1204.002" }),
        (Rx(@"finger\.exe"), new[] { "T1105" }),
    };

    private static readonly Regex ExplicitId = new(@"\bT\d{4}(?:\.\d{3})?\b", RegexOptions.Compiled);

    private static Regex Rx(string p) => new(p, RegexOptions.IgnoreCase | RegexOptions.Compiled);

    /// <summary>ATT&amp;CK techniques suggested by a finding's text, limited to ones we have notes for.</summary>
    public static List<AttackRef> Techniques(params IEnumerable<string?>[] texts)
    {
        var text = string.Join("\n", texts.SelectMany(t => t).Where(t => !string.IsNullOrEmpty(t)));
        var list = new List<AttackRef>();
        if (text.Length == 0) return list;
        // Explicit technique ids (Sigma rule tags, YARA/intel notes) come first.
        foreach (Match m in ExplicitId.Matches(text))
            if (list.All(a => a.Id != m.Value) && KovertIntel.FindNote(m.Value) is { } n)
                list.Add(new AttackRef(m.Value, NameOf(n)));
        foreach (var (rx, ids) in Rules)
        {
            if (!rx.IsMatch(text)) continue;
            foreach (var id in ids)
                if (list.All(a => a.Id != id) && KovertIntel.FindNote(id) is { } n)
                    list.Add(new AttackRef(id, NameOf(n)));
        }
        return list.Take(6).ToList();
    }

    private static string NameOf(IntelNote n)
    {
        var t = n.Title;
        var dot = t.IndexOf(" · ", StringComparison.Ordinal);
        return dot >= 0 ? t[(dot + 3)..] : t;
    }

    private static readonly Regex DefenderName = new(@"\b[A-Za-z]+:[A-Za-z0-9]+/(?<fam>[A-Za-z0-9_-]+)", RegexOptions.Compiled);

    private static string Norm(string s) => new(s.Where(char.IsLetterOrDigit).Select(char.ToLowerInvariant).ToArray());

    /// <summary>
    /// The malware family behind a detection, e.g. "Trojan:Win32/AgentTesla!ml" or a Kovert Intel rule name,
    /// matched against family notes (Kovert's own first, then ATT&amp;CK software).
    /// </summary>
    public static IntelNote? Family(params IEnumerable<string?>[] texts)
    {
        var candidates = new List<string>();
        foreach (var t in texts.SelectMany(x => x).Where(x => !string.IsNullOrEmpty(x)))
        {
            foreach (Match m in DefenderName.Matches(t!)) candidates.Add(m.Groups["fam"].Value);
            foreach (Match m in Regex.Matches(t!, @"\[\[([^\]|#]+)")) candidates.Add(m.Groups[1].Value);
        }
        if (candidates.Count == 0) return null;
        var notes = KovertIntel.Notes.Where(n => n.Type is "family" or "attack-software").ToList();
        foreach (var c in candidates)
        {
            var key = Norm(c);
            if (key.Length < 4 || key is "win32" or "win64" or "msil" or "script" or "trojan" or "generic") continue;
            var hit = notes.Where(n => n.Type == "family").Concat(notes.Where(n => n.Type != "family"))
                .FirstOrDefault(n => Norm(n.Id) == key || Norm(n.Title.Split(" (")[0]) == key || n.Aliases.Any(a => Norm(a) == key));
            if (hit is not null) return hit;
        }
        return null;
    }

    /// <summary>First real paragraph of a note — a one-line "what is this" for alerts.</summary>
    public static string Summary(IntelNote n)
    {
        foreach (var block in n.Body.Split("\n\n"))
        {
            var b = block.Trim();
            var firstLine = b.Split('\n')[0].Trim();
            if (b.Length < 40 || b.StartsWith('#') || b.StartsWith('-') || b.StartsWith('|') || b.StartsWith("```") || b.StartsWith("---")
                || (firstLine.StartsWith("**") && firstLine.EndsWith("**"))) continue;
            b = Regex.Replace(b.Replace("**", "").Replace("\n", " "), @"\[\[([^\]|#]+)(?:\|([^\]]*))?\]\]", m => m.Groups[2].Success ? m.Groups[2].Value : m.Groups[1].Value);
            return b.Length > 320 ? b[..317] + "…" : b;
        }
        return "";
    }
}

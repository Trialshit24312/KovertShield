using System.Text;
using System.Text.RegularExpressions;
using KovertShield.Core.Scanning;

namespace KovertShield.Core.Security;

/// <summary>
/// Static checks for the script droppers that make up most of what lands in a Downloads folder: Windows Script Host
/// JavaScript and VBScript, batch files and PowerShell. Two kinds of evidence:
/// <list type="bullet">
/// <item><b>Obfuscation</b>: code written so that people and scanners can't read it (javascript-obfuscator names,
///   walls of escape codes, Chr() chains, %var:~n,m% batch slicing, backtick-split PowerShell, script encoding).</item>
/// <item><b>Payload behaviour</b>: what the script does once decoded (fetch and run a file through Windows Script
///   Host, load a program straight into memory, switch off AMSI, run shellcode).</item>
/// </list>
/// Behaviour is looked for in the text after simple de-obfuscation (escape codes decoded, "a"+"b" joins and batch
/// carets removed), because that is the first layer nearly every dropper uses.
/// </summary>
public static class ScriptHeuristics
{
    public sealed record Finding(SignalKind Kind, int Weight, string Reason);

    private static readonly HashSet<string> JsExts = new(StringComparer.OrdinalIgnoreCase) { ".js", ".jse", ".wsf", ".wsh", ".hta" };
    private static readonly HashSet<string> VbsExts = new(StringComparer.OrdinalIgnoreCase) { ".vbs", ".vbe", ".wsf", ".wsh", ".hta" };
    private static readonly HashSet<string> BatExts = new(StringComparer.OrdinalIgnoreCase) { ".bat", ".cmd" };
    private static readonly HashSet<string> PsExts = new(StringComparer.OrdinalIgnoreCase) { ".ps1", ".psm1" };

    private const RegexOptions Opt = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled;

    // ------------------------------------------------------------------ obfuscation
    private static readonly Regex HexNameRx = new(@"\b_0x[0-9a-f]{4,6}\b", Opt);
    private static readonly Regex EscapeRx = new(@"\\x[0-9a-f]{2}|\\u[0-9a-f]{4}", Opt);
    private static readonly Regex FromCharCodeRx = new(@"fromCharCode", Opt);
    private static readonly Regex ReverseJoinRx = new(@"split\(\s*(""""|'')\s*\)\s*\.\s*reverse\(\s*\)\s*\.\s*join", Opt);
    private static readonly Regex ChrRx = new(@"\bChrW?\s*\(", Opt);
    private static readonly Regex VbsExecuteRx = new(@"\b(Execute|ExecuteGlobal)\b\s*\(?\s*[A-Za-z_(]", Opt);
    private static readonly Regex StrReverseRx = new(@"\bStrReverse\s*\(", Opt);
    private static readonly Regex BatSliceRx = new(@"%[^%\s]{1,30}:~-?\d+(,-?\d+)?%", Opt);
    private static readonly Regex BatCaretWordRx = new(@"[a-z]\^[a-z]\^[a-z]", Opt);
    private static readonly Regex BatVarRunRx = new(@"(%[^%\s]{1,12}%){12,}", Opt);
    private static readonly Regex PsTickRx = new(@"[a-z]`[a-z]", Opt);
    private static readonly Regex PsCharRx = new(@"\[char\]\s*\(?\s*(0x)?[0-9a-f]{1,4}", Opt);
    private static readonly Regex LongBlobRx = new(@"[A-Za-z0-9+/]{4000,}={0,2}", RegexOptions.CultureInvariant | RegexOptions.Compiled);

    // ------------------------------------------------------------------ behaviour (searched in de-obfuscated text)
    // JavaScript is case-sensitive, and libraries are full of createObject()/exec(): only WSH's own spelling counts.
    private static readonly Regex WshObjectJsRx = new(@"\bActiveXObject\b|\bWScript\.(Shell|CreateObject|Sleep|ScriptFullName|Arguments)\b|GetObject\(\s*[""']winmgmts",
        RegexOptions.CultureInvariant | RegexOptions.Compiled);
    private static readonly Regex WshObjectVbsRx = new(@"\bCreateObject\s*\(|\bWScript\.|\bGetObject\s*\(|Shell\.Application", Opt);
    private static readonly Regex WshFetchRx = new(@"MSXML2\.(Server)?XMLHTTP|Microsoft\.XMLHTTP|WinHttp\.WinHttpRequest|ADODB\.Stream|\.ResponseBody|SaveToFile", Opt);
    private static readonly Regex WshRunRx = new(@"\.(Run|Exec|ShellExecute)\s*\(|Win32_Process[^\n]{0,80}Create|\b(powershell|pwsh|cmd(\.exe)?\s+/c|mshta|rundll32|regsvr32|msiexec|curl(\.exe)?|bitsadmin|certutil)\b", Opt);
    private static readonly Regex WshPersistRx = new(@"RegWrite[^\n]{0,200}CurrentVersion\\Run|\\Start Menu\\Programs\\Startup|schtasks", Opt);
    private static readonly Regex CertutilDecodeRx = new(@"certutil(\.exe)?[^\n]{0,40}-decode(hex)?\b", Opt);
    private static readonly Regex AmsiRx = new(@"AmsiUtils|amsiInitFailed|AmsiScanBuffer|amsi\.dll", Opt);
    private static readonly Regex InMemoryLoadRx = new(@"Reflection\.Assembly\]\s*::\s*Load\s*\(|\[AppDomain\]::CurrentDomain\.Load\s*\(", Opt);
    private static readonly Regex DecodeRx = new(@"FromBase64String|DownloadData|IO\.Compression\.(GZip|Deflate)Stream|-bxor", Opt);
    private static readonly Regex ShellcodeRx = new(@"VirtualAlloc|VirtualProtect", Opt);
    private static readonly Regex ShellcodeRunRx = new(@"CreateThread|GetDelegateForFunctionPointer|EnumWindows|CallWindowProc", Opt);
    private static readonly Regex NativeImportRx = new(@"DllImport|Add-Type|GetProcAddress", Opt);

    private static readonly Regex JsStringJoinRx = new(@"([""'])\s*\+\s*\1", RegexOptions.CultureInvariant | RegexOptions.Compiled);
    private static readonly Regex VbsStringJoinRx = new(@"""\s*&\s*""", RegexOptions.CultureInvariant | RegexOptions.Compiled);

    /// <param name="path">Where the script is, when known: BetterDiscord plugins and webpack bundles are recognised by
    /// their folder and name as well as their text.</param>
    public static List<Finding> Analyze(string text, string ext, string? path = null)
    {
        var found = new List<Finding>();
        if (string.IsNullOrEmpty(text)) return found;
        var obf = new List<string>();

        // BetterDiscord plugins start with a stock "install me" block for Windows Script Host: check the plugin
        // without it. A webpack vendor bundle is megabytes of minified libraries: char-code loops, reversed strings
        // and big base64 blobs are normal there (javascript-obfuscator names and junk padding still count).
        bool bundle = false, plugin = false;
        if (AppBundles.BetterDiscordPluginBody(path, text) is { } body) { text = body; plugin = true; }
        else bundle = AppBundles.IsWebpackBundle(path, text);

        if (text.Contains("#@~^", StringComparison.Ordinal))
            obf.Add("encoded with the Windows Script Encoder");

        bool js = JsExts.Contains(ext), vbs = VbsExts.Contains(ext), bat = BatExts.Contains(ext), ps = PsExts.Contains(ext);
        if (js)
        {
            var hexNames = Count(HexNameRx, text, 40);
            if (hexNames >= 40) obf.Add("javascript-obfuscator style names (_0x…)");
            var escapes = Count(EscapeRx, text, 100000);
            if (escapes >= 300 && escapes * 4 * 100 >= text.Length * 15) obf.Add($"{escapes:N0} escape codes instead of readable text");
            if (!bundle && Count(FromCharCodeRx, text, 15) >= 15) obf.Add("builds its text from character codes");
            // Text-formatting plugins reverse strings on purpose (BetterFormattingRedux's "reverse" button).
            if (!bundle && !plugin && ReverseJoinRx.IsMatch(text)) obf.Add("stores text backwards");
        }
        if (vbs)
        {
            if (Count(ChrRx, text, 40) >= 40) obf.Add("builds its text from Chr() codes");
            if (StrReverseRx.IsMatch(text)) obf.Add("stores text backwards");
        }
        if (bat)
        {
            if (Count(BatSliceRx, text, 20) >= 20) obf.Add("spells its commands out of slices of variables (%x:~n,m%)");
            if (Count(BatCaretWordRx, text, 6) >= 6) obf.Add("splits command names with ^ characters");
            if (BatVarRunRx.IsMatch(text)) obf.Add("spells its commands out of variables");
        }
        if (ps)
        {
            if (Count(PsTickRx, text, 25) >= 25 && TickRatioHigh(text)) obf.Add("breaks up command names with backticks");
            if (Count(PsCharRx, text, 30) >= 30) obf.Add("builds its text from [char] codes");
        }
        if ((js || vbs || bat || ps) && JunkPadded(text)) obf.Add("padded with thousands of junk lines");

        // De-obfuscate the first layer, then look for what the script does.
        var plain = Deobfuscate(text, js, vbs, bat);

        if (js || vbs)
        {
            // Old-IE fallbacks in bundled libraries say new ActiveXObject("Microsoft.XMLHTTP") and call regex.exec():
            // in a bundle only Windows Script Host's own WScript object counts.
            var wsh = (js && (bundle ? plain.Contains("WScript.", StringComparison.Ordinal) : WshObjectJsRx.IsMatch(plain)))
                      || (vbs && WshObjectVbsRx.IsMatch(plain));
            var fetch = WshFetchRx.IsMatch(plain);
            var run = WshRunRx.IsMatch(plain);
            var persist = WshPersistRx.IsMatch(plain);
            if (wsh && (fetch || run || persist))
            {
                var what = new List<string>();
                if (fetch) what.Add("downloads or writes files");
                if (run) what.Add("starts programs or commands");
                if (persist) what.Add("adds itself to startup");
                found.Add(new Finding(SignalKind.ScriptPayload, what.Count >= 2 ? 30 : 18,
                    $"Windows Script Host script that {string.Join(" and ", what)} — the usual job of a malware dropper"));
            }
        }
        if (bat && CertutilDecodeRx.IsMatch(plain))
            found.Add(new Finding(SignalKind.ScriptPayload, 22, "Unpacks a hidden file with certutil -decode"));
        if (ps || bat || js || vbs)
        {
            if (AmsiRx.IsMatch(plain))
                found.Add(new Finding(SignalKind.ScriptPayload, 45, "Tries to switch off Windows' script scanning (AMSI bypass)"));
            else if (InMemoryLoadRx.IsMatch(plain) && DecodeRx.IsMatch(plain))
                found.Add(new Finding(SignalKind.ScriptPayload, 35, "Decodes a program and loads it straight into memory, never saving it as a file"));
            else if (ShellcodeRx.IsMatch(plain) && ShellcodeRunRx.IsMatch(plain) && NativeImportRx.IsMatch(plain) && DecodeRx.IsMatch(plain))
                found.Add(new Finding(SignalKind.ScriptPayload, 40, "Decodes raw machine code and runs it in memory (shellcode loader)"));
        }

        // Web apps bundle WebAssembly as one big base64 string (undici, sql.js): in JavaScript a blob only adds to other tricks.
        if (!bundle && LongBlobRx.IsMatch(text) && (ps || bat || vbs || (js && obf.Count > 0)))
            obf.Add("carries a large encoded blob");

        if (obf.Count > 0)
        {
            var strong = obf.Count >= 2 || obf.Any(o => o.StartsWith("encoded") || o.StartsWith("javascript-obfuscator") || o.StartsWith("spells"));
            found.Add(new Finding(SignalKind.Obfuscated, strong ? 30 : 18, "Code is deliberately made unreadable: " + string.Join("; ", obf.Distinct())));
        }
        return found;
    }

    /// <summary>The usual first layer: escape codes, "a"+"b" joins, batch carets.</summary>
    internal static string Deobfuscate(string text, bool js, bool vbs, bool bat)
    {
        var s = text;
        if (js)
        {
            s = EscapeRx.Replace(s, m =>
            {
                try { return ((char)Convert.ToInt32(m.Value[2..], 16)).ToString(); } catch { return m.Value; }
            });
            s = JsStringJoinRx.Replace(s, "");
        }
        if (vbs) s = VbsStringJoinRx.Replace(s, "");
        if (bat) s = s.Replace("^", "");
        return s;
    }

    private static int Count(Regex rx, string text, int stopAt)
    {
        var n = 0;
        for (var m = rx.Match(text); m.Success && n < stopAt; m = m.NextMatch()) n++;
        return n;
    }

    /// <summary>Backticks inside words, not PowerShell's normal line continuation and escape codes (`n, `t).</summary>
    private static bool TickRatioHigh(string text)
    {
        int inside = 0;
        foreach (Match m in PsTickRx.Matches(text))
        {
            var c = char.ToLowerInvariant(m.Value[2]);
            if (c is 'n' or 't' or 'r' or '0' or 'a' or 'b' or 'e' or 'f' or 'v') continue; // escape sequences
            if (++inside >= 25) return true;
        }
        return false;
    }

    /// <summary>
    /// Thousands of lines of filler (the same comment, random words, empty assignments) wrapped around a few lines of
    /// code: droppers do it to break scanners. Most lines identical, or a big file with almost nothing that runs.
    /// </summary>
    private static bool JunkPadded(string text)
    {
        if (text.Length < 200_000) return false;
        var counts = new Dictionary<string, int>(StringComparer.Ordinal);
        int lines = 0;
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0) continue;
            lines++;
            var key = line.Length > 40 ? line[..40] : line;
            counts[key] = counts.TryGetValue(key, out var c) ? c + 1 : 1;
            if (lines > 200_000) break;
        }
        if (lines < 2000) return false;
        var top = counts.Values.Max();
        return top * 10 >= lines * 4; // 40% of all lines start the same way
    }
}

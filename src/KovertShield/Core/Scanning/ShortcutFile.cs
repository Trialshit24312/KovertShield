using System.Text;

namespace KovertShield.Core.Scanning;

/// <summary>
/// Reads a Windows shortcut (.lnk, the MS-SHLLINK format) without COM: what it starts, with which arguments, and
/// whether data is hidden after the shortcut itself. Shortcuts are a favourite malware launcher: a "document" on the
/// desktop that really runs <c>powershell -w hidden …</c>, or a shortcut with a whole payload appended to it.
/// </summary>
public sealed record ShortcutInfo(string? Target, string Arguments, string? WorkingDir, string? IconLocation, long HiddenBytes, string? TargetHint)
{
    /// <summary>The command the shortcut runs, as one line ("target" args).</summary>
    public string CommandLine => (Target is null ? Arguments : $"\"{Target}\" {Arguments}").Trim();

    /// <summary>The program the shortcut starts (from its target path, or from the names in its item list).</summary>
    public string? Program => Target is not null ? System.IO.Path.GetFileName(Target) : TargetHint;
}

public static class ShortcutFile
{
    private const uint HasIdList = 0x1, HasLinkInfo = 0x2, HasName = 0x4, HasRelativePath = 0x8, HasWorkingDir = 0x10,
        HasArguments = 0x20, HasIconLocation = 0x40, IsUnicode = 0x80;

    /// <summary>Shortcuts are a few KB; ones that carry a payload can be megabytes. Read at most this much.</summary>
    public const int MaxRead = 16 * 1024 * 1024;

    /// <summary>Programs that run whatever command they're given: a shortcut to one of these is worth reading closely.</summary>
    public static readonly HashSet<string> Interpreters = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell.exe", "pwsh.exe", "cmd.exe", "mshta.exe", "wscript.exe", "cscript.exe", "rundll32.exe", "regsvr32.exe",
        "conhost.exe", "forfiles.exe", "msiexec.exe", "certutil.exe", "bitsadmin.exe", "curl.exe", "explorer.exe", "finger.exe",
        "msbuild.exe", "installutil.exe", "regasm.exe", "regsvcs.exe", "wmic.exe", "schtasks.exe", "bash.exe", "wsl.exe",
    };

    public static ShortcutInfo? Read(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var len = (int)Math.Min(fs.Length, MaxRead);
            var data = new byte[len];
            fs.ReadExactly(data, 0, len);
            var info = Parse(data);
            // The part not read counts as hidden data too.
            return info is null || fs.Length <= len ? info : info with { HiddenBytes = info.HiddenBytes + (fs.Length - len) };
        }
        catch { return null; }
    }

    public static ShortcutInfo? Parse(ReadOnlySpan<byte> d)
    {
        if (d.Length < 0x4C || BitConverter.ToUInt32(d[..4]) != 0x4C) return null;
        // LinkCLSID 00021401-0000-0000-C000-000000000046
        if (d[4] != 0x01 || d[5] != 0x14 || d[6] != 0x02 || d[7] != 0x00) return null;
        var flags = BitConverter.ToUInt32(d.Slice(0x14, 4));
        int pos = 0x4C;
        string? hint = null, target = null;

        if ((flags & HasIdList) != 0)
        {
            if (pos + 2 > d.Length) return null;
            int size = BitConverter.ToUInt16(d.Slice(pos, 2));
            pos += 2;
            if (pos + size > d.Length) return null;
            hint = InterpreterNamed(d.Slice(pos, size));
            pos += size;
        }

        if ((flags & HasLinkInfo) != 0)
        {
            if (pos + 0x1C > d.Length) return null;
            var info = d[pos..];
            int size = (int)BitConverter.ToUInt32(info[..4]);
            if (size < 0x1C || pos + size > d.Length) return null;
            int headerSize = (int)BitConverter.ToUInt32(info.Slice(4, 4));
            uint infoFlags = BitConverter.ToUInt32(info.Slice(8, 4));
            if ((infoFlags & 1) != 0)
            {
                int ansi = (int)BitConverter.ToUInt32(info.Slice(0x10, 4));
                int suffix = (int)BitConverter.ToUInt32(info.Slice(0x18, 4));
                string? local = null, tail = null;
                if (headerSize >= 0x24 && size >= 0x24)
                {
                    int uni = (int)BitConverter.ToUInt32(info.Slice(0x1C, 4));
                    int uniSuffix = (int)BitConverter.ToUInt32(info.Slice(0x20, 4));
                    local = Utf16Z(info[..size], uni);
                    tail = Utf16Z(info[..size], uniSuffix);
                }
                local ??= AnsiZ(info[..size], ansi);
                tail ??= AnsiZ(info[..size], suffix);
                if (!string.IsNullOrEmpty(local)) target = local + (tail ?? "");
            }
            pos += size;
        }

        var unicode = (flags & IsUnicode) != 0;
        NextString(d, ref pos, flags, HasName, unicode);
        var relative = NextString(d, ref pos, flags, HasRelativePath, unicode);
        var workingDir = NextString(d, ref pos, flags, HasWorkingDir, unicode);
        var args = NextString(d, ref pos, flags, HasArguments, unicode) ?? "";
        var icon = NextString(d, ref pos, flags, HasIconLocation, unicode);
        if (target is null && !string.IsNullOrWhiteSpace(relative)) target = relative;

        // ExtraData: blocks of (size, signature, data) ending with a size below 4. Anything after that is not part of
        // the shortcut: a payload or decoy document carried inside it.
        while (pos + 4 <= d.Length)
        {
            var block = BitConverter.ToUInt32(d.Slice(pos, 4));
            if (block < 4) { pos += 4; break; }
            if (block > d.Length - pos) { pos = d.Length; break; }
            pos += (int)block;
        }
        long hidden = Math.Max(0, d.Length - pos);
        return new ShortcutInfo(target, args, workingDir, icon, hidden, hint);
    }

    /// <summary>One StringData entry (a count of characters, then the characters), if the flag says it's there.</summary>
    private static string? NextString(ReadOnlySpan<byte> d, ref int pos, uint flags, uint flag, bool unicode)
    {
        if ((flags & flag) == 0) return null;
        if (pos + 2 > d.Length) { pos = d.Length; return null; }
        int chars = BitConverter.ToUInt16(d.Slice(pos, 2));
        pos += 2;
        int bytes = unicode ? chars * 2 : chars;
        if (pos + bytes > d.Length) { var rest = d[pos..]; pos = d.Length; return Decode(rest, unicode); }
        var s = Decode(d.Slice(pos, bytes), unicode);
        pos += bytes;
        return s;
    }

    private static string Decode(ReadOnlySpan<byte> b, bool unicode) =>
        unicode ? Encoding.Unicode.GetString(b) : Encoding.Latin1.GetString(b);

    private static string? AnsiZ(ReadOnlySpan<byte> b, int offset)
    {
        if (offset <= 0 || offset >= b.Length) return null;
        var s = b[offset..];
        var end = s.IndexOf((byte)0);
        return Encoding.Latin1.GetString(end < 0 ? s : s[..end]);
    }

    private static string? Utf16Z(ReadOnlySpan<byte> b, int offset)
    {
        if (offset <= 0 || offset + 1 >= b.Length) return null;
        var s = b[offset..];
        int end = 0;
        while (end + 1 < s.Length && (s[end] != 0 || s[end + 1] != 0)) end += 2;
        return Encoding.Unicode.GetString(s[..end]);
    }

    /// <summary>The first interpreter whose file name appears in the shortcut's item list (ASCII or UTF-16).</summary>
    private static string? InterpreterNamed(ReadOnlySpan<byte> idList)
    {
        var ascii = Encoding.Latin1.GetString(idList);
        var wide = idList.Length >= 2 ? Encoding.Unicode.GetString(idList[..(idList.Length & ~1)]) : "";
        foreach (var name in Interpreters)
            if (ascii.Contains(name, StringComparison.OrdinalIgnoreCase) || wide.Contains(name, StringComparison.OrdinalIgnoreCase))
                return name;
        return null;
    }

    /// <summary>The longest run of spaces, tabs and line breaks in the arguments: shortcuts pad their real command past what the Properties box shows.</summary>
    public static int LongestBlankRun(string s)
    {
        int best = 0, run = 0;
        foreach (var c in s)
        {
            if (c is ' ' or '\t' or '\r' or '\n') { if (++run > best) best = run; }
            else run = 0;
        }
        return best;
    }
}

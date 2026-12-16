using System.Diagnostics;
using Wmi = System.Management;
using KovertShield.Core.Native;
using KovertShield.Core.Util;

namespace KovertShield.Core.Tuning;

/// <summary>A running process, as far as the cleaner cares: where it runs from and what it was started with.</summary>
internal readonly record struct RunningProgram(string? ExecutablePath, string? CommandLine);

/// <summary>
/// Decides whether junk is still in use. Temp files and caches are deleted without a backup, so the cleaner errs on
/// the side of leaving things: a temp folder is judged as a whole, because an installer or portable app running from
/// %TEMP% often has old-dated files (extraction keeps the archive's dates) that it still needs.
/// </summary>
internal static class JunkSafety
{
    public const string ChangedRecently = "changed in the last 24 hours";
    public const string FileInUse = "a file in it is in use";
    public const string ProgramUsesIt = "a running program uses it";
    public const string Unreadable = "part of it can't be read";

    private static readonly string[] UpdateWorkers = { "TiWorker", "TrustedInstaller", "MoUsoCoreWorker", "wuauclt" };
    private static readonly string[] RestartKeys =
    {
        @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
        @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
    };

    /// <summary>
    /// Every running process's program path (with 8.3 short names expanded, so it compares with any spelling of a
    /// folder) and command line. Empty if Windows won't say.
    /// </summary>
    public static IReadOnlyList<RunningProgram> RunningPrograms()
    {
        var list = new List<RunningProgram>();
        try
        {
            using var s = new Wmi.ManagementObjectSearcher("SELECT ExecutablePath, CommandLine FROM Win32_Process");
            foreach (Wmi.ManagementObject o in s.Get())
                using (o)
                {
                    var exe = o["ExecutablePath"] as string;
                    if (exe is not null) try { exe = SecureFile.LongPath(exe); } catch { }
                    list.Add(new RunningProgram(exe, o["CommandLine"] as string));
                }
        }
        catch (Exception ex) when (ex is Wmi.ManagementException or System.Runtime.InteropServices.COMException or UnauthorizedAccessException) { }
        return list;
    }

    /// <summary>The ways a path may be written: as given, with short names expanded, and in 8.3 form.</summary>
    private static string[] Spellings(string path)
    {
        var p = path.TrimEnd('\\');
        string longP = p, shortP = p;
        try { longP = SecureFile.LongPath(p).TrimEnd('\\'); } catch { }
        try { shortP = SecureFile.ShortPath(p).TrimEnd('\\'); } catch { }
        return new[] { p, longP, shortP }.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    }

    /// <summary>True if <paramref name="text"/> names <paramref name="path"/> itself or something inside it.</summary>
    private static bool Names(string? text, string path)
    {
        if (string.IsNullOrEmpty(text)) return false;
        for (int i = text.IndexOf(path, StringComparison.OrdinalIgnoreCase); i >= 0;
             i = text.IndexOf(path, i + 1, StringComparison.OrdinalIgnoreCase))
        {
            var end = i + path.Length;
            if (end == text.Length || text[end] is '\\' or '"' or '\'' or ' ' or '/' or ',' or ';') return true;
        }
        return false;
    }

    /// <summary>True if a running program lives at or inside <paramref name="path"/>, or names it in its command line.</summary>
    public static bool UsedByProgram(string path, IReadOnlyList<RunningProgram> programs)
    {
        var forms = Spellings(path);
        foreach (var p in programs)
            foreach (var f in forms)
                if (Names(p.ExecutablePath, f) || Names(p.CommandLine, f)) return true;
        return false;
    }

    /// <summary>
    /// True if a program running from the same folder shares this file's name (tool.exe keeps tool.dat, tool.log):
    /// a program's own data next to it. Other files beside it are fair game, so one long-running program in Temp
    /// (an updater, a CI agent) doesn't block cleaning everything else there.
    /// </summary>
    public static bool BelongsToProgramBeside(string file, IReadOnlyList<RunningProgram> programs)
    {
        var dir = Path.GetDirectoryName(file);
        if (dir is null) return false;
        var stem = Stem(Path.GetFileName(file));
        var forms = Spellings(dir);
        return programs.Any(p => p.ExecutablePath is { } exe
            && forms.Any(f => string.Equals(Path.GetDirectoryName(exe)?.TrimEnd('\\'), f, StringComparison.OrdinalIgnoreCase))
            && string.Equals(Stem(Path.GetFileName(exe)), stem, StringComparison.OrdinalIgnoreCase));
    }

    private static string Stem(string name) { var i = name.IndexOf('.'); return i > 0 ? name[..i] : name; }

    /// <summary>True if a running program's file sits directly in <paramref name="folder"/> (not in a subfolder).</summary>
    public static bool ProgramRunsDirectlyFrom(string folder, IReadOnlyList<RunningProgram> programs)
    {
        var forms = Spellings(folder);
        return programs.Any(p => p.ExecutablePath is { } exe
            && forms.Any(f => string.Equals(Path.GetDirectoryName(exe)?.TrimEnd('\\'), f, StringComparison.OrdinalIgnoreCase)));
    }

    /// <summary>
    /// Null when nothing in <paramref name="folder"/> is in use and it can be cleared; otherwise why it must stay.
    /// Stops at the first reason found. Anything that can't be read counts as in use.
    /// </summary>
    public static string? WhyInUse(string folder, DateTime cutoff, IReadOnlyList<RunningProgram> programs)
    {
        if (UsedByProgram(folder, programs)) return ProgramUsesIt;

        var options = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = false, AttributesToSkip = FileAttributes.ReparsePoint };
        List<string> folders, files;
        try
        {
            folders = new List<string> { folder };
            folders.AddRange(Directory.EnumerateDirectories(folder, "*", options));
            files = Directory.EnumerateFiles(folder, "*", options).ToList();
        }
        catch (DirectoryNotFoundException) { return null; } // gone already: nothing left to delete
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException) { return Unreadable; }

        foreach (var d in folders)
            if (!SecureFile.CanOpenForDelete(d, folder: true)) return ProgramUsesIt;
        foreach (var d in folders)
            if (Stamp(() => Directory.GetLastWriteTime(d)) >= cutoff) return ChangedRecently;
        foreach (var f in files)
            if (Stamp(() => File.GetLastWriteTime(f)) >= cutoff) return ChangedRecently;
        foreach (var f in files)
            if (!SecureFile.CanOpenForDelete(f, folder: false)) return FileInUse;
        return null;
    }

    /// <summary>A file's time, or "now" (in use) when it can't be read.</summary>
    private static DateTime Stamp(Func<DateTime> read)
    {
        try { return read(); } catch { return DateTime.MaxValue; }
    }

    /// <summary>Why Windows Update downloads must wait, or null when Windows Update is idle and no restart is pending.</summary>
    public static string? UpdateBusyReason(Func<string, bool> processRunning, Func<string, bool> keyExists)
    {
        if (UpdateWorkers.Any(processRunning)) return "Windows is installing updates";
        if (RestartKeys.Any(keyExists)) return "a restart is needed to finish updates";
        return null;
    }

    public static string? UpdateBusyReason() => UpdateBusyReason(
        n => { var ps = Process.GetProcessesByName(n); foreach (var p in ps) p.Dispose(); return ps.Length > 0; },
        Reg.KeyExists);
}

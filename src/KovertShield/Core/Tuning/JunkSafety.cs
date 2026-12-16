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

    private static readonly string[] UpdateWorkers = { "TiWorker", "TrustedInstaller", "MoUsoCoreWorker", "wuauclt" };
    private static readonly string[] RestartKeys =
    {
        @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
        @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
    };

    /// <summary>Every running process's program path and command line (empty if Windows won't say).</summary>
    public static IReadOnlyList<RunningProgram> RunningPrograms()
    {
        var list = new List<RunningProgram>();
        try
        {
            using var s = new Wmi.ManagementObjectSearcher("SELECT ExecutablePath, CommandLine FROM Win32_Process");
            foreach (Wmi.ManagementObject o in s.Get())
                using (o) list.Add(new RunningProgram(o["ExecutablePath"] as string, o["CommandLine"] as string));
        }
        catch (Exception ex) when (ex is Wmi.ManagementException or System.Runtime.InteropServices.COMException or UnauthorizedAccessException) { }
        return list;
    }

    /// <summary>
    /// Null when nothing in <paramref name="folder"/> is in use and it can be cleared; otherwise why it must stay.
    /// Stops at the first reason found.
    /// </summary>
    public static string? WhyInUse(string folder, DateTime cutoff, IReadOnlyList<RunningProgram> programs)
    {
        var prefix = folder.TrimEnd('\\') + "\\";
        foreach (var p in programs)
            if ((p.ExecutablePath?.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) ?? false)
                || (p.CommandLine?.Contains(prefix, StringComparison.OrdinalIgnoreCase) ?? false)
                || (p.CommandLine?.Contains(prefix.TrimEnd('\\') + "\"", StringComparison.OrdinalIgnoreCase) ?? false))
                return ProgramUsesIt;

        var options = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
        var folders = new List<string> { folder };
        try { folders.AddRange(Directory.EnumerateDirectories(folder, "*", options)); } catch (IOException) { } catch (UnauthorizedAccessException) { return FileInUse; }

        foreach (var d in folders)
            if (!SecureFile.CanOpenForDelete(d, folder: true)) return ProgramUsesIt;

        foreach (var d in folders)
            if (Stamp(() => Directory.GetLastWriteTime(d)) >= cutoff) return ChangedRecently;

        List<string> files;
        try { files = Directory.EnumerateFiles(folder, "*", options).ToList(); } catch (IOException) { files = new(); } catch (UnauthorizedAccessException) { return FileInUse; }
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

using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace KovertShield.Core.Native;

/// <summary>Starts a program with a UAC consent prompt (ShellExecuteEx with the "runas" verb), the way installers do.</summary>
public static class ShellElevate
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ShellExecuteInfo
    {
        public int Size;
        public uint Mask;
        public IntPtr Window;
        public string? Verb;
        public string File;
        public string? Parameters;
        public string? Directory;
        public int Show;
        public IntPtr InstApp;
        public IntPtr IdList;
        public string? Class;
        public IntPtr ClassKey;
        public uint HotKey;
        public IntPtr IconOrMonitor;
        public IntPtr Process;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ShellExecuteExW(ref ShellExecuteInfo info);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern int GetProcessId(IntPtr process);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    /// <summary>
    /// Asks Windows to start <paramref name="file"/> as administrator. Throws <see cref="Win32Exception"/> 1223 if the
    /// user says no. Returns the started process (null if Windows didn't report one).
    /// </summary>
    public static Process? Start(string file, string arguments, string directory)
    {
        const uint NoCloseProcess = 0x40;
        var info = new ShellExecuteInfo
        {
            Size = Marshal.SizeOf<ShellExecuteInfo>(), Mask = NoCloseProcess, Verb = "runas",
            File = file, Parameters = arguments, Directory = directory, Show = 1,
        };
        if (!ShellExecuteExW(ref info)) throw new Win32Exception(Marshal.GetLastWin32Error());
        if (info.Process == IntPtr.Zero) return null;
        try { return Process.GetProcessById(GetProcessId(info.Process)); }
        catch { return null; }
        finally { CloseHandle(info.Process); }
    }
}

using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace KovertShield.Core.Native;

/// <summary>
/// File operations that can't be redirected. Kovert Shield runs as administrator and deletes, moves and restores
/// files in folders the user (and any malware running as the user) can write to. Between "check this path" and
/// "delete this path" an attacker can swap a folder for a junction pointing at C:\Windows or Program Files, turning
/// our delete into theirs (the classic antivirus link-following bug). So we open the file once, confirm through the
/// handle that it really is the file we meant, and then back it up, delete or move it through that same handle.
/// </summary>
public static class SecureFile
{
    private const uint GENERIC_READ = 0x80000000, DELETE = 0x00010000, FILE_WRITE_ATTRIBUTES = 0x100, FILE_READ_ATTRIBUTES = 0x80;
    private const uint FILE_SHARE_ALL = 0x7, OPEN_EXISTING = 3;
    private const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000, FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
    private const int FileBasicInfo = 0, FileRenameInfo = 3, FileDispositionInfo = 4;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle h, StringBuilder buf, uint len, uint flags);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetLongPathNameW(string shortPath, StringBuilder buf, uint len);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetShortPathNameW(string longPath, StringBuilder buf, uint len);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetFileInformationByHandle(SafeFileHandle h, int infoClass, IntPtr info, uint size);

    /// <summary>A handle to the exact file (or folder) that was checked, plus where it really lives.</summary>
    public sealed class Verified : IDisposable
    {
        internal Verified(SafeFileHandle h, string final) { Handle = h; FinalPath = final; }
        public SafeFileHandle Handle { get; }
        public string FinalPath { get; }
        /// <summary>A read stream over the handle that does not close it.</summary>
        public Stream OpenRead() => new FileStream(new SafeFileHandle(Handle.DangerousGetHandle(), ownsHandle: false), FileAccess.Read, 1 << 16);
        public void Dispose() => Handle.Dispose();
    }

    public static string? FinalPath(SafeFileHandle h)
    {
        var sb = new StringBuilder(1024);
        var n = GetFinalPathNameByHandleW(h, sb, (uint)sb.Capacity, 0);
        if (n == 0) return null;
        if (n > sb.Capacity) { sb.Capacity = (int)n + 1; n = GetFinalPathNameByHandleW(h, sb, (uint)sb.Capacity, 0); if (n == 0) return null; }
        var s = sb.ToString();
        if (s.StartsWith(@"\\?\UNC\", StringComparison.Ordinal)) return @"\\" + s[8..];
        return s.StartsWith(@"\\?\", StringComparison.Ordinal) ? s[4..] : s;
    }

    /// <summary>Expands 8.3 short names (C:\Users\RUNNER~1) so the path can be compared with the real one.</summary>
    public static string LongPath(string path)
    {
        var full = Path.GetFullPath(path);
        var sb = new StringBuilder(1024);
        var n = GetLongPathNameW(full, sb, (uint)sb.Capacity);
        return n == 0 || n > sb.Capacity ? full : sb.ToString();
    }

    private static string Norm(string p) => p.TrimEnd('\\');

    /// <summary>
    /// The real location is acceptable if it's exactly the path we were given, or it stays inside the current
    /// user's own profile (a user's own links, e.g. a Downloads folder moved to another drive, are fine there).
    /// </summary>
    /// <summary>
    /// True for <c>X:\Config.msi</c> (or anything in it) on any drive. If a SYSTEM process can be steered into deleting it,
    /// an attacker can plant Windows Installer rollback scripts that run as SYSTEM (the 2026 Cato VPN bug), so Kovert
    /// Shield never removes or moves anything there, whatever path it was asked about.
    /// </summary>
    public static bool IsInstallerRollbackFolder(string path)
    {
        var p = path.StartsWith(@"\\?\", StringComparison.Ordinal) ? path[4..] : path;
        var parts = p.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        return parts.Length >= 2 && parts[0].Length == 2 && parts[0][1] == ':' && parts[1].Equals("Config.msi", StringComparison.OrdinalIgnoreCase);
    }

    private static bool Acceptable(string expected, string final)
    {
        if (IsInstallerRollbackFolder(final) || IsInstallerRollbackFolder(expected)) return false;
        if (string.Equals(Norm(expected), Norm(final), StringComparison.OrdinalIgnoreCase)) return true;
        var profile = Norm(LongPath(Security.KnownLocations.UserProfile)); // the user being worked for (UserContext)
        return final.StartsWith(profile + "\\", StringComparison.OrdinalIgnoreCase)
               && expected.StartsWith(profile + "\\", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Opens a file for backup + delete without following a link at the last step, and refuses if a link anywhere in
    /// the folder chain sends it somewhere else.
    /// </summary>
    public static Verified? OpenForRemoval(string path, out string reason)
    {
        reason = "";
        string expected;
        try { expected = LongPath(path); } catch (Exception ex) { reason = ex.Message; return null; }
        var h = CreateFileW(expected, GENERIC_READ | DELETE | FILE_WRITE_ATTRIBUTES, FILE_SHARE_ALL, IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
        if (h.IsInvalid)
        {
            // Some locked files refuse DELETE access; read-only access is still enough to back them up.
            h = CreateFileW(expected, GENERIC_READ | FILE_READ_ATTRIBUTES, FILE_SHARE_ALL, IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
            if (h.IsInvalid) { reason = $"can't open it (error {Marshal.GetLastWin32Error()})"; return null; }
        }
        var final = FinalPath(h);
        if (final is null || !Acceptable(expected, final))
        {
            h.Dispose();
            reason = final is null ? "can't confirm where it really is" : $"the path was redirected to {final} through a folder link";
            return null;
        }
        return new Verified(h, final);
    }

    /// <summary>
    /// False when anything else has the file or folder open to read, write, run or delete it, whatever sharing it
    /// allowed: the open asks to share nothing, so Windows refuses it while any such handle exists. That catches
    /// programs that open files sharing delete (Node, Java, Python temp files) and a process whose working folder it
    /// is. A path that no longer exists is true: there is nothing left to protect.
    /// </summary>
    public static bool CanOpenForDelete(string path, bool folder)
    {
        string full;
        try { full = LongPath(path); } catch { return true; }
        using var h = CreateFileW(full, DELETE | FILE_READ_ATTRIBUTES, 0, IntPtr.Zero, OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | (folder ? FILE_FLAG_BACKUP_SEMANTICS : 0), IntPtr.Zero);
        if (!h.IsInvalid) return true;
        var err = Marshal.GetLastWin32Error();
        return err is 2 or 3; // ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND
    }

    /// <summary>The 8.3 form of a path (C:\Users\RUNNER~1\...), or the path itself when it has none.</summary>
    public static string ShortPath(string path)
    {
        var sb = new StringBuilder(1024);
        var n = GetShortPathNameW(path, sb, (uint)sb.Capacity);
        return n == 0 || n > sb.Capacity ? path : sb.ToString();
    }

    /// <summary>
    /// Deletes an empty folder through a handle, only if that handle is exactly the folder the path names: a folder
    /// swapped for a link on the way there (even to somewhere inside the profile) is refused. Windows refuses a folder
    /// that isn't empty.
    /// </summary>
    public static bool DeleteEmptyFolderByHandle(string dir)
    {
        string expected;
        try { expected = LongPath(dir); } catch { return false; }
        using var h = CreateFileW(expected, DELETE | FILE_READ_ATTRIBUTES, FILE_SHARE_ALL, IntPtr.Zero, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
        if (h.IsInvalid) return false;
        var final = FinalPath(h);
        if (final is null || IsInstallerRollbackFolder(final) || IsInstallerRollbackFolder(expected)
            || !string.Equals(Norm(expected), Norm(final), StringComparison.OrdinalIgnoreCase)) return false;
        var disp = Marshal.AllocHGlobal(4);
        try
        {
            Marshal.WriteInt32(disp, 0, 1);
            return SetFileInformationByHandle(h, FileDispositionInfo, disp, 4);
        }
        finally { Marshal.FreeHGlobal(disp); }
    }

    /// <summary>True if the folder (and every folder above it) is really where its path says.</summary>
    public static bool IsDirectFolder(string dir, out string? final)
    {
        final = null;
        string expected;
        try { expected = LongPath(dir); } catch { return false; }
        using var h = CreateFileW(expected, FILE_READ_ATTRIBUTES, FILE_SHARE_ALL, IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero);
        if (h.IsInvalid) return false;
        final = FinalPath(h);
        return final is not null && Acceptable(expected, final);
    }

    /// <summary>Clears read-only/system attributes and marks the opened file for deletion.</summary>
    public static bool DeleteByHandle(Verified v)
    {
        // FILE_BASIC_INFO: four LARGE_INTEGER times (0 = leave unchanged) + DWORD attributes
        var basic = Marshal.AllocHGlobal(40);
        var disp = Marshal.AllocHGlobal(4);
        try
        {
            for (int i = 0; i < 40; i += 4) Marshal.WriteInt32(basic, i, 0);
            Marshal.WriteInt32(basic, 32, (int)FileAttributes.Normal);
            SetFileInformationByHandle(v.Handle, FileBasicInfo, basic, 40);
            Marshal.WriteInt32(disp, 0, 1);
            return SetFileInformationByHandle(v.Handle, FileDispositionInfo, disp, 4);
        }
        finally { Marshal.FreeHGlobal(basic); Marshal.FreeHGlobal(disp); }
    }

    /// <summary>Renames the opened file to <paramref name="target"/> (same drive only). Works for running programs.</summary>
    public static bool MoveByHandle(Verified v, string target)
    {
        // FILE_RENAME_INFO (x64): BOOLEAN/DWORD flags @0, HANDLE root @8, DWORD name length @16, WCHAR name[] @20
        var name = Encoding.Unicode.GetBytes(target);
        var size = 20 + name.Length + 2;
        var buf = Marshal.AllocHGlobal(size);
        try
        {
            for (int i = 0; i < size; i++) Marshal.WriteByte(buf, i, 0);
            Marshal.WriteInt32(buf, 0, 1);               // replace if exists
            Marshal.WriteInt32(buf, 16, name.Length);
            Marshal.Copy(name, 0, buf + 20, name.Length);
            return SetFileInformationByHandle(v.Handle, FileRenameInfo, buf, (uint)size);
        }
        finally { Marshal.FreeHGlobal(buf); }
    }
}

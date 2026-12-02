using System.Diagnostics;
using System.Security.Cryptography;

namespace KovertShield.Core;

/// <summary>
/// Copies Kovert Shield into C:\Program Files\Kovert Shield (admin-only). The sign-in task runs with highest
/// privileges, so it must never point at a copy in Downloads or on the Desktop: any program running as the user could
/// overwrite that file and be started as administrator at the next sign-in, with no UAC prompt.
/// </summary>
public static class Installer
{
    public static string InstallDir => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Kovert Shield");
    public static string InstalledExe => Path.Combine(InstallDir, "KovertShield.exe");
    public static bool IsInstalledCopy => string.Equals(Environment.ProcessPath, InstalledExe, StringComparison.OrdinalIgnoreCase);

    /// <summary>Returns the exe the sign-in task should run, installing or refreshing the Program Files copy first.</summary>
    public static (bool Ok, string Exe, string Message) EnsureInstalled()
    {
        var self = Environment.ProcessPath;
        if (self is null || !self.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            return (false, self ?? "", "This copy isn't running as KovertShield.exe, so it can't be installed.");
        if (IsInstalledCopy) return (true, self, "Running from Program Files already.");
        try
        {
            Directory.CreateDirectory(InstallDir);
            if (File.Exists(InstalledExe))
            {
                if (Version.TryParse(FileVersionInfo.GetVersionInfo(InstalledExe).FileVersion, out var installed) && installed > AppInfo.Version)
                    return (true, InstalledExe, $"Program Files already has a newer copy ({installed}).");
                if (Hash(InstalledExe) == Hash(self)) return (true, InstalledExe, "Program Files copy is up to date.");
            }
            var staged = InstalledExe + ".new";
            File.Copy(self, staged, true);
            if (Hash(staged) != Hash(self)) { File.Delete(staged); return (false, self, "The copy in Program Files didn't match; not installed."); }
            if (File.Exists(InstalledExe))
            {
                // The installed copy may be running in the tray: running programs can be renamed, not overwritten.
                var old = Path.Combine(InstallDir, "KovertShield.old.exe");
                try { File.Delete(old); } catch { }
                File.Move(InstalledExe, old);
            }
            File.Move(staged, InstalledExe);
            Log.Info($"Installed Kovert Shield {AppInfo.VersionText} to {InstallDir}");
            return (true, InstalledExe, $"Installed to {InstallDir}.");
        }
        catch (Exception ex)
        {
            Log.Warn("Install to Program Files failed: " + ex.Message);
            return (false, self, "Couldn't install to Program Files: " + ex.Message);
        }
    }

    private static string Hash(string path)
    {
        using var fs = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(fs));
    }
}

using System.Diagnostics;
using KovertShield.Core.Security;

namespace KovertShield.Core;

/// <summary>
/// "KovertShield.exe --install [--no-desktop-shortcut] [--no-launch]": the no-questions setup install.ps1 runs. Installs
/// into the default admin-only folder (or refreshes an existing install wherever the user put it), adds the Start menu
/// and desktop shortcuts and opens the installed copy. The outcome is also written to
/// C:\ProgramData\KovertShield\install-result.txt so the non-elevated installer script can show why it failed.
/// </summary>
public static class QuickSetup
{
    public const int Ok = 0, NotAdmin = 3, Failed = 1;

    public static string ResultFile => Path.Combine(AppPaths.Root, "install-result.txt");

    public static async Task<int> RunAsync(IReadOnlyList<string> args)
    {
        var desktop = !args.Contains("--no-desktop-shortcut", StringComparer.OrdinalIgnoreCase);
        var launch = !args.Contains("--no-launch", StringComparer.OrdinalIgnoreCase);

        if (!AppInfo.IsAdmin)
        {
            WriteResult("Setup needs administrator rights. Right-click KovertShield.exe and choose Run as administrator, or run install.ps1 again and choose Yes.");
            return NotAdmin;
        }

        // An existing install keeps its folder (the user may have moved it to another drive); a new one goes to Program Files.
        var target = Installer.IsInstalled ? Installer.InstallDir : Installer.DefaultDir;
        var r = await Installer.InstallToAsync(target, desktop);
        WriteResult(r.Message);
        if (!r.Success) return Failed;

        if (launch && Installer.IsInstalled && !Installer.IsInstalledCopy)
        {
            try { Process.Start(new ProcessStartInfo(Installer.InstalledExe) { UseShellExecute = true, WorkingDirectory = Installer.InstallDir }); }
            catch (Exception ex) { Log.Warn("Installed, but couldn't open Kovert Shield: " + ex.Message); }
        }
        return Ok;
    }

    public static void WriteResult(string text)
    {
        try
        {
            AppPaths.Ensure();
            File.WriteAllText(ResultFile, text);
        }
        catch (Exception ex) { Log.Warn("Couldn't write the setup result: " + ex.Message); }
        Log.Info("Quick setup: " + text);
    }
}

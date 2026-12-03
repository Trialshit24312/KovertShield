using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using KovertShield.Core.Security;
using KovertShield.Core.Util;
using Microsoft.Win32;

namespace KovertShield.Core;

/// <summary>A place Kovert Shield can be installed: one per local NTFS/ReFS drive.</summary>
public sealed record InstallChoice(string Drive, string Label, string Dir, string Detail, bool IsSystemDrive);

/// <summary>
/// Installs Kovert Shield into a folder only administrators can change — C:\Program Files\Kovert Shield by default, or
/// "Kovert Shield" on another drive or inside another admin-only folder the user picks. The sign-in task and the Kovert
/// Service run this copy with administrator/SYSTEM rights, so the folder (and every folder above it) must be impossible
/// for normal programs to change, rename or replace: otherwise malware running as the user could swap the exe and be
/// started as SYSTEM at the next boot. <see cref="Check"/> enforces that before anything is copied.
/// </summary>
public static class Installer
{
    public const string FolderName = "Kovert Shield";
    public const string ExeName = "KovertShield.exe";
    private const string RegPath = @"SOFTWARE\Kovert Shield"; // HKLM: only administrators can write it
    private const long MinFreeBytes = 300L * 1024 * 1024;

    public static string DefaultDir => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), FolderName);

    private static string? _dir;
    /// <summary>Where Kovert Shield is (or will be) installed: the stored choice, else Program Files.</summary>
    public static string InstallDir => _dir ??= ReadStoredDir() ?? DefaultDir;
    public static string InstalledExe => Path.Combine(InstallDir, ExeName);
    public static bool IsInstalled => File.Exists(InstalledExe);
    public static bool IsInstalledCopy => string.Equals(Environment.ProcessPath, InstalledExe, StringComparison.OrdinalIgnoreCase);

    // ------------------------------------------------------------------ choices and checks

    /// <summary>Every local fixed NTFS/ReFS drive, with the folder Kovert Shield would use on it.</summary>
    public static List<InstallChoice> Choices()
    {
        var list = new List<InstallChoice>();
        var systemRoot = Path.GetPathRoot(Environment.SystemDirectory) ?? @"C:\";
        foreach (var d in DriveInfo.GetDrives())
        {
            try
            {
                if (d.DriveType != DriveType.Fixed || !d.IsReady || !SupportedFormat(d.DriveFormat)) continue;
                var letter = d.Name.TrimEnd('\\');
                var isSystem = string.Equals(d.Name, systemRoot, StringComparison.OrdinalIgnoreCase);
                var label = string.IsNullOrWhiteSpace(d.VolumeLabel) ? (isSystem ? "Windows" : "Local Disk") : d.VolumeLabel;
                var dir = isSystem ? DefaultDir : Path.Combine(d.RootDirectory.FullName, FolderName);
                list.Add(new InstallChoice(letter, $"{letter}  {label}", dir, $"{Size(d.AvailableFreeSpace)} free of {Size(d.TotalSize)}", isSystem));
            }
            catch { /* drive went away or isn't readable */ }
        }
        return list.OrderByDescending(c => c.IsSystemDrive).ThenBy(c => c.Drive).ToList();
    }

    /// <summary>
    /// Turns a chosen folder or drive into the install folder ("…\Kovert Shield") and checks it's safe: a local fixed
    /// NTFS/ReFS drive with room, not inside Windows, user profiles or our data folder, and no folder above it that a
    /// normal user could rename, delete or re-permission.
    /// </summary>
    public static (bool Ok, string Dir, string Message) Check(string chosen)
    {
        string dir;
        try { dir = Path.GetFullPath(chosen.Trim().Trim('"')); }
        catch { return (false, chosen, "That isn't a valid folder."); }
        if (dir.StartsWith(@"\\", StringComparison.Ordinal))
            return (false, dir, "Network folders can't be used. Pick a drive inside this PC.");
        if (!string.Equals(Path.GetFileName(dir.TrimEnd('\\')), FolderName, StringComparison.OrdinalIgnoreCase))
            dir = Path.Combine(dir, FolderName);
        dir = dir.TrimEnd('\\');
        if (dir.Length > 180) return (false, dir, "That folder path is too long. Pick one closer to the top of the drive.");

        DriveInfo drive;
        try { drive = new DriveInfo(Path.GetPathRoot(dir)!); }
        catch { return (false, dir, "That drive can't be used."); }
        if (drive.DriveType != DriveType.Fixed)
            return (false, dir, $"{drive.Name.TrimEnd('\\')} is a {Describe(drive.DriveType)}. Kovert Shield's protection starts with Windows, so it needs a drive that's always in this PC.");
        if (!drive.IsReady) return (false, dir, $"{drive.Name.TrimEnd('\\')} isn't ready.");
        if (!SupportedFormat(drive.DriveFormat))
            return (false, dir, $"{drive.Name.TrimEnd('\\')} is formatted {drive.DriveFormat}, which has no file permissions — any program could replace Kovert Shield there. Pick an NTFS drive.");
        var replacing = Directory.Exists(dir) && File.Exists(Path.Combine(dir, ExeName));
        if (!replacing && drive.AvailableFreeSpace < MinFreeBytes)
            return (false, dir, $"{drive.Name.TrimEnd('\\')} has only {Size(drive.AvailableFreeSpace)} free; Kovert Shield needs about 300 MB.");

        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var users = Path.GetDirectoryName(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)) ?? @"C:\Users";
        if (Under(dir, windows)) return (false, dir, "Kovert Shield can't go inside the Windows folder.");
        if (Under(dir, users)) return (false, dir, "Folders inside user accounts (Desktop, Documents, Downloads…) can be changed by any program you run, so Kovert Shield can't be installed there.");
        if (Under(dir, AppPaths.Root)) return (false, dir, "That's Kovert Shield's data folder. Pick another place.");

        var parent = Path.GetDirectoryName(dir)!;
        if (!Directory.Exists(parent)) return (false, dir, $"{parent} doesn't exist. Pick an existing folder.");
        if (UnsafeChain(parent, Path.GetPathRoot(dir)!) is { } problem) return (false, dir, problem);
        if (Directory.Exists(dir) && ExistingFolderProblem(dir) is { } existing) return (false, dir, existing);
        return (true, dir, replacing && string.Equals(dir, InstallDir, StringComparison.OrdinalIgnoreCase)
            ? $"Kovert Shield is installed in {dir}."
            : $"Kovert Shield will be installed in {dir}.");
    }

    // ------------------------------------------------------------------ install / move

    /// <summary>
    /// Installs into the chosen place (or moves an existing install there): locks the folder, copies and verifies the
    /// exe, points the Kovert Service at it, adds shortcuts and removes the old copy. Needs administrator rights.
    /// </summary>
    public static async Task<FixResult> InstallToAsync(string chosen, bool desktopShortcut)
    {
        if (!AppInfo.IsAdmin) return FixResult.Fail("Installing Kovert Shield needs administrator rights.");
        var (ok, dir, msg) = await Task.Run(() => Check(chosen));
        if (!ok) return FixResult.Fail(msg);

        var oldDir = InstallDir;
        var hadOld = IsInstalled;
        var moving = hadOld && !string.Equals(oldDir.TrimEnd('\\'), dir, StringComparison.OrdinalIgnoreCase);
        if (await Task.Run(() => Prepare(dir, fresh: moving || !hadOld)) is { } problem) return FixResult.Fail(problem);

        StoreDir(dir);
        var (iok, exe, imsg) = await Task.Run(EnsureInstalled);
        if (!iok)
        {
            StoreDir(oldDir);
            return FixResult.Fail(imsg);
        }

        var notes = new List<string>();
        if (Service.ServiceSetup.IsInstalled)
        {
            var s = await Service.ServiceSetup.InstallAsync(); // re-points the service at the new copy and restarts it
            if (!s.Success) notes.Add("The Kovert Service couldn't be moved yet: " + s.Message);
        }
        if (await CreateShortcutsAsync(exe, desktopShortcut) is { } shortcutProblem) notes.Add(shortcutProblem);
        if (moving) RemoveOldCopy(oldDir);

        AuditLog.Write("install.location", "setup", "info", $"Installed in {dir}",
            new Dictionary<string, string?> { ["from"] = hadOld ? oldDir : Environment.ProcessPath, ["exe"] = exe });
        Log.Success($"Kovert Shield installed in {dir}{(moving ? $" (moved from {oldDir})" : "")}.");
        var text = moving ? $"Moved Kovert Shield to {dir}." : $"Installed Kovert Shield in {dir}.";
        text += " It's in the Start menu" + (desktopShortcut ? " and on your desktop." : ".");
        if (!IsInstalledCopy) text += " Open it from there next time; you can delete the file you downloaded.";
        return notes.Count == 0 ? FixResult.Ok(text) : FixResult.Ok(text + " " + string.Join(" ", notes));
    }

    /// <summary>Copies this exe into <see cref="InstallDir"/> (or refreshes it). Returns the exe the sign-in task and service should run.</summary>
    public static (bool Ok, string Exe, string Message) EnsureInstalled()
    {
        var self = Environment.ProcessPath;
        if (self is null || !self.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            return (false, self ?? "", "This copy isn't running as KovertShield.exe, so it can't be installed.");
        if (IsInstalledCopy) { Elevation.Helper(InstallDir); return (true, self, $"Running from {InstallDir} already."); }
        try
        {
            if (Prepare(InstallDir, fresh: !IsInstalled) is { } problem) return (false, self, problem);
            if (File.Exists(InstalledExe))
            {
                if (Version.TryParse(FileVersionInfo.GetVersionInfo(InstalledExe).FileVersion, out var installed) && installed > AppInfo.Version)
                    return (true, InstalledExe, $"{InstallDir} already has a newer copy ({installed}).");
                if (Hash(InstalledExe) == Hash(self)) { Elevation.Helper(InstallDir); return (true, InstalledExe, $"The copy in {InstallDir} is up to date."); }
            }
            var staged = InstalledExe + ".new";
            File.Copy(self, staged, true);
            if (Hash(staged) != Hash(self)) { File.Delete(staged); return (false, self, $"The copy in {InstallDir} didn't match; not installed."); }
            if (File.Exists(InstalledExe))
            {
                // The installed copy may be running in the tray: running programs can be renamed, not overwritten.
                var old = Path.Combine(InstallDir, "KovertShield.old.exe");
                try { File.Delete(old); } catch { }
                File.Move(InstalledExe, old);
            }
            File.Move(staged, InstalledExe);
            Elevation.Helper(InstallDir); // the UAC helper the app uses when it runs without administrator rights
            Log.Info($"Installed Kovert Shield {AppInfo.VersionText} to {InstallDir}");
            return (true, InstalledExe, $"Installed to {InstallDir}.");
        }
        catch (Exception ex)
        {
            Log.Warn($"Install to {InstallDir} failed: " + ex.Message);
            return (false, self, $"Couldn't install to {InstallDir}: " + ex.Message);
        }
    }

    // ------------------------------------------------------------------ folder security

    private static readonly SecurityIdentifier SystemSid = new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier AdminsSid = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier UsersSid = new(WellKnownSidType.BuiltinUsersSid, null);
    private static readonly SecurityIdentifier TrustedInstallerSid = new("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");
    private static readonly SecurityIdentifier CreatorOwnerSid = new(WellKnownSidType.CreatorOwnerSid, null);

    private static bool Trusted(IdentityReference? id) =>
        id is SecurityIdentifier s && (s.Equals(SystemSid) || s.Equals(AdminsSid) || s.Equals(TrustedInstallerSid) || s.Equals(CreatorOwnerSid));

    private const int GenericAll = 0x10000000, GenericWrite = 0x40000000;

    /// <summary>Rights a non-admin must not have on a folder above the install folder.</summary>
    private static bool UnsafeOnAncestor(FileSystemRights r, bool isRoot)
    {
        var bad = FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership | FileSystemRights.DeleteSubdirectoriesAndFiles;
        if (!isRoot) bad |= FileSystemRights.Delete; // a drive root can't be renamed or deleted
        return (r & bad) != 0 || ((int)r & (GenericAll | GenericWrite)) != 0;
    }

    /// <summary>Rights a non-admin must not have on the install folder itself (anything that writes or replaces).</summary>
    private static bool UnsafeOnInstallDir(FileSystemRights r) =>
        (r & (FileSystemRights.CreateFiles | FileSystemRights.CreateDirectories | FileSystemRights.WriteAttributes | FileSystemRights.WriteExtendedAttributes
              | FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership)) != 0
        || ((int)r & (GenericAll | GenericWrite)) != 0;

    /// <summary>Walks from <paramref name="start"/> to the drive root; returns why the chain is unsafe, or null.</summary>
    private static string? UnsafeChain(string start, string root)
    {
        var safeExample = $"{DefaultDir} or {Path.Combine(root, FolderName)}";
        for (var d = new DirectoryInfo(start); d is not null; d = d.Parent)
        {
            var isRoot = d.Parent is null;
            try
            {
                if (!isRoot && (d.Attributes & FileAttributes.ReparsePoint) != 0)
                    return $"{d.FullName} is a link to another folder. Pick a real folder, such as {safeExample}.";
                var sec = d.GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner);
                if (!Trusted(sec.GetOwner(typeof(SecurityIdentifier))))
                    return $"{d.FullName} belongs to a normal user account, so programs you run could swap Kovert Shield out. Pick a folder only administrators control, such as {safeExample}.";
                foreach (FileSystemAccessRule rule in sec.GetAccessRules(true, true, typeof(SecurityIdentifier)))
                {
                    if (rule.AccessControlType != AccessControlType.Allow || (rule.PropagationFlags & PropagationFlags.InheritOnly) != 0) continue;
                    if (Trusted(rule.IdentityReference)) continue;
                    if (UnsafeOnAncestor(rule.FileSystemRights, isRoot))
                        return $"Normal user accounts can rename or change {d.FullName}, so a program could swap Kovert Shield out. Pick a folder only administrators control, such as {safeExample}.";
                }
            }
            catch (Exception ex) { return $"Couldn't check the permissions of {d.FullName} ({ex.Message})."; }
        }
        return null;
    }

    private static readonly string[] OurFiles = { ExeName, "KovertShield.old.exe", ExeName + ".new", Elevation.HelperName };

    private static string? ExistingFolderProblem(string dir)
    {
        var di = new DirectoryInfo(dir);
        if ((di.Attributes & FileAttributes.ReparsePoint) != 0) return $"{dir} is a link to another folder. Delete it or pick another place.";
        var extra = di.EnumerateFileSystemInfos().Where(f => !OurFiles.Contains(f.Name, StringComparer.OrdinalIgnoreCase)).Take(1).ToList();
        if (extra.Count > 0) return $"{dir} already has other files in it ({extra[0].Name}). Empty it or pick another place.";
        return null;
    }

    private static bool TrustedOwnerOf(DirectoryInfo d)
    {
        try { return Trusted(d.GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier))); }
        catch { return false; }
    }

    /// <summary>
    /// Creates the install folder (or takes over an empty one) and locks it: SYSTEM and Administrators full control,
    /// Users read and run only, nothing inherited. Verifies the result. Returns a problem, or null when it's safe.
    /// </summary>
    internal static string? Prepare(string dir, bool fresh)
    {
        if (!OperatingSystem.IsWindows()) return null;
        try
        {
            var di = new DirectoryInfo(dir);
            if (di.Exists && fresh && ExistingFolderProblem(dir) is { } p) return p;
            // An empty folder someone else created (e.g. a normal user pre-creating "D:\Kovert Shield"): replace it.
            if (di.Exists && !TrustedOwnerOf(di) && !di.EnumerateFileSystemInfos().Any())
                try { di.Delete(); di.Refresh(); } catch { }
            di.Create();
            di.Refresh();
            if ((di.Attributes & FileAttributes.ReparsePoint) != 0) return $"{dir} is a link to another folder.";
            if (!TrustedOwnerOf(di)) return $"{dir} belongs to a normal user account. Delete it and try again, or pick another place.";

            const InheritanceFlags all = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            var sec = new DirectorySecurity();
            sec.SetOwner(AdminsSid);
            sec.SetAccessRuleProtection(true, false);
            sec.AddAccessRule(new FileSystemAccessRule(SystemSid, FileSystemRights.FullControl, all, PropagationFlags.None, AccessControlType.Allow));
            sec.AddAccessRule(new FileSystemAccessRule(AdminsSid, FileSystemRights.FullControl, all, PropagationFlags.None, AccessControlType.Allow));
            sec.AddAccessRule(new FileSystemAccessRule(UsersSid, FileSystemRights.ReadAndExecute, all, PropagationFlags.None, AccessControlType.Allow));
            di.SetAccessControl(sec);

            return VerifyLocked(di);
        }
        catch (Exception ex) { return $"Couldn't prepare {dir}: {ex.Message}"; }
    }

    /// <summary>Null when only SYSTEM/Administrators/TrustedInstaller can write to, delete or re-permission the folder.</summary>
    internal static string? VerifyLocked(DirectoryInfo di)
    {
        var sec = di.GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner);
        if (!Trusted(sec.GetOwner(typeof(SecurityIdentifier)))) return $"{di.FullName} isn't owned by administrators.";
        foreach (FileSystemAccessRule rule in sec.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            if (rule.AccessControlType == AccessControlType.Allow && (rule.PropagationFlags & PropagationFlags.InheritOnly) == 0
                && !Trusted(rule.IdentityReference) && UnsafeOnInstallDir(rule.FileSystemRights))
                return $"{di.FullName} can still be changed by {rule.IdentityReference.Value}.";
        return null;
    }

    /// <summary>True when the current install folder and every folder above it pass the same checks as a new location.</summary>
    public static string? CheckCurrentLocation()
    {
        var di = new DirectoryInfo(InstallDir);
        if (!di.Exists) return $"{InstallDir} doesn't exist.";
        return VerifyLocked(di) ?? UnsafeChain(di.Parent!.FullName, Path.GetPathRoot(di.FullName)!);
    }

    // ------------------------------------------------------------------ helpers

    private static string? ReadStoredDir()
    {
        try
        {
            using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var k = hklm.OpenSubKey(RegPath);
            return k?.GetValue("InstallDir") is string v && Path.IsPathFullyQualified(v) && !v.StartsWith(@"\\", StringComparison.Ordinal)
                ? Path.GetFullPath(v).TrimEnd('\\')
                : null;
        }
        catch { return null; }
    }

    private static void StoreDir(string dir)
    {
        using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var k = hklm.CreateSubKey(RegPath, writable: true);
        if (string.Equals(dir, DefaultDir, StringComparison.OrdinalIgnoreCase)) k.DeleteValue("InstallDir", false);
        else k.SetValue("InstallDir", dir, RegistryValueKind.String);
        _dir = dir;
    }

    private static async Task<string?> CreateShortcutsAsync(string exe, bool desktop)
    {
        var links = new List<string> { Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "Kovert Shield.lnk") };
        if (desktop) links.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "Kovert Shield.lnk"));
        var script = string.Join("; ", links.Select(l =>
            $"$s = (New-Object -ComObject WScript.Shell).CreateShortcut({PowerShell.Q(l)}); $s.TargetPath = {PowerShell.Q(exe)}; " +
            $"$s.WorkingDirectory = {PowerShell.Q(Path.GetDirectoryName(exe)!)}; $s.Description = 'Kovert Shield'; $s.Save()"));
        var r = await PowerShell.RunAsync(script, TimeSpan.FromSeconds(30));
        return r.Ok ? null : "Couldn't add the shortcut: " + r.Combined.Trim();
    }

    private const int MoveFileDelayUntilReboot = 0x4;
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool MoveFileEx(string existing, string? newName, int flags);

    /// <summary>Deletes our files from the previous install folder (at the next restart if they're in use), then the folder if empty.</summary>
    private static void RemoveOldCopy(string oldDir)
    {
        foreach (var name in OurFiles)
        {
            var f = Path.Combine(oldDir, name);
            if (!File.Exists(f)) continue;
            try { File.Delete(f); }
            catch { MoveFileEx(f, null, MoveFileDelayUntilReboot); }
        }
        try
        {
            if (Directory.Exists(oldDir) && !Directory.EnumerateFileSystemEntries(oldDir).Any()) Directory.Delete(oldDir);
            else if (Directory.Exists(oldDir)) MoveFileEx(oldDir, null, MoveFileDelayUntilReboot); // removed once empty
        }
        catch { }
    }

    private static bool SupportedFormat(string? format) =>
        string.Equals(format, "NTFS", StringComparison.OrdinalIgnoreCase) || string.Equals(format, "ReFS", StringComparison.OrdinalIgnoreCase);

    private static bool Under(string path, string folder) =>
        !string.IsNullOrEmpty(folder) && (path.Equals(folder.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)
                                          || path.StartsWith(folder.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase));

    private static string Describe(DriveType t) => t switch
    {
        DriveType.Removable => "removable drive (USB stick or memory card)",
        DriveType.Network => "network drive",
        DriveType.CDRom => "CD/DVD drive",
        DriveType.Ram => "RAM disk",
        _ => "drive that can't be used",
    };

    private static string Size(long bytes) => bytes >= 1L << 40 ? $"{bytes / (double)(1L << 40):0.0} TB" : $"{bytes / (double)(1L << 30):0} GB";

    private static string Hash(string path)
    {
        using var fs = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(fs));
    }
}

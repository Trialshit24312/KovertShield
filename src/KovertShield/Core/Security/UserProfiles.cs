using Microsoft.Win32;

namespace KovertShield.Core.Security;

/// <summary>One Windows user profile and the folders malware usually lands in.</summary>
public sealed record UserProfile(string Sid, string Root, string UserName, bool HiveLoaded,
    string Downloads, string Desktop, string Documents, string AppData, string LocalAppData, string Startup);

/// <summary>
/// Every real user profile on the PC (the Kovert Service runs as SYSTEM, so "the current user's Downloads" means
/// nothing there). Folder locations follow each user's own Shell Folders settings when their registry hive is loaded
/// (they're signed in), e.g. a Desktop moved into OneDrive.
/// </summary>
public static class UserProfiles
{
    private const string ListKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    private const string ShellFolders = @"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders";

    public static List<UserProfile> All()
    {
        var list = new List<UserProfile>();
        try
        {
            using var profiles = Registry.LocalMachine.OpenSubKey(ListKey);
            foreach (var sid in profiles?.GetSubKeyNames() ?? Array.Empty<string>())
            {
                if (!sid.StartsWith("S-1-5-21-", StringComparison.Ordinal) && !sid.StartsWith("S-1-12-1-", StringComparison.Ordinal)) continue; // local, domain, Entra ID users
                using var p = profiles!.OpenSubKey(sid);
                var root = Environment.ExpandEnvironmentVariables(p?.GetValue("ProfileImagePath") as string ?? "");
                if (root.Length == 0 || !Directory.Exists(root)) continue;
                list.Add(Build(sid, root));
            }
        }
        catch (Exception ex) { Log.Warn("Couldn't list user profiles: " + ex.Message); }
        return list;
    }

    private static UserProfile Build(string sid, string root)
    {
        using var hive = Registry.Users.OpenSubKey(sid + @"\" + ShellFolders);
        string Folder(string valueName, string fallback)
        {
            var raw = hive?.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
            if (string.IsNullOrWhiteSpace(raw)) return fallback;
            var v = raw.Replace("%USERPROFILE%", root, StringComparison.OrdinalIgnoreCase)
                       .Replace("%LOCALAPPDATA%", Path.Combine(root, @"AppData\Local"), StringComparison.OrdinalIgnoreCase)
                       .Replace("%APPDATA%", Path.Combine(root, @"AppData\Roaming"), StringComparison.OrdinalIgnoreCase);
            return v.Contains('%') || !Path.IsPathRooted(v) ? fallback : v; // other user-specific variables: use the default
        }
        var appData = Folder("AppData", Path.Combine(root, @"AppData\Roaming"));
        return new UserProfile(
            sid, root, Path.GetFileName(root), hive is not null,
            Downloads: Folder("{374DE290-123F-4565-9164-39C4925E467B}", Path.Combine(root, "Downloads")),
            Desktop: Folder("Desktop", Path.Combine(root, "Desktop")),
            Documents: Folder("Personal", Path.Combine(root, "Documents")),
            AppData: appData,
            LocalAppData: Folder("Local AppData", Path.Combine(root, @"AppData\Local")),
            Startup: Folder("Startup", Path.Combine(appData, @"Microsoft\Windows\Start Menu\Programs\Startup")));
    }

    /// <summary>Signature for change detection (sign-ins load hives; new accounts add profiles).</summary>
    public static string Fingerprint(IEnumerable<UserProfile> profiles) =>
        string.Join("|", profiles.OrderBy(p => p.Sid).Select(p => $"{p.Sid}:{p.HiveLoaded}:{p.Downloads}:{p.Desktop}"));
}

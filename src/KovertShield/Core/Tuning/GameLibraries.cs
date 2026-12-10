using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace KovertShield.Core.Tuning;

/// <summary>Where games are installed: Steam library folders, Epic installs, Xbox/Riot/Battle.net/Rockstar folders.</summary>
public static class GameLibraries
{
    public static List<string> All()
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in Steam()) set.Add(p);
        foreach (var p in Epic()) set.Add(p);
        foreach (var d in DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed && d.IsReady))
            foreach (var name in new[] { "XboxGames", "Riot Games", "Program Files (x86)\\Battle.net", "Program Files\\Rockstar Games", "Games" })
            {
                var p = Path.Combine(d.RootDirectory.FullName, name);
                if (Directory.Exists(p)) set.Add(p);
            }
        return set.ToList();
    }

    public static string? SteamRoot()
    {
        try
        {
            using var k = Registry.CurrentUser.OpenSubKey(@"Software\Valve\Steam");
            if (k?.GetValue("SteamPath") is string p && Directory.Exists(p)) return Path.GetFullPath(p);
        }
        catch { }
        var def = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Steam");
        return Directory.Exists(def) ? def : null;
    }

    /// <summary>steamapps\common folders of every Steam library (libraryfolders.vdf).</summary>
    public static List<string> Steam()
    {
        var list = new List<string>();
        var root = SteamRoot();
        if (root is null) return list;
        var paths = new List<string> { root };
        try
        {
            var vdf = Path.Combine(root, "steamapps", "libraryfolders.vdf");
            if (File.Exists(vdf)) paths.AddRange(ParseLibraryFolders(File.ReadAllText(vdf)));
        }
        catch { }
        foreach (var p in paths.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var common = Path.Combine(p, "steamapps", "common");
            if (Directory.Exists(common)) list.Add(common);
        }
        return list;
    }

    internal static IEnumerable<string> ParseLibraryFolders(string vdf) =>
        Regex.Matches(vdf, "\"path\"\\s+\"([^\"]+)\"").Select(m => m.Groups[1].Value.Replace(@"\\", @"\"));

    /// <summary>Install folders from Epic Games Launcher manifests.</summary>
    public static List<string> Epic()
    {
        var list = new List<string>();
        try
        {
            var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"Epic\EpicGamesLauncher\Data\Manifests");
            if (!Directory.Exists(dir)) return list;
            foreach (var f in Directory.EnumerateFiles(dir, "*.item"))
            {
                try
                {
                    using var doc = JsonDocument.Parse(File.ReadAllText(f));
                    if (doc.RootElement.TryGetProperty("InstallLocation", out var loc) && loc.GetString() is { Length: > 3 } p && Directory.Exists(p))
                        list.Add(p);
                }
                catch { }
            }
        }
        catch { }
        return list;
    }
}

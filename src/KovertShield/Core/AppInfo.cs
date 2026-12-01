using System.Collections.ObjectModel;
using System.Reflection;
using System.Security.Principal;
using KovertShield.Core.Mvvm;

namespace KovertShield.Core;

public static class AppInfo
{
    public const string Name = "Kovert Shield";
    public const string Author = "kovert7554";
    public const string GitHubOwner = "Trialshit24312";
    public const string GitHubRepo = "KovertShield";

    public static string RawBase => $"https://raw.githubusercontent.com/{GitHubOwner}/{GitHubRepo}/main/";
    public static string ReleasesApi => $"https://api.github.com/repos/{GitHubOwner}/{GitHubRepo}/releases/latest";
    public static string ReleasesPage => $"https://github.com/{GitHubOwner}/{GitHubRepo}/releases";

    public static Version Version =>
        Assembly.GetEntryAssembly()?.GetName().Version ?? new Version(1, 0, 0);

    public static string VersionText => $"v{Version.Major}.{Version.Minor}.{Version.Build}";

    public static bool IsAdmin
    {
        get
        {
            try
            {
                using var id = WindowsIdentity.GetCurrent();
                return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch { return false; }
        }
    }
}

public static class AppPaths
{
    public static string Root { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "KovertShield");

    public static string Vault => Path.Combine(Root, "Vault");
    public static string Logs => Path.Combine(Root, "Logs");
    public static string Intel => Path.Combine(Root, "Intel");
    public static string State => Path.Combine(Root, "State");
    public static string Temp => Path.Combine(Root, "Temp");
    public static string TweakState => Path.Combine(State, "tweaks.json");
    public static string IgnoreFile => Path.Combine(State, "ignored.json");
    public static string SettingsFile => Path.Combine(State, "settings.json");
    public static string LastScanFile => Path.Combine(State, "last-scan.json");
    public static string KnowledgeFile => Path.Combine(Intel, "knowledge.json");
    public static string LogFile => Path.Combine(Logs, $"kovert-{DateTime.Now:yyyyMMdd}.log");

    public static void Ensure()
    {
        foreach (var d in new[] { Root, Vault, Logs, Intel, State, Temp })
            Directory.CreateDirectory(d);
    }
}

public enum LogLevel { Info, Success, Warn, Error }

public sealed record LogEntry(DateTime Time, LogLevel Level, string Message)
{
    public string TimeText => Time.ToString("HH:mm:ss");
    public string LevelText => Level.ToString().ToUpperInvariant();
}

public static class Log
{
    private static readonly object FileLock = new();
    public static ObservableCollection<LogEntry> Entries { get; } = new();

    public static void Info(string message) => Write(LogLevel.Info, message);
    public static void Success(string message) => Write(LogLevel.Success, message);
    public static void Warn(string message) => Write(LogLevel.Warn, message);
    public static void Error(string message, Exception? ex = null) =>
        Write(LogLevel.Error, ex is null ? message : $"{message}: {ex.Message}");

    private static void Write(LogLevel level, string message)
    {
        var entry = new LogEntry(DateTime.Now, level, message);
        Ui.Post(() =>
        {
            Entries.Add(entry);
            while (Entries.Count > 3000) Entries.RemoveAt(0);
        });
        try
        {
            lock (FileLock)
            {
                Directory.CreateDirectory(AppPaths.Logs);
                File.AppendAllText(AppPaths.LogFile, $"{entry.Time:yyyy-MM-dd HH:mm:ss} [{entry.LevelText}] {message}{Environment.NewLine}");
            }
        }
        catch { /* logging must never crash the app */ }
    }
}

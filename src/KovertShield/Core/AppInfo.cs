using KovertShield.Core.Security;
using System.Collections.ObjectModel;
using System.Reflection;
using System.Security.AccessControl;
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
    /// <summary>
    /// Where this process logs: the shared admin-only folder when elevated (and in the Kovert Service), otherwise the
    /// user's own folder — the app runs without administrator rights when the service does the privileged work.
    /// </summary>
    public static string Logs => AppInfo.IsAdmin ? SharedLogs : Path.Combine(UserData, "Logs");
    /// <summary>Admin-only logs: the service log and the audit trail.</summary>
    public static string SharedLogs => Path.Combine(Root, "Logs");
    /// <summary>%LOCALAPPDATA%\KovertShield: state that belongs to the app window only (Guard alert list, service relay).</summary>
    public static string UserData => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "KovertShield");
    public static string UserState => Path.Combine(UserData, "State");
    public static string Intel => Path.Combine(Root, "Intel");
    public static string State => Path.Combine(Root, "State");
    public static string Temp => Path.Combine(Root, "Temp");
    public static string TweakState => Path.Combine(State, "tweaks.json");
    public static string IgnoreFile => Path.Combine(State, "ignored.json");
    public static string SettingsFile => Path.Combine(State, "settings.json");
    public static string LastScanFile => Path.Combine(State, "last-scan.json");
    public static string KnowledgeFile => Path.Combine(Intel, "knowledge.json");
    public static string LogFile => Path.Combine(Logs, $"{LogPrefix}-{DateTime.Now:yyyyMMdd}.log");
    /// <summary>"kovert" for the app, "kovert-service" for the Kovert Service, so the two processes never fight over one file.</summary>
    public static string LogPrefix { get; set; } = "kovert";

    private static int _hardened;

    /// <summary>What the last lock-down did (for the log and the self-test).</summary>
    public static string HardenReport { get; private set; } = "not run";

    public static void Ensure()
    {
        if (Interlocked.Exchange(ref _hardened, 1) == 0) Harden();
        foreach (var d in new[] { Root, Vault, Logs, Intel, State, Temp })
            Directory.CreateDirectory(d);
    }

    private static readonly SecurityIdentifier SystemSid = new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier AdminsSid = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier UsersSid = new(WellKnownSidType.BuiltinUsersSid, null);

    /// <summary>SYSTEM and Administrators only, not inherited from the parent.</summary>
    public static void AdminOnly(FileSystemInfo fi)
    {
        if (!OperatingSystem.IsWindows()) return;
        const InheritanceFlags all = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        if (fi is DirectoryInfo d)
        {
            var sec = new DirectorySecurity();
            sec.SetAccessRuleProtection(true, false);
            sec.AddAccessRule(new FileSystemAccessRule(SystemSid, FileSystemRights.FullControl, all, PropagationFlags.None, AccessControlType.Allow));
            sec.AddAccessRule(new FileSystemAccessRule(AdminsSid, FileSystemRights.FullControl, all, PropagationFlags.None, AccessControlType.Allow));
            d.SetAccessControl(sec);
        }
        else if (fi is FileInfo f)
        {
            var sec = new FileSecurity();
            sec.SetAccessRuleProtection(true, false);
            sec.AddAccessRule(new FileSystemAccessRule(SystemSid, FileSystemRights.FullControl, AccessControlType.Allow));
            sec.AddAccessRule(new FileSystemAccessRule(AdminsSid, FileSystemRights.FullControl, AccessControlType.Allow));
            f.SetAccessControl(sec);
        }
    }

    private static bool TrustedOwner(FileSystemInfo fi)
    {
        try
        {
            var owner = (fi is DirectoryInfo d ? (FileSystemSecurity)d.GetAccessControl() : ((FileInfo)fi).GetAccessControl())
                .GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            return owner is not null && (owner.Equals(SystemSid) || owner.Equals(AdminsSid));
        }
        catch { return false; }
    }

    /// <summary>
    /// Locks C:\ProgramData\KovertShield to administrators. ProgramData lets every user create files and folders in
    /// sub-folders, so without this any program could plant a link in our Temp folder, pre-create a log or intel file,
    /// or swap a staged update between its checksum check and install — and Kovert Shield runs as administrator.
    /// Anything planted before the lock (not owned by SYSTEM/Administrators, or a link) is removed.
    /// </summary>
    private static void Harden()
    {
        if (!OperatingSystem.IsWindows() || !AppInfo.IsAdmin) { HardenReport = "skipped (not elevated)"; return; }
        var notes = new List<string>();
        try
        {
            var root = new DirectoryInfo(Root);
            if (root.Exists && (root.Attributes.HasFlag(FileAttributes.ReparsePoint) || !TrustedOwner(root)))
            {
                var aside = Root + ".untrusted-" + DateTime.Now.ToString("yyyyMMddHHmmss");
                Directory.Move(Root, aside);
                notes.Add($"data folder was created by someone else; moved it to {aside}");
            }
            Directory.CreateDirectory(Root);
            root = new DirectoryInfo(Root);

            var removed = 0;
            void Walk(DirectoryInfo dir)
            {
                foreach (var e in dir.EnumerateFileSystemInfos())
                {
                    try
                    {
                        if (e.Attributes.HasFlag(FileAttributes.ReparsePoint))
                        {
                            if (e is DirectoryInfo link) link.Delete(false); else e.Delete(); // removes the link only
                            removed++;
                            continue;
                        }
                        if (e is DirectoryInfo sub)
                        {
                            Walk(sub);
                            if (!TrustedOwner(sub)) { sub.Delete(true); removed++; }
                        }
                        else if (!TrustedOwner(e)) { e.Attributes = FileAttributes.Normal; e.Delete(); removed++; }
                    }
                    catch (Exception ex) { notes.Add($"couldn't remove {e.FullName}: {ex.Message}"); }
                }
            }
            Walk(root);
            if (removed > 0) notes.Add($"removed {Fmt.Count(removed, "file")}/link(s) planted by non-admin programs");

            var sec = new DirectorySecurity();
            sec.SetOwner(AdminsSid);
            sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            const InheritanceFlags all = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            sec.AddAccessRule(new FileSystemAccessRule(SystemSid, FileSystemRights.FullControl, all, PropagationFlags.None, AccessControlType.Allow));
            sec.AddAccessRule(new FileSystemAccessRule(AdminsSid, FileSystemRights.FullControl, all, PropagationFlags.None, AccessControlType.Allow));
            sec.AddAccessRule(new FileSystemAccessRule(UsersSid, FileSystemRights.ReadAndExecute, all, PropagationFlags.None, AccessControlType.Allow));
            root.SetAccessControl(sec);
            // Backups can hold any user's files: the vault and its key are for administrators/SYSTEM only (no Users read).
            Directory.CreateDirectory(Vault);
            AdminOnly(new DirectoryInfo(Vault));
            // Archive extraction and update staging can hold other users' files: administrators/SYSTEM only.
            Directory.CreateDirectory(Temp);
            AdminOnly(new DirectoryInfo(Temp));
            var key = new FileInfo(Path.Combine(State, "vault.key"));
            if (key.Exists) AdminOnly(key);
            HardenReport = "locked to administrators" + (notes.Count > 0 ? "; " + string.Join("; ", notes) : "");
        }
        catch (Exception ex) { HardenReport = "failed: " + ex.Message; }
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
    /// <summary>Last errors logged by this process (the service reports these over the pipe).</summary>
    public static System.Collections.Concurrent.ConcurrentQueue<string> RecentErrors { get; } = new();
    /// <summary>Why the last write to the log file failed, if it did.</summary>
    public static string? LastWriteError { get; private set; }

    public static void Info(string message) => Write(LogLevel.Info, message);
    public static void Success(string message) => Write(LogLevel.Success, message);
    public static void Warn(string message) => Write(LogLevel.Warn, message);
    public static void Error(string message, Exception? ex = null) =>
        Write(LogLevel.Error, ex is null ? message : $"{message}: {Describe(ex)}");

    /// <summary>Type, message and the first few stack frames, so a blank exception message still says what broke.</summary>
    public static string Describe(Exception ex)
    {
        var root = ex;
        while (root.InnerException is not null && (root is AggregateException || root is TypeInitializationException || root is System.Reflection.TargetInvocationException))
            root = root.InnerException;
        var text = $"{root.GetType().Name}: {(string.IsNullOrWhiteSpace(root.Message) ? "(no message)" : root.Message)}";
        if (root is System.Runtime.InteropServices.ExternalException ee) text += $" [0x{ee.ErrorCode:X8}]";
        if (root.InnerException is not null) text += $" <- {root.InnerException.GetType().Name}: {root.InnerException.Message}";
        var frames = (root.StackTrace ?? "").Split('\n', StringSplitOptions.RemoveEmptyEntries).Take(4).Select(f => f.Trim());
        var stack = string.Join(" / ", frames);
        return stack.Length == 0 ? text : $"{text} @ {stack}";
    }

    private static void Write(LogLevel level, string message)
    {
        var entry = new LogEntry(DateTime.Now, level, message);
        if (level == LogLevel.Error)
        {
            RecentErrors.Enqueue($"{entry.Time:HH:mm:ss} {message}");
            while (RecentErrors.Count > 30) RecentErrors.TryDequeue(out _);
        }
        try
        {
            Ui.Post(() =>
            {
                lock (Entries) // without a UI thread (the service) this runs on whichever thread logged
                {
                    Entries.Add(entry);
                    while (Entries.Count > 3000) Entries.RemoveAt(0);
                }
            });
        }
        catch { /* the on-screen log must never stop the file log */ }
        try
        {
            lock (FileLock)
            {
                Directory.CreateDirectory(AppPaths.Logs);
                var bytes = System.Text.Encoding.UTF8.GetBytes($"{entry.Time:yyyy-MM-dd HH:mm:ss} [{entry.LevelText}] {message}{Environment.NewLine}");
                for (int attempt = 0; ; attempt++)
                {
                    try
                    {
                        // Share read/write so a reader (or the other Kovert process) never makes a log line vanish.
                        using var fs = new FileStream(AppPaths.LogFile, FileMode.Append, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete);
                        fs.Write(bytes, 0, bytes.Length);
                        break;
                    }
                    catch (IOException) when (attempt < 4) { Thread.Sleep(15); }
                }
            }
        }
        catch (Exception ex) { LastWriteError = $"{ex.GetType().Name}: {ex.Message}"; /* logging must never crash the app */ }
    }
}

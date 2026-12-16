using System.Collections.ObjectModel;
using System.Windows.Input;
using KovertShield.Core;
using KovertShield.Core.Mvvm;
using KovertShield.Core.Scanning;
using KovertShield.Core.Security;
using KovertShield.Core.Util;

namespace KovertShield.ViewModels;

public sealed class ActionCard
{
    public string Title { get; init; } = "";
    public string Description { get; init; } = "";
    public string Glyph { get; init; } = "";
    /// <summary>blue, teal, orange, purple, green</summary>
    public string Tone { get; init; } = "blue";
    public string Button { get; init; } = "Scan Now";
    public ICommand? Command { get; init; }
}

public sealed class ActivityItem
{
    public string Glyph { get; init; } = "\uE73E";
    public int Level { get; init; } = 1;
    public string Title { get; init; } = "";
    public string Subtitle { get; init; } = "";
    public DateTime Time { get; init; }
    public string TimeText => Time.Date == DateTime.Today ? $"Today, {Time:h:mm tt}"
        : Time.Date == DateTime.Today.AddDays(-1) ? $"Yesterday, {Time:h:mm tt}" : Time.ToString("MMM d, h:mm tt");
}

public sealed class DashboardViewModel : ObservableBase, IPage
{
    private readonly MainViewModel _main;
    private string _heroTitle = "Checking your PC…";
    private string _heroSubtitle = "";
    private int _heroLevel = 1;
    private string _realtimeText = "…";
    private int _realtimeLevel;
    private string _definitions = "…";
    private string _lastUpdate = "…";
    private double _health = -1, _security = -1, _performance = -1, _privacy = -1, _stability = -1;
    private int _critical, _high, _medium, _low;
    private int _appsChecked, _outdated, _outdatedRisky;
    private int _cameraApps;
    private string _netProtection = "…", _adTracking = "…", _telemetry = "…";
    private string _scheduledText = "";
    private string _definitionsStatus = "…";

    public DashboardViewModel(MainViewModel main)
    {
        _main = main;
        SmartScan = new SmartScanViewModel(main);
        QuickScanCommand = new RelayCommand(() => _main.StartScan(ScanMode.Quick));
        FullScanCommand = new RelayCommand(() => _main.StartScan(ScanMode.Full));
        OptimizeCommand = new RelayCommand(() => _main.Navigate(_main.Tuning));
        CleanCommand = new RelayCommand(() => _main.Navigate(_main.Optimizer));
        ProtectionCommand = new RelayCommand(() => _main.Navigate(_main.Protection));
        ToolsCommand = new RelayCommand(() => _main.Navigate(_main.Tools));
        VaultCommand = new RelayCommand(() => _main.Navigate(_main.Vault));
        ActivityCommand = new RelayCommand(() => _main.Navigate(_main.Activity));
        IssuesCommand = new RelayCommand(() => _main.Navigate(_main.Scan));
        RefreshCommand = new AsyncRelayCommand(RefreshAsync);

        QuickActions = new List<ActionCard>
        {
            new() { Title = "Smart Scan", Description = "Threats, junk and speed", Glyph = "\uE721", Tone = "blue", Button = "Scan Now", Command = SmartScan.RunCommand },
            new() { Title = "Privacy Check", Description = "Camera, mic, tracking", Glyph = "\uE72E", Tone = "teal", Button = "Check Now", Command = ToolsCommand },
            new() { Title = "App Updates", Description = "Outdated, risky apps", Glyph = "\uEA18", Tone = "orange", Button = "Check Now", Command = QuickScanCommand },
            new() { Title = "Deep Scan", Description = "Every file, every drive", Glyph = "\uE7BA", Tone = "purple", Button = "Scan Now", Command = FullScanCommand },
            new() { Title = "Optimize PC", Description = "Tuned to your hardware", Glyph = "\uEC4A", Tone = "green", Button = "Tune Now", Command = OptimizeCommand },
            new() { Title = "Clean Up Junk", Description = "Temp files, caches, leftovers", Glyph = "\uE74D", Tone = "blue", Button = "Clean Now", Command = CleanCommand },
        };
        _main.State.PropertyChanged += (_, e) => { if (e.PropertyName == nameof(SharedState.Hardware)) OnPropertyChanged(nameof(Hardware)); };
        _main.State.Guard.Events.CollectionChanged += (_, _) => RefreshSoon();
        _main.State.Guard.Engine.PropertyChanged += (_, e) => { if (e.PropertyName == nameof(Core.Guard.KovertGuard.Running)) RefreshSoon(); };
        _ = RefreshAsync();
    }

    private int _refreshQueued;

    /// <summary>Coalesces bursts of Guard activity into one dashboard refresh.</summary>
    private void RefreshSoon()
    {
        if (Interlocked.Exchange(ref _refreshQueued, 1) == 1) return;
        _ = Task.Run(async () =>
        {
            await Task.Delay(3000);
            Interlocked.Exchange(ref _refreshQueued, 0);
            await Ui.InvokeAsync(() => _ = RefreshAsync());
        });
    }

    public SmartScanViewModel SmartScan { get; }
    public SystemMonitor Monitor => _main.State.Monitor;
    public List<ActionCard> QuickActions { get; }
    public ObservableCollection<ActivityItem> Recent { get; } = new();

    public ICommand QuickScanCommand { get; }
    public ICommand FullScanCommand { get; }
    public ICommand OptimizeCommand { get; }
    public ICommand CleanCommand { get; }
    public ICommand ProtectionCommand { get; }
    public ICommand ToolsCommand { get; }
    public ICommand VaultCommand { get; }
    public ICommand ActivityCommand { get; }
    public ICommand IssuesCommand { get; }
    public ICommand RefreshCommand { get; }

    /// <summary>"1 threat", "3 threats".</summary>
    /// <summary>Stub for the RED run; Task 5 fills it in.</summary>
    internal static (string Title, int Level) Headline(int threats, int alerts, bool protectionOff, bool scanned) => default;

    private static string N(int n, string word) => $"{n} {word}{(n == 1 ? "" : "s")}";

    public string Greeting => DateTime.Now.Hour switch { < 12 => "Good morning!", < 18 => "Good afternoon!", _ => "Good evening!" };
    public string HeroTitle { get => _heroTitle; private set => Set(ref _heroTitle, value); }
    public string HeroSubtitle { get => _heroSubtitle; private set => Set(ref _heroSubtitle, value); }
    public int HeroLevel { get => _heroLevel; private set => Set(ref _heroLevel, value); }
    public string RealtimeText { get => _realtimeText; private set => Set(ref _realtimeText, value); }
    public int RealtimeLevel { get => _realtimeLevel; private set => Set(ref _realtimeLevel, value); }
    public string Definitions { get => _definitions; private set => Set(ref _definitions, value); }
    public string DefinitionsStatus { get => _definitionsStatus; private set => Set(ref _definitionsStatus, value); }
    public string LastUpdate { get => _lastUpdate; private set => Set(ref _lastUpdate, value); }
    public string ScheduledText { get => _scheduledText; private set => Set(ref _scheduledText, value); }
    public string Hardware => _main.State.Hardware?.Summary ?? "Detecting hardware…";

    public double HealthScore { get => _health; private set { if (Set(ref _health, value)) { OnPropertyChanged(nameof(HealthLabel)); OnPropertyChanged(nameof(HealthLevel)); OnPropertyChanged(nameof(HealthMessage)); } } }
    public double SecurityScore { get => _security; private set { if (Set(ref _security, value)) OnPropertyChanged(nameof(SecurityText)); } }
    public double PerformanceScore { get => _performance; private set { if (Set(ref _performance, value)) OnPropertyChanged(nameof(PerformanceText)); } }
    public double PrivacyScore { get => _privacy; private set { if (Set(ref _privacy, value)) OnPropertyChanged(nameof(PrivacyText)); } }
    public double StabilityScore { get => _stability; private set { if (Set(ref _stability, value)) OnPropertyChanged(nameof(StabilityText)); } }
    public string SecurityText => Score(SecurityScore);
    public string PerformanceText => PerformanceScore < 0 ? "—" : Score(PerformanceScore);
    public string PrivacyText => Score(PrivacyScore);
    public string StabilityText => Score(StabilityScore);
    private static string Score(double v) => v < 0 ? "…" : $"{v:0}";
    public string HealthLabel => HealthScore switch { < 0 => "Checking", >= 85 => "Excellent", >= 70 => "Good", >= 50 => "Fair", _ => "At risk" };
    public int HealthLevel => HealthScore switch { < 0 => 0, >= 70 => 1, >= 50 => 2, _ => 3 };
    public string HealthMessage => HealthScore switch
    {
        < 0 => "Working out your score…",
        >= 85 => "Keep it up! Your system is in great shape.",
        >= 70 => "Looking good — a few things could be better.",
        >= 50 => "Some issues need your attention.",
        _ => "Your PC needs attention — run Smart Scan.",
    };

    public int Critical { get => _critical; private set => Set(ref _critical, value); }
    public int High { get => _high; private set => Set(ref _high, value); }
    public int Medium { get => _medium; private set => Set(ref _medium, value); }
    public int Low { get => _low; private set => Set(ref _low, value); }
    public int TotalIssues => Critical + High + Medium + Low;

    public int AppsChecked { get => _appsChecked; private set => Set(ref _appsChecked, value); }
    public int Outdated { get => _outdated; private set => Set(ref _outdated, value); }
    public int OutdatedRisky { get => _outdatedRisky; private set => Set(ref _outdatedRisky, value); }
    public int OutdatedTotal => Outdated + OutdatedRisky;
    public string VulnStatus => OutdatedTotal == 0 ? "Up to date" : "Needs attention";
    public int VulnLevel => OutdatedRisky > 0 ? 3 : Outdated > 0 ? 2 : 1;

    public int CameraApps { get => _cameraApps; private set => Set(ref _cameraApps, value); }
    public string NetProtection { get => _netProtection; private set => Set(ref _netProtection, value); }
    public string AdTracking { get => _adTracking; private set => Set(ref _adTracking, value); }
    public string Telemetry { get => _telemetry; private set => Set(ref _telemetry, value); }

    public Task OnShownAsync() => RefreshAsync();

    public async Task RefreshAsync()
    {
        var last = ScanSummary.LoadLast();
        var status = await Task.Run(() => Defender.GetStatusAsync());
        var prefs = await Task.Run(() => Defender.GetPrefsAsync());

        // ---------- hero
        var threats = last?.Threats ?? 0;
        var guardOn = _main.State.Guard.Engine.Running;
        var defenderOn = status.Available && status.RealTime;
        var protectionOff = !defenderOn && !guardOn;
        var webOn = Core.Guard.WebShield.IsEnabled;
        var alerts = _main.State.Guard.OpenAlerts;
        HeroLevel = threats > 0 || alerts > 0 || protectionOff ? 3 : last is null ? 2 : 1;
        HeroTitle = alerts > 0 ? $"Kovert Guard needs your decision on {N(alerts, "item")}."
            : threats > 0 ? $"{N(threats, "threat")} {(threats == 1 ? "needs" : "need")} your attention."
            : protectionOff ? "Real-time protection is turned off."
            : last is null ? "Let's check your PC." : "Your PC is protected and performing well.";
        HeroSubtitle = last is null ? "No scan yet — run Smart Scan to get started"
            : $"Last scan: {Ago(last.FinishedAt)}  •  {(last.Critical > 0 ? $"{N(last.Critical, "critical issue")}" : "No critical issues found")}";
        RealtimeText = (defenderOn, guardOn) switch
        {
            (true, true) => "ON",
            (false, true) => status.Available ? "Guard only" : "Guard + other AV",
            (true, false) => "Defender only",
            _ => status.Available ? "OFF" : "Other AV",
        };
        RealtimeLevel = defenderOn && guardOn ? 1 : protectionOff ? 3 : 2;
        Definitions = status.SignatureVersion ?? "—";
        DefinitionsStatus = status.SignatureAgeDays <= 2 ? "Up to date" : $"{status.SignatureAgeDays} days old";
        LastUpdate = KovertIntel.Updated is { Length: > 9 } u && DateTime.TryParse(u, out var lu) ? Ago(lu.ToLocalTime()) : "Built-in";

        // ---------- severity + vulnerabilities
        Critical = last?.Critical ?? 0; High = last?.High ?? 0; Medium = last?.Medium ?? 0; Low = last?.Low ?? 0;
        OnPropertyChanged(nameof(TotalIssues));
        Outdated = last?.Outdated ?? 0;
        OutdatedRisky = last?.OutdatedRisky ?? 0;
        AppsChecked = await Task.Run(() =>
            new[] { @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", @"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", @"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall" }
                .Sum(k => Reg.SubKeys(k).Count(s => Reg.GetString($@"{k}\{s}", "DisplayName") is not null && Reg.GetLong($@"{k}\{s}", "SystemComponent") != 1)));
        OnPropertyChanged(nameof(OutdatedTotal)); OnPropertyChanged(nameof(VulnStatus)); OnPropertyChanged(nameof(VulnLevel));

        // ---------- scores
        var sec = 100.0;
        if (last is null) sec -= 15;
        else sec -= Math.Min(60, last.Critical * 30 + last.High * 12) + Math.Min(20, last.Medium * 3);
        if (protectionOff) sec -= 30;
        else if (!defenderOn || !guardOn) sec -= 10;
        sec -= Math.Min(30, _main.State.Guard.OpenAlerts * 15);
        if (prefs.NetworkProtection != 1 && !webOn) sec -= 8;
        if (prefs.PuaProtection != 1) sec -= 6;
        if (!status.TamperProtected) sec -= 6;
        if (status.SignatureAgeDays > 3) sec -= 5;
        SecurityScore = Math.Clamp(sec, 0, 100);

        var access = await Task.Run(PrivacyMonitor.Read);
        CameraApps = access.Select(a => a.App).Distinct().Count();
        var adId = Reg.GetLong(@"HKCU\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo", "Enabled");
        var tel = Reg.GetLong(@"HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowTelemetry");
        NetProtection = prefs.NetworkProtection == 1 && webOn ? "ON" : prefs.NetworkProtection == 1 ? "Defender" : webOn ? "Web Shield" : "OFF";
        AdTracking = adId == 0 ? "Blocked" : "Allowed";
        Telemetry = tel is not null && tel <= 1 ? "Minimal" : "Default";
        var priv = 100.0;
        if (prefs.NetworkProtection != 1 && !webOn) priv -= 20;
        if (adId != 0) priv -= 10;
        if (tel is null || tel > 1) priv -= 10;
        priv -= Math.Min(50, access.Count(a => a.Suspicious) * 25);
        if (Reg.GetLong(@"HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SilentInstalledAppsEnabled") != 0) priv -= 8;
        PrivacyScore = Math.Clamp(priv, 0, 100);

        StabilityScore = await Task.Run(ComputeStability);
        PerformanceScore = _main.Tuning.Analyzed ? _main.Tuning.Score : -1;
        var parts = new List<double> { SecurityScore, PrivacyScore, StabilityScore };
        if (PerformanceScore >= 0) parts.Add(PerformanceScore);
        HealthScore = Math.Round(parts.Average() * 0.85 + parts.Min() * 0.15);

        var sched = ScheduledScan.LoadResult();
        ScheduledText = sched is null || sched.Critical + sched.High == 0 ? ""
            : $"Scheduled scan on {sched.FinishedAt:MMM d} found {N(sched.Critical + sched.High, "threat")}. Run Smart Scan to review and fix them.";

        // ---------- recent activity
        var items = new List<ActivityItem>();
        if (last is not null)
            items.Add(new ActivityItem
            {
                Glyph = "\uE721", Level = last.Threats > 0 ? 3 : 1, Time = last.FinishedAt,
                Title = $"{last.Mode} scan completed",
                Subtitle = last.Threats > 0 ? $"{N(last.Threats, "threat")} found" : "No threats found",
            });
        if (sched is not null)
            items.Add(new ActivityItem { Glyph = "\uE787", Level = sched.Critical + sched.High > 0 ? 3 : 1, Time = sched.FinishedAt, Title = "Scheduled scan", Subtitle = N(sched.Critical + sched.High, "threat") });
        foreach (var e in RecoveryVault.List().Take(8))
            items.Add(new ActivityItem
            {
                Glyph = e.Category switch { "Threat" => "\uE7BA", "Junk" => "\uE74D", "Bloatware" => "\uE71D", "Tweak" => "\uEC4A", "Update" => "\uE895", "Privacy" => "\uE72E", _ => "\uEA18" },
                Level = e.Category == "Threat" ? 2 : 1, Time = e.CreatedAt, Title = e.Label, Subtitle = e.Summary,
            });
        foreach (var g in _main.State.Guard.Events.ToList().Take(6))
            items.Add(new ActivityItem
            {
                Glyph = g.Glyph, Level = g.Resolved ? (g.Severity >= Severity.High ? 2 : 1) : 3, Time = g.Time,
                Title = "Kovert Guard: " + g.Title, Subtitle = g.Action,
            });
        if (KovertIntel.Updated is { Length: > 9 } iu && DateTime.TryParse(iu, out var intelTime))
            items.Add(new ActivityItem { Glyph = "\uE895", Level = 1, Time = intelTime.ToLocalTime(), Title = "Kovert Intel updated", Subtitle = $"{KovertIntel.Rules.Count} rules · {KovertIntel.Notes.Count} notes" });
        Ui.Post(() =>
        {
            Recent.Clear();
            foreach (var i in items.OrderByDescending(i => i.Time).Take(5)) Recent.Add(i);
        });
        OnPropertyChanged(nameof(Greeting));
    }

    private static double ComputeStability()
    {
        var s = 100.0;
        try
        {
            var dumps = Path.Combine(KnownLocations.WinDir, "Minidump");
            if (Directory.Exists(dumps))
                s -= Math.Min(40, Directory.EnumerateFiles(dumps, "*.dmp").Count(f => File.GetLastWriteTime(f) > DateTime.Now.AddDays(-30)) * 10);
            if (Reg.KeyExists(@"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired")) s -= 10;
            var sys = new DriveInfo(Path.GetPathRoot(Environment.SystemDirectory) ?? "C:\\");
            var free = (double)sys.TotalFreeSpace / sys.TotalSize;
            if (free < 0.10) s -= 20; else if (free < 0.15) s -= 10;
            if (TimeSpan.FromMilliseconds(Environment.TickCount64).TotalDays > 14) s -= 5;
        }
        catch { }
        return Math.Clamp(s, 0, 100);
    }

    private static string Ago(DateTime t)
    {
        var d = DateTime.Now - t;
        return d.TotalMinutes < 1 ? "just now"
            : d.TotalMinutes < 60 ? $"{(int)d.TotalMinutes} min ago"
            : d.TotalHours < 24 ? $"{Fmt.Count((int)d.TotalHours, "hour")} ago"
            : $"{Fmt.Count((int)d.TotalDays, "day")} ago";
    }
}

public sealed class ActivityViewModel : ObservableBase
{
    public ActivityViewModel()
    {
        OpenLogsCommand = new RelayCommand(() => Dialogs.Open(AppPaths.Logs));
        ClearCommand = new RelayCommand(() => Log.Entries.Clear());
    }

    public ObservableCollection<LogEntry> Entries => Log.Entries;
    public ICommand OpenLogsCommand { get; }
    public ICommand ClearCommand { get; }
}

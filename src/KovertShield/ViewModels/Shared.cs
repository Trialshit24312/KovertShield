using System.Collections.ObjectModel;
using System.Diagnostics;
using KovertShield.Core;
using KovertShield.Core.Mvvm;
using KovertShield.Core.Tuning;
using KovertShield.Core.Tuning.Tweaks;

namespace KovertShield.ViewModels;

/// <summary>Hooks the UI layer provides (message boxes, folder picker). Defaults keep the core testable.</summary>
/// <summary>Stage 2.5: for features that still run in the app and need administrator rights.</summary>
public static class Admin
{
    /// <summary>True when this process may do <paramref name="what"/> now; otherwise offers to restart elevated and returns false.</summary>
    public static bool Require(string what)
    {
        if (AppInfo.IsAdmin) return true;
        if (Dialogs.Confirm("Administrator needed", $"{what} needs administrator rights. Restart Kovert Shield as administrator to do it?")
            && !Elevation.RestartAsAdmin())
            Dialogs.Info("Not restarted", "Administrator access wasn't allowed, so nothing was changed.");
        return false;
    }
}

public static class Dialogs
{
    public static Func<string, string, bool> Confirm { get; set; } = (_, _) => true;
    public static Action<string, string> Info { get; set; } = (_, _) => { };
    public static Func<string?> PickFolder { get; set; } = () => null;
    public static Func<string, string?> PickFolderTitled { get; set; } = _ => null;
    /// <summary>(title, suggested file name, filter) → chosen path, or null if cancelled. Without a window: the Documents folder.</summary>
    public static Func<string, string, string, string?> SaveFile { get; set; } =
        (_, name, _) => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), name);

    public static void Open(string target)
    {
        try { Process.Start(new ProcessStartInfo(target) { UseShellExecute = true }); }
        catch (Exception ex) { Log.Warn($"Could not open {target}: {ex.Message}"); }
    }
}

/// <summary>State shared by several pages: hardware fingerprint, tweaks and settings.</summary>
public sealed class SharedState : ObservableBase
{
    private HardwareProfile? _hardware;
    private Task<HardwareProfile>? _detecting;

    public SharedState()
    {
        Settings = AppSettings.Load();
        Tweaks = new ObservableCollection<Tweak>(TweakCatalog.CreateAll());
        Knowledge = Advisor.Load();
        Core.Security.KovertIntel.Load();
        Guard = new GuardViewModel(Settings);
        GameOptimizer = new GameOptimizer();
        if (Settings.GameOptimizerOn) GameOptimizer.Enabled = true;
        GameOptimizer.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(Core.Tuning.GameOptimizer.Enabled))
            {
                Settings.GameOptimizerOn = GameOptimizer.Enabled;
                Settings.Save();
            }
        };
    }

    public GameOptimizer GameOptimizer { get; }
    public GuardViewModel Guard { get; }
    public Core.SystemMonitor Monitor { get; } = new();

    public bool Advanced
    {
        get => Settings.AdvancedMode;
        set
        {
            Settings.AdvancedMode = value;
            Settings.Save();
            OnPropertyChanged();
        }
    }

    public AppSettings Settings { get; }
    public ObservableCollection<Tweak> Tweaks { get; }
    public KnowledgeBase Knowledge { get; set; }

    public HardwareProfile? Hardware
    {
        get => _hardware;
        private set => Set(ref _hardware, value);
    }

    public Task<HardwareProfile> GetHardwareAsync(bool refresh = false)
    {
        if (!refresh && _hardware is not null) return Task.FromResult(_hardware);
        if (!refresh && _detecting is not null) return _detecting;
        _detecting = DetectAsync();
        return _detecting;
    }

    private async Task<HardwareProfile> DetectAsync()
    {
        var hw = await Task.Run(() => HardwareProfile.DetectAsync());
        Hardware = hw;
        Log.Info("System fingerprint: " + hw.Summary);
        return hw;
    }

    public TuningGoal Goal
    {
        get => Enum.TryParse<TuningGoal>(Settings.Goal, out var g) ? g : TuningGoal.Gaming;
        set
        {
            Settings.Goal = value.ToString();
            Settings.Save();
            OnPropertyChanged();
        }
    }
}

public sealed class NavItem
{
    public NavItem(string title, string glyph, object viewModel, string group = "")
    {
        Title = title;
        Glyph = glyph;
        ViewModel = viewModel;
        Group = group;
    }

    public string Title { get; }
    public string Glyph { get; }
    public object ViewModel { get; }
    /// <summary>The hub in the top bar this page lives under (Home, Protect, Optimize, Insight).</summary>
    public string Group { get; }
}

/// <summary>One of the four hubs in the top bar. Its pages show as tabs under the bar.</summary>
public sealed class NavHub
{
    public NavHub(string name, string glyph)
    {
        Name = name;
        Glyph = glyph;
    }

    public string Name { get; }
    public string Glyph { get; }
}

public sealed class InfoRow
{
    public InfoRow(string label, string value, int level = 0)
    {
        Label = label;
        Value = value;
        Level = level;
    }

    public string Label { get; }
    public string Value { get; }
    /// <summary>0 = neutral, 1 = good, 2 = warning, 3 = bad</summary>
    public int Level { get; }
}

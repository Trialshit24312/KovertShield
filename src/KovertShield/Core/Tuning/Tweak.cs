using System.Text.Json;
using Microsoft.Win32;
using KovertShield.Core.Mvvm;
using KovertShield.Core.Security;
using KovertShield.Core.Util;

namespace KovertShield.Core.Tuning;

public enum TweakCategory { Windows, Display, Mouse, Graphics, Game, Privacy }
public enum TuningGoal { Gaming, Streaming, Balanced, Work }
public enum TweakState { Unknown, NotApplied, Applied, NotApplicable }

public abstract class Tweak : ObservableBase
{
    private TweakState _state;
    private string _current = "";
    private bool _isRecommended;
    private string? _advisorNote;
    private bool _busy;

    public abstract string Id { get; }
    public abstract string Name { get; }
    public abstract string Description { get; }
    public abstract TweakCategory Category { get; }
    public virtual string Impact => "Medium";
    public virtual bool RequiresRestart => false;
    /// <summary>
    /// Changes only machine-wide settings (HKLM, power plan), so the Kovert Service can apply it. Per-user and per-session
    /// tweaks (mouse, display, NVIDIA, HKCU, FiveM files) stay in the app, which runs as the user.
    /// </summary>
    public virtual bool SystemWide => false;

    /// <summary>
    /// The Kovert Service can apply it: machine-wide tweaks, and plain registry tweaks (it writes the calling user's own
    /// hive, HKU\&lt;SID&gt;). Tweaks that act on the live session (mouse, display, NVIDIA, files) stay in the app.
    /// </summary>
    public virtual bool ServiceCanApply => SystemWide;

    /// <summary>
    /// Acts on the user's live session (mouse, display, NVIDIA profile, FiveM files) and keeps its own exact undo data, so
    /// the app can apply it while running as the user, without administrator rights.
    /// </summary>
    public virtual bool SessionTweak => false;
    public abstract TuningGoal[] Goals { get; }

    public TweakState State
    {
        get => _state;
        set
        {
            if (Set(ref _state, value))
            {
                OnPropertyChanged(nameof(StateText));
                OnPropertyChanged(nameof(IsApplied));
                OnPropertyChanged(nameof(IsApplicable));
            }
        }
    }

    public string Current { get => _current; protected set => Set(ref _current, value); }
    public bool IsRecommended { get => _isRecommended; set => Set(ref _isRecommended, value); }
    public string? AdvisorNote { get => _advisorNote; set => Set(ref _advisorNote, value); }
    public bool Busy { get => _busy; set => Set(ref _busy, value); }

    public bool IsApplied => State == TweakState.Applied;
    public bool IsApplicable => State != TweakState.NotApplicable;
    public bool CanRevert => TweakStore.Has(Id);
    public string StateText => State switch
    {
        TweakState.Applied => "Optimized",
        TweakState.NotApplied => "Not optimized",
        TweakState.NotApplicable => "Not applicable",
        _ => "Checking…",
    };
    public string CategoryText => Category == TweakCategory.Privacy ? "Privacy & ads" : Category.ToString();

    public virtual bool AppliesTo(HardwareProfile hw) => true;
    protected abstract Task<TweakState> DetectAsync(HardwareProfile hw);
    protected abstract Task<FixResult> ApplyCoreAsync(HardwareProfile hw, VaultTransaction tx);
    protected abstract Task<FixResult> RevertCoreAsync();

    public async Task RefreshAsync(HardwareProfile hw)
    {
        try { State = AppliesTo(hw) ? await DetectAsync(hw) : TweakState.NotApplicable; }
        catch { State = TweakState.Unknown; }
        OnPropertyChanged(nameof(CanRevert));
    }

    public async Task<FixResult> ApplyAsync(HardwareProfile hw)
    {
        Busy = true;
        try
        {
            var r = !AppInfo.IsAdmin && SessionTweak
                ? await SafeOps.WithNotesOnlyAsync($"Tweak: {Name}", "Tweak", Description, tx => ApplyCoreAsync(hw, tx))
                : await SafeOps.WithVaultAsync($"Tweak: {Name}", "Tweak", Description, tx => ApplyCoreAsync(hw, tx));
            await RefreshAsync(hw);
            (r.Success ? (Action<string>)Log.Success : Log.Warn)($"{Name}: {r.Message}");
            return r;
        }
        finally { Busy = false; }
    }

    public async Task<FixResult> RevertAsync(HardwareProfile hw)
    {
        Busy = true;
        try
        {
            var r = await RevertCoreAsync();
            if (r.Success) TweakStore.Clear(Id);
            await RefreshAsync(hw);
            (r.Success ? (Action<string>)Log.Info : Log.Warn)($"{Name} reverted: {r.Message}");
            return r;
        }
        finally { Busy = false; }
    }
}

/// <summary>Remembers the original value of everything a tweak changes, so Revert is exact.</summary>
public static class TweakStore
{
    private static readonly object Lock = new();

    /// <summary>
    /// Administrators and the Kovert Service keep undo data in the shared admin-only file; the app running as the user keeps
    /// its session tweaks' undo data in the user's own folder. Reads see both.
    /// </summary>
    private static string WritablePath => AppInfo.IsAdmin ? AppPaths.TweakState : Path.Combine(AppPaths.UserState, "tweaks.json");

    private static Dictionary<string, Dictionary<string, string?>> Read(string path)
    {
        try
        {
            if (File.Exists(path))
                return JsonSerializer.Deserialize<Dictionary<string, Dictionary<string, string?>>>(File.ReadAllText(path)) ?? new();
        }
        catch { }
        return new();
    }

    private static Dictionary<string, Dictionary<string, string?>> Load()
    {
        var d = Read(AppPaths.TweakState);
        foreach (var (k, v) in Read(Path.Combine(AppPaths.UserState, "tweaks.json"))) d[k] = v;
        return d;
    }

    private static Dictionary<string, Dictionary<string, string?>> LoadWritable() => Read(WritablePath);

    private static void Save(Dictionary<string, Dictionary<string, string?>> d)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(WritablePath)!);
        File.WriteAllText(WritablePath, JsonSerializer.Serialize(d, new JsonSerializerOptions { WriteIndented = true }));
    }

    public static bool Has(string id)
    {
        lock (Lock) return Load().ContainsKey(id);
    }

    /// <summary>Stores an original only the first time (so re-applying never overwrites the true original).</summary>
    public static void Remember(string id, string key, string? original)
    {
        lock (Lock)
        {
            if (Load().TryGetValue(id, out var known) && known.ContainsKey(key)) return; // the true original is already kept
            var d = LoadWritable();
            if (!d.TryGetValue(id, out var m)) d[id] = m = new();
            m[key] = original;
            Save(d);
        }
    }

    public static Dictionary<string, string?> Get(string id)
    {
        lock (Lock) return Load().TryGetValue(id, out var m) ? new(m) : new();
    }

    public static void Clear(string id)
    {
        lock (Lock)
        {
            var d = LoadWritable();
            if (d.Remove(id)) Save(d);
            if (!AppInfo.IsAdmin) return;
            // An administrator reverting also drops this user's own copy, so the tweak doesn't look applied afterwards.
            var userFile = Path.Combine(AppPaths.UserState, "tweaks.json");
            var u = Read(userFile);
            if (u.Remove(id))
                try { File.WriteAllText(userFile, JsonSerializer.Serialize(u, new JsonSerializerOptions { WriteIndented = true })); } catch { }
        }
    }
}

public sealed record RegSetting(string Key, string Name, RegistryValueKind Kind, object Value);

/// <summary>A tweak made of registry values. Originals are stored (or "absent") and restored exactly.</summary>
public class RegistryTweak : Tweak
{
    private readonly string _id, _name, _description, _impact;
    private readonly TweakCategory _category;
    private readonly TuningGoal[] _goals;
    private readonly bool _restart;
    private readonly Func<HardwareProfile, bool>? _applies;
    protected readonly RegSetting[] Settings;

    public RegistryTweak(string id, string name, string description, TweakCategory category, string impact,
        TuningGoal[] goals, RegSetting[] settings, bool restart = false, Func<HardwareProfile, bool>? applies = null)
    {
        _id = id; _name = name; _description = description; _category = category; _impact = impact;
        _goals = goals; Settings = settings; _restart = restart; _applies = applies;
    }

    public override string Id => _id;
    public override string Name => _name;
    public override string Description => _description;
    public override TweakCategory Category => _category;
    public override string Impact => _impact;
    public override TuningGoal[] Goals => _goals;
    public override bool RequiresRestart => _restart;
    public override bool AppliesTo(HardwareProfile hw) => _applies?.Invoke(hw) ?? true;
    public override bool ServiceCanApply => Settings.Length > 0;
    public override bool SystemWide => Settings.Length > 0 && Settings.All(x => x.Key.StartsWith(@"HKLM\", StringComparison.OrdinalIgnoreCase));

    private static string K(RegSetting s) => $"{s.Key}|{s.Name}";

    protected override Task<TweakState> DetectAsync(HardwareProfile hw)
    {
        var all = Settings.All(s => Equal(Reg.Get(s.Key, s.Name), s.Value));
        Current = string.Join(", ", Settings.Select(s => $"{s.Name}={Reg.Get(s.Key, s.Name) ?? "default"}"));
        return Task.FromResult(all ? TweakState.Applied : TweakState.NotApplied);
    }

    protected override async Task<FixResult> ApplyCoreAsync(HardwareProfile hw, VaultTransaction tx)
    {
        foreach (var key in Settings.Select(s => s.Key).Distinct())
        {
            if (Reg.KeyExists(key)) await tx.AddRegistryKeyAsync(key);
        }
        foreach (var s in Settings)
        {
            var kind = Reg.Kind(s.Key, s.Name);
            var cur = Reg.Get(s.Key, s.Name);
            TweakStore.Remember(Id, K(s), cur is null ? null : $"{kind}|{Serialize(cur)}");
            if (!Reg.Set(s.Key, s.Name, s.Value, s.Kind)) return FixResult.Fail($"Could not write {s.Key}\\{s.Name}");
        }
        return FixResult.Ok(RequiresRestart ? "Applied — takes effect after a restart." : "Applied.");
    }

    protected override Task<FixResult> RevertCoreAsync()
    {
        var originals = TweakStore.Get(Id);
        foreach (var s in Settings)
        {
            if (!originals.TryGetValue(K(s), out var orig)) continue;
            if (orig is null) { Reg.DeleteValue(s.Key, s.Name); continue; }
            var bar = orig.IndexOf('|');
            var kind = Enum.Parse<RegistryValueKind>(orig[..bar]);
            Reg.Set(s.Key, s.Name, Deserialize(orig[(bar + 1)..], kind), kind);
        }
        return Task.FromResult(FixResult.Ok("Original values restored."));
    }

    protected static bool Equal(object? current, object desired) => (current, desired) switch
    {
        (null, _) => false,
        (int a, int b) => a == b,
        (int a, long b) => a == b,
        (long a, long b) => a == b,
        (string a, string b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase),
        (byte[] a, byte[] b) => a.SequenceEqual(b),
        _ => string.Equals(current.ToString(), desired.ToString(), StringComparison.OrdinalIgnoreCase),
    };

    private static string Serialize(object v) => v switch
    {
        byte[] b => Convert.ToBase64String(b),
        string[] m => string.Join("\u0001", m),
        _ => v.ToString() ?? "",
    };

    private static object Deserialize(string s, RegistryValueKind kind) => kind switch
    {
        RegistryValueKind.DWord => int.Parse(s),
        RegistryValueKind.QWord => long.Parse(s),
        RegistryValueKind.Binary => Convert.FromBase64String(s),
        RegistryValueKind.MultiString => s.Split('\u0001'),
        _ => s,
    };
}

using System.Diagnostics;
using System.Text.RegularExpressions;
using KovertShield.Core.Mvvm;

namespace KovertShield.Core.Tuning;

/// <summary>
/// Game Optimizer: while a game runs, background apps are moved to spare CPU cores at lower priority and the game
/// gets a priority bump. Everything is put back exactly as it was when the game closes (or the optimizer is turned off).
/// </summary>
public sealed class GameOptimizer : ObservableBase, IDisposable
{
    public static readonly string[] GameProcesses =
    {
        "FiveM", "FiveM_GTAProcess", "GTA5", "GTA5_Enhanced", "PlayGTAV", "RedM", "RDR2", "cs2", "VALORANT-Win64-Shipping",
        "FortniteClient-Win64-Shipping", "r5apex", "r5apex_dx12", "RainbowSix", "RainbowSix_Vulkan", "cod", "ModernWarfare", "BlackOps6",
        "EscapeFromTarkov", "RustClient", "Overwatch", "League of Legends", "dota2", "MarvelRivals-Win64-Shipping", "Minecraft.Windows",
        "RobloxPlayerBeta", "Cyberpunk2077", "eldenring", "bg3", "bg3_dx11", "TslGame", "RocketLeague", "GenshinImpact", "StarRail",
        "ZenlessZoneZero", "Warframe.x64", "destiny2", "Palworld-Win64-Shipping", "HuntGame", "ForzaHorizon5", "witcher3", "Starfield",
        "ROB RUN", "gmod", "hl2", "SoTGame", "aces", "ReadyOrNot-Win64-Shipping", "DyingLightGame", "NeedForSpeedHeat",
        "FallGuys_client_game", "Subnautica", "VRChat", "enlisted", "ContrabandPolice", "WardogsClient-Win64-Shipping", "PokerStarsVR",
        "ChainedTogether-Win64-Shipping", "cod24-cod", "Marvel-Win64-Shipping",
    };

    private static readonly Regex Helper = new(
        @"^(crashpad_handler|UnityCrashHandler(32|64)|CrashReportClient|start_protected_game|EasyAntiCheat.*|BEService.*|.*launcher.*|.*setup.*|unins\d*|steamerrorreporter.*|REDprelauncher|vc_?redist.*|Battle\.net.*|Agent|RiotClient.*|vgc|vgtray|upc|UbisoftConnect.*|SocialClub.*|.*helper.*|.*updater?.*|.*crash.*|.*report.*|wallpaper.*|ui32|BongoCat|LosslessScaling|vr(server|monitor|compositor|dashboard|webhelper|startup)|LeagueClient.*|RockstarService)\.exe$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    /// <summary>
    /// True when a program's file lives inside a game library folder (Steam, Epic, Riot, Battle.net, …) and isn't a
    /// launcher, installer, crash reporter or anti-cheat helper: a game, even one this list doesn't name.
    /// </summary>
    public static bool IsGameExe(string? exePath, IReadOnlyList<string> libraryRoots)
    {
        if (string.IsNullOrEmpty(exePath) || Helper.IsMatch(Path.GetFileName(exePath))) return false;
        return libraryRoots.Any(r => exePath.StartsWith(r.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>True when a game from the named list should take the boost over from one found only by its folder.</summary>
    internal static bool HandsOver(bool activeFromLibrary, string? namedGame) => activeFromLibrary && namedGame is not null;

    /// <summary>Apps that commonly eat CPU in the background. Voice chat, streaming tools and anti-cheats are never touched.</summary>
    public static readonly string[] BackgroundApps =
    {
        "chrome", "msedge", "firefox", "opera", "brave", "vivaldi", "msedgewebview2", "Spotify", "steamwebhelper", "EpicGamesLauncher",
        "EpicWebHelper", "OneDrive", "Dropbox", "GoogleDriveFS", "ms-teams", "Teams", "slack", "WhatsApp", "Telegram", "iCloudDrive",
        "Battle.net", "RiotClientServices", "Origin", "EADesktop", "upc", "GalaxyClient", "AdobeCollabSync", "CCXProcess", "Creative Cloud",
        "SearchApp", "PhoneExperienceHost", "YourPhone", "Widgets", "WidgetService",
    };

    private sealed record Saved(int Pid, string Name, ProcessPriorityClass Priority, IntPtr Affinity);

    private readonly List<Saved> _saved = new();
    private readonly Timer _timer;
    private bool _enabled;
    private string _status = "Off";
    private string? _activeGame;
    private int _throttled;
    private bool _activeFromLibrary;
    private int _activePid;

    public GameOptimizer()
    {
        _timer = new Timer(_ => Tick(), null, Timeout.Infinite, Timeout.Infinite);
    }

    public bool Enabled
    {
        get => _enabled;
        set
        {
            if (!Set(ref _enabled, value)) return;
            if (value)
            {
                Status = "Waiting for a game to start…";
                _timer.Change(0, 4000);
                Log.Info("Game Optimizer on.");
            }
            else
            {
                _timer.Change(Timeout.Infinite, Timeout.Infinite);
                RestoreAll();
                Status = "Off";
                Log.Info("Game Optimizer off; all apps restored.");
            }
        }
    }

    public string Status { get => _status; private set => Set(ref _status, value); }
    public string? ActiveGame { get => _activeGame; private set => Set(ref _activeGame, value); }
    public int Throttled { get => _throttled; private set => Set(ref _throttled, value); }

    private readonly object _lock = new();

    private void Tick()
    {
        lock (_lock)
        {
            try
            {
                var named = GameProcesses.SelectMany(n => SafeGet(n)).FirstOrDefault()
                            ?? Process.GetProcesses().FirstOrDefault(p => p.ProcessName.StartsWith("FiveM_b", StringComparison.OrdinalIgnoreCase));
                if (ActiveGame is not null && HandsOver(_activeFromLibrary, named?.ProcessName))
                {
                    // A game from the named list beats one guessed from its folder: give the boost back and move it.
                    var old = _saved.FirstOrDefault(s => s.Pid == _activePid);
                    if (old is not null)
                    {
                        try { using var proc = Process.GetProcessById(old.Pid); proc.PriorityClass = old.Priority; } catch { }
                        _saved.Remove(old);
                    }
                    Log.Info($"{named!.ProcessName} started — moving the boost from {ActiveGame}.");
                    ActiveGame = null;
                }
                var game = named ?? LibraryGame();
                if (game is null)
                {
                    if (_saved.Count > 0 || ActiveGame is not null)
                    {
                        RestoreAll();
                        Log.Info($"{ActiveGame} closed — background apps restored.");
                    }
                    ActiveGame = null;
                    Status = "Waiting for a game to start…";
                    return;
                }

                if (ActiveGame is null)
                {
                    ActiveGame = game.ProcessName;
                    _activeFromLibrary = named is null;
                    _activePid = game.Id;
                    try
                    {
                        _saved.Add(new Saved(game.Id, game.ProcessName, game.PriorityClass, game.ProcessorAffinity));
                        game.PriorityClass = ProcessPriorityClass.AboveNormal;
                    }
                    catch { }
                    Log.Success($"Game Optimizer: {game.ProcessName} detected — boosting it and calming background apps.");
                }

                var cores = Environment.ProcessorCount;
                if (cores < 4) { Status = $"Boosting {ActiveGame} (CPU has too few cores to isolate background apps)"; return; }
                // Background apps share the last 2 logical cores (last 1 on 4-6 thread CPUs).
                var spare = cores >= 8 ? 2 : 1;
                long mask = 0;
                for (int i = cores - spare; i < cores; i++) mask |= 1L << i;

                foreach (var name in BackgroundApps)
                    foreach (var p in SafeGet(name))
                    {
                        if (_saved.Any(s => s.Pid == p.Id)) continue;
                        try
                        {
                            _saved.Add(new Saved(p.Id, p.ProcessName, p.PriorityClass, p.ProcessorAffinity));
                            p.PriorityClass = ProcessPriorityClass.BelowNormal;
                            p.ProcessorAffinity = new IntPtr(mask);
                        }
                        catch { _saved.RemoveAll(s => s.Pid == p.Id); }
                    }
                Throttled = _saved.Count(s => !GameProcesses.Contains(s.Name));
                Status = $"Boosting {ActiveGame} · {Throttled} background process(es) moved to {spare} spare core(s)";
            }
            catch (Exception ex) { Log.Warn("Game Optimizer: " + ex.Message); }
        }
    }

    private List<string> _roots = new();
    private DateTime _rootsAt;
    private readonly Dictionary<int, bool> _checked = new();

    /// <summary>A running program from a game library folder; library folders are re-read once a minute.</summary>
    private Process? LibraryGame()
    {
        if (DateTime.UtcNow - _rootsAt > TimeSpan.FromMinutes(1))
        {
            try { _roots = GameLibraries.All(); } catch { _roots = new(); }
            _rootsAt = DateTime.UtcNow;
            _checked.Clear();
        }
        if (_roots.Count == 0) return null;
        foreach (var p in Process.GetProcesses())
        {
            if (!_checked.TryGetValue(p.Id, out var isGame))
            {
                string? path = null;
                try { path = p.MainModule?.FileName; } catch { }
                _checked[p.Id] = isGame = IsGameExe(path, _roots);
            }
            bool windowed = false;
            if (isGame) { try { windowed = p.MainWindowHandle != IntPtr.Zero; } catch { } }
            if (windowed) return p;
            p.Dispose();
        }
        return null;
    }

    private static Process[] SafeGet(string name)
    {
        try { return Process.GetProcessesByName(name); } catch { return Array.Empty<Process>(); }
    }

    private void RestoreAll()
    {
        lock (_lock)
        {
            foreach (var s in _saved)
            {
                try
                {
                    using var p = Process.GetProcessById(s.Pid);
                    if (!string.Equals(p.ProcessName, s.Name, StringComparison.OrdinalIgnoreCase)) continue;
                    p.PriorityClass = s.Priority;
                    p.ProcessorAffinity = s.Affinity;
                }
                catch { /* exited */ }
            }
            _saved.Clear();
            Throttled = 0;
            ActiveGame = null;
        }
    }

    public void Dispose()
    {
        _timer.Dispose();
        RestoreAll();
    }
}

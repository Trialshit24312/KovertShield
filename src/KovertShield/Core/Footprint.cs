using System.Diagnostics;
using System.Runtime.InteropServices;

namespace KovertShield.Core;

/// <summary>
/// Keeps Kovert Shield out of the way while it's open:
/// <list type="bullet">
/// <item>hidden or minimised, the process runs in Windows' efficiency mode (EcoQoS: low clock, efficient cores) and
/// hands back memory it isn't using;</item>
/// <item>scans run at below-normal priority, and while a game is in the foreground they slow down to one thread;</item>
/// <item>scheduled scans wait until no game is running.</item>
/// </list>
/// </summary>
public static class Footprint
{
    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_POWER_THROTTLING_STATE { public uint Version, ControlMask, StateMask; }

    private const int ProcessPowerThrottling = 4;
    private const uint PROCESS_POWER_THROTTLING_EXECUTION_SPEED = 0x1;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetProcessInformation(IntPtr process, int infoClass, ref PROCESS_POWER_THROTTLING_STATE info, uint size);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetProcessWorkingSetSizeEx(IntPtr process, IntPtr min, IntPtr max, uint flags);

    [DllImport("user32.dll")] private static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint pid);

    private static int _scansRunning;
    private static bool _hidden;
    private static CancellationTokenSource? _trim;

    /// <summary>Scans in progress (efficiency mode would slow them down, so it waits for them).</summary>
    public static IDisposable ScanStarted()
    {
        Interlocked.Increment(ref _scansRunning);
        Apply();
        return new Releaser(() => { Interlocked.Decrement(ref _scansRunning); Apply(); });
    }

    /// <summary>Called by the window: hidden/minimised or shown again.</summary>
    public static void SetHidden(bool hidden)
    {
        _hidden = hidden;
        Apply();
        _trim?.Cancel();
        if (!hidden) return;
        // Give anything that was just closed a moment, then hand memory back to Windows.
        var cts = _trim = new CancellationTokenSource();
        _ = Task.Delay(TimeSpan.FromSeconds(20), cts.Token).ContinueWith(t =>
        {
            if (t.IsCanceled || !_hidden || _scansRunning > 0) return;
            TrimMemory();
        }, TaskScheduler.Default);
    }

    public static bool EfficiencyMode { get; private set; }

    private static void Apply()
    {
        var eco = _hidden && Volatile.Read(ref _scansRunning) == 0;
        if (eco == EfficiencyMode) return;
        if (SetEcoQoS(eco)) EfficiencyMode = eco;
    }

    internal static bool SetEcoQoS(bool on)
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 16299)) return false;
        try
        {
            var s = new PROCESS_POWER_THROTTLING_STATE
            {
                Version = 1,
                ControlMask = PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
                StateMask = on ? PROCESS_POWER_THROTTLING_EXECUTION_SPEED : 0,
            };
            using var me = Process.GetCurrentProcess();
            var ok = SetProcessInformation(me.Handle, ProcessPowerThrottling, ref s, (uint)Marshal.SizeOf<PROCESS_POWER_THROTTLING_STATE>());
            try { me.PriorityClass = on ? ProcessPriorityClass.BelowNormal : ProcessPriorityClass.Normal; } catch { }
            return ok;
        }
        catch { return false; }
    }

    /// <summary>Compacts the managed heap and lets Windows page out what's idle (it comes back when used).</summary>
    public static long TrimMemory()
    {
        try
        {
            using var me = Process.GetCurrentProcess();
            var before = me.WorkingSet64;
            System.Runtime.GCSettings.LargeObjectHeapCompactionMode = System.Runtime.GCLargeObjectHeapCompactionMode.CompactOnce;
            GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);
            SetProcessWorkingSetSizeEx(me.Handle, -1, -1, 0);
            me.Refresh();
            return Math.Max(0, before - me.WorkingSet64);
        }
        catch { return 0; }
    }

    /// <summary>A known game, or any other full-screen program, is in the foreground.</summary>
    public static bool GameInForeground()
    {
        try
        {
            var hwnd = GetForegroundWindow();
            if (hwnd == IntPtr.Zero) return false;
            GetWindowThreadProcessId(hwnd, out var pid);
            if (pid == 0 || pid == Environment.ProcessId) return false;
            using var p = Process.GetProcessById((int)pid);
            return Tuning.GameOptimizer.GameProcesses.Contains(p.ProcessName, StringComparer.OrdinalIgnoreCase);
        }
        catch { return false; }
    }

    /// <summary>Any known game is running at all (foreground or not).</summary>
    public static bool GameRunning()
    {
        foreach (var name in Tuning.GameOptimizer.GameProcesses)
        {
            var procs = Process.GetProcessesByName(name);
            var any = procs.Length > 0;
            foreach (var p in procs) p.Dispose();
            if (any) return true;
        }
        return false;
    }

    private static readonly SemaphoreSlim GameGate = new(1, 1);
    private static long _gameCheckedAt;
    private static bool _gameCached;

    /// <summary>Foreground-game check, refreshed at most every 2 seconds (scans ask for every file).</summary>
    public static bool GameInForegroundCached()
    {
        var now = Environment.TickCount64;
        if (now - Interlocked.Read(ref _gameCheckedAt) > 2000)
        {
            _gameCached = GameInForeground();
            Interlocked.Exchange(ref _gameCheckedAt, now);
        }
        return _gameCached;
    }

    /// <summary>
    /// Wrap each unit of scan work in this: while a game has the screen, scan workers take turns (one at a time)
    /// at below-normal thread priority, so the game keeps its CPU; otherwise it costs nothing.
    /// </summary>
    public static IDisposable Throttle()
    {
        var t = Thread.CurrentThread;
        var old = t.Priority;
        try { t.Priority = ThreadPriority.BelowNormal; } catch { }
        if (!GameInForegroundCached())
            return new Releaser(() => { try { t.Priority = old; } catch { } });
        GameGate.Wait();
        return new Releaser(() => { GameGate.Release(); try { t.Priority = old; } catch { } });
    }

    /// <summary>Waits (up to <paramref name="max"/>) until no game is running — for scheduled, unattended work.</summary>
    public static async Task WaitForNoGameAsync(TimeSpan max, CancellationToken ct = default)
    {
        var until = DateTime.UtcNow + max;
        while (DateTime.UtcNow < until && GameRunning())
        {
            Log.Info("A game is running; the scheduled scan waits.");
            try { await Task.Delay(TimeSpan.FromMinutes(5), ct); } catch { return; }
        }
    }

    private sealed class Releaser(Action release) : IDisposable
    {
        private int _done;
        public void Dispose() { if (Interlocked.Exchange(ref _done, 1) == 0) release(); }
    }
}

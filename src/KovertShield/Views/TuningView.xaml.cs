using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Threading;
using KovertShield.ViewModels;

namespace KovertShield.Views;

public partial class TuningView : UserControl
{
    private const int WM_INPUT = 0x00FF;
    private const uint RIDEV_INPUTSINK = 0x00000100;

    [StructLayout(LayoutKind.Sequential)]
    private struct RAWINPUTDEVICE
    {
        public ushort UsagePage;
        public ushort Usage;
        public uint Flags;
        public IntPtr Target;
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool RegisterRawInputDevices(RAWINPUTDEVICE[] devices, uint count, uint size);

    private HwndSource? _source;
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromMilliseconds(250) };
    private int _reports;
    private int _best;
    private DateTime _lastMove = DateTime.MinValue;

    public TuningView()
    {
        InitializeComponent();
        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
        _timer.Tick += OnTick;
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        if (Window.GetWindow(this) is not { } w) return;
        _source = PresentationSource.FromVisual(w) as HwndSource;
        if (_source is null) return;
        var dev = new[] { new RAWINPUTDEVICE { UsagePage = 0x01, Usage = 0x02, Flags = RIDEV_INPUTSINK, Target = _source.Handle } };
        RegisterRawInputDevices(dev, 1, (uint)Marshal.SizeOf<RAWINPUTDEVICE>());
        _source.AddHook(WndProc);
        _timer.Start();
    }

    private void OnUnloaded(object sender, RoutedEventArgs e)
    {
        _timer.Stop();
        _source?.RemoveHook(WndProc);
        _source = null;
    }

    private IntPtr WndProc(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        if (msg == WM_INPUT && PollArea.IsMouseOver)
        {
            _reports++;
            _lastMove = DateTime.Now;
        }
        return IntPtr.Zero;
    }

    private void OnTick(object? sender, EventArgs e)
    {
        var rate = _reports * 4; // 250 ms window
        _reports = 0;
        if (DataContext is not TuningViewModel vm) return;
        if (rate > 50) _best = Math.Max(_best, rate);
        if ((DateTime.Now - _lastMove).TotalSeconds > 2)
        {
            if (_best > 0)
                vm.PollingText = $"Peak ≈ {Nearest(_best)} Hz\n{Verdict(_best)}\nMove again to re-test";
            return;
        }
        vm.PollingText = $"≈ {rate} Hz  (peak {Nearest(_best)} Hz)\nKeep moving in fast circles";
    }

    private static int Nearest(int hz)
    {
        int[] steps = { 125, 250, 500, 1000, 2000, 4000, 8000 };
        return steps.OrderBy(s => Math.Abs(s - hz)).First();
    }

    private static string Verdict(int hz) => hz switch
    {
        < 400 => "Low — set 1000 Hz in your mouse software if it supports it",
        < 900 => "OK — 1000 Hz is better for aiming if your mouse supports it",
        _ => "Great for competitive play",
    };
}

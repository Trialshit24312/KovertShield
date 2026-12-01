using System.Threading;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using KovertShield.Core;
using KovertShield.Core.Mvvm;
using KovertShield.ViewModels;

namespace KovertShield;

public partial class App : Application
{
    private Mutex? _single;

    protected override void OnStartup(StartupEventArgs e)
    {
        var mode = e.Args.Length >= 1 ? e.Args[0] : "";

        if (mode == "--selftest")
        {
            Ui.Initialize(SynchronizationContext.Current ?? new DispatcherSynchronizationContext(Dispatcher));
            var output = e.Args.Length >= 2 ? e.Args[1] : Path.Combine(AppContext.BaseDirectory, "selftest.json");
            int code;
            try { code = Task.Run(() => SelfTest.RunToFileAsync(output)).GetAwaiter().GetResult(); }
            catch (Exception ex) { File.WriteAllText(output, ex.ToString()); code = 2; }
            Shutdown(code);
            return;
        }

        if (mode == "--fp-audit")
        {
            Ui.Initialize(SynchronizationContext.Current ?? new DispatcherSynchronizationContext(Dispatcher));
            var report = e.Args.Length >= 2 ? e.Args[1] : Path.Combine(AppContext.BaseDirectory, "fp-audit.md");
            int code;
            try { code = Task.Run(() => SelfTest.RunFpAuditAsync(report)).GetAwaiter().GetResult(); }
            catch (Exception ex) { File.WriteAllText(report, ex.ToString()); code = 2; }
            Shutdown(code);
            return;
        }

        if (mode == "--scheduled-scan")
        {
            Ui.Initialize(SynchronizationContext.Current ?? new DispatcherSynchronizationContext(Dispatcher));
            try { Task.Run(Core.Security.ScheduledScan.RunHeadlessAsync).GetAwaiter().GetResult(); }
            catch (Exception ex) { Log.Error("Scheduled scan failed", ex); }
            Shutdown(0);
            return;
        }

        if (mode == "--screenshots")
        {
            Ui.Initialize(SynchronizationContext.Current ?? new DispatcherSynchronizationContext(Dispatcher));
            var dir = e.Args.Length >= 2 ? e.Args[1] : Path.Combine(AppContext.BaseDirectory, "screenshots");
            _ = CaptureAsync(dir);
            return;
        }

        _single = new Mutex(true, "KovertShield.SingleInstance", out var first);
        if (!first)
        {
            // Already running (maybe hidden in the tray): ask that copy to show its window.
            try { using var signal = EventWaitHandle.OpenExisting(ShowSignalName); signal.Set(); }
            catch { MessageBox.Show("Kovert Shield is already running.", "Kovert Shield", MessageBoxButton.OK, MessageBoxImage.Information); }
            Shutdown();
            return;
        }

        Ui.Initialize(SynchronizationContext.Current ?? new DispatcherSynchronizationContext(Dispatcher));
        DispatcherUnhandledException += OnUnhandled;
        AppDomain.CurrentDomain.UnhandledException += (_, args) => Log.Error("Fatal error", args.ExceptionObject as Exception);
        TaskScheduler.UnobservedTaskException += (_, args) => { Log.Error("Background task error", args.Exception); args.SetObserved(); };

        Dialogs.Confirm = (title, text) =>
            MessageBox.Show(MainWindow!, text, title, MessageBoxButton.YesNo, MessageBoxImage.Question) == MessageBoxResult.Yes;
        Dialogs.Info = (title, text) =>
            MessageBox.Show(MainWindow!, text, title, MessageBoxButton.OK, MessageBoxImage.Information);
        Dialogs.PickFolder = () =>
        {
            var dlg = new Microsoft.Win32.OpenFolderDialog { Title = "Choose a folder to scan" };
            return dlg.ShowDialog(MainWindow) == true ? dlg.FolderName : null;
        };

        base.OnStartup(e);
        ShutdownMode = ShutdownMode.OnExplicitShutdown;
        var vm = new MainViewModel();
        var window = new MainWindow { DataContext = vm };
        MainWindow = window;

        _tray = new TrayIcon(ShowMain, ExitApp, () => vm.State.Guard.On = !vm.State.Guard.On);
        vm.State.Guard.Notify += ev => Dispatcher.BeginInvoke(() =>
            _tray?.Show(ev, () => { ShowMain(); vm.Navigate(vm.Protection); }));
        window.Closing += (_, args) =>
        {
            if (_exiting) return;
            if (vm.State.Settings.KeepRunningInTray && Core.Guard.KovertGuard.Instance.Running)
            {
                args.Cancel = true;
                window.Hide();
                if (!_toldAboutTray)
                {
                    _toldAboutTray = true;
                    _tray?.Show("Kovert Shield is still protecting you",
                        "Kovert Guard keeps running in the notification area. Right-click the shield icon to open Kovert Shield or exit.", false);
                }
                return;
            }
            ExitApp();
        };

        _showSignal = new EventWaitHandle(false, EventResetMode.AutoReset, ShowSignalName);
        var signalThread = new Thread(() =>
        {
            while (true)
            {
                try { if (!_showSignal.WaitOne()) break; } catch { break; }
                Dispatcher.BeginInvoke(ShowMain);
            }
        }) { IsBackground = true, Name = "KovertShield show signal" };
        signalThread.Start();

        if (mode == "--background") Log.Info("Started in the background (tray) by the sign-in task.");
        else window.Show();
    }

    private const string ShowSignalName = @"Local\KovertShield.Show";
    private EventWaitHandle? _showSignal;
    private TrayIcon? _tray;
    private bool _exiting;
    private bool _toldAboutTray;

    private void ShowMain()
    {
        if (MainWindow is not { } w) return;
        if (!w.IsVisible) w.Show();
        if (w.WindowState == WindowState.Minimized) w.WindowState = WindowState.Normal;
        w.Activate();
        w.Topmost = true;
        w.Topmost = false;
        w.Focus();
    }

    private void ExitApp()
    {
        _exiting = true;
        try { Core.Guard.KovertGuard.Instance.Stop(); } catch { }
        _tray?.Dispose();
        _tray = null;
        Shutdown();
    }

    /// <summary>Renders every page to PNG (used by CI to review the UI on a real Windows machine). Changes nothing.</summary>
    private async Task CaptureAsync(string dir)
    {
        try
        {
            Directory.CreateDirectory(dir);
            DispatcherUnhandledException += (_, a) => { File.AppendAllText(Path.Combine(dir, "error.txt"), a.Exception + "\n\n"); a.Handled = true; };
            var vm = new MainViewModel();
            var window = new MainWindow
            {
                DataContext = vm, Width = 1440, Height = 900,
                WindowStartupLocation = WindowStartupLocation.Manual, Left = 0, Top = 0,
            };
            MainWindow = window;
            window.Show();

            async Task Shot(string name, int waitMs)
            {
                await Task.Delay(waitMs);
                window.UpdateLayout();
                var bmp = new RenderTargetBitmap((int)window.ActualWidth, (int)window.ActualHeight, 96, 96, PixelFormats.Pbgra32);
                bmp.Render(window);
                var enc = new PngBitmapEncoder();
                enc.Frames.Add(BitmapFrame.Create(bmp));
                await using var fs = File.Create(Path.Combine(dir, name + ".png"));
                enc.Save(fs);
            }

            await Shot("00-onboarding", 2500);
            vm.HideOnboardingForCapture();
            int i = 1;
            foreach (var item in vm.NavItems.ToList())
            {
                vm.Selected = item;
                var wait = item.Title is "Performance" or "Optimizer" or "Tools" or "Protection" ? 12000 : 5000;
                await Shot($"{i++:00}-{item.Title.Replace(' ', '-').ToLowerInvariant()}", wait);
            }

            // a research note opened the way a finding's ATT&CK chip opens it
            ResearchViewModel.Opener?.Invoke("S0013");
            await Shot("12-research-plugx", 3000);

            // the dashboard again once live data has built up, top and scrolled to the bottom
            vm.Selected = vm.NavItems.First();
            await Shot("10-home-again", 4000);
            if (FindChild<System.Windows.Controls.ScrollViewer>(window, sv => sv.ScrollableHeight > 0) is { } scroller)
            {
                scroller.ScrollToEnd();
                await Shot("11-home-bottom", 1500);
            }
        }
        catch (Exception ex) { File.AppendAllText(Path.Combine(dir, "error.txt"), ex.ToString()); }
        Shutdown(0);
    }

    private static T? FindChild<T>(DependencyObject root, Func<T, bool> match) where T : DependencyObject
    {
        for (int n = 0; n < VisualTreeHelper.GetChildrenCount(root); n++)
        {
            var child = VisualTreeHelper.GetChild(root, n);
            if (child is T t && match(t)) return t;
            if (FindChild(child, match) is { } found) return found;
        }
        return null;
    }

    private static void OnUnhandled(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        Log.Error("Unexpected error", e.Exception);
        e.Handled = true;
    }

    protected override void OnExit(ExitEventArgs e)
    {
        try { (MainWindow?.DataContext as MainViewModel)?.State.GameOptimizer.Dispose(); } catch { }
        try { Core.Guard.KovertGuard.Instance.Stop(); } catch { }
        _tray?.Dispose();
        _single?.Dispose();
        base.OnExit(e);
    }
}

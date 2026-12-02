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

        if (mode == "--service-selftest")
        {
            // CI: the installed copy runs the Kovert Service scan/fix/restore round trip for the main self-test.
            Ui.Initialize(SynchronizationContext.Current ?? new DispatcherSynchronizationContext(Dispatcher));
            var outFile = e.Args.Length >= 2 ? e.Args[1] : "service-selftest.json";
            int code;
            try { code = Task.Run(() => SelfTest.ServiceChildToFileAsync(outFile)).GetAwaiter().GetResult(); }
            catch (Exception ex) { File.WriteAllText(outFile, System.Text.Json.JsonSerializer.Serialize(new { ok = false, text = ex.ToString() })); code = 2; }
            Shutdown(code);
            return;
        }

        if (mode == "--update-test")
        {
            // CI: an old build updates itself from the live release, without restarting into the new one.
            Ui.Initialize(SynchronizationContext.Current ?? new DispatcherSynchronizationContext(Dispatcher));
            var outFile = e.Args.Length >= 2 ? e.Args[1] : "update-test.txt";
            var restarted = false;
            AppUpdater.Instance.Restarting += _ => restarted = true;
            string text;
            try
            {
                var r = Task.Run(() => AppUpdater.Instance.InstallAsync()).GetAwaiter().GetResult();
                text = $"from={AppInfo.VersionText} success={r.Success} restartRequested={restarted} message={r.Message}";
            }
            catch (Exception ex) { text = "error: " + ex; }
            File.WriteAllText(outFile, text);
            Shutdown(text.Contains("success=True") && restarted ? 0 : 1);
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

        var afterUpdate = e.Args.Contains("--after-update");
        _single = new Mutex(true, "KovertShield.SingleInstance", out var first);
        if (!first && afterUpdate)
        {
            // the previous version is still closing — wait for it to let go
            try { first = _single.WaitOne(TimeSpan.FromSeconds(20)); }
            catch (AbandonedMutexException) { first = true; }
        }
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
        Dialogs.PickFolderTitled = title =>
        {
            var dlg = new Microsoft.Win32.OpenFolderDialog { Title = title };
            return dlg.ShowDialog(MainWindow) == true ? dlg.FolderName : null;
        };
        Dialogs.PickFolder = () => Dialogs.PickFolderTitled("Choose a folder to scan");

        base.OnStartup(e);
        ShutdownMode = ShutdownMode.OnExplicitShutdown;
        AppUpdater.CleanupOldVersion();
        AppUpdater.Instance.Restarting += psi => Dispatcher.BeginInvoke(() =>
        {
            _exiting = true;
            try { Core.Guard.KovertGuard.Instance.Stop(); } catch { }
            _tray?.Dispose();
            _tray = null;
            try { _single?.ReleaseMutex(); } catch { }
            _single?.Dispose();
            _single = null;
            try { System.Diagnostics.Process.Start(psi); } catch (Exception ex) { Log.Error("Couldn't start the updated app", ex); }
            Shutdown();
        });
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

        void UpdateMonitor() => vm.State.Monitor.Paused = !window.IsVisible || window.WindowState == WindowState.Minimized;
        window.IsVisibleChanged += (_, _) => UpdateMonitor();
        window.StateChanged += (_, _) => UpdateMonitor();
        UpdateMonitor();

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

        var background = e.Args.Contains("--background");
        if (background) Log.Info("Started in the background (tray).");
        else window.Show();
        if (afterUpdate)
        {
            Log.Success($"Kovert Shield updated to {AppInfo.VersionText}.");
            _tray?.Show("Kovert Shield updated", $"You're now on {AppInfo.VersionText}.", false);
        }
        StartUpdateChecks(vm);
    }

    /// <summary>Checks shortly after start and every 6 hours. Installs on its own only while the window is hidden in the tray.</summary>
    private void StartUpdateChecks(MainViewModel vm)
    {
        var timer = new DispatcherTimer { Interval = TimeSpan.FromHours(6) };
        async Task CheckAsync()
        {
            // Fresh malware hashes, C2 servers and block lists (the intel workflow rebuilds them every 6 hours).
            _ = Task.Run(async () =>
            {
                var (ok, msg) = await KovertShield.Core.Security.KovertIntel.UpdateAsync();
                (ok ? (Action<string>)Log.Info : Log.Warn)("Background intel refresh: " + msg);
            });
            var info = await AppUpdater.Instance.CheckAsync();
            if (info is null) return;
            var hidden = MainWindow is { IsVisible: false };
            if (vm.State.Settings.AutoInstallUpdates && hidden && !vm.IsBusy)
            {
                Log.Info($"Installing {info.VersionText} automatically (Kovert Shield is in the tray).");
                await AppUpdater.Instance.InstallAsync(startInBackground: true);
                return;
            }
            if (!_toldAboutUpdate)
            {
                _toldAboutUpdate = true;
                _tray?.Show($"Kovert Shield {info.VersionText} is available", "Click to open Kovert Shield and install it — it only takes a few seconds.", false, ShowMain);
            }
        }
        timer.Tick += async (_, _) => await CheckAsync();
        timer.Start();
        _ = Dispatcher.InvokeAsync(async () => { await Task.Delay(TimeSpan.FromSeconds(15)); await CheckAsync(); });
    }

    private bool _toldAboutUpdate;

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

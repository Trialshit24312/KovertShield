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
            MessageBox.Show("Kovert Shield is already running.", "Kovert Shield", MessageBoxButton.OK, MessageBoxImage.Information);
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
        var window = new MainWindow { DataContext = new MainViewModel() };
        MainWindow = window;
        window.Show();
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
        _single?.Dispose();
        base.OnExit(e);
    }
}

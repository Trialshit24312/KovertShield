using System.Threading;
using System.Windows;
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

    private static void OnUnhandled(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        Log.Error("Unexpected error", e.Exception);
        e.Handled = true;
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _single?.Dispose();
        base.OnExit(e);
    }
}

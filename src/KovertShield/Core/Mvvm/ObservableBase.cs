using System.ComponentModel;
using System.Runtime.CompilerServices;

namespace KovertShield.Core.Mvvm;

/// <summary>Minimal INotifyPropertyChanged base (no external MVVM dependency).</summary>
public abstract class ObservableBase : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;

    protected bool Set<T>(ref T field, T value, [CallerMemberName] string? name = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value)) return false;
        field = value;
        OnPropertyChanged(name);
        return true;
    }

    protected void OnPropertyChanged([CallerMemberName] string? name = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}

/// <summary>Marshals work onto the UI thread. Initialized once by the app at startup.</summary>
public static class Ui
{
    private static SynchronizationContext? _ctx;
    private static int _uiThreadId = -1;

    public static void Initialize(SynchronizationContext ctx)
    {
        _ctx = ctx;
        _uiThreadId = Environment.CurrentManagedThreadId;
    }

    public static bool IsUiThread => _ctx is null || Environment.CurrentManagedThreadId == _uiThreadId;

    public static void Post(Action action)
    {
        if (IsUiThread) { action(); return; }
        _ctx!.Post(_ => action(), null);
    }

    public static Task InvokeAsync(Action action)
    {
        if (IsUiThread) { action(); return Task.CompletedTask; }
        var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _ctx!.Post(_ =>
        {
            try { action(); tcs.SetResult(); }
            catch (Exception ex) { tcs.SetException(ex); }
        }, null);
        return tcs.Task;
    }
}

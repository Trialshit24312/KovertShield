using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Animation;
using KovertShield.Controls;

namespace KovertShield;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        StateChanged += (_, _) =>
        {
            // When maximized, WindowChrome overhangs the screen edges; pad it back in.
            Root.BorderThickness = WindowState == WindowState.Maximized ? new Thickness(7) : new Thickness(1);
        };
        // Fade and settle the window in when it opens, and again when it comes back from the tray.
        IsVisibleChanged += (_, _) => { if (IsVisible) PlayOpen(); };
    }

    private void PlayOpen()
    {
        if (Motion.Reduced) return;
        var scale = new ScaleTransform(0.985, 0.985);
        Root.RenderTransformOrigin = new Point(0.5, 0.5);
        Root.RenderTransform = scale;
        var ease = new CubicEase { EasingMode = EasingMode.EaseOut };
        var d = TimeSpan.FromMilliseconds(320);
        Root.BeginAnimation(OpacityProperty, new DoubleAnimation(0, 1, d) { EasingFunction = ease });
        scale.BeginAnimation(ScaleTransform.ScaleXProperty, new DoubleAnimation(0.985, 1, d) { EasingFunction = ease });
        scale.BeginAnimation(ScaleTransform.ScaleYProperty, new DoubleAnimation(0.985, 1, d) { EasingFunction = ease });
    }

    private void Minimize_Click(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;

    /// <summary>The Help button opens its menu (version, help, what's new, suggest a feature) under itself.</summary>
    private void Help_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button { ContextMenu: { } menu } button) return;
        menu.DataContext = button.DataContext;
        menu.PlacementTarget = button;
        menu.IsOpen = true;
    }

    private void Maximize_Click(object sender, RoutedEventArgs e) =>
        WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;

    private void Close_Click(object sender, RoutedEventArgs e) => Close();
}

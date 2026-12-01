using System.Windows;
using KovertShield.Core.Guard;
using KovertShield.Core.Scanning;
using Forms = System.Windows.Forms;

namespace KovertShield;

/// <summary>Notification-area icon: keeps Kovert Guard running when the window is closed and shows its alerts.</summary>
public sealed class TrayIcon : IDisposable
{
    private readonly Forms.NotifyIcon _icon;
    private readonly Forms.ToolStripMenuItem _guardItem;
    private Action? _balloonClick;

    public TrayIcon(Action open, Action exit, Action toggleGuard)
    {
        _icon = new Forms.NotifyIcon
        {
            Icon = LoadIcon(),
            Text = "Kovert Shield",
            Visible = true,
        };
        var menu = new Forms.ContextMenuStrip();
        menu.Items.Add("Open Kovert Shield", null, (_, _) => open());
        _guardItem = new Forms.ToolStripMenuItem("Kovert Guard", null, (_, _) => toggleGuard()) { CheckOnClick = false };
        menu.Items.Add(_guardItem);
        menu.Items.Add(new Forms.ToolStripSeparator());
        menu.Items.Add("Exit (stops real-time protection)", null, (_, _) => exit());
        menu.Opening += (_, _) => _guardItem.Checked = KovertGuard.Instance.Running;
        _icon.ContextMenuStrip = menu;
        _icon.DoubleClick += (_, _) => open();
        _icon.BalloonTipClicked += (_, _) => (_balloonClick ?? open)();
        KovertGuard.Instance.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(KovertGuard.Running))
                Application.Current?.Dispatcher.BeginInvoke(() => _icon.Text = KovertGuard.Instance.Running ? "Kovert Shield — protected" : "Kovert Shield — Kovert Guard is off");
        };
    }

    private static System.Drawing.Icon LoadIcon()
    {
        try
        {
            var res = Application.GetResourceStream(new Uri("pack://application:,,,/Assets/kovert.ico"));
            if (res is not null) return new System.Drawing.Icon(res.Stream);
        }
        catch { }
        return System.Drawing.Icon.ExtractAssociatedIcon(Environment.ProcessPath!) ?? System.Drawing.SystemIcons.Shield;
    }

    public void Show(string title, string text, bool warning, Action? onClick = null)
    {
        _balloonClick = onClick;
        _icon.ShowBalloonTip(8000, title, text.Length > 230 ? text[..230] + "…" : text, warning ? Forms.ToolTipIcon.Warning : Forms.ToolTipIcon.Info);
    }

    public void Show(GuardEvent e, Action onClick)
    {
        var body = $"{e.Action}.";
        if (e.Reasons.Count > 0) body += "\n" + e.Reasons[0];
        Show(e.Title, body, e.Severity >= Severity.High, onClick);
    }

    public void Dispose()
    {
        _icon.Visible = false;
        _icon.Dispose();
    }
}

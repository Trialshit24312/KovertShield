using System.Collections.ObjectModel;
using System.Windows.Input;
using KovertShield.Core.Ipc;
using KovertShield.Core.Mvvm;
using KovertShield.Core.Security;

namespace KovertShield.ViewModels;

/// <summary>One program with live internet connections (or a firewall block from Kovert Shield).</summary>
public sealed class NetApp : ObservableBase
{
    private bool _blocked, _busy;

    public string Name { get; init; } = "";
    public string? Path { get; init; }
    public int Connections { get; init; }
    public string Remotes { get; init; } = "";
    public string? Threat { get; init; }
    public bool Flagged => Threat is not null;
    public bool CanBlock { get; init; }
    public bool Blocked { get => _blocked; set { if (Set(ref _blocked, value)) { OnPropertyChanged(nameof(BlockLabel)); OnPropertyChanged(nameof(CountText)); } } }
    public bool Busy { get => _busy; set => Set(ref _busy, value); }
    public string BlockLabel => Blocked ? "Unblock" : "Block internet";
    public string CountText => Blocked && Connections == 0 ? "Blocked" : Connections == 1 ? "1 connection" : $"{Connections} connections";
    public ICommand? ToggleBlockCommand { get; set; }
}

/// <summary>Live view of which programs are talking to the internet, checked against known command-and-control servers.</summary>
public sealed class NetworkViewModel : ObservableBase
{
    private bool _loading;
    private string _summary = "";
    private string _message = "";

    public NetworkViewModel()
    {
        RefreshCommand = new AsyncRelayCommand(RefreshAsync);
    }

    public ObservableCollection<NetApp> Apps { get; } = new();
    public ICommand RefreshCommand { get; }
    public bool Loading { get => _loading; set => Set(ref _loading, value); }
    public string Summary { get => _summary; set => Set(ref _summary, value); }
    public string Message { get => _message; set => Set(ref _message, value); }

    private static bool IsLocal(string ip) =>
        ip is "::" or "::1" || ip.StartsWith("fe80:", StringComparison.OrdinalIgnoreCase)
        || ip.StartsWith("fc", StringComparison.OrdinalIgnoreCase) || ip.StartsWith("fd", StringComparison.OrdinalIgnoreCase) ||
        ip is "0.0.0.0" or "127.0.0.1" || ip.StartsWith("127.") || ip.StartsWith("10.") || ip.StartsWith("192.168.") || ip.StartsWith("169.254.")
        || (ip.StartsWith("172.") && int.TryParse(ip.Split('.')[1], out var b) && b is >= 16 and <= 31);

    public async Task RefreshAsync()
    {
        Loading = true;
        try
        {
            var apps = await Task.Run(Collect);
            Apps.Clear();
            foreach (var a in apps) Apps.Add(a);
            var online = apps.Count(a => a.Connections > 0);
            var flagged = apps.Count(a => a.Flagged);
            Summary = $"{online} program{(online == 1 ? "" : "s")} online" + (flagged > 0 ? $" · {flagged} talking to a known attack server" : " · nothing talking to known attack servers") +
                      $" · checked against {NetworkIntel.Count + BigIntel.IpCount:N0} servers";
        }
        catch (Exception ex) { Summary = "Couldn't read connections: " + ex.Message; }
        finally { Loading = false; }
    }

    private List<NetApp> Collect()
    {
        var blocked = AppFirewall.BlockedApps();
        var groups = new Dictionary<string, (string? Path, List<TcpTable.Connection> Conns)>(StringComparer.OrdinalIgnoreCase);
        var names = new Dictionary<int, string?>();
        foreach (var c in TcpTable.Get())
        {
            if (!c.IsActive || IsLocal(c.RemoteIp)) continue;
            if (!names.TryGetValue(c.Pid, out var exe)) names[c.Pid] = exe = c.Pid <= 4 ? null : Core.Native.ProcessUtil.ImagePath(c.Pid);
            var key = exe ?? (c.Pid <= 4 ? "System" : $"PID {c.Pid}");
            if (!groups.TryGetValue(key, out var g)) groups[key] = g = (exe, new());
            g.Conns.Add(c);
        }
        foreach (var b in blocked.Where(b => !groups.ContainsKey(b))) groups[b] = (b, new());

        var list = new List<NetApp>();
        foreach (var (key, g) in groups)
        {
            var threat = g.Conns.Select(c => NetworkIntel.Match(c.RemoteIp, c.RemotePort)).FirstOrDefault(s => s is not null);
            var listed = threat is null ? g.Conns.Select(c => BigIntel.Ip(c.RemoteIp)).FirstOrDefault(r => r is not null) : null;
            var remotes = g.Conns.Select(c => $"{c.RemoteIp}:{c.RemotePort}").Distinct().ToList();
            var app = new NetApp
            {
                Name = g.Path is null ? key : System.IO.Path.GetFileName(g.Path),
                Path = g.Path,
                Connections = g.Conns.Count,
                Remotes = string.Join("   ", remotes.Take(4)) + (remotes.Count > 4 ? $"   +{remotes.Count - 4} more" : ""),
                Threat = threat is not null ? $"Known {threat.Family} server {threat.Ip} ({NetworkIntel.SourceName(threat.Source)})"
                       : listed is not null ? $"{listed.Value} is {listed.Describe()}" : null,
                CanBlock = AppFirewall.CanBlock(g.Path),
                Blocked = g.Path is not null && blocked.Contains(g.Path),
            };
            app.ToggleBlockCommand = new AsyncRelayCommand(() => ToggleAsync(app));
            list.Add(app);
        }
        return list.OrderByDescending(a => a.Flagged).ThenByDescending(a => a.Blocked).ThenByDescending(a => a.Connections).ThenBy(a => a.Name).ToList();
    }

    private async Task ToggleAsync(NetApp app)
    {
        if (app.Path is null || app.Busy) return;
        app.Busy = true;
        try
        {
            var r = ServiceActions.InUse
                ? await ServiceActions.ActAsync(app.Blocked ? "firewall.unblock" : "firewall.block", new { path = app.Path })
                : app.Blocked ? await AppFirewall.UnblockAsync(app.Path) : await AppFirewall.BlockAsync(app.Path);
            if (r.Success) app.Blocked = !app.Blocked;
            Message = r.Message;
        }
        finally { app.Busy = false; }
    }
}

using System.Collections.ObjectModel;
using System.Windows.Input;
using KovertShield.Core;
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

/// <summary>One row of the network history (a program and one internet address it talked to).</summary>
public sealed record NetHistoryRow(string Name, string Program, string Remote, string When, string? Flag)
{
    public bool Flagged => Flag is not null;
    public string FlagText => Flag is null ? "" : "Now listed as " + Flag;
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
    /// <summary>Recent history from Kovert Guard (IPv4 and IPv6), newest and flagged first.</summary>
    public ObservableCollection<NetHistoryRow> History { get; } = new();
    private string _historyText = "";
    public string HistoryText { get => _historyText; set => Set(ref _historyText, value); }
    public ICommand RefreshCommand { get; }
    public bool Loading { get => _loading; set => Set(ref _loading, value); }
    public string Summary { get => _summary; set => Set(ref _summary, value); }
    public string Message { get => _message; set => Set(ref _message, value); }

    private static bool IsLocal(string ip) => !TcpTable.IsPublic(ip);

    public async Task RefreshAsync()
    {
        Loading = true;
        try
        {
            var apps = await Task.Run(Collect);
            Apps.Clear();
            foreach (var a in apps) Apps.Add(a);
            var history = await LoadHistoryAsync();
            History.Clear();
            foreach (var h in history.Take(12)) History.Add(h);
            HistoryText = history.Count == 0
                ? "No history yet — Kovert Guard records connections every 30 seconds while it's on."
                : $"The {Math.Min(12, history.Count)} most recent of {history.Count} program-to-server connections Kovert Guard saw (kept 30 days, IPv4 and IPv6). They are checked again whenever the attack-server lists update.";
            var online = apps.Count(a => a.Connections > 0);
            var flagged = apps.Count(a => a.Flagged);
            Summary = $"{online} program{(online == 1 ? "" : "s")} online" + (flagged > 0 ? $" · {flagged} talking to a known attack server" : " · nothing talking to known attack servers") +
                      $" · checked against {NetworkIntel.Count + BigIntel.IpCount:N0} servers";
        }
        catch (Exception ex) { Summary = "Couldn't read connections: " + ex.Message; }
        finally { Loading = false; }
    }

    private static async Task<List<NetHistoryRow>> LoadHistoryAsync()
    {
        try
        {
            var records = ServiceActions.InUse
                ? (await ServiceClient.CallAsync<List<Core.Service.NetRecordDto>>("network.history", null, 5000) ?? new())
                    .Select(r => new NetRecord(r.Program, r.RemoteIp, r.RemotePort, r.FirstSeenUtc, r.LastSeenUtc, r.Seen, r.Flag)).ToList()
                : await Task.Run(() => NetworkHistory.Recent(200));
            return records.Select(r => new NetHistoryRow(
                r.Program.Contains('\\') ? System.IO.Path.GetFileName(r.Program) : r.Program, r.Program,
                r.RemoteIp.Contains(':') ? $"[{r.RemoteIp}]:{r.RemotePort}" : $"{r.RemoteIp}:{r.RemotePort}",
                r.FirstSeenUtc.Date == r.LastSeenUtc.Date
                    ? $"{r.LastSeenUtc.ToLocalTime():MMM d, h:mm tt}"
                    : $"{r.FirstSeenUtc.ToLocalTime():MMM d} – {r.LastSeenUtc.ToLocalTime():MMM d, h:mm tt}",
                r.Flag)).ToList();
        }
        catch (Exception ex)
        {
            Log.Info("Network history unavailable: " + ex.Message);
            return new();
        }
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

using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using KovertShield.Core.Mvvm;

namespace KovertShield.Core;

/// <summary>Live CPU / RAM / disk / network readings for the dashboard (1-second samples, 40-sample history).</summary>
public sealed class SystemMonitor : ObservableBase, IDisposable
{
    [StructLayout(LayoutKind.Sequential)]
    private struct FILETIME { public uint Low, High; public ulong Value => ((ulong)High << 32) | Low; }

    [StructLayout(LayoutKind.Sequential)]
    private struct MEMORYSTATUSEX
    {
        public uint dwLength, dwMemoryLoad;
        public ulong ullTotalPhys, ullAvailPhys, ullTotalPageFile, ullAvailPageFile, ullTotalVirtual, ullAvailVirtual, ullAvailExtendedVirtual;
    }

    [DllImport("kernel32.dll")] private static extern bool GetSystemTimes(out FILETIME idle, out FILETIME kernel, out FILETIME user);
    [DllImport("kernel32.dll")] private static extern bool GlobalMemoryStatusEx(ref MEMORYSTATUSEX m);

    private const int HistoryLength = 40;
    private readonly Timer _timer;
    private ulong _lastIdle, _lastTotal;
    private long _lastBytes = -1;
    private DateTime _lastNet;

    public SystemMonitor()
    {
        _timer = new Timer(_ => Sample(), null, 0, 1000);
    }

    public double Cpu { get; private set; }
    public double Ram { get; private set; }
    public double Disk { get; private set; }
    public double NetMbps { get; private set; }
    public string CpuText { get; private set; } = "";
    public string RamText { get; private set; } = "";
    public string DiskText { get; private set; } = "";
    public string NetText { get; private set; } = "";
    public double[] CpuHistory { get; private set; } = Array.Empty<double>();
    public double[] RamHistory { get; private set; } = Array.Empty<double>();
    public double[] DiskHistory { get; private set; } = Array.Empty<double>();
    public double[] NetHistory { get; private set; } = Array.Empty<double>();

    private readonly Queue<double> _cpu = new(), _ram = new(), _disk = new(), _net = new();

    private static double[] Push(Queue<double> q, double v)
    {
        q.Enqueue(v);
        while (q.Count > HistoryLength) q.Dequeue();
        return q.ToArray();
    }

    /// <summary>Set while the window is hidden or minimized — no point sampling what nobody can see.</summary>
    public bool Paused { get; set; }

    private void Sample()
    {
        if (Paused) return;
        try
        {
            if (GetSystemTimes(out var idle, out var kernel, out var user))
            {
                var total = kernel.Value + user.Value;
                if (_lastTotal > 0 && total > _lastTotal)
                    Cpu = Math.Clamp(100.0 * (1 - (double)(idle.Value - _lastIdle) / (total - _lastTotal)), 0, 100);
                _lastIdle = idle.Value;
                _lastTotal = total;
            }
            CpuText = $"{Environment.ProcessorCount} threads";

            var m = new MEMORYSTATUSEX { dwLength = (uint)Marshal.SizeOf<MEMORYSTATUSEX>() };
            if (GlobalMemoryStatusEx(ref m))
            {
                Ram = m.dwMemoryLoad;
                RamText = $"{(m.ullTotalPhys - m.ullAvailPhys) / 1073741824.0:0.0} / {m.ullTotalPhys / 1073741824.0:0} GB";
            }

            var sys = new DriveInfo(Path.GetPathRoot(Environment.SystemDirectory) ?? "C:\\");
            if (sys.IsReady)
            {
                var used = sys.TotalSize - sys.TotalFreeSpace;
                Disk = 100.0 * used / sys.TotalSize;
                DiskText = $"{used / 1073741824.0:0} / {sys.TotalSize / 1073741824.0:0} GB";
            }

            long bytes = 0;
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                var s = ni.GetIPStatistics();
                bytes += s.BytesReceived + s.BytesSent;
            }
            var now = DateTime.UtcNow;
            if (_lastBytes >= 0 && bytes >= _lastBytes)
                NetMbps = (bytes - _lastBytes) * 8 / 1_000_000.0 / Math.Max(0.2, (now - _lastNet).TotalSeconds);
            _lastBytes = bytes;
            _lastNet = now;
            NetText = NetMbps >= 1 ? $"{NetMbps:0.0} Mbps" : $"{NetMbps * 1000:0} Kbps";

            CpuHistory = Push(_cpu, Cpu);
            RamHistory = Push(_ram, Ram);
            DiskHistory = Push(_disk, Disk);
            NetHistory = Push(_net, NetMbps);
            Ui.Post(() =>
            {
                foreach (var n in new[] { nameof(Cpu), nameof(Ram), nameof(Disk), nameof(NetMbps), nameof(CpuText), nameof(RamText), nameof(DiskText),
                             nameof(NetText), nameof(CpuHistory), nameof(RamHistory), nameof(DiskHistory), nameof(NetHistory) })
                    OnPropertyChanged(n);
            });
        }
        catch { }
    }

    public void Dispose() => _timer.Dispose();
}

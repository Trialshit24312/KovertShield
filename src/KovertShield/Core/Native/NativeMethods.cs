using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace KovertShield.Core.Native;

internal static partial class Kernel32
{
    public const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    public const int MOVEFILE_DELAY_UNTIL_REBOOT = 0x4;

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool QueryFullProcessImageName(IntPtr hProcess, int flags, StringBuilder exeName, ref int size);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool MoveFileEx(string existing, string? newName, int flags);
}

public static class ProcessUtil
{
    public static string? ImagePath(int pid)
    {
        var h = Kernel32.OpenProcess(Kernel32.PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            var sb = new StringBuilder(1024);
            int size = sb.Capacity;
            return Kernel32.QueryFullProcessImageName(h, 0, sb, ref size) ? sb.ToString() : null;
        }
        finally { Kernel32.CloseHandle(h); }
    }

    /// <summary>Kills every process whose image is the given file. Returns the number killed.</summary>
    public static int KillByName(string exeName)
    {
        int killed = 0;
        foreach (var p in Process.GetProcessesByName(Path.GetFileNameWithoutExtension(exeName)))
        {
            try { p.Kill(true); p.WaitForExit(3000); killed++; }
            catch { }
            finally { p.Dispose(); }
        }
        return killed;
    }

    public static int KillByImage(string path)
    {
        int killed = 0;
        foreach (var p in Process.GetProcesses())
        {
            try
            {
                if (p.Id <= 4) continue;
                var img = ImagePath(p.Id);
                if (img is not null && string.Equals(img, path, StringComparison.OrdinalIgnoreCase))
                {
                    p.Kill(true);
                    p.WaitForExit(3000);
                    killed++;
                }
            }
            catch { }
            finally { p.Dispose(); }
        }
        return killed;
    }

    public static bool DeleteOnReboot(string path) => Kernel32.MoveFileEx(path, null, Kernel32.MOVEFILE_DELAY_UNTIL_REBOOT);
}

/// <summary>Maps process IDs to active internet (non-loopback) TCP connections.</summary>
public static class NetTable
{
    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool sort, int af, int tableClass, uint reserved);

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCPROW_OWNER_PID
    {
        public uint state, localAddr, localPort, remoteAddr, remotePort, owningPid;
    }

    public static Dictionary<int, int> ActiveInternetConnectionsByPid()
    {
        var result = new Dictionary<int, int>();
        int size = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref size, false, 2, 5, 0);
        if (size <= 0) return result;
        var buf = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedTcpTable(buf, ref size, false, 2, 5, 0) != 0) return result;
            int count = Marshal.ReadInt32(buf);
            int rowSize = Marshal.SizeOf<MIB_TCPROW_OWNER_PID>();
            var ptr = buf + 4;
            for (int i = 0; i < count; i++, ptr += rowSize)
            {
                var row = Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(ptr);
                bool established = row.state == 5;
                bool loopback = (row.remoteAddr & 0xFF) == 127 || row.remoteAddr == 0;
                if (!established || loopback) continue;
                result[(int)row.owningPid] = result.GetValueOrDefault((int)row.owningPid) + 1;
            }
        }
        finally { Marshal.FreeHGlobal(buf); }
        return result;
    }
}

public static class User32
{
    public const uint SPI_GETMOUSE = 0x0003, SPI_SETMOUSE = 0x0004;
    public const uint SPI_GETMOUSESPEED = 0x0070, SPI_SETMOUSESPEED = 0x0071;
    public const uint SPIF_UPDATEINIFILE = 0x01, SPIF_SENDCHANGE = 0x02;

    [DllImport("user32.dll", SetLastError = true)]
    public static extern bool SystemParametersInfo(uint action, uint uParam, int[] pvParam, uint winIni);

    [DllImport("user32.dll", SetLastError = true)]
    public static extern bool SystemParametersInfo(uint action, uint uParam, ref int pvParam, uint winIni);

    [DllImport("user32.dll", SetLastError = true)]
    public static extern bool SystemParametersInfo(uint action, uint uParam, IntPtr pvParam, uint winIni);

    public static int[] GetMouseAccel()
    {
        var v = new int[3];
        SystemParametersInfo(SPI_GETMOUSE, 0, v, 0);
        return v;
    }

    public static bool SetMouseAccel(int[] v) =>
        SystemParametersInfo(SPI_SETMOUSE, 0, v, SPIF_UPDATEINIFILE | SPIF_SENDCHANGE);

    public static int GetMouseSpeed()
    {
        int s = 10;
        SystemParametersInfo(SPI_GETMOUSESPEED, 0, ref s, 0);
        return s;
    }

    public static bool SetMouseSpeed(int speed) =>
        SystemParametersInfo(SPI_SETMOUSESPEED, 0, new IntPtr(speed), SPIF_UPDATEINIFILE | SPIF_SENDCHANGE);

    // ------------------------------------------------------------------ display modes

    public const int ENUM_CURRENT_SETTINGS = -1;
    public const int DM_DISPLAYFREQUENCY = 0x400000;
    public const uint CDS_UPDATEREGISTRY = 0x01;
    public const int DISP_CHANGE_SUCCESSFUL = 0;
    public const int DISPLAY_DEVICE_ATTACHED_TO_DESKTOP = 0x1;
    public const int DISPLAY_DEVICE_PRIMARY_DEVICE = 0x4;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct DEVMODE
    {
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string dmDeviceName;
        public short dmSpecVersion, dmDriverVersion, dmSize, dmDriverExtra;
        public int dmFields;
        public int dmPositionX, dmPositionY, dmDisplayOrientation, dmDisplayFixedOutput;
        public short dmColor, dmDuplex, dmYResolution, dmTTOption, dmCollate;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string dmFormName;
        public short dmLogPixels;
        public int dmBitsPerPel, dmPelsWidth, dmPelsHeight, dmDisplayFlags, dmDisplayFrequency;
        public int dmICMMethod, dmICMIntent, dmMediaType, dmDitherType, dmReserved1, dmReserved2, dmPanningWidth, dmPanningHeight;

        public static DEVMODE Create()
        {
            var d = new DEVMODE { dmDeviceName = "", dmFormName = "" };
            d.dmSize = (short)Marshal.SizeOf<DEVMODE>();
            return d;
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct DISPLAY_DEVICE
    {
        public int cb;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string DeviceName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string DeviceString;
        public int StateFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string DeviceID;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string DeviceKey;
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern bool EnumDisplaySettings(string? deviceName, int modeNum, ref DEVMODE devMode);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern int ChangeDisplaySettingsEx(string? deviceName, ref DEVMODE devMode, IntPtr hwnd, uint flags, IntPtr lParam);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern bool EnumDisplayDevices(string? device, int devNum, ref DISPLAY_DEVICE displayDevice, int flags);

    public sealed record DisplayInfo(string Device, string Adapter, bool Primary, int Width, int Height, int CurrentHz, int MaxHz);

    public static List<DisplayInfo> GetDisplays()
    {
        var list = new List<DisplayInfo>();
        for (int i = 0; ; i++)
        {
            var dd = new DISPLAY_DEVICE { cb = Marshal.SizeOf<DISPLAY_DEVICE>() };
            if (!EnumDisplayDevices(null, i, ref dd, 0)) break;
            if ((dd.StateFlags & DISPLAY_DEVICE_ATTACHED_TO_DESKTOP) == 0) continue;
            var cur = DEVMODE.Create();
            if (!EnumDisplaySettings(dd.DeviceName, ENUM_CURRENT_SETTINGS, ref cur)) continue;
            int max = cur.dmDisplayFrequency;
            for (int m = 0; ; m++)
            {
                var mode = DEVMODE.Create();
                if (!EnumDisplaySettings(dd.DeviceName, m, ref mode)) break;
                if (mode.dmPelsWidth == cur.dmPelsWidth && mode.dmPelsHeight == cur.dmPelsHeight && mode.dmDisplayFrequency > max)
                    max = mode.dmDisplayFrequency;
            }
            list.Add(new DisplayInfo(dd.DeviceName, dd.DeviceString, (dd.StateFlags & DISPLAY_DEVICE_PRIMARY_DEVICE) != 0,
                cur.dmPelsWidth, cur.dmPelsHeight, cur.dmDisplayFrequency, max));
        }
        return list;
    }

    public static bool SetRefreshRate(string device, int hz)
    {
        var cur = DEVMODE.Create();
        if (!EnumDisplaySettings(device, ENUM_CURRENT_SETTINGS, ref cur)) return false;
        cur.dmDisplayFrequency = hz;
        cur.dmFields = DM_DISPLAYFREQUENCY;
        return ChangeDisplaySettingsEx(device, ref cur, IntPtr.Zero, CDS_UPDATEREGISTRY, IntPtr.Zero) == DISP_CHANGE_SUCCESSFUL;
    }
}

using System.Text.RegularExpressions;
using KovertShield.Core.Native;
using KovertShield.Core.Security;
using KovertShield.Core.Util;

namespace KovertShield.Core.Tuning;

public enum GpuVendor { Unknown, Nvidia, Amd, Intel }

public sealed class GpuInfo
{
    public string Name { get; set; } = "";
    public GpuVendor Vendor { get; set; }
    public double VramGb { get; set; }
    public string DriverVersion { get; set; } = "";
    public DateTime? DriverDate { get; set; }
    public bool IsDiscrete => Vendor is GpuVendor.Nvidia || (Vendor is GpuVendor.Amd && Name.Contains("RX", StringComparison.OrdinalIgnoreCase)) || Name.Contains("Arc", StringComparison.OrdinalIgnoreCase);
    /// <summary>Windows' own in-box drivers (Basic Display, Hyper-V Video…) all carry the placeholder date 21 June 2006.</summary>
    public bool InboxDriver => DriverDate is { Year: 2006, Month: 6, Day: 21 };
    public int DriverAgeDays => DriverDate is null || InboxDriver ? 0 : (int)(DateTime.Now - DriverDate.Value).TotalDays;
}

/// <summary>Fingerprint of this exact PC, used by the advisor and tweaks.</summary>
public sealed class HardwareProfile
{
    public string CpuName { get; set; } = "";
    public int Cores { get; set; }
    public int Threads { get; set; }
    public double RamGb { get; set; }
    public int RamSpeedRated { get; set; }
    public int RamSpeedConfigured { get; set; }
    public int RamSticks { get; set; }
    public List<GpuInfo> Gpus { get; set; } = new();
    public List<User32.DisplayInfo> Displays { get; set; } = new();
    public string OsName { get; set; } = "";
    public int OsBuild { get; set; }
    public bool IsLaptop { get; set; }
    public string SystemDriveMedia { get; set; } = "Unknown";
    public string Manufacturer { get; set; } = "";
    public string Model { get; set; } = "";
    public string ActivePowerPlan { get; set; } = "";
    /// <summary>Free space on the Windows drive, in GB (-1 unknown).</summary>
    public double SystemFreeGb { get; set; } = -1;
    public double SystemSizeGb { get; set; }
    /// <summary>No page file at all (set to "No paging file" — causes crashes and stutter when RAM runs out).</summary>
    public bool PagefileOff { get; set; }
    /// <summary>Game library folders (Steam, Epic, Xbox, Battle.net, Riot) that are on a hard disk.</summary>
    public List<string> GameLibrariesOnHdd { get; set; } = new();
    /// <summary>Share of RAM in use when the profile was taken.</summary>
    public int RamUsedPercent { get; set; }
    public bool FiveMInstalled { get; set; }
    public string? FiveMPath { get; set; }

    public bool IsWin11 => OsBuild >= 22000;
    public bool IsHomeOrPro => !OsName.Contains("Enterprise", StringComparison.OrdinalIgnoreCase)
                               && !OsName.Contains("Education", StringComparison.OrdinalIgnoreCase)
                               && !OsName.Contains("IoT", StringComparison.OrdinalIgnoreCase)
                               && !OsName.Contains("Server", StringComparison.OrdinalIgnoreCase);
    public GpuInfo? PrimaryGpu => Gpus.OrderByDescending(g => g.IsDiscrete).ThenByDescending(g => g.VramGb).FirstOrDefault();
    public bool HasNvidia => Gpus.Any(g => g.Vendor == GpuVendor.Nvidia);
    public bool HasAmdGpu => Gpus.Any(g => g.Vendor == GpuVendor.Amd && g.IsDiscrete);
    public bool HybridGraphics => Gpus.Count > 1 && Gpus.Any(g => g.IsDiscrete) && Gpus.Any(g => !g.IsDiscrete);
    public string CpuVendor => CpuName.Contains("AMD", StringComparison.OrdinalIgnoreCase) ? "AMD" : CpuName.Contains("Intel", StringComparison.OrdinalIgnoreCase) ? "Intel" : "Other";
    public bool IsX3DDualCcd => Regex.IsMatch(CpuName, @"(7900|7950|9900|9950)X3D", RegexOptions.IgnoreCase);
    public bool IsX3D => CpuName.Contains("X3D", StringComparison.OrdinalIgnoreCase);
    public bool IsIntelHybrid => CpuVendor == "Intel" && Regex.IsMatch(CpuName, @"i[3579]-1[2-4]\d{3}|Core\(TM\) Ultra|Core Ultra", RegexOptions.IgnoreCase);
    public User32.DisplayInfo? PrimaryDisplay => Displays.FirstOrDefault(d => d.Primary) ?? Displays.FirstOrDefault();
    public bool XmpLikelyOff => RamSpeedRated > 0 && RamSpeedConfigured > 0 && RamSpeedConfigured < RamSpeedRated - 100;

    public string Summary =>
        $"{CpuName} · {RamGb:0} GB RAM · {PrimaryGpu?.Name ?? "Unknown GPU"}{(PrimaryGpu is { VramGb: > 0 } g ? $" ({g.VramGb:0} GB)" : "")} · " +
        $"{PrimaryDisplay?.CurrentHz ?? 0} Hz · {(IsLaptop ? "Laptop" : "Desktop")} · {OsName}";

    public static async Task<HardwareProfile> DetectAsync(CancellationToken ct = default)
    {
        var hp = new HardwareProfile();
        var j = await PowerShell.JsonAsync(@"
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1 Name,NumberOfCores,NumberOfLogicalProcessors
$cs = Get-CimInstance Win32_ComputerSystem | Select-Object TotalPhysicalMemory,Manufacturer,Model
$mem = @(Get-CimInstance Win32_PhysicalMemory | Select-Object Speed,ConfiguredClockSpeed)
$gpus = @(Get-CimInstance Win32_VideoController | Select-Object Name,DriverVersion,@{n='DriverDate';e={ if ($_.DriverDate) { $_.DriverDate.ToString('yyyy-MM-dd') } }},AdapterRAM)
$os = Get-CimInstance Win32_OperatingSystem | Select-Object Caption,BuildNumber
$bat = @(Get-CimInstance Win32_Battery).Count -gt 0
$media = 'Unknown'
try { $media = [string]((Get-Partition -DriveLetter ($env:SystemDrive.Trim(':')) | Get-Disk | Get-PhysicalDisk | Select-Object -First 1).MediaType) } catch {}
$plan = (powercfg /getactivescheme) -join ' '
$sysd = Get-CimInstance Win32_LogicalDisk -Filter ""DeviceID='$($env:SystemDrive)'"" | Select-Object FreeSpace,Size
$pf = Get-CimInstance Win32_ComputerSystem | Select-Object -ExpandProperty AutomaticManagedPagefile
$pfs = @(Get-CimInstance Win32_PageFileSetting).Count + @(Get-CimInstance Win32_PageFileUsage).Count
$osm = Get-CimInstance Win32_OperatingSystem | Select-Object FreePhysicalMemory,TotalVisibleMemorySize
$hddLetters = @()
try { $hddLetters = @(Get-PhysicalDisk | Where-Object MediaType -eq 'HDD' | ForEach-Object { Get-Disk -Number $_.DeviceId -ErrorAction SilentlyContinue | Get-Partition -ErrorAction SilentlyContinue | Where-Object DriveLetter | ForEach-Object { [string]$_.DriveLetter } }) } catch {}
[pscustomobject]@{ Cpu=$cpu; System=$cs; Mem=$mem; Gpus=$gpus; Os=$os; Laptop=$bat; Media=$media; Plan=$plan; SysDisk=$sysd; PagefileAuto=[bool]$pf; Pagefiles=$pfs; OsMem=$osm; HddLetters=$hddLetters }",
            TimeSpan.FromMinutes(1), ct);

        if (j is { } r)
        {
            if (r.TryGetProperty("Cpu", out var cpu))
            {
                hp.CpuName = (cpu.Str("Name") ?? "").Trim();
                hp.Cores = (int)(cpu.Long("NumberOfCores") ?? 0);
                hp.Threads = (int)(cpu.Long("NumberOfLogicalProcessors") ?? 0);
            }
            if (r.TryGetProperty("System", out var cs))
            {
                hp.RamGb = Math.Round((cs.Long("TotalPhysicalMemory") ?? 0) / 1073741824.0);
                hp.Manufacturer = cs.Str("Manufacturer") ?? "";
                hp.Model = cs.Str("Model") ?? "";
            }
            var mem = r.Items("Mem").ToList();
            hp.RamSticks = mem.Count;
            hp.RamSpeedRated = (int)mem.Select(m => m.Long("Speed") ?? 0).DefaultIfEmpty(0).Max();
            hp.RamSpeedConfigured = (int)mem.Select(m => m.Long("ConfiguredClockSpeed") ?? 0).DefaultIfEmpty(0).Max();
            foreach (var g in r.Items("Gpus"))
            {
                var name = g.Str("Name") ?? "";
                if (name.Contains("Basic Display", StringComparison.OrdinalIgnoreCase) || name.Contains("Remote", StringComparison.OrdinalIgnoreCase)) continue;
                hp.Gpus.Add(new GpuInfo
                {
                    Name = name,
                    Vendor = name.Contains("NVIDIA", StringComparison.OrdinalIgnoreCase) ? GpuVendor.Nvidia
                        : name.Contains("AMD", StringComparison.OrdinalIgnoreCase) || name.Contains("Radeon", StringComparison.OrdinalIgnoreCase) ? GpuVendor.Amd
                        : name.Contains("Intel", StringComparison.OrdinalIgnoreCase) ? GpuVendor.Intel : GpuVendor.Unknown,
                    DriverVersion = g.Str("DriverVersion") ?? "",
                    DriverDate = DateTime.TryParse(g.Str("DriverDate"), out var dd) ? dd : null,
                    VramGb = Math.Round((g.Long("AdapterRAM") ?? 0) / 1073741824.0, 1),
                });
            }
            if (r.TryGetProperty("Os", out var os))
            {
                hp.OsName = (os.Str("Caption") ?? "Windows").Replace("Microsoft ", "");
                hp.OsBuild = int.TryParse(os.Str("BuildNumber"), out var b) ? b : 0;
            }
            hp.IsLaptop = r.Bool("Laptop") ?? false;
            hp.SystemDriveMedia = r.Str("Media") switch { "3" or "HDD" => "HDD", "4" or "SSD" => "SSD", var m => m ?? "Unknown" };
            hp.ActivePowerPlan = r.Str("Plan") ?? "";
            if (r.TryGetProperty("SysDisk", out var sd) && sd.ValueKind == System.Text.Json.JsonValueKind.Object)
            {
                hp.SystemFreeGb = Math.Round((sd.Long("FreeSpace") ?? -1073741824) / 1073741824.0, 1);
                hp.SystemSizeGb = Math.Round((sd.Long("Size") ?? 0) / 1073741824.0);
            }
            hp.PagefileOff = r.Bool("PagefileAuto") == false && (r.Long("Pagefiles") ?? 1) == 0;
            if (r.TryGetProperty("OsMem", out var om) && om.ValueKind == System.Text.Json.JsonValueKind.Object && (om.Long("TotalVisibleMemorySize") ?? 0) > 0)
                hp.RamUsedPercent = (int)(100 - 100.0 * (om.Long("FreePhysicalMemory") ?? 0) / om.Long("TotalVisibleMemorySize")!.Value);
            var hdd = r.Items("HddLetters").Select(e => e.ValueKind == System.Text.Json.JsonValueKind.String ? e.GetString() : null)
                       .Where(l => l is { Length: 1 }).Select(l => l!.ToUpperInvariant()).ToHashSet();
            hp.GameLibrariesOnHdd = GameLibraries.All().Where(p => p.Length > 1 && hdd.Contains(char.ToUpperInvariant(p[0]).ToString())).ToList();
        }

        FixVram(hp);
        try { hp.Displays = User32.GetDisplays(); } catch { }

        var fivem = Path.Combine(KnownLocations.LocalAppData, "FiveM");
        hp.FiveMInstalled = Directory.Exists(fivem);
        hp.FiveMPath = hp.FiveMInstalled ? fivem : null;
        return hp;
    }

    /// <summary>WMI caps AdapterRAM at 4 GB; read the real size from the display driver keys.</summary>
    private static void FixVram(HardwareProfile hp)
    {
        const string cls = @"HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}";
        foreach (var sub in Reg.SubKeys(cls))
        {
            if (!int.TryParse(sub, out _)) continue;
            var key = $@"{cls}\{sub}";
            var desc = Reg.GetString(key, "DriverDesc");
            var size = Reg.Get(key, "HardwareInformation.qwMemorySize");
            long bytes = size switch { long l => l, byte[] arr when arr.Length >= 8 => BitConverter.ToInt64(arr, 0), _ => 0 };
            if (desc is null || bytes <= 0) continue;
            var gpu = hp.Gpus.FirstOrDefault(g => string.Equals(g.Name, desc, StringComparison.OrdinalIgnoreCase));
            if (gpu is not null) gpu.VramGb = Math.Round(bytes / 1073741824.0, 1);
        }
    }
}

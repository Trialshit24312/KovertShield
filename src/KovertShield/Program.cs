using System.Diagnostics;
using KovertShield.Core;

namespace KovertShield;

/// <summary>
/// Entry point. Before WPF loads anything, makes sure the single-file build unpacks its native DLLs
/// (wpfgfx_cor3.dll, PresentationNative_cor3.dll, D3DCompiler…) into Kovert Shield's admin-only data folder instead of
/// %TEMP%\.net, where any program running as the user could plant its own copy and have it loaded as administrator.
/// </summary>
public static class Program
{
    public const string ExtractVar = "DOTNET_BUNDLE_EXTRACT_BASE_DIR";
    public static string ProtectedRuntimeDir => Path.Combine(AppPaths.Root, "Runtime");

    // Modes whose caller (CI, Task Scheduler) waits for the exit code.
    private static readonly string[] WaitModes = { "--selftest", "--service-selftest", "--elevated-call", "--screenshots", "--fp-audit", "--bench", "--update-test", "--scheduled-scan", "--install" };

    [STAThread]
    public static int Main(string[] args)
    {
        if (args.Contains("--service", StringComparer.OrdinalIgnoreCase))
        {
            Core.AppPaths.LogPrefix = "kovert-service";
            // Started by the Service Control Manager. Its native-library folder comes from the service's
            // Environment registry value (set by ServiceSetup), so no relaunch here.
            System.ServiceProcess.ServiceBase.Run(new Service.KovertWindowsService());
            return 0;
        }
        if (TryRelaunchProtected(args, out var code)) return code;
        var app = new App();
        app.InitializeComponent();
        return app.Run();
    }

    public static bool IsSingleFile => string.IsNullOrEmpty(typeof(Program).Assembly.Location);

    public static bool RuntimeIsProtected
    {
        get
        {
            var have = Environment.GetEnvironmentVariable(ExtractVar);
            return have is not null && string.Equals(Path.GetFullPath(have).TrimEnd('\\'), ProtectedRuntimeDir, StringComparison.OrdinalIgnoreCase);
        }
    }

    private static bool TryRelaunchProtected(string[] args, out int exitCode)
    {
        exitCode = 0;
        try
        {
            if (!IsSingleFile || !AppInfo.IsAdmin || RuntimeIsProtected || Environment.ProcessPath is not { } exe) return false;
            AppPaths.Ensure(); // locks C:\ProgramData\KovertShield (Runtime inherits the admin-only ACL)
            Directory.CreateDirectory(ProtectedRuntimeDir);
            var psi = new ProcessStartInfo(exe) { UseShellExecute = false, WorkingDirectory = Environment.CurrentDirectory };
            foreach (var a in args) psi.ArgumentList.Add(a);
            psi.Environment[ExtractVar] = ProtectedRuntimeDir;
            using var child = Process.Start(psi);
            if (child is null) return false;
            if (args.Any(a => WaitModes.Contains(a, StringComparer.OrdinalIgnoreCase)))
            {
                child.WaitForExit();
                exitCode = child.ExitCode;
            }
            return true;
        }
        catch (Exception ex)
        {
            Log.Warn("Couldn't start with the protected runtime folder, continuing normally: " + ex.Message);
            return false;
        }
    }
}

using System.ServiceProcess;
using KovertShield.Core;
using KovertShield.Core.Service;

namespace KovertShield.Service;

/// <summary>Windows service plumbing around <see cref="ServiceCore"/> (KovertShield.exe --service).</summary>
public sealed class KovertWindowsService : ServiceBase
{
    private ServiceCore? _core;

    public KovertWindowsService()
    {
        ServiceName = ServiceSetup.Name;
        CanStop = true;
        CanShutdown = true;
        AutoLog = true;
    }

    protected override void OnStart(string[] args)
    {
        try
        {
            _core = new ServiceCore();
            // After an update: stop with an error code so the service manager restarts us on the new exe
            // (failure actions apply to non-crash failures because ServiceSetup sets "sc failureflag 1").
            ServiceCore.RestartRequested = () => { ExitCode = 1067; Stop(); };
            _core.Start();
        }
        catch (Exception ex)
        {
            Log.Error("Kovert Service failed to start", ex);
            AuditLog.Write("service.start-failed", "service", "high", ex.Message);
            ExitCode = 1;
            throw;
        }
    }

    protected override void OnStop() => _core?.Dispose();
    protected override void OnShutdown() => _core?.Dispose();
}

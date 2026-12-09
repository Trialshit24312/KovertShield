using KovertShield.Core.Security;
using KovertShield.Core.Service;

namespace KovertShield.Core.Ipc;

/// <summary>
/// The app's side of stage 2.4: when the Kovert Service is in use, privileged actions are asked of it by ID instead of
/// being done in the app. A refusal or a silent service becomes an ordinary failed <see cref="FixResult"/>.
/// </summary>
public sealed record DriverScanDto(List<KovertShield.Core.Tuning.DriverOffer> Offers, List<KovertShield.Core.Tuning.DriverPackage> Packages);

public static class ServiceActions
{
    /// <summary>True while this (installed) copy of the app is connected to the Kovert Service.</summary>
    public static bool InUse { get; set; }

    public static async Task<FixResult> ActAsync(string cmd, object? args = null, int timeoutMs = 120_000)
    {
        try
        {
            var r = await ServiceClient.CallAsync<ActionResultDto>(cmd, args, timeoutMs);
            return r is null ? FixResult.Fail("The Kovert Service didn't answer.") : new FixResult(r.Ok, r.Message);
        }
        catch (IpcException ex) { return FixResult.Fail(ex.Message); }
        catch (Exception ex) when (ex is not OperationCanceledException) { return FixResult.Fail("The Kovert Service didn't answer: " + ex.Message); }
    }

    /// <summary>Asks the service to install the update, then reopens the app from the updated installed copy.</summary>
    public static async Task<FixResult> UpdateAsync()
    {
        try
        {
            var r = await ServiceClient.CallAsync("update.install", null, 15 * 60_000);
            if (r is not { } e) return FixResult.Fail("The Kovert Service didn't answer.");
            var ok = e.GetProperty("ok").GetBoolean();
            var message = e.GetProperty("message").GetString() ?? "";
            if (ok && e.TryGetProperty("restarting", out var restarting) && restarting.GetBoolean())
            {
                await Task.Delay(1500);
                AppUpdater.Instance.RestartIntoInstalled();
            }
            return new FixResult(ok, message);
        }
        catch (IpcException ex) { return FixResult.Fail(ex.Message); }
        catch (Exception ex) when (ex is not OperationCanceledException) { return FixResult.Fail("The Kovert Service didn't answer: " + ex.Message); }
    }
}

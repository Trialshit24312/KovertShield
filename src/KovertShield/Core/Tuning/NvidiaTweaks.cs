using KovertShield.Core.Security;
using NvAPIWrapper.DRS;

namespace KovertShield.Core.Tuning.Tweaks;

/// <summary>
/// NVIDIA Control Panel global settings written through the official driver settings API (NvAPI DRS),
/// the same store NVIDIA Control Panel and Profile Inspector use.
/// </summary>
public sealed class NvidiaSettingTweak : Tweak
{
    public override bool SessionTweak => true;
    private readonly string _id, _name, _description, _impact;
    private readonly uint _settingId, _value;
    private readonly TuningGoal[] _goals;

    public NvidiaSettingTweak(string id, string name, string description, string impact, uint settingId, uint value, TuningGoal[] goals)
    {
        _id = id; _name = name; _description = description; _impact = impact;
        _settingId = settingId; _value = value; _goals = goals;
    }

    public override string Id => _id;
    public override string Name => _name;
    public override string Description => _description;
    public override TweakCategory Category => TweakCategory.Graphics;
    public override string Impact => _impact;
    public override TuningGoal[] Goals => _goals;
    public override bool AppliesTo(HardwareProfile hw) => hw.HasNvidia;

    private static T WithSession<T>(Func<DriverSettingsSession, T> work)
    {
        NvAPIWrapper.NVIDIA.Initialize();
        using var session = DriverSettingsSession.CreateAndLoad();
        return work(session);
    }

    private uint? Read(DriverSettingsSession s)
    {
        try
        {
            var setting = s.CurrentGlobalProfile.GetSetting(_settingId);
            return setting?.CurrentValue is { } v ? Convert.ToUInt32(v) : null;
        }
        catch { return null; }
    }

    protected override Task<TweakState> DetectAsync(HardwareProfile hw) => Task.Run(() =>
    {
        var cur = WithSession(Read);
        Current = cur is null ? "Driver default" : $"0x{cur:X}";
        return cur == _value ? TweakState.Applied : TweakState.NotApplied;
    });

    protected override Task<FixResult> ApplyCoreAsync(HardwareProfile hw, VaultTransaction tx) => Task.Run(() =>
    {
        try
        {
            return WithSession(s =>
            {
                var cur = Read(s);
                TweakStore.Remember(Id, "value", cur?.ToString());
                tx.AddNote($"NVIDIA setting 0x{_settingId:X8} was {(cur is null ? "driver default" : $"0x{cur:X}")}");
                s.CurrentGlobalProfile.SetSetting(_settingId, _value);
                s.Save();
                return FixResult.Ok("NVIDIA driver setting applied.");
            });
        }
        catch (Exception ex) { return FixResult.Fail("NVIDIA driver API error: " + ex.Message); }
    });

    protected override Task<FixResult> RevertCoreAsync() => Task.Run(() =>
    {
        try
        {
            var orig = TweakStore.Get(Id).GetValueOrDefault("value");
            return WithSession(s =>
            {
                if (orig is null) s.CurrentGlobalProfile.DeleteSetting(_settingId);
                else s.CurrentGlobalProfile.SetSetting(_settingId, uint.Parse(orig));
                s.Save();
                return FixResult.Ok("Original NVIDIA setting restored.");
            });
        }
        catch (Exception ex) { return FixResult.Fail("NVIDIA driver API error: " + ex.Message); }
    });
}

public static class NvidiaTweaks
{
    public static IEnumerable<Tweak> Create() => new Tweak[]
    {
        new NvidiaSettingTweak("nv-power", "NVIDIA: Prefer maximum performance",
            "Stops the GPU from down-clocking mid-fight, which causes frame-time spikes. Slightly higher idle power.",
            "High", 0x1057EB71, 1, new[] { TuningGoal.Gaming, TuningGoal.Streaming }),
        new NvidiaSettingTweak("nv-latency", "NVIDIA: Low Latency Mode On",
            "Limits queued frames to 1 so your input reaches the screen sooner (for games without NVIDIA Reflex, like FiveM).",
            "Medium", 0x007BA09E, 1, new[] { TuningGoal.Gaming }),
        new NvidiaSettingTweak("nv-texfilter", "NVIDIA: Texture filtering – High performance",
            "Driver-level texture filtering shortcuts. Small FPS gain, barely visible difference.",
            "Low", 0x00CE2691, 20, new[] { TuningGoal.Gaming }),
    };
}

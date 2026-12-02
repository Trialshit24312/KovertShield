using Microsoft.Win32;

namespace KovertShield.Core.Util;

/// <summary>Registry helpers. All access uses the 64-bit view; WOW6432Node paths are addressed explicitly.</summary>
public static class Reg
{
    /// <summary>
    /// HKCU\… becomes HKU\&lt;SID&gt;\… while the Kovert Service is working for a user (see UserContext), so registry reads,
    /// fixes, reg.exe exports and restores all hit that user's hive, not SYSTEM's.
    /// </summary>
    public static string Physical(string fullKey)
    {
        if (Security.UserContext.Current is not { } u) return fullKey;
        foreach (var prefix in new[] { "HKCU", "HKEY_CURRENT_USER" })
            if (fullKey.Equals(prefix, StringComparison.OrdinalIgnoreCase) || fullKey.StartsWith(prefix + "\\", StringComparison.OrdinalIgnoreCase))
                return $@"HKU\{u.Sid}" + fullKey[prefix.Length..];
        return fullKey;
    }

    public static (RegistryHive hive, string sub) Split(string fullKey)
    {
        fullKey = Physical(fullKey);
        var idx = fullKey.IndexOf('\\');
        var root = (idx < 0 ? fullKey : fullKey[..idx]).ToUpperInvariant();
        var sub = idx < 0 ? "" : fullKey[(idx + 1)..];
        var hive = root switch
        {
            "HKLM" or "HKEY_LOCAL_MACHINE" => RegistryHive.LocalMachine,
            "HKCU" or "HKEY_CURRENT_USER" => RegistryHive.CurrentUser,
            "HKCR" or "HKEY_CLASSES_ROOT" => RegistryHive.ClassesRoot,
            "HKU" or "HKEY_USERS" => RegistryHive.Users,
            _ => throw new ArgumentException("Unknown hive: " + root),
        };
        return (hive, sub);
    }

    public static string Short(RegistryHive hive) => hive switch
    {
        RegistryHive.LocalMachine => "HKLM",
        RegistryHive.CurrentUser => "HKCU",
        RegistryHive.ClassesRoot => "HKCR",
        RegistryHive.Users => "HKU",
        _ => hive.ToString(),
    };

    public static RegistryKey? Open(string fullKey, bool writable = false)
    {
        try
        {
            var (hive, sub) = Split(fullKey);
            var root = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
            return sub.Length == 0 ? root : root.OpenSubKey(sub, writable);
        }
        catch { return null; }
    }

    public static RegistryKey? Create(string fullKey)
    {
        try
        {
            var (hive, sub) = Split(fullKey);
            return RegistryKey.OpenBaseKey(hive, RegistryView.Registry64).CreateSubKey(sub, true);
        }
        catch { return null; }
    }

    public static bool KeyExists(string fullKey)
    {
        using var k = Open(fullKey);
        return k is not null;
    }

    public static object? Get(string fullKey, string? name)
    {
        using var k = Open(fullKey);
        return k?.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
    }

    public static string? GetString(string fullKey, string? name) => Get(fullKey, name)?.ToString();

    public static long? GetLong(string fullKey, string? name)
    {
        var v = Get(fullKey, name);
        return v switch
        {
            int i => i,
            long l => l,
            string s when long.TryParse(s, out var p) => p,
            _ => null,
        };
    }

    public static RegistryValueKind? Kind(string fullKey, string name)
    {
        using var k = Open(fullKey);
        if (k is null || !k.GetValueNames().Contains(name, StringComparer.OrdinalIgnoreCase)) return null;
        return k.GetValueKind(name);
    }

    public static bool Set(string fullKey, string name, object value, RegistryValueKind kind)
    {
        try
        {
            using var k = Create(fullKey);
            if (k is null) return false;
            k.SetValue(name, value, kind);
            return true;
        }
        catch { return false; }
    }

    public static bool DeleteValue(string fullKey, string name)
    {
        try
        {
            using var k = Open(fullKey, true);
            k?.DeleteValue(name, false);
            return true;
        }
        catch { return false; }
    }

    public static bool DeleteKey(string fullKey)
    {
        try
        {
            var (hive, sub) = Split(fullKey);
            RegistryKey.OpenBaseKey(hive, RegistryView.Registry64).DeleteSubKeyTree(sub, false);
            return true;
        }
        catch { return false; }
    }

    public static IEnumerable<(string name, object? value)> Values(string fullKey)
    {
        using var k = Open(fullKey);
        if (k is null) yield break;
        foreach (var n in k.GetValueNames())
        {
            object? v;
            try { v = k.GetValue(n, null, RegistryValueOptions.DoNotExpandEnvironmentNames); }
            catch { continue; }
            yield return (n, v);
        }
    }

    public static string[] SubKeys(string fullKey)
    {
        using var k = Open(fullKey);
        try { return k?.GetSubKeyNames() ?? Array.Empty<string>(); }
        catch { return Array.Empty<string>(); }
    }
}

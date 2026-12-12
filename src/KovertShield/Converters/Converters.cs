using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;
using KovertShield.Core.Scanning;
using KovertShield.Core.Tuning;

namespace KovertShield.Converters;

internal static class Palette
{
    public static SolidColorBrush B(string hex)
    {
        var b = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        b.Freeze();
        return b;
    }

    public static readonly SolidColorBrush Critical = B("#F2626B");
    public static readonly SolidColorBrush High = B("#F08A4B");
    public static readonly SolidColorBrush Medium = B("#F5B544");
    public static readonly SolidColorBrush Low = B("#7C8BA6");
    public static readonly SolidColorBrush Info = B("#6C7387");
    public static readonly SolidColorBrush Good = B("#34D399");
    public static readonly SolidColorBrush Accent = B("#8B7CFF");
}

/// <summary>Severity (or "soft" background when parameter = "soft") → brush.</summary>
public sealed class SeverityBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var brush = value switch
        {
            Severity.Critical => Palette.Critical,
            Severity.High => Palette.High,
            Severity.Medium => Palette.Medium,
            Severity.Low => Palette.Low,
            _ => Palette.Info,
        };
        if (parameter as string == "soft")
        {
            var c = brush.Color;
            var soft = new SolidColorBrush(Color.FromArgb(0x26, c.R, c.G, c.B));
            soft.Freeze();
            return soft;
        }
        return brush;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

/// <summary>InfoRow level / dashboard status level → brush. 1 good, 2 warn, 3 bad, else neutral.</summary>
public sealed class LevelBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value switch
    {
        1 => Palette.Good,
        2 => Palette.Medium,
        3 => Palette.Critical,
        _ => Palette.Info,
    };

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class LevelGlyphConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value switch
    {
        1 => "",
        2 => "",
        3 => "",
        _ => "",
    };

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class TweakStateBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value switch
    {
        TweakState.Applied => Palette.Good,
        TweakState.NotApplied => Palette.Medium,
        _ => Palette.Info,
    };

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class PhaseBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value switch
    {
        PhaseStatus.Done => Palette.Good,
        PhaseStatus.Failed => Palette.Critical,
        PhaseStatus.Running => Palette.Accent,
        _ => Palette.Info,
    };

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class FindingStatusBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value switch
    {
        FindingStatus.Fixed => Palette.Good,
        FindingStatus.Failed => Palette.Critical,
        FindingStatus.Ignored => Palette.Info,
        _ => Palette.Accent,
    };

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

/// <summary>bool → Visibility. Parameter "invert" flips it.</summary>
public sealed class BoolVisConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var b = value is true;
        if (parameter as string == "invert") b = !b;
        return b ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

/// <summary>Null/empty string/zero → Collapsed. Parameter "invert" flips it.</summary>
public sealed class HasValueVisConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var has = value switch
        {
            null => false,
            string s => !string.IsNullOrWhiteSpace(s),
            int i => i != 0,
            _ => true,
        };
        if (parameter as string == "invert") has = !has;
        return has ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

/// <summary>Two-way int ↔ text for numeric text boxes.</summary>
public sealed class NumberConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        System.Convert.ToString(value, CultureInfo.CurrentCulture) ?? "";

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var s = value as string ?? "";
        if (targetType == typeof(int) || targetType == typeof(int?))
            return int.TryParse(s, NumberStyles.Integer, culture, out var i) ? i : DependencyProperty.UnsetValue;
        return double.TryParse(s, NumberStyles.Float, culture, out var d) ? d : DependencyProperty.UnsetValue;
    }
}

/// <summary>Apply button: visible only when the tweak applies to this PC and isn't applied yet.</summary>
public sealed class ApplyVisConverter : IMultiValueConverter
{
    public object Convert(object[] values, Type targetType, object parameter, CultureInfo culture) =>
        values.Length == 2 && values[0] is false && values[1] is true ? Visibility.Visible : Visibility.Collapsed;

    public object[] ConvertBack(object value, Type[] targetTypes, object parameter, CultureInfo culture) => Array.Empty<object>();
}

/// <summary>Quick-action tone name → brush. Parameter "soft" = translucent background, "glow" = border.</summary>
public sealed class ToneBrushConverter : IValueConverter
{
    private static readonly Dictionary<string, Color> Tones = new()
    {
        // Kovert Carbon: "blue" is the Kovert violet (the main tone); "purple" is the Kovert blue it fades into.
        ["blue"] = Color.FromRgb(0x8B, 0x7C, 0xFF), ["teal"] = Color.FromRgb(0x2D, 0xD4, 0xBF),
        ["orange"] = Color.FromRgb(0xF5, 0x9E, 0x5B), ["purple"] = Color.FromRgb(0x6F, 0xA8, 0xFF),
        ["green"] = Color.FromRgb(0x34, 0xD3, 0x99),
    };

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var c = Tones.TryGetValue(value as string ?? "", out var t) ? t : Tones["blue"];
        var a = (parameter as string) switch { "soft" => (byte)0x2E, "glow" => (byte)0x66, _ => (byte)0xFF };
        var b = new SolidColorBrush(Color.FromArgb(a, c.R, c.G, c.B));
        b.Freeze();
        return b;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

/// <summary>True when both bound values are equal (segmented filters).</summary>
public sealed class EqualsMultiConverter : IMultiValueConverter
{
    public object Convert(object[] values, Type targetType, object? parameter, System.Globalization.CultureInfo culture) =>
        values.Length == 2 && Equals(values[0]?.ToString(), values[1]?.ToString());

    public object[] ConvertBack(object value, Type[] targetTypes, object? parameter, System.Globalization.CultureInfo culture) =>
        throw new NotSupportedException();
}

using System.Windows.Media;

namespace KovertShield.Controls;

/// <summary>
/// Colours for everything drawn in code (score dials, the hero shield, the issue donut, spinners) and for the
/// severity converters. Kept in step with the "Aurora" palette in Themes/Dark.xaml, so a restyle touches
/// these two files and nothing else.
/// </summary>
public static class Palette
{
    public static readonly Color Text = Rgb(0xF4, 0xF4, 0xFF);
    public static readonly Color Text2 = Rgb(0xA7, 0xAA, 0xCB);
    /// <summary>Unfilled dial tracks and tick marks (always drawn with some transparency).</summary>
    public static readonly Color Track = Rgb(0x6E, 0x71, 0x98);

    /// <summary>Kovert blue and its fill and light variants. Accent is violet and Blue is a true blue, so dials can run violet into blue (no cyan).</summary>
    public static readonly Color Accent = Rgb(0x7C, 0x5C, 0xFF);
    public static readonly Color AccentDeep = Rgb(0x6D, 0x5D, 0xFC);
    public static readonly Color AccentLight = Rgb(0xA9, 0xB4, 0xFF);
    public static readonly Color Blue = Rgb(0x3B, 0x82, 0xF6);
    public static readonly Color BlueLight = Rgb(0x7D, 0xB3, 0xFF);

    public static readonly Color Good = Rgb(0x3F, 0xBF, 0x8C);
    public static readonly Color Warn = Rgb(0xE3, 0xA7, 0x40);
    public static readonly Color WarnDeep = Rgb(0xE3, 0xA7, 0x40);
    public static readonly Color WarnLight = Rgb(0xF0, 0xC9, 0x7E);
    public static readonly Color Orange = Rgb(0xE2, 0x83, 0x4C);
    public static readonly Color Bad = Rgb(0xE8, 0x56, 0x5F);
    public static readonly Color BadDeep = Rgb(0xE8, 0x56, 0x5F);
    public static readonly Color BadLight = Rgb(0xF2, 0x90, 0x97);
    public static readonly Color Low = Rgb(0x84, 0x89, 0xB8);
    public static readonly Color Info = Rgb(0x6E, 0x71, 0x98);

    /// <summary>The inside of the hero shield.</summary>
    public static readonly Color ShieldInner = Rgb(0x0E, 0x10, 0x27);

    /// <summary>
    /// The colour of a problem count: plain grey when it's 0 (nothing is wrong), otherwise its severity's colour.
    /// </summary>
    public static Color CountColor(int count, string severity) => count <= 0 ? Info : severity switch
    {
        "Critical" => Bad,
        "High" => Orange,
        "Medium" => Warn,
        "Low" => Low,
        "Fixed" => Good,
        _ => Text2,
    };

    public static Color WithAlpha(Color c, byte a) => Color.FromArgb(a, c.R, c.G, c.B);

    public static SolidColorBrush Brush(Color c)
    {
        var b = new SolidColorBrush(c);
        b.Freeze();
        return b;
    }

    private static Color Rgb(byte r, byte g, byte b) => Color.FromRgb(r, g, b);
}

using System.Windows.Media;

namespace KovertShield.Controls;

/// <summary>
/// Colours for everything drawn in code (score dials, the hero shield, the issue donut, spinners) and for the
/// severity converters. Kept in step with the "Graphite" palette in Themes/Dark.xaml, so a restyle touches
/// these two files and nothing else.
/// </summary>
public static class Palette
{
    public static readonly Color Text = Rgb(0xE7, 0xEA, 0xF0);
    public static readonly Color Text2 = Rgb(0xA1, 0xA8, 0xB5);
    /// <summary>Unfilled dial tracks and tick marks (always drawn with some transparency).</summary>
    public static readonly Color Track = Rgb(0x6C, 0x73, 0x80);

    /// <summary>Kovert blue and its fill and light variants. "Blue" and "BlueLight" are kept as names but are the same blue: no more cyan gradients.</summary>
    public static readonly Color Accent = Rgb(0x4C, 0x8D, 0xFF);
    public static readonly Color AccentDeep = Rgb(0x33, 0x74, 0xEE);
    public static readonly Color AccentLight = Rgb(0x93, 0xB9, 0xFF);
    public static readonly Color Blue = Rgb(0x4C, 0x8D, 0xFF);
    public static readonly Color BlueLight = Rgb(0x93, 0xB9, 0xFF);

    public static readonly Color Good = Rgb(0x3F, 0xBF, 0x8C);
    public static readonly Color Warn = Rgb(0xE3, 0xA7, 0x40);
    public static readonly Color WarnDeep = Rgb(0xE3, 0xA7, 0x40);
    public static readonly Color WarnLight = Rgb(0xF0, 0xC9, 0x7E);
    public static readonly Color Orange = Rgb(0xE2, 0x83, 0x4C);
    public static readonly Color Bad = Rgb(0xE8, 0x56, 0x5F);
    public static readonly Color BadDeep = Rgb(0xE8, 0x56, 0x5F);
    public static readonly Color BadLight = Rgb(0xF2, 0x90, 0x97);
    public static readonly Color Low = Rgb(0x7D, 0x85, 0x94);
    public static readonly Color Info = Rgb(0x6C, 0x73, 0x80);

    /// <summary>The inside of the hero shield.</summary>
    public static readonly Color ShieldInner = Rgb(0x11, 0x14, 0x19);

    public static Color WithAlpha(Color c, byte a) => Color.FromArgb(a, c.R, c.G, c.B);

    public static SolidColorBrush Brush(Color c)
    {
        var b = new SolidColorBrush(c);
        b.Freeze();
        return b;
    }

    private static Color Rgb(byte r, byte g, byte b) => Color.FromRgb(r, g, b);
}

using System.Windows.Media;

namespace KovertShield.Controls;

/// <summary>
/// Colours for everything drawn in code (score dials, the hero shield, the issue donut, spinners) and for the
/// severity converters. Kept in step with the "Kovert Navy" palette in Themes/Dark.xaml, so a restyle touches
/// these two files and nothing else.
/// </summary>
public static class Palette
{
    public static readonly Color Text = Rgb(0xEE, 0xF3, 0xFF);
    public static readonly Color Text2 = Rgb(0x9B, 0xA9, 0xC7);
    /// <summary>Unfilled dial tracks and tick marks (always drawn with some transparency).</summary>
    public static readonly Color Track = Rgb(0x62, 0x70, 0x8F);

    /// <summary>Kovert blue, its deep and light ends, and the cyan it runs into ("Blue" is the far end of the gradient).</summary>
    public static readonly Color Accent = Rgb(0x3D, 0x8B, 0xFF);
    public static readonly Color AccentDeep = Rgb(0x25, 0x63, 0xEB);
    public static readonly Color AccentLight = Rgb(0xA9, 0xCB, 0xFF);
    public static readonly Color Blue = Rgb(0x6A, 0xA8, 0xFF);
    public static readonly Color BlueLight = Rgb(0xA9, 0xCB, 0xFF);

    public static readonly Color Good = Rgb(0x34, 0xD3, 0x99);
    public static readonly Color Warn = Rgb(0xF5, 0xB5, 0x44);
    public static readonly Color WarnDeep = Rgb(0xC9, 0x7A, 0x14);
    public static readonly Color WarnLight = Rgb(0xFB, 0xDB, 0x9C);
    public static readonly Color Orange = Rgb(0xF0, 0x8A, 0x4B);
    public static readonly Color Bad = Rgb(0xF2, 0x62, 0x6B);
    public static readonly Color BadDeep = Rgb(0xB8, 0x32, 0x3C);
    public static readonly Color BadLight = Rgb(0xFB, 0xA9, 0xAE);
    public static readonly Color Low = Rgb(0x7C, 0x8B, 0xA6);
    public static readonly Color Info = Rgb(0x62, 0x70, 0x8F);

    /// <summary>The inside of the hero shield.</summary>
    public static readonly Color ShieldInner = Rgb(0x0B, 0x13, 0x24);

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

using System.IO;
using System.Text.RegularExpressions;
using System.Windows.Media;
using System.Xml.Linq;
using KovertShield.Controls;
using KovertShield.ViewModels;
using Xunit;

namespace KovertShield.Tests;

/// <summary>
/// Rules for how the pages look (docs/superpowers/specs/2026-12-16-ui-polish-design.md). They read the XAML files from
/// the source tree; the CI screenshot job is the visual check.
/// </summary>
public class UiPolishTests
{
    private const string XamlNs = "http://schemas.microsoft.com/winfx/2006/xaml";

    private static string Src(string rel)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "src", "KovertShield", "KovertShield.csproj")))
            dir = dir.Parent;
        Assert.NotNull(dir);
        return Path.Combine(dir!.FullName, "src", "KovertShield", rel.Replace('/', Path.DirectorySeparatorChar));
    }

    private static XDocument Xaml(string rel) => XDocument.Load(Src(rel));

    private static IEnumerable<string> PageFiles() =>
        new[] { "MainWindow.xaml" }.Concat(Directory.EnumerateFiles(Src("Views"), "*.xaml").Select(f => "Views/" + Path.GetFileName(f)));

    private static string? StyleKey(XElement e)
    {
        var m = Regex.Match(e.Attribute("Style")?.Value ?? "", @"StaticResource (\w+)");
        return m.Success ? m.Groups[1].Value : null;
    }

    private static double Hue(Color c)
    {
        double r = c.R / 255.0, g = c.G / 255.0, b = c.B / 255.0;
        double max = Math.Max(r, Math.Max(g, b)), min = Math.Min(r, Math.Min(g, b)), d = max - min;
        if (d == 0) return 0;
        double h = max == r ? (g - b) / d % 6 : max == g ? (b - r) / d + 2 : (r - g) / d + 4;
        h *= 60;
        return h < 0 ? h + 360 : h;
    }

    // ------------------------------------------------------------------ Task 1: one accent colour, three button looks

    [Fact]
    public void Buttons_come_in_three_looks()
    {
        var styles = Xaml("Themes/Dark.xaml").Descendants().Where(e => e.Name.LocalName == "Style").ToList();
        string? Key(XElement s) => s.Attribute(XName.Get("Key", XamlNs))?.Value;
        string Based(XElement s) => Regex.Match(s.Attribute("BasedOn")?.Value ?? "", @"StaticResource (\w+)").Groups[1].Value;
        var keys = styles.Select(Key).Where(k => k is not null).ToHashSet();
        Assert.Contains("PrimaryButton", keys);
        Assert.Contains("SecondaryButton", keys);
        Assert.Contains("DangerButton", keys);
        Assert.DoesNotContain("GhostButton", keys);
        Assert.DoesNotContain("SmallButton", keys);
        Assert.Equal("PrimaryButton", Based(styles.Single(s => Key(s) == "SmallPrimary")));
        Assert.Equal("SecondaryButton", Based(styles.Single(s => Key(s) == "SmallSecondary")));
        Assert.Equal("SecondaryButton", Based(styles.Single(s => Key(s) is null && s.Attribute("TargetType")?.Value == "Button")));
        var primaryBg = styles.Single(s => Key(s) == "PrimaryButton").Elements().Single(x => x.Attribute("Property")?.Value == "Background");
        Assert.Equal("{StaticResource Accent}", primaryBg.Attribute("Value")!.Value);
    }

    [Fact]
    public void Theme_has_no_decorative_colours()
    {
        var text = File.ReadAllText(Src("Themes/Dark.xaml"));
        Assert.DoesNotMatch(@"x:Key=""Tone", text);
        Assert.DoesNotContain("22D3EE", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("22C7EE", text, StringComparison.OrdinalIgnoreCase);
        Assert.InRange(Hue(Palette.Blue), 205, 230); // the score dial's second colour is a blue, not cyan
    }

    [Fact]
    public void Pages_use_only_theme_colours()
    {
        foreach (var f in PageFiles())
        {
            var m = Regex.Match(File.ReadAllText(Src(f)), @"#[0-9A-Fa-f]{6,8}\b");
            Assert.False(m.Success, $"{f}: hard-coded colour {m.Value}");
        }
    }

    [Fact]
    public void Pages_have_no_decorative_tones()
    {
        foreach (var f in PageFiles()) Assert.False(File.ReadAllText(Src(f)).Contains("Tone"), $"{f} still uses a decorative tone");
    }

    [Fact]
    public void Pages_use_only_the_three_button_looks()
    {
        var allowed = new[] { "PrimaryButton", "SmallPrimary", "SecondaryButton", "SmallSecondary", "DangerButton",
                              "LinkButton", "IconButton", "CardButton", "ChromeButton", "CloseChromeButton", "StatusPillButton" };
        foreach (var f in PageFiles())
            foreach (var b in Xaml(f).Descendants().Where(e => e.Name.LocalName == "Button"))
                if (StyleKey(b) is { } k) Assert.True(allowed.Contains(k), $"{f}: Button uses {k}");
    }

    [Fact]
    public void Red_buttons_only_remove_things()
    {
        var verbs = new Regex(@"^(Remove|Delete|Uninstall|Quarantine|Clear|Kill|End|Wipe|Discard)\b");
        foreach (var f in PageFiles())
            foreach (var b in Xaml(f).Descendants().Where(e => e.Name.LocalName == "Button" && StyleKey(e) == "DangerButton"))
            {
                var label = b.Attribute("Content")?.Value
                            ?? string.Join(" ", b.Descendants().Select(d => d.Attribute("Text")?.Value).Where(t => t is not null && t.Length > 1 && !char.IsSurrogate(t[0]) && t[0] < ''));
                if (label == "{Binding ActionLabel}") continue; // KovertGuard.ActionLabel: Remove / Quarantine / its undo label
                Assert.Matches(verbs, label);
            }
    }

    [Theory]
    [InlineData(0, "Critical", "Info")]
    [InlineData(0, "High", "Info")]
    [InlineData(0, "Fixed", "Info")]
    [InlineData(3, "Critical", "Bad")]
    [InlineData(1, "High", "Orange")]
    [InlineData(2, "Medium", "Warn")]
    [InlineData(5, "Low", "Low")]
    [InlineData(4, "Fixed", "Good")]
    public void Zero_counts_are_grey(int count, string severity, string expected) =>
        Assert.Equal(typeof(Palette).GetField(expected)!.GetValue(null), Palette.CountColor(count, severity));

    // ------------------------------------------------------------------ Task 2: simple top bar, Settings page

    [Fact]
    public void Top_bar_shows_name_tabs_status_settings_and_help()
    {
        var text = File.ReadAllText(Src("MainWindow.xaml"));
        var bar = text[text.IndexOf("======== top bar -->", StringComparison.Ordinal)..text.IndexOf("<!-- window buttons -->", StringComparison.Ordinal)];
        var visible = Regex.Replace(bar, @"<ContextMenu[\s\S]*?</ContextMenu>", "");
        foreach (var gone in new[] { "Binding Version", "Binding Credit", "ToggleModeCommand", "AdminText" })
            Assert.DoesNotContain(gone, visible);
        Assert.Contains("OpenSettingsCommand", visible);
        Assert.Matches(@"Style=""\{StaticResource StatusPillButton\}""[^>]*Command=""\{Binding OpenProtectionCommand\}""|Command=""\{Binding OpenProtectionCommand\}""[^>]*Style=""\{StaticResource StatusPillButton\}""", visible);
        var menu = Regex.Match(bar, @"<ContextMenu[\s\S]*?</ContextMenu>").Value; // Help opens a menu
        foreach (var item in new[] { "HelpCommand", "SuggestCommand", "ReleaseNotesCommand", "Binding Version", "Binding Credit" })
            Assert.Contains(item, menu);
    }

    [Fact]
    public void Settings_page_holds_the_moved_controls()
    {
        var path = Src("Views/SettingsView.xaml");
        Assert.True(File.Exists(path), "There is no Settings page.");
        var settings = File.ReadAllText(path);
        foreach (var c in new[] { "ToggleModeCommand", "ServiceCommand", "InstallCommand", "InstallPicker", "AdminText" })
            Assert.Contains(c, settings);
        var protection = File.ReadAllText(Src("Views/ProtectionView.xaml"));
        foreach (var c in new[] { "ServiceCommand", "InstallCommand", "InstallPicker" })
            Assert.DoesNotContain(c, protection);
        Assert.Contains("DataType=\"{x:Type vm:SettingsViewModel}\"", File.ReadAllText(Src("MainWindow.xaml")));
    }

    // ------------------------------------------------------------------ Task 3: short text, details behind More info

    [Fact]
    public void Long_explanations_sit_behind_more_info()
    {
        foreach (var f in PageFiles())
            foreach (var t in Xaml(f).Descendants().Where(e => e.Name.LocalName == "TextBlock"))
            {
                var text = t.Attribute("Text")?.Value
                           ?? string.Concat(t.Elements().Where(r => r.Name.LocalName == "Run").Select(r => r.Attribute("Text")?.Value ?? ""));
                if (string.IsNullOrEmpty(text) || text.StartsWith("{") || text.Length <= 120) continue;
                Assert.True(t.Ancestors().Any(a => a.Name.LocalName == "Expander" && StyleKey(a) == "MoreInfo"),
                    $"{f}: \"{text[..40]}…\" is {text.Length} characters and not behind More info");
            }
    }

    // ------------------------------------------------------------------ Task 4: flatter layout, useful empty states

    [Fact]
    public void Cards_are_not_nested()
    {
        foreach (var f in PageFiles())
            foreach (var c in Xaml(f).Descendants().Where(e => e.Name.LocalName == "Border" && StyleKey(e) == "CardBorder"))
                Assert.False(c.Ancestors().Any(a => a.Name.LocalName == "Border" && StyleKey(a) == "CardBorder"), $"{f}: a card inside a card");
    }

    [Fact]
    public void Empty_panels_offer_an_action()
    {
        var home = File.ReadAllText(Src("Views/DashboardView.xaml"));
        var recent = home[home.IndexOf("recent activity as a timeline", StringComparison.Ordinal)..home.IndexOf("insight cards", StringComparison.Ordinal)];
        Assert.Contains("No scans yet", recent);
        Assert.Contains("Command=\"{Binding SmartScan.RunCommand}\"", recent);
        var scan = File.ReadAllText(Src("Views/ScanView.xaml"));
        var at = scan.IndexOf("Nothing to show yet", StringComparison.Ordinal);
        var empty = scan[Math.Max(0, at - 1500)..Math.Min(scan.Length, at + 800)];
        Assert.Contains("Command=\"{Binding StartCommand}\"", empty);
    }

    // ------------------------------------------------------------------ Task 5: Home leads with your status

    [Theory]
    [InlineData(0, 0, false, true, "You're protected", 1)]
    [InlineData(0, 0, false, false, "Let's check your PC.", 2)]
    [InlineData(2, 0, false, true, "2 threats need your attention.", 3)]
    [InlineData(1, 0, false, true, "1 threat needs your attention.", 3)]
    [InlineData(0, 1, false, true, "Kovert Guard needs your decision on 1 item.", 3)]
    [InlineData(0, 0, true, true, "Real-time protection is turned off.", 3)]
    public void Home_headline_says_where_you_stand(int threats, int alerts, bool off, bool scanned, string title, int level) =>
        Assert.Equal((title, level), DashboardViewModel.Headline(threats, alerts, off, scanned));

    [Fact]
    public void Home_starts_with_the_status()
    {
        var home = File.ReadAllText(Src("Views/DashboardView.xaml"));
        Assert.DoesNotContain("Binding Greeting", home);
        Assert.DoesNotContain("IntelText", home);
        var settings = Src("Views/SettingsView.xaml");
        Assert.True(File.Exists(settings) && File.ReadAllText(settings).Contains("IntelText"), "Kovert Intel isn't on the Settings page.");
    }
}

using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;

namespace KovertShield.Controls;

/// <summary>Animated circular score gauge (0-100) with a gradient arc and centered value.</summary>
public sealed class ScoreRing : FrameworkElement
{
    public static readonly DependencyProperty ValueProperty = DependencyProperty.Register(
        nameof(Value), typeof(double), typeof(ScoreRing), new PropertyMetadata(0.0, OnValueChanged));

    public static readonly DependencyProperty LabelProperty = DependencyProperty.Register(
        nameof(Label), typeof(string), typeof(ScoreRing), new FrameworkPropertyMetadata("", FrameworkPropertyMetadataOptions.AffectsRender));

    public static readonly DependencyProperty StrokeWidthProperty = DependencyProperty.Register(
        nameof(StrokeWidth), typeof(double), typeof(ScoreRing), new FrameworkPropertyMetadata(12.0, FrameworkPropertyMetadataOptions.AffectsRender));

    private static readonly DependencyProperty AnimatedProperty = DependencyProperty.Register(
        "Animated", typeof(double), typeof(ScoreRing), new FrameworkPropertyMetadata(0.0, FrameworkPropertyMetadataOptions.AffectsRender));

    public double Value { get => (double)GetValue(ValueProperty); set => SetValue(ValueProperty, value); }
    public string Label { get => (string)GetValue(LabelProperty); set => SetValue(LabelProperty, value); }
    public double StrokeWidth { get => (double)GetValue(StrokeWidthProperty); set => SetValue(StrokeWidthProperty, value); }

    private static void OnValueChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        var ring = (ScoreRing)d;
        var anim = new DoubleAnimation((double)e.NewValue, TimeSpan.FromMilliseconds(900))
        {
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut },
        };
        ring.BeginAnimation(AnimatedProperty, anim);
    }

    // A healthy score is gold, like the rest of Kovert Shield; amber and red only when something needs doing.
    private static (Color From, Color To) ColorFor(double v) => v switch
    {
        >= 80 => (Color.FromRgb(0xA8, 0x83, 0x40), Color.FromRgb(0xF1, 0xDE, 0xA8)),
        >= 55 => (Color.FromRgb(0xA8, 0x6A, 0x22), Color.FromRgb(0xE8, 0x9F, 0x3C)),
        _ => (Color.FromRgb(0x9A, 0x3A, 0x36), Color.FromRgb(0xE0, 0x60, 0x5A)),
    };

    protected override void OnRender(DrawingContext dc)
    {
        var size = Math.Min(ActualWidth, ActualHeight);
        if (size <= 0) return;
        var center = new Point(ActualWidth / 2, ActualHeight / 2);
        var radius = size / 2 - StrokeWidth / 2 - 1;
        var track = new Pen(new SolidColorBrush(Color.FromArgb(0x22, 0xB5, 0xAF, 0xA3)), StrokeWidth);
        dc.DrawEllipse(null, track, center, radius, radius);
        // Watch-bezel ticks just inside the ring: 60 minutes, every fifth one longer.
        var tickPen = new Pen(new SolidColorBrush(Color.FromArgb(0x55, 0xD4, 0xB2, 0x6A)), 1);
        var inner = radius - StrokeWidth / 2 - 4;
        for (int i = 0; i < 60; i++)
        {
            var a = i * 6 * Math.PI / 180;
            var len = i % 5 == 0 ? Math.Max(5, size * 0.035) : Math.Max(2.5, size * 0.016);
            dc.DrawLine(tickPen, new Point(center.X + inner * Math.Sin(a), center.Y - inner * Math.Cos(a)),
                new Point(center.X + (inner - len) * Math.Sin(a), center.Y - (inner - len) * Math.Cos(a)));
        }

        var unknown = Value < 0;
        var value = unknown ? 0 : Math.Clamp((double)GetValue(AnimatedProperty), 0, 100);
        var (from, to) = ColorFor(Value);
        if (value > 0.1)
        {
            var brush = new LinearGradientBrush(from, to, 45);
            var pen = new Pen(brush, StrokeWidth) { StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round };
            var angle = value / 100 * 359.9;
            var start = new Point(center.X, center.Y - radius);
            var rad = (angle - 90) * Math.PI / 180;
            var end = new Point(center.X + radius * Math.Cos(rad), center.Y + radius * Math.Sin(rad));
            var geo = new StreamGeometry();
            using (var ctx = geo.Open())
            {
                ctx.BeginFigure(start, false, false);
                ctx.ArcTo(end, new Size(radius, radius), 0, angle > 180, SweepDirection.Clockwise, true, false);
            }
            geo.Freeze();
            dc.DrawGeometry(null, pen, geo);
        }

        var dpi = VisualTreeHelper.GetDpi(this).PixelsPerDip;
        var face = new Typeface(Fonts.Inter, FontStyles.Normal, FontWeights.SemiBold, FontStretches.Normal);
        var number = new FormattedText(unknown ? "–" : ((int)Math.Round(value)).ToString(CultureInfo.InvariantCulture), CultureInfo.CurrentUICulture,
            FlowDirection.LeftToRight, face, size * 0.26, new SolidColorBrush(Color.FromRgb(0xF4, 0xF1, 0xEA)), dpi);
        var label = new FormattedText((Label ?? "").ToUpperInvariant(), CultureInfo.CurrentUICulture, FlowDirection.LeftToRight,
            new Typeface(Fonts.Inter, FontStyles.Normal, FontWeights.Medium, FontStretches.Normal), Math.Max(9, size * 0.065), new SolidColorBrush(Color.FromRgb(0xB5, 0xAF, 0xA3)), dpi);
        var total = number.Height + label.Height * 0.9;
        dc.DrawText(number, new Point(center.X - number.Width / 2, center.Y - total / 2));
        dc.DrawText(label, new Point(center.X - label.Width / 2, center.Y - total / 2 + number.Height * 0.95));
    }
}

/// <summary>Kovert Shield's bundled typeface for text drawn in code.</summary>
public static class Fonts
{
    public static readonly FontFamily Inter = new(new Uri("pack://application:,,,/"), "./Assets/Fonts/#Inter, Segoe UI");
}

/// <summary>Small rotating arc used while something is working.</summary>
public sealed class Spinner : FrameworkElement
{
    private readonly RotateTransform _rotate = new();

    public Spinner()
    {
        RenderTransform = _rotate;
        RenderTransformOrigin = new Point(0.5, 0.5);
        IsVisibleChanged += (_, _) =>
        {
            if (IsVisible)
                _rotate.BeginAnimation(RotateTransform.AngleProperty,
                    Motion.Ambient(new DoubleAnimation(0, 360, TimeSpan.FromSeconds(0.9)) { RepeatBehavior = RepeatBehavior.Forever }));
            else _rotate.BeginAnimation(RotateTransform.AngleProperty, null);
        };
    }

    protected override void OnRender(DrawingContext dc)
    {
        var s = Math.Min(ActualWidth, ActualHeight);
        if (s <= 0) return;
        var r = s / 2 - 2;
        var c = new Point(ActualWidth / 2, ActualHeight / 2);
        var pen = new Pen(new LinearGradientBrush(Color.FromRgb(0xB8, 0x91, 0x4A), Color.FromRgb(0xE9, 0xD7, 0xA6), 0), 2.5)
        { StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round };
        var geo = new StreamGeometry();
        using (var ctx = geo.Open())
        {
            ctx.BeginFigure(new Point(c.X, c.Y - r), false, false);
            ctx.ArcTo(new Point(c.X + r, c.Y), new Size(r, r), 0, false, SweepDirection.Clockwise, true, false);
            ctx.ArcTo(new Point(c.X, c.Y + r), new Size(r, r), 0, false, SweepDirection.Clockwise, true, false);
        }
        dc.DrawGeometry(null, pen, geo);
    }
}

/// <summary>ContentControl that cross-fades, slides and gently scales new pages in.</summary>
public sealed class FadeContentControl : ContentControl
{
    protected override void OnContentChanged(object oldContent, object newContent)
    {
        base.OnContentChanged(oldContent, newContent);
        if (Motion.Reduced) return;
        var move = new TranslateTransform(0, 18);
        var scale = new ScaleTransform(0.985, 0.985);
        RenderTransformOrigin = new Point(0.5, 0);
        RenderTransform = new TransformGroup { Children = { scale, move } };
        var ease = new CubicEase { EasingMode = EasingMode.EaseOut };
        BeginAnimation(OpacityProperty, new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(240)) { EasingFunction = ease });
        move.BeginAnimation(TranslateTransform.YProperty, new DoubleAnimation(18, 0, TimeSpan.FromMilliseconds(320)) { EasingFunction = ease });
        scale.BeginAnimation(ScaleTransform.ScaleXProperty, new DoubleAnimation(0.985, 1, TimeSpan.FromMilliseconds(320)) { EasingFunction = ease });
        scale.BeginAnimation(ScaleTransform.ScaleYProperty, new DoubleAnimation(0.985, 1, TimeSpan.FromMilliseconds(320)) { EasingFunction = ease });
    }
}

/// <summary>Soft pulsing glow behind the main call-to-action. Drawn once; the pulse is a GPU opacity/scale animation.</summary>
public sealed class PulseGlow : FrameworkElement
{
    private readonly ScaleTransform _scale = new(1, 1);

    public PulseGlow()
    {
        IsHitTestVisible = false;
        RenderTransform = _scale;
        RenderTransformOrigin = new Point(0.5, 0.5);
        Loaded += (_, _) =>
        {
            if (Motion.Reduced) return;
            var opts = new DoubleAnimation(0.45, 1, TimeSpan.FromSeconds(1.8)) { AutoReverse = true, RepeatBehavior = RepeatBehavior.Forever, EasingFunction = new SineEase() };
            BeginAnimation(OpacityProperty, Motion.Ambient(opts));
            var grow = new DoubleAnimation(1, 1.06, TimeSpan.FromSeconds(1.8)) { AutoReverse = true, RepeatBehavior = RepeatBehavior.Forever, EasingFunction = new SineEase() };
            _scale.BeginAnimation(ScaleTransform.ScaleXProperty, Motion.Ambient(grow));
            _scale.BeginAnimation(ScaleTransform.ScaleYProperty, Motion.Ambient(grow.Clone()));
        };
        Unloaded += (_, _) => { BeginAnimation(OpacityProperty, null); _scale.BeginAnimation(ScaleTransform.ScaleXProperty, null); _scale.BeginAnimation(ScaleTransform.ScaleYProperty, null); };
    }

    protected override void OnRender(DrawingContext dc)
    {
        var brush = new RadialGradientBrush(Color.FromArgb(150, 0xD4, 0xB2, 0x6A), Color.FromArgb(0, 0xE9, 0xD7, 0xA6));
        dc.DrawRoundedRectangle(brush, null, new Rect(-12, -12, ActualWidth + 24, ActualHeight + 24), 24, 24);
    }
}

/// <summary>270° gauge like a speedometer: blue gradient arc, big number, "/100" and a rating word.</summary>
public sealed class HealthGauge : FrameworkElement
{
    public static readonly DependencyProperty ValueProperty = DependencyProperty.Register(
        nameof(Value), typeof(double), typeof(HealthGauge), new PropertyMetadata(-1.0, OnValueChanged));
    public static readonly DependencyProperty CaptionProperty = DependencyProperty.Register(
        nameof(Caption), typeof(string), typeof(HealthGauge), new FrameworkPropertyMetadata("", FrameworkPropertyMetadataOptions.AffectsRender));
    private static readonly DependencyProperty AnimatedProperty = DependencyProperty.Register(
        "Animated", typeof(double), typeof(HealthGauge), new FrameworkPropertyMetadata(0.0, FrameworkPropertyMetadataOptions.AffectsRender));

    public double Value { get => (double)GetValue(ValueProperty); set => SetValue(ValueProperty, value); }
    public string Caption { get => (string)GetValue(CaptionProperty); set => SetValue(CaptionProperty, value); }

    private static void OnValueChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        var g = (HealthGauge)d;
        var v = Math.Max(0, (double)e.NewValue);
        g.BeginAnimation(AnimatedProperty, new DoubleAnimation(v, TimeSpan.FromMilliseconds(1100)) { EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut } });
        g.InvalidateVisual();
    }

    private static Point On(Point c, double r, double deg)
    {
        var rad = deg * Math.PI / 180;
        return new Point(c.X + r * Math.Cos(rad), c.Y + r * Math.Sin(rad));
    }

    private static Geometry Arc(Point c, double r, double from, double sweep)
    {
        var g = new StreamGeometry();
        using (var ctx = g.Open())
        {
            ctx.BeginFigure(On(c, r, from), false, false);
            ctx.ArcTo(On(c, r, from + sweep), new Size(r, r), 0, sweep > 180, SweepDirection.Clockwise, true, false);
        }
        g.Freeze();
        return g;
    }

    protected override void OnRender(DrawingContext dc)
    {
        var size = Math.Min(ActualWidth, ActualHeight);
        if (size <= 0) return;
        var c = new Point(ActualWidth / 2, ActualHeight / 2 + size * 0.04);
        var thick = size * 0.075;
        var r = size / 2 - thick;
        const double start = 135, sweep = 270;

        // glow halo
        dc.DrawEllipse(new RadialGradientBrush(Color.FromArgb(60, 0xD4, 0xB2, 0x6A), Colors.Transparent), null, c, r + thick * 1.6, r + thick * 1.6);
        dc.DrawGeometry(null, new Pen(new SolidColorBrush(Color.FromArgb(0x40, 0x6B, 0x66, 0x5C)), thick) { StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round }, Arc(c, r, start, sweep));
        // tick marks
        var tickPen = new Pen(new SolidColorBrush(Color.FromArgb(0x50, 0xB5, 0xAF, 0xA3)), 1.2);
        for (int i = 0; i <= 20; i++)
        {
            var a = start + sweep * i / 20;
            dc.DrawLine(tickPen, On(c, r - thick * 0.95, a), On(c, r - thick * (i % 5 == 0 ? 1.7 : 1.3), a));
        }

        var v = Math.Clamp((double)GetValue(AnimatedProperty), 0, 100);
        if (Value >= 0 && v > 0.5)
        {
            var brush = new LinearGradientBrush(
                new GradientStopCollection { new GradientStop(Color.FromRgb(0x9A, 0x76, 0x34), 0), new GradientStop(Color.FromRgb(0xD4, 0xB2, 0x6A), 0.55), new GradientStop(Color.FromRgb(0xF6, 0xE7, 0xBD), 1) },
                new Point(0, 1), new Point(1, 0));
            var pen = new Pen(brush, thick) { StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round };
            dc.DrawGeometry(null, pen, Arc(c, r, start, sweep * v / 100));
            var tip = On(c, r, start + sweep * v / 100);
            dc.DrawEllipse(new RadialGradientBrush(Color.FromArgb(200, 0xF2, 0xE6, 0xC4), Colors.Transparent), null, tip, thick * 1.3, thick * 1.3);
        }

        var dpi = VisualTreeHelper.GetDpi(this).PixelsPerDip;
        var bold = new Typeface(Fonts.Inter, FontStyles.Normal, FontWeights.SemiBold, FontStretches.Normal);
        var num = new FormattedText(Value < 0 ? "–" : ((int)Math.Round(v)).ToString(CultureInfo.InvariantCulture), CultureInfo.CurrentUICulture,
            FlowDirection.LeftToRight, bold, size * 0.27, new SolidColorBrush(Color.FromRgb(0xF4, 0xF1, 0xEA)), dpi);
        var of = new FormattedText("/100", CultureInfo.CurrentUICulture, FlowDirection.LeftToRight, new Typeface(Fonts.Inter, FontStyles.Normal, FontWeights.Normal, FontStretches.Normal), size * 0.075,
            new SolidColorBrush(Color.FromRgb(0xB5, 0xAF, 0xA3)), dpi);
        var color = Value >= 70 ? Color.FromRgb(0xD4, 0xB2, 0x6A) : Value >= 50 ? Color.FromRgb(0xE8, 0x9F, 0x3C) : Value >= 0 ? Color.FromRgb(0xE0, 0x60, 0x5A) : Color.FromRgb(0xB5, 0xAF, 0xA3);
        var cap = new FormattedText(Caption ?? "", CultureInfo.CurrentUICulture, FlowDirection.LeftToRight,
            new Typeface(Fonts.Inter, FontStyles.Normal, FontWeights.SemiBold, FontStretches.Normal), size * 0.085, new SolidColorBrush(color), dpi);
        var top = c.Y - num.Height * 0.62;
        dc.DrawText(num, new Point(c.X - num.Width / 2, top));
        dc.DrawText(of, new Point(c.X - of.Width / 2, top + num.Height * 0.9));
        dc.DrawText(cap, new Point(c.X - cap.Width / 2, c.Y + r * 0.62));
    }
}

/// <summary>
/// Glowing shield on a holographic platform. Layers are drawn once and animated by the GPU (opacity, scale, rotation),
/// so the idle animation costs almost nothing. While <see cref="Scanning"/> is true a light beam sweeps over the shield
/// and an orbit ring spins.
/// </summary>
public sealed class HeroShield : Grid
{
    public static readonly DependencyProperty LevelProperty = DependencyProperty.Register(
        nameof(Level), typeof(int), typeof(HeroShield), new FrameworkPropertyMetadata(1, (d, _) => ((HeroShield)d).Redraw()));
    public static readonly DependencyProperty ScanningProperty = DependencyProperty.Register(
        nameof(Scanning), typeof(bool), typeof(HeroShield), new FrameworkPropertyMetadata(false, (d, _) => ((HeroShield)d).UpdateScanning()));

    /// <summary>1 = protected (blue check), 2 = attention (amber !), 3 = at risk (red !)</summary>
    public int Level { get => (int)GetValue(LevelProperty); set => SetValue(LevelProperty, value); }
    public bool Scanning { get => (bool)GetValue(ScanningProperty); set => SetValue(ScanningProperty, value); }

    private readonly Layer _glow, _platform, _shield, _beam, _orbit;
    private readonly Grid _beamHost = new() { IsHitTestVisible = false };
    private readonly ScaleTransform _glowScale = new(1, 1), _platformScale = new(1, 1);
    private readonly TranslateTransform _float = new(), _beamMove = new();
    private readonly RotateTransform _orbitSpin = new();

    public HeroShield()
    {
        IsHitTestVisible = false;
        _glow = new Layer(DrawGlow) { RenderTransform = _glowScale, RenderTransformOrigin = new Point(0.5, 0.44) };
        _platform = new Layer(DrawPlatform) { RenderTransform = _platformScale, RenderTransformOrigin = new Point(0.5, 0.8) };
        _shield = new Layer(DrawShield) { RenderTransform = _float };
        _orbit = new Layer(DrawOrbit) { RenderTransform = _orbitSpin, RenderTransformOrigin = new Point(0.5, 0.44), Opacity = 0 };
        _beam = new Layer(DrawBeam) { RenderTransform = _beamMove, Opacity = 0 };
        Children.Add(_glow);
        Children.Add(_platform);
        Children.Add(_orbit);
        Children.Add(_shield);
        _beamHost.Children.Add(_beam);
        Children.Add(_beamHost);
        Loaded += (_, _) => Start();
        Unloaded += (_, _) => Stop();
        SizeChanged += (_, _) => { _beamHost.Clip = ShieldGeometry(1.0); Redraw(); UpdateScanning(); };
    }

    private void Redraw()
    {
        foreach (var l in new[] { _glow, _platform, _shield, _beam, _orbit }) l.InvalidateVisual();
    }

    private void Start()
    {
        if (Motion.Reduced) return;
        DoubleAnimation Breath(double from, double to, double secs) =>
            Motion.Ambient(new DoubleAnimation(from, to, TimeSpan.FromSeconds(secs)) { AutoReverse = true, RepeatBehavior = RepeatBehavior.Forever, EasingFunction = new SineEase() });
        _glow.BeginAnimation(OpacityProperty, Breath(0.55, 1, 2.4));
        _glowScale.BeginAnimation(ScaleTransform.ScaleXProperty, Breath(0.96, 1.04, 2.4));
        _glowScale.BeginAnimation(ScaleTransform.ScaleYProperty, Breath(0.96, 1.04, 2.4));
        _platformScale.BeginAnimation(ScaleTransform.ScaleXProperty, Breath(1, 1.04, 2.4));
        _float.BeginAnimation(TranslateTransform.YProperty, Breath(-3, 3, 3.2));
        UpdateScanning();
    }

    private void Stop()
    {
        _glow.BeginAnimation(OpacityProperty, null);
        _glowScale.BeginAnimation(ScaleTransform.ScaleXProperty, null);
        _glowScale.BeginAnimation(ScaleTransform.ScaleYProperty, null);
        _platformScale.BeginAnimation(ScaleTransform.ScaleXProperty, null);
        _float.BeginAnimation(TranslateTransform.YProperty, null);
        _orbitSpin.BeginAnimation(RotateTransform.AngleProperty, null);
        _beamMove.BeginAnimation(TranslateTransform.YProperty, null);
    }

    private void UpdateScanning()
    {
        if (!IsLoaded || Motion.Reduced) return;
        var on = Scanning;
        _beam.BeginAnimation(OpacityProperty, new DoubleAnimation(on ? 1 : 0, TimeSpan.FromMilliseconds(300)));
        _orbit.BeginAnimation(OpacityProperty, new DoubleAnimation(on ? 1 : 0, TimeSpan.FromMilliseconds(400)));
        if (on)
        {
            var (_, top, _, sh) = ShieldBox();
            _beamMove.BeginAnimation(TranslateTransform.YProperty, Motion.Ambient(new DoubleAnimation(top, top + sh, TimeSpan.FromSeconds(1.6))
                { AutoReverse = true, RepeatBehavior = RepeatBehavior.Forever, EasingFunction = new SineEase { EasingMode = EasingMode.EaseInOut } }));
            _orbitSpin.BeginAnimation(RotateTransform.AngleProperty, Motion.Ambient(new DoubleAnimation(0, 360, TimeSpan.FromSeconds(6)) { RepeatBehavior = RepeatBehavior.Forever }));
        }
        else
        {
            _beamMove.BeginAnimation(TranslateTransform.YProperty, null);
            _orbitSpin.BeginAnimation(RotateTransform.AngleProperty, null);
        }
    }

    private (Color Main, Color Light) Colors2 => Level switch
    {
        3 => (Color.FromRgb(0xEF, 0x44, 0x44), Color.FromRgb(0xFC, 0xA5, 0xA5)),
        2 => (Color.FromRgb(0xF5, 0x9E, 0x0B), Color.FromRgb(0xFD, 0xE6, 0x8A)),
        _ => (Color.FromRgb(0xB8, 0x91, 0x4A), Color.FromRgb(0x7D, 0xD3, 0xFC)),
    };

    private double S => Math.Min(ActualWidth, ActualHeight * 1.1);
    private Point Center => new(ActualWidth / 2, ActualHeight * 0.44);

    /// <summary>cx, top, half-width, height of the shield.</summary>
    private (double Cx, double Top, double Hw, double Sh) ShieldBox()
    {
        double sw = S * 0.36, sh = S * 0.44;
        return (ActualWidth / 2, Center.Y - sh * 0.52, sw / 2, sh);
    }

    private Geometry ShieldGeometry(double scale)
    {
        var (cx, _, hw0, sh0) = ShieldBox();
        double hw = hw0 * scale, hh = sh0 * scale, t = Center.Y - sh0 * 0.52 * scale;
        var g = new StreamGeometry();
        using (var ctx = g.Open())
        {
            ctx.BeginFigure(new Point(cx, t), true, true);
            ctx.BezierTo(new Point(cx + hw * 0.55, t + hh * 0.12), new Point(cx + hw * 0.85, t + hh * 0.08), new Point(cx + hw, t + hh * 0.1), true, true);
            ctx.BezierTo(new Point(cx + hw, t + hh * 0.55), new Point(cx + hw * 0.6, t + hh * 0.85), new Point(cx, t + hh), true, true);
            ctx.BezierTo(new Point(cx - hw * 0.6, t + hh * 0.85), new Point(cx - hw, t + hh * 0.55), new Point(cx - hw, t + hh * 0.1), true, true);
            ctx.BezierTo(new Point(cx - hw * 0.85, t + hh * 0.08), new Point(cx - hw * 0.55, t + hh * 0.12), new Point(cx, t), true, true);
        }
        g.Freeze();
        return g;
    }

    private void DrawGlow(DrawingContext dc)
    {
        if (S <= 0) return;
        var (main, _) = Colors2;
        dc.DrawEllipse(new RadialGradientBrush(Color.FromArgb(120, main.R, main.G, main.B), System.Windows.Media.Colors.Transparent), null, Center, S * 0.44, S * 0.44);
    }

    private void DrawPlatform(DrawingContext dc)
    {
        if (S <= 0) return;
        var (main, light) = Colors2;
        var cx = ActualWidth / 2;
        var baseY = ActualHeight * 0.80;
        for (int i = 3; i >= 1; i--)
        {
            var rx = S * (0.18 + 0.11 * i);
            dc.DrawEllipse(null, new Pen(new SolidColorBrush(Color.FromArgb((byte)(40 + 25 * (4 - i)), light.R, light.G, light.B)), 1.4), new Point(cx, baseY), rx, rx * 0.22);
        }
        dc.DrawEllipse(new RadialGradientBrush(Color.FromArgb(130, main.R, main.G, main.B), System.Windows.Media.Colors.Transparent), null, new Point(cx, baseY), S * 0.32, S * 0.08);
    }

    private void DrawShield(DrawingContext dc)
    {
        if (S <= 0) return;
        var (main, light) = Colors2;
        var (cx, top, hw, sh) = ShieldBox();
        dc.DrawGeometry(new LinearGradientBrush(Color.FromArgb(255, light.R, light.G, light.B), main, 70), null, ShieldGeometry(1.0));
        dc.PushTransform(new TranslateTransform(0, sh * 0.06));
        dc.DrawGeometry(new LinearGradientBrush(Color.FromRgb(0x0B, 0x1B, 0x3A), Color.FromArgb(255, (byte)(main.R / 3), (byte)(main.G / 3), (byte)(main.B / 2)), 90),
            new Pen(new SolidColorBrush(Color.FromArgb(120, light.R, light.G, light.B)), 1.2), ShieldGeometry(0.84));
        dc.Pop();
        var markPen = new Pen(new LinearGradientBrush(light, main, 45), S * 0.05) { StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round, LineJoin = PenLineJoin.Round };
        var sw = hw * 2;
        var mc = new Point(cx, top + sh * 0.5);
        if (Level <= 1)
        {
            var g = new StreamGeometry();
            using (var ctx = g.Open())
            {
                ctx.BeginFigure(new Point(mc.X - sw * 0.2, mc.Y), false, false);
                ctx.LineTo(new Point(mc.X - sw * 0.04, mc.Y + sh * 0.13), true, true);
                ctx.LineTo(new Point(mc.X + sw * 0.24, mc.Y - sh * 0.14), true, true);
            }
            dc.DrawGeometry(null, markPen, g);
        }
        else
        {
            dc.DrawLine(markPen, new Point(mc.X, mc.Y - sh * 0.16), new Point(mc.X, mc.Y + sh * 0.05));
            dc.DrawEllipse(new SolidColorBrush(light), null, new Point(mc.X, mc.Y + sh * 0.16), S * 0.03, S * 0.03);
        }
    }

    /// <summary>A soft horizontal light band centred on y=0; its host clips it to the shield and a transform sweeps it down.</summary>
    private void DrawBeam(DrawingContext dc)
    {
        if (S <= 0) return;
        var (_, light) = Colors2;
        var (cx, _, hw, _) = ShieldBox();
        var band = new LinearGradientBrush
        {
            StartPoint = new Point(0.5, 0), EndPoint = new Point(0.5, 1),
            GradientStops =
            {
                new GradientStop(Color.FromArgb(0, light.R, light.G, light.B), 0),
                new GradientStop(Color.FromArgb(170, 255, 255, 255), 0.5),
                new GradientStop(Color.FromArgb(0, light.R, light.G, light.B), 1),
            },
        };
        dc.DrawRectangle(band, null, new Rect(cx - hw - 4, -S * 0.05, hw * 2 + 8, S * 0.1));
    }

    private void DrawOrbit(DrawingContext dc)
    {
        if (S <= 0) return;
        var (_, light) = Colors2;
        var r = S * 0.40;
        var pen = new Pen(new SolidColorBrush(Color.FromArgb(150, light.R, light.G, light.B)), 1.6) { DashStyle = new DashStyle(new double[] { 2, 6 }, 0), DashCap = PenLineCap.Round };
        dc.DrawEllipse(null, pen, Center, r, r);
        dc.DrawEllipse(new SolidColorBrush(light), null, new Point(Center.X, Center.Y - r), 3.2, 3.2);
    }

    private sealed class Layer : FrameworkElement
    {
        private readonly Action<DrawingContext> _draw;
        public Layer(Action<DrawingContext> draw) { _draw = draw; IsHitTestVisible = false; }
        protected override void OnRender(DrawingContext dc) => _draw(dc);
    }
}

/// <summary>Donut of issue counts by severity (critical/high/medium/low) with the total in the middle.</summary>
public sealed class IssueDonut : FrameworkElement
{
    public static readonly DependencyProperty CriticalProperty = Reg(nameof(Critical));
    public static readonly DependencyProperty HighProperty = Reg(nameof(High));
    public static readonly DependencyProperty MediumProperty = Reg(nameof(Medium));
    public static readonly DependencyProperty LowProperty = Reg(nameof(Low));

    private static DependencyProperty Reg(string n) => DependencyProperty.Register(n, typeof(int), typeof(IssueDonut),
        new FrameworkPropertyMetadata(0, FrameworkPropertyMetadataOptions.AffectsRender));

    public int Critical { get => (int)GetValue(CriticalProperty); set => SetValue(CriticalProperty, value); }
    public int High { get => (int)GetValue(HighProperty); set => SetValue(HighProperty, value); }
    public int Medium { get => (int)GetValue(MediumProperty); set => SetValue(MediumProperty, value); }
    public int Low { get => (int)GetValue(LowProperty); set => SetValue(LowProperty, value); }

    protected override void OnRender(DrawingContext dc)
    {
        var size = Math.Min(ActualWidth, ActualHeight);
        if (size <= 0) return;
        var c = new Point(ActualWidth / 2, ActualHeight / 2);
        var thick = size * 0.13;
        var r = size / 2 - thick / 2 - 1;
        var parts = new (int n, Color col)[]
        {
            (Critical, Color.FromRgb(0xE0, 0x60, 0x5A)), (High, Color.FromRgb(0xFF, 0x8A, 0x3D)),
            (Medium, Color.FromRgb(0xE8, 0x9F, 0x3C)), (Low, Color.FromRgb(0x4D, 0xA3, 0xFF)),
        };
        var total = parts.Sum(p => p.n);
        dc.DrawEllipse(null, new Pen(new SolidColorBrush(Color.FromArgb(0x30, 0xB5, 0xAF, 0xA3)), thick), c, r, r);
        if (total > 0)
        {
            double angle = -90;
            foreach (var (n, col) in parts)
            {
                if (n == 0) continue;
                var sweep = 360.0 * n / total;
                var g = new StreamGeometry();
                using (var ctx = g.Open())
                {
                    double a0 = (angle + 1.2) * Math.PI / 180, a1 = (angle + Math.Max(1.5, sweep - 1.2)) * Math.PI / 180;
                    ctx.BeginFigure(new Point(c.X + r * Math.Cos(a0), c.Y + r * Math.Sin(a0)), false, false);
                    ctx.ArcTo(new Point(c.X + r * Math.Cos(a1), c.Y + r * Math.Sin(a1)), new Size(r, r), 0, sweep > 180, SweepDirection.Clockwise, true, false);
                }
                dc.DrawGeometry(null, new Pen(new SolidColorBrush(col), thick), g);
                angle += sweep;
            }
        }
        var dpi = VisualTreeHelper.GetDpi(this).PixelsPerDip;
        var num = new FormattedText(total.ToString(CultureInfo.InvariantCulture), CultureInfo.CurrentUICulture, FlowDirection.LeftToRight,
            new Typeface(Fonts.Inter, FontStyles.Normal, FontWeights.SemiBold, FontStretches.Normal), size * 0.24, new SolidColorBrush(Color.FromRgb(0xF4, 0xF1, 0xEA)), dpi);
        var lbl = new FormattedText("Total issues", CultureInfo.CurrentUICulture, FlowDirection.LeftToRight, new Typeface(Fonts.Inter, FontStyles.Normal, FontWeights.Normal, FontStretches.Normal), size * 0.09,
            new SolidColorBrush(Color.FromRgb(0xB5, 0xAF, 0xA3)), dpi);
        dc.DrawText(num, new Point(c.X - num.Width / 2, c.Y - num.Height * 0.72));
        dc.DrawText(lbl, new Point(c.X - lbl.Width / 2, c.Y + num.Height * 0.22));
    }
}

/// <summary>Tiny live line chart.</summary>
public sealed class Sparkline : FrameworkElement
{
    public static readonly DependencyProperty ValuesProperty = DependencyProperty.Register(
        nameof(Values), typeof(double[]), typeof(Sparkline), new FrameworkPropertyMetadata(null, FrameworkPropertyMetadataOptions.AffectsRender));
    public static readonly DependencyProperty MaxProperty = DependencyProperty.Register(
        nameof(Max), typeof(double), typeof(Sparkline), new FrameworkPropertyMetadata(100.0, FrameworkPropertyMetadataOptions.AffectsRender));
    public static readonly DependencyProperty StrokeProperty = DependencyProperty.Register(
        nameof(Stroke), typeof(Brush), typeof(Sparkline), new FrameworkPropertyMetadata(Brushes.DeepSkyBlue, FrameworkPropertyMetadataOptions.AffectsRender));

    public double[]? Values { get => (double[]?)GetValue(ValuesProperty); set => SetValue(ValuesProperty, value); }
    public double Max { get => (double)GetValue(MaxProperty); set => SetValue(MaxProperty, value); }
    public Brush Stroke { get => (Brush)GetValue(StrokeProperty); set => SetValue(StrokeProperty, value); }

    protected override void OnRender(DrawingContext dc)
    {
        var v = Values;
        if (v is null || v.Length < 2 || ActualWidth <= 0) return;
        var max = Max > 0 ? Math.Max(Max, v.Max()) : Math.Max(1, v.Max() * 1.2);
        var w = ActualWidth; var h = ActualHeight;
        var pts = v.Select((x, i) => new Point(w * i / (v.Length - 1), h - 2 - (h - 4) * Math.Clamp(x / max, 0, 1))).ToList();
        var line = new StreamGeometry();
        using (var ctx = line.Open())
        {
            ctx.BeginFigure(pts[0], false, false);
            ctx.PolyLineTo(pts.Skip(1).ToList(), true, true);
        }
        var fill = new StreamGeometry();
        using (var ctx = fill.Open())
        {
            ctx.BeginFigure(new Point(0, h), true, true);
            ctx.PolyLineTo(pts.Append(new Point(w, h)).ToList(), true, true);
        }
        var color = (Stroke as SolidColorBrush)?.Color ?? Colors.DeepSkyBlue;
        dc.DrawGeometry(new LinearGradientBrush(Color.FromArgb(90, color.R, color.G, color.B), Color.FromArgb(0, color.R, color.G, color.B), 90), null, fill);
        dc.DrawGeometry(null, new Pen(Stroke, 1.6) { LineJoin = PenLineJoin.Round }, line);
    }
}


/// <summary>
/// Shared motion helpers: entrance reveals for page content, capped frame rates for ambient loops, and a global
/// "reduce motion" switch that follows Windows' own animation setting (Settings → Accessibility → Visual effects).
/// </summary>
public static class Motion
{
    /// <summary>True when Windows' "Animation effects" are off — we skip decorative motion then.</summary>
    public static bool Reduced { get; set; } = !SystemParameters.ClientAreaAnimation;

    /// <summary>Ambient (looping, decorative) animations run at 30 fps: smooth enough, half the work.</summary>
    public static T Ambient<T>(T timeline) where T : Timeline
    {
        Timeline.SetDesiredFrameRate(timeline, 30);
        return timeline;
    }

    // ---- Reveal: fade + rise when an element first appears. Use on panels with RevealChildren to stagger.

    public static readonly DependencyProperty RevealProperty = DependencyProperty.RegisterAttached(
        "Reveal", typeof(bool), typeof(Motion), new PropertyMetadata(false, OnReveal));
    public static void SetReveal(DependencyObject d, bool v) => d.SetValue(RevealProperty, v);
    public static bool GetReveal(DependencyObject d) => (bool)d.GetValue(RevealProperty);

    public static readonly DependencyProperty DelayProperty = DependencyProperty.RegisterAttached(
        "Delay", typeof(int), typeof(Motion), new PropertyMetadata(0));
    public static void SetDelay(DependencyObject d, int v) => d.SetValue(DelayProperty, v);
    public static int GetDelay(DependencyObject d) => (int)d.GetValue(DelayProperty);

    public static readonly DependencyProperty RevealChildrenProperty = DependencyProperty.RegisterAttached(
        "RevealChildren", typeof(bool), typeof(Motion), new PropertyMetadata(false, OnRevealChildren));
    public static void SetRevealChildren(DependencyObject d, bool v) => d.SetValue(RevealChildrenProperty, v);
    public static bool GetRevealChildren(DependencyObject d) => (bool)d.GetValue(RevealChildrenProperty);

    /// <summary>On an ItemsControl: items fade/rise in one after another (first 24 only).</summary>
    public static readonly DependencyProperty RevealItemsProperty = DependencyProperty.RegisterAttached(
        "RevealItems", typeof(bool), typeof(Motion), new PropertyMetadata(false, OnRevealItems));
    public static void SetRevealItems(DependencyObject d, bool v) => d.SetValue(RevealItemsProperty, v);
    public static bool GetRevealItems(DependencyObject d) => (bool)d.GetValue(RevealItemsProperty);

    private static readonly DependencyProperty RevealedProperty = DependencyProperty.RegisterAttached(
        "Revealed", typeof(bool), typeof(Motion), new PropertyMetadata(false));

    private static void OnReveal(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is not FrameworkElement fe || e.NewValue is not true) return;
        if (fe.IsLoaded) Play(fe, GetDelay(fe));
        else fe.Loaded += Loaded;
        static void Loaded(object s, RoutedEventArgs _) { var f = (FrameworkElement)s; f.Loaded -= Loaded; Play(f, GetDelay(f)); }
    }

    private static void OnRevealChildren(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is not Panel p || e.NewValue is not true) return;
        p.Loaded += (_, _) =>
        {
            int i = 0;
            foreach (UIElement c in p.Children)
                if (c is FrameworkElement fe && fe.Visibility == Visibility.Visible) Play(fe, 40 + 55 * i++);
        };
    }

    private static void OnRevealItems(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is not ItemsControl ic || e.NewValue is not true) return;
        void Run()
        {
            if (ic.ItemContainerGenerator.Status != System.Windows.Controls.Primitives.GeneratorStatus.ContainersGenerated) return;
            for (int i = 0; i < Math.Min(ic.Items.Count, 24); i++)
                if (ic.ItemContainerGenerator.ContainerFromIndex(i) is FrameworkElement fe && !(bool)fe.GetValue(RevealedProperty))
                {
                    fe.SetValue(RevealedProperty, true);
                    Play(fe, 30 + 40 * i);
                }
        }
        ic.ItemContainerGenerator.StatusChanged += (_, _) => Run();
        ic.Loaded += (_, _) => Run();
    }

    public static void Play(FrameworkElement fe, int delayMs = 0, double rise = 16)
    {
        if (Reduced) return;
        var t = new TranslateTransform(0, rise);
        fe.RenderTransform = t;
        fe.Opacity = 0;
        var begin = TimeSpan.FromMilliseconds(delayMs);
        var ease = new CubicEase { EasingMode = EasingMode.EaseOut };
        var fade = new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(280)) { BeginTime = begin, EasingFunction = ease, FillBehavior = FillBehavior.Stop };
        fade.Completed += (_, _) => fe.Opacity = 1;
        fe.BeginAnimation(UIElement.OpacityProperty, fade);
        t.BeginAnimation(TranslateTransform.YProperty, new DoubleAnimation(rise, 0, TimeSpan.FromMilliseconds(380)) { BeginTime = begin, EasingFunction = ease });
    }
}

/// <summary>A number that counts up to its new value (e.g. 0 → 128 threats checked).</summary>
public sealed class CountText : TextBlock
{
    public static readonly DependencyProperty ValueProperty = DependencyProperty.Register(
        nameof(Value), typeof(double), typeof(CountText), new PropertyMetadata(0.0, (d, e) => ((CountText)d).Animate((double)e.OldValue, (double)e.NewValue)));
    private static readonly DependencyProperty ShownProperty = DependencyProperty.Register(
        "Shown", typeof(double), typeof(CountText), new PropertyMetadata(0.0, (d, e) => ((CountText)d).Render((double)e.NewValue)));
    public static readonly DependencyProperty FormatProperty = DependencyProperty.Register(
        nameof(Format), typeof(string), typeof(CountText), new PropertyMetadata("N0", (d, _) => ((CountText)d).Render((double)d.GetValue(ShownProperty))));

    public double Value { get => (double)GetValue(ValueProperty); set => SetValue(ValueProperty, value); }
    public string Format { get => (string)GetValue(FormatProperty); set => SetValue(FormatProperty, value); }

    public CountText() { Text = 0.ToString(Format, CultureInfo.CurrentCulture); }

    private void Animate(double from, double to)
    {
        if (Motion.Reduced || Math.Abs(to - from) < 0.5) { BeginAnimation(ShownProperty, null); SetValue(ShownProperty, to); return; }
        var ms = Math.Clamp(300 + Math.Log10(Math.Abs(to - from) + 1) * 300, 300, 1200);
        BeginAnimation(ShownProperty, new DoubleAnimation(from, to, TimeSpan.FromMilliseconds(ms)) { EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut } });
    }

    private void Render(double v) => Text = Math.Round(v).ToString(Format, CultureInfo.CurrentCulture);
}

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

    // A healthy score runs violet into blue; amber and red only when something needs doing.
    private static Color ColorFor(double v) => v switch
    {
        >= 80 => Palette.Accent,
        >= 55 => Palette.Warn,
        _ => Palette.Bad,
    };

    protected override void OnRender(DrawingContext dc)
    {
        var size = Math.Min(ActualWidth, ActualHeight);
        if (size <= 0) return;
        var center = new Point(ActualWidth / 2, ActualHeight / 2);
        var radius = size / 2 - StrokeWidth / 2 - 1;
        var track = new Pen(new SolidColorBrush(Palette.WithAlpha(Palette.Track, 0x2E)), StrokeWidth);
        dc.DrawEllipse(null, track, center, radius, radius);

        var unknown = Value < 0;
        var value = unknown ? 0 : Math.Clamp((double)GetValue(AnimatedProperty), 0, 100);
        var color = ColorFor(Value);
        if (value > 0.1)
        {
            Brush stroke = color == Palette.Accent ? new LinearGradientBrush(Palette.Accent, Palette.Blue, 45) : new SolidColorBrush(color);
            var pen = new Pen(stroke, StrokeWidth) { StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round };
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
        var face = new Typeface(Fonts.Display, FontStyles.Normal, FontWeights.SemiBold, FontStretches.Normal);
        var number = new FormattedText(unknown ? "–" : ((int)Math.Round(value)).ToString(CultureInfo.InvariantCulture), CultureInfo.CurrentUICulture,
            FlowDirection.LeftToRight, face, size * 0.26, new SolidColorBrush(Palette.Text), dpi);
        var label = new FormattedText((Label ?? "").ToUpperInvariant(), CultureInfo.CurrentUICulture, FlowDirection.LeftToRight,
            new Typeface(Fonts.Ui, FontStyles.Normal, FontWeights.Medium, FontStretches.Normal), Math.Max(9, size * 0.065), new SolidColorBrush(Palette.Text2), dpi);
        var total = number.Height + label.Height * 0.9;
        dc.DrawText(number, new Point(center.X - number.Width / 2, center.Y - total / 2));
        dc.DrawText(label, new Point(center.X - label.Width / 2, center.Y - total / 2 + number.Height * 0.95));
    }
}

/// <summary>Kovert Shield's bundled typeface for text drawn in code: Manrope for scores, numbers and labels
/// (Display is kept as a name so callers read clearly).</summary>
public static class Fonts
{
    public static readonly FontFamily Display = new(new Uri("pack://application:,,,/"), "./Assets/Fonts/#Manrope, Segoe UI");
    public static readonly FontFamily Ui = new(new Uri("pack://application:,,,/"), "./Assets/Fonts/#Manrope, Segoe UI");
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
        var pen = new Pen(new SolidColorBrush(Palette.Accent), 2)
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
        // a short, quiet fade with a 6 px rise: enough to show the page changed, never a show
        var move = new TranslateTransform(0, 6);
        RenderTransform = move;
        var ease = new CubicEase { EasingMode = EasingMode.EaseOut };
        BeginAnimation(OpacityProperty, new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(160)) { EasingFunction = ease });
        move.BeginAnimation(TranslateTransform.YProperty, new DoubleAnimation(6, 0, TimeSpan.FromMilliseconds(200)) { EasingFunction = ease });
    }
}

/// <summary>270° gauge: a thin solid arc in the state's colour, the number, "/100" and a rating word.</summary>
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
        var thick = size * 0.05;
        var r = size / 2 - thick;
        const double start = 135, sweep = 270;

        dc.DrawGeometry(null, new Pen(new SolidColorBrush(Palette.WithAlpha(Palette.Track, 0x38)), thick) { StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round }, Arc(c, r, start, sweep));

        var v = Math.Clamp((double)GetValue(AnimatedProperty), 0, 100);
        var stateColor = Value >= 70 ? Palette.Accent : Value >= 50 ? Palette.Warn : Palette.Bad;
        if (Value >= 0 && v > 0.5)
        {
            Brush stroke = stateColor == Palette.Accent ? new LinearGradientBrush(Palette.Accent, Palette.Blue, 0) : new SolidColorBrush(stateColor);
            var pen = new Pen(stroke, thick) { StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round };
            dc.DrawGeometry(null, pen, Arc(c, r, start, sweep * v / 100));
        }

        var dpi = VisualTreeHelper.GetDpi(this).PixelsPerDip;
        var bold = new Typeface(Fonts.Display, FontStyles.Normal, FontWeights.SemiBold, FontStretches.Normal);
        var num = new FormattedText(Value < 0 ? "–" : ((int)Math.Round(v)).ToString(CultureInfo.InvariantCulture), CultureInfo.CurrentUICulture,
            FlowDirection.LeftToRight, bold, size * 0.25, new SolidColorBrush(Palette.Text), dpi);
        var of = new FormattedText("/100", CultureInfo.CurrentUICulture, FlowDirection.LeftToRight, new Typeface(Fonts.Ui, FontStyles.Normal, FontWeights.Normal, FontStretches.Normal), size * 0.075,
            new SolidColorBrush(Palette.Text2), dpi);
        var color = Value >= 70 ? Palette.AccentLight : Value >= 50 ? Palette.Warn : Value >= 0 ? Palette.Bad : Palette.Text2;
        var cap = new FormattedText(Caption ?? "", CultureInfo.CurrentUICulture, FlowDirection.LeftToRight,
            new Typeface(Fonts.Ui, FontStyles.Normal, FontWeights.SemiBold, FontStretches.Normal), size * 0.08, new SolidColorBrush(color), dpi);
        var top = c.Y - num.Height * 0.62;
        dc.DrawText(num, new Point(c.X - num.Width / 2, top));
        dc.DrawText(of, new Point(c.X - of.Width / 2, top + num.Height * 0.9));
        dc.DrawText(cap, new Point(c.X - cap.Width / 2, c.Y + r * 0.62));
    }
}

/// <summary>
/// The home status shield: a flat outline shield with a soft tint of the state's colour and a check or "!" mark.
/// No glow, platform or floating: it sits still. While <see cref="Scanning"/> is true a thin progress arc turns
/// around it. (The glow, platform and beam layers are kept as empty layers so the structure stays simple.)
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
        _orbit.BeginAnimation(OpacityProperty, new DoubleAnimation(on ? 1 : 0, TimeSpan.FromMilliseconds(200)));
        if (on)
            _orbitSpin.BeginAnimation(RotateTransform.AngleProperty, Motion.Ambient(new DoubleAnimation(0, 360, TimeSpan.FromSeconds(1.4)) { RepeatBehavior = RepeatBehavior.Forever }));
        else
        {
            _beamMove.BeginAnimation(TranslateTransform.YProperty, null);
            _orbitSpin.BeginAnimation(RotateTransform.AngleProperty, null);
        }
    }

    private (Color Main, Color Light) Colors2 => Level switch
    {
        3 => (Palette.Bad, Palette.BadLight),
        2 => (Palette.Warn, Palette.WarnLight),
        _ => (Palette.Good, Palette.Good),
    };

    private double S => Math.Min(ActualWidth, ActualHeight);
    private Point Center => new(ActualWidth / 2, ActualHeight / 2);

    /// <summary>cx, top, half-width, height of the shield.</summary>
    private (double Cx, double Top, double Hw, double Sh) ShieldBox()
    {
        double sw = S * 0.50, sh = S * 0.60;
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

    // No glow and no platform in the Graphite look: depth comes from the card it sits on.
    private void DrawGlow(DrawingContext dc) { }

    private void DrawPlatform(DrawingContext dc) { }

    private void DrawShield(DrawingContext dc)
    {
        if (S <= 0) return;
        var (main, _) = Colors2;
        var (cx, top, hw, sh) = ShieldBox();
        // a faint tint inside, a crisp 2 px outline and the mark, all in the state's one colour
        dc.DrawGeometry(new SolidColorBrush(Color.FromArgb(0x1F, main.R, main.G, main.B)),
            new Pen(new SolidColorBrush(main), Math.Max(1.5, S * 0.018)) { LineJoin = PenLineJoin.Round }, ShieldGeometry(1.0));
        var markPen = new Pen(new SolidColorBrush(main), Math.Max(2, S * 0.035)) { StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round, LineJoin = PenLineJoin.Round };
        var sw = hw * 2;
        var mc = new Point(cx, top + sh * 0.47);
        if (Level <= 1)
        {
            var g = new StreamGeometry();
            using (var ctx = g.Open())
            {
                ctx.BeginFigure(new Point(mc.X - sw * 0.18, mc.Y), false, false);
                ctx.LineTo(new Point(mc.X - sw * 0.04, mc.Y + sh * 0.12), true, true);
                ctx.LineTo(new Point(mc.X + sw * 0.2, mc.Y - sh * 0.12), true, true);
            }
            dc.DrawGeometry(null, markPen, g);
        }
        else
        {
            dc.DrawLine(markPen, new Point(mc.X, mc.Y - sh * 0.15), new Point(mc.X, mc.Y + sh * 0.04));
            dc.DrawEllipse(new SolidColorBrush(main), null, new Point(mc.X, mc.Y + sh * 0.15), S * 0.022, S * 0.022);
        }
    }

    private void DrawBeam(DrawingContext dc) { }

    /// <summary>While scanning: a faint full ring and a quarter arc that turns.</summary>
    private void DrawOrbit(DrawingContext dc)
    {
        if (S <= 0) return;
        var r = S * 0.47;
        dc.DrawEllipse(null, new Pen(new SolidColorBrush(Palette.WithAlpha(Palette.Track, 0x40)), 2), Center, r, r);
        var arc = new StreamGeometry();
        using (var ctx = arc.Open())
        {
            ctx.BeginFigure(new Point(Center.X, Center.Y - r), false, false);
            ctx.ArcTo(new Point(Center.X + r, Center.Y), new Size(r, r), 0, false, SweepDirection.Clockwise, true, false);
        }
        dc.DrawGeometry(null, new Pen(new SolidColorBrush(Palette.Accent), 2) { StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round }, arc);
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
        var thick = size * 0.09;
        var r = size / 2 - thick / 2 - 1;
        var parts = new (int n, Color col)[]
        {
            (Critical, Palette.Bad), (High, Palette.Orange),
            (Medium, Palette.Warn), (Low, Palette.Low),
        };
        var total = parts.Sum(p => p.n);
        dc.DrawEllipse(null, new Pen(new SolidColorBrush(Palette.WithAlpha(Palette.Track, 0x38)), thick), c, r, r);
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
            new Typeface(Fonts.Display, FontStyles.Normal, FontWeights.Bold, FontStretches.Normal), size * 0.24, new SolidColorBrush(Palette.Text), dpi);
        var lbl = new FormattedText("Total issues", CultureInfo.CurrentUICulture, FlowDirection.LeftToRight, new Typeface(Fonts.Ui, FontStyles.Normal, FontWeights.Normal, FontStretches.Normal), size * 0.09,
            new SolidColorBrush(Palette.Text2), dpi);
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
        nameof(Stroke), typeof(Brush), typeof(Sparkline), new FrameworkPropertyMetadata(Palette.Brush(Palette.Accent), FrameworkPropertyMetadataOptions.AffectsRender));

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
        var color = (Stroke as SolidColorBrush)?.Color ?? Palette.Accent;
        dc.DrawGeometry(new LinearGradientBrush(Color.FromArgb(70, color.R, color.G, color.B), Color.FromArgb(0, color.R, color.G, color.B), 90), null, fill);
        dc.DrawGeometry(null, new Pen(Stroke, 1.4) { LineJoin = PenLineJoin.Round }, line);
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

    public static void Play(FrameworkElement fe, int delayMs = 0, double rise = 6)
    {
        if (Reduced) return;
        var t = new TranslateTransform(0, rise);
        fe.RenderTransform = t;
        fe.Opacity = 0;
        var begin = TimeSpan.FromMilliseconds(delayMs);
        var ease = new CubicEase { EasingMode = EasingMode.EaseOut };
        var fade = new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(200)) { BeginTime = begin, EasingFunction = ease, FillBehavior = FillBehavior.Stop };
        fade.Completed += (_, _) => fe.Opacity = 1;
        fe.BeginAnimation(UIElement.OpacityProperty, fade);
        t.BeginAnimation(TranslateTransform.YProperty, new DoubleAnimation(rise, 0, TimeSpan.FromMilliseconds(240)) { BeginTime = begin, EasingFunction = ease });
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

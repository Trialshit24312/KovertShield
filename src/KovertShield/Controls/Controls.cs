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

    private static Color ColorFor(double v) => v switch
    {
        >= 80 => Color.FromRgb(0x2B, 0xD9, 0x8F),
        >= 55 => Color.FromRgb(0xFF, 0xC5, 0x3D),
        _ => Color.FromRgb(0xFF, 0x4D, 0x6D),
    };

    protected override void OnRender(DrawingContext dc)
    {
        var size = Math.Min(ActualWidth, ActualHeight);
        if (size <= 0) return;
        var center = new Point(ActualWidth / 2, ActualHeight / 2);
        var radius = size / 2 - StrokeWidth / 2 - 1;
        var track = new Pen(new SolidColorBrush(Color.FromArgb(0x30, 0x9A, 0xA4, 0xB8)), StrokeWidth);
        dc.DrawEllipse(null, track, center, radius, radius);

        var unknown = Value < 0;
        var value = unknown ? 0 : Math.Clamp((double)GetValue(AnimatedProperty), 0, 100);
        var color = ColorFor(Value);
        if (value > 0.1)
        {
            var brush = new LinearGradientBrush(Color.FromRgb(0x8B, 0x5C, 0xF6), color, 45);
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
        var face = new Typeface(new FontFamily("Segoe UI Variable Display, Segoe UI"), FontStyles.Normal, FontWeights.Bold, FontStretches.Normal);
        var number = new FormattedText(unknown ? "–" : ((int)Math.Round(value)).ToString(CultureInfo.InvariantCulture), CultureInfo.CurrentUICulture,
            FlowDirection.LeftToRight, face, size * 0.26, Brushes.White, dpi);
        var label = new FormattedText(Label ?? "", CultureInfo.CurrentUICulture, FlowDirection.LeftToRight,
            new Typeface("Segoe UI"), Math.Max(10, size * 0.085), new SolidColorBrush(Color.FromRgb(0x9A, 0xA4, 0xB8)), dpi);
        var total = number.Height + label.Height * 0.9;
        dc.DrawText(number, new Point(center.X - number.Width / 2, center.Y - total / 2));
        dc.DrawText(label, new Point(center.X - label.Width / 2, center.Y - total / 2 + number.Height * 0.95));
    }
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
                    new DoubleAnimation(0, 360, TimeSpan.FromSeconds(0.9)) { RepeatBehavior = RepeatBehavior.Forever });
            else _rotate.BeginAnimation(RotateTransform.AngleProperty, null);
        };
    }

    protected override void OnRender(DrawingContext dc)
    {
        var s = Math.Min(ActualWidth, ActualHeight);
        if (s <= 0) return;
        var r = s / 2 - 2;
        var c = new Point(ActualWidth / 2, ActualHeight / 2);
        var pen = new Pen(new LinearGradientBrush(Color.FromRgb(0x8B, 0x5C, 0xF6), Color.FromRgb(0x22, 0xD3, 0xEE), 0), 2.5)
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

/// <summary>ContentControl that fades and slides new pages in.</summary>
public sealed class FadeContentControl : ContentControl
{
    protected override void OnContentChanged(object oldContent, object newContent)
    {
        base.OnContentChanged(oldContent, newContent);
        var t = new TranslateTransform(0, 14);
        RenderTransform = t;
        BeginAnimation(OpacityProperty, new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(220)));
        t.BeginAnimation(TranslateTransform.YProperty,
            new DoubleAnimation(14, 0, TimeSpan.FromMilliseconds(260)) { EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut } });
    }
}

/// <summary>Soft pulsing glow behind the main call-to-action.</summary>
public sealed class PulseGlow : FrameworkElement
{
    private static readonly DependencyProperty PhaseProperty = DependencyProperty.Register(
        "Phase", typeof(double), typeof(PulseGlow), new FrameworkPropertyMetadata(0.0, FrameworkPropertyMetadataOptions.AffectsRender));

    public PulseGlow()
    {
        IsHitTestVisible = false;
        Loaded += (_, _) => BeginAnimation(PhaseProperty,
            new DoubleAnimation(0, 1, TimeSpan.FromSeconds(1.8)) { AutoReverse = true, RepeatBehavior = RepeatBehavior.Forever, EasingFunction = new SineEase() });
    }

    protected override void OnRender(DrawingContext dc)
    {
        var p = (double)GetValue(PhaseProperty);
        var brush = new RadialGradientBrush(Color.FromArgb((byte)(70 + 60 * p), 0x8B, 0x5C, 0xF6), Color.FromArgb(0, 0x22, 0xD3, 0xEE));
        var grow = 6 + 10 * p;
        dc.DrawRoundedRectangle(brush, null, new Rect(-grow, -grow, ActualWidth + grow * 2, ActualHeight + grow * 2), 24, 24);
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
        dc.DrawEllipse(new RadialGradientBrush(Color.FromArgb(60, 0x3B, 0x82, 0xF6), Colors.Transparent), null, c, r + thick * 1.6, r + thick * 1.6);
        dc.DrawGeometry(null, new Pen(new SolidColorBrush(Color.FromArgb(0x40, 0x5B, 0x6B, 0x8C)), thick) { StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round }, Arc(c, r, start, sweep));
        // tick marks
        var tickPen = new Pen(new SolidColorBrush(Color.FromArgb(0x50, 0x9A, 0xA4, 0xB8)), 1.2);
        for (int i = 0; i <= 20; i++)
        {
            var a = start + sweep * i / 20;
            dc.DrawLine(tickPen, On(c, r - thick * 0.95, a), On(c, r - thick * (i % 5 == 0 ? 1.7 : 1.3), a));
        }

        var v = Math.Clamp((double)GetValue(AnimatedProperty), 0, 100);
        if (Value >= 0 && v > 0.5)
        {
            var brush = new LinearGradientBrush(
                new GradientStopCollection { new GradientStop(Color.FromRgb(0x25, 0x63, 0xEB), 0), new GradientStop(Color.FromRgb(0x38, 0xBD, 0xF8), 0.6), new GradientStop(Color.FromRgb(0x67, 0xE8, 0xF9), 1) },
                new Point(0, 1), new Point(1, 0));
            var pen = new Pen(brush, thick) { StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round };
            dc.DrawGeometry(null, pen, Arc(c, r, start, sweep * v / 100));
            var tip = On(c, r, start + sweep * v / 100);
            dc.DrawEllipse(new RadialGradientBrush(Color.FromArgb(200, 0xBA, 0xE6, 0xFD), Colors.Transparent), null, tip, thick * 1.3, thick * 1.3);
        }

        var dpi = VisualTreeHelper.GetDpi(this).PixelsPerDip;
        var bold = new Typeface(new FontFamily("Segoe UI Variable Display, Segoe UI"), FontStyles.Normal, FontWeights.Bold, FontStretches.Normal);
        var num = new FormattedText(Value < 0 ? "–" : ((int)Math.Round(v)).ToString(CultureInfo.InvariantCulture), CultureInfo.CurrentUICulture,
            FlowDirection.LeftToRight, bold, size * 0.27, Brushes.White, dpi);
        var of = new FormattedText("/100", CultureInfo.CurrentUICulture, FlowDirection.LeftToRight, new Typeface("Segoe UI"), size * 0.075,
            new SolidColorBrush(Color.FromRgb(0x9A, 0xA4, 0xB8)), dpi);
        var color = Value >= 70 ? Color.FromRgb(0x2B, 0xD9, 0x8F) : Value >= 50 ? Color.FromRgb(0xFF, 0xC5, 0x3D) : Value >= 0 ? Color.FromRgb(0xFF, 0x4D, 0x6D) : Color.FromRgb(0x9A, 0xA4, 0xB8);
        var cap = new FormattedText(Caption ?? "", CultureInfo.CurrentUICulture, FlowDirection.LeftToRight,
            new Typeface(new FontFamily("Segoe UI"), FontStyles.Normal, FontWeights.SemiBold, FontStretches.Normal), size * 0.085, new SolidColorBrush(color), dpi);
        var top = c.Y - num.Height * 0.62;
        dc.DrawText(num, new Point(c.X - num.Width / 2, top));
        dc.DrawText(of, new Point(c.X - of.Width / 2, top + num.Height * 0.9));
        dc.DrawText(cap, new Point(c.X - cap.Width / 2, c.Y + r * 0.62));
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
            (Critical, Color.FromRgb(0xFF, 0x4D, 0x6D)), (High, Color.FromRgb(0xFF, 0x8A, 0x3D)),
            (Medium, Color.FromRgb(0xFF, 0xC5, 0x3D)), (Low, Color.FromRgb(0x4D, 0xA3, 0xFF)),
        };
        var total = parts.Sum(p => p.n);
        dc.DrawEllipse(null, new Pen(new SolidColorBrush(Color.FromArgb(0x30, 0x9A, 0xA4, 0xB8)), thick), c, r, r);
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
            new Typeface(new FontFamily("Segoe UI Variable Display, Segoe UI"), FontStyles.Normal, FontWeights.Bold, FontStretches.Normal), size * 0.24, Brushes.White, dpi);
        var lbl = new FormattedText("Total issues", CultureInfo.CurrentUICulture, FlowDirection.LeftToRight, new Typeface("Segoe UI"), size * 0.09,
            new SolidColorBrush(Color.FromRgb(0x9A, 0xA4, 0xB8)), dpi);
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

/// <summary>Glowing shield with a check mark standing on light rings (dashboard hero art).</summary>
public sealed class HeroShield : FrameworkElement
{
    public static readonly DependencyProperty LevelProperty = DependencyProperty.Register(
        nameof(Level), typeof(int), typeof(HeroShield), new FrameworkPropertyMetadata(1, FrameworkPropertyMetadataOptions.AffectsRender));
    private static readonly DependencyProperty PulseProperty = DependencyProperty.Register(
        "Pulse", typeof(double), typeof(HeroShield), new FrameworkPropertyMetadata(0.0, FrameworkPropertyMetadataOptions.AffectsRender));

    /// <summary>1 = protected (blue check), 2 = attention (amber !), 3 = at risk (red !)</summary>
    public int Level { get => (int)GetValue(LevelProperty); set => SetValue(LevelProperty, value); }

    public HeroShield()
    {
        IsHitTestVisible = false;
        Loaded += (_, _) => BeginAnimation(PulseProperty,
            new DoubleAnimation(0, 1, TimeSpan.FromSeconds(2.4)) { AutoReverse = true, RepeatBehavior = RepeatBehavior.Forever, EasingFunction = new SineEase() });
    }

    protected override void OnRender(DrawingContext dc)
    {
        double w = ActualWidth, h = ActualHeight;
        if (w <= 0 || h <= 0) return;
        var p = (double)GetValue(PulseProperty);
        var (main, light) = Level switch
        {
            3 => (Color.FromRgb(0xEF, 0x44, 0x44), Color.FromRgb(0xFC, 0xA5, 0xA5)),
            2 => (Color.FromRgb(0xF5, 0x9E, 0x0B), Color.FromRgb(0xFD, 0xE6, 0x8A)),
            _ => (Color.FromRgb(0x25, 0x63, 0xEB), Color.FromRgb(0x7D, 0xD3, 0xFC)),
        };
        var cx = w / 2;
        var s = Math.Min(w, h * 1.1);

        // platform rings
        var baseY = h * 0.80;
        for (int i = 3; i >= 1; i--)
        {
            var rx = s * (0.18 + 0.11 * i) * (1 + 0.03 * p);
            var ry = rx * 0.22;
            dc.DrawEllipse(null, new Pen(new SolidColorBrush(Color.FromArgb((byte)(40 + 25 * (4 - i)), light.R, light.G, light.B)), 1.4), new Point(cx, baseY), rx, ry);
        }
        dc.DrawEllipse(new RadialGradientBrush(Color.FromArgb((byte)(90 + 60 * p), main.R, main.G, main.B), Colors.Transparent), null, new Point(cx, baseY), s * 0.32, s * 0.08);

        // glow
        var shieldCenter = new Point(cx, h * 0.44);
        dc.DrawEllipse(new RadialGradientBrush(Color.FromArgb((byte)(70 + 50 * p), main.R, main.G, main.B), Colors.Transparent), null, shieldCenter, s * 0.42, s * 0.42);

        // shield outline
        double sw = s * 0.36, sh = s * 0.44, top = shieldCenter.Y - sh * 0.52;
        Geometry Shield(double scale)
        {
            double hw = sw / 2 * scale, hh = sh * scale, t = shieldCenter.Y - sh * 0.52 * scale;
            var g = new StreamGeometry();
            using var ctx = g.Open();
            ctx.BeginFigure(new Point(cx, t), true, true);
            ctx.BezierTo(new Point(cx + hw * 0.55, t + hh * 0.12), new Point(cx + hw * 0.85, t + hh * 0.08), new Point(cx + hw, t + hh * 0.1), true, true);
            ctx.BezierTo(new Point(cx + hw, t + hh * 0.55), new Point(cx + hw * 0.6, t + hh * 0.85), new Point(cx, t + hh), true, true);
            ctx.BezierTo(new Point(cx - hw * 0.6, t + hh * 0.85), new Point(cx - hw, t + hh * 0.55), new Point(cx - hw, t + hh * 0.1), true, true);
            ctx.BezierTo(new Point(cx - hw * 0.85, t + hh * 0.08), new Point(cx - hw * 0.55, t + hh * 0.12), new Point(cx, t), true, true);
            return g;
        }
        var outer = Shield(1.0);
        dc.DrawGeometry(new LinearGradientBrush(Color.FromArgb(255, light.R, light.G, light.B), main, 70), null, outer);
        var inner = Shield(0.84);
        dc.PushTransform(new TranslateTransform(0, sh * 0.06));
        dc.DrawGeometry(new LinearGradientBrush(Color.FromRgb(0x0B, 0x1B, 0x3A), Color.FromArgb(255, (byte)(main.R / 3), (byte)(main.G / 3), (byte)(main.B / 2)), 90),
            new Pen(new SolidColorBrush(Color.FromArgb(120, light.R, light.G, light.B)), 1.2), inner);
        dc.Pop();

        // check mark or exclamation
        var markPen = new Pen(new LinearGradientBrush(light, main, 45), s * 0.05) { StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round, LineJoin = PenLineJoin.Round };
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
            dc.DrawEllipse(new SolidColorBrush(light), null, new Point(mc.X, mc.Y + sh * 0.16), s * 0.03, s * 0.03);
        }
    }
}

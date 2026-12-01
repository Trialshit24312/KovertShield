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

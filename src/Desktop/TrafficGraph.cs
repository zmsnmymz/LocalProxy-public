using System;
using DshProxy.Runtime;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Media;

namespace DshProxy.Desktop;

/// <summary>
/// 双线流量曲线：下载为青绿、上传为琥珀橙。仅绘制网格与曲线，不包含文本、事件或定时刷新。
/// </summary>
public sealed class TrafficGraph : System.Windows.FrameworkElement
{
    private const int Capacity = 60;
    private const double PadX = 4;
    private const double PadTop = 6;
    private const double PadBottom = 4;

    private readonly double[] _x = new double[Capacity];
    private readonly double[] _down = new double[Capacity];
    private readonly double[] _up = new double[Capacity];
    private int _count;
    private double _max = double.NaN;
    private bool _dark;

    private static readonly Palette LightPalette = new(
        grid: 0xFFE3EAF1,
        axis: 0xFFC9D5E1,
        down: 0xFF0A947E,
        up: 0xFFD9820B,
        downFill: 0xFF0A947E,
        downFillAlpha: 0x24,
        upFill: 0xFFD9820B,
        upFillAlpha: 0x1E,
        surface: 0xFFFFFFFF);

    private static readonly Palette DarkPalette = new(
        grid: 0xFF243647,
        axis: 0xFF3A4F65,
        down: 0xFF5ADFC4,
        up: 0xFFFFB65C,
        downFill: 0xFF5ADFC4,
        downFillAlpha: 0x30,
        upFill: 0xFFFFB65C,
        upFillAlpha: 0x2A,
        surface: 0xFF192737);

    /// <summary>
    /// 传入最多最近 60 个按实际单调时间排序的 B/s 数据。
    /// null、NaN、负数和无穷大均视为断点，不连线、不补值。
    /// </summary>
    public void SetData(IReadOnlyList<RatePoint> values, bool dark)
    {
        _dark = dark;
        int count = 0;
        double max = double.NaN;

        if (values is not null)
        {
            int total = values.Count;
            int start = total > Capacity ? total - Capacity : 0;
            for (int i = start; i < total; i++)
            {
                var (stamp,downValue,upValue) = values[i];
                _x[count] = RateTimeline.Position(stamp,values[start].StampMs,values[total-1].StampMs);
                double down = Normalize(downValue);
                double up = Normalize(upValue);
                _down[count] = down;
                _up[count] = up;
                if (!double.IsNaN(down) && (double.IsNaN(max) || down > max)) max = down;
                if (!double.IsNaN(up) && (double.IsNaN(max) || up > max)) max = up;
                count++;
            }
        }

        _count = count;
        _max = max;
        InvalidateVisual();
    }

    protected override Size MeasureOverride(Size availableSize)
    {
        // 未显式设置宽高时给出合适默认尺寸；显式 Width/Height 仍优先。
        double width = double.IsInfinity(availableSize.Width) ? 420 : availableSize.Width;
        double height = double.IsInfinity(availableSize.Height) ? 96 : availableSize.Height;
        if (double.IsNaN(width) || width < 0) width = 0;
        if (double.IsNaN(height) || height < 0) height = 0;
        return new Size(Math.Min(width, 1400), Math.Min(height, 150));
    }

    protected override void OnRender(DrawingContext drawingContext)
    {
        base.OnRender(drawingContext);

        double width = ActualWidth;
        double height = ActualHeight;
        if (width <= 0 || height <= 0) return;

        double plotWidth = width - PadX * 2;
        double plotHeight = height - PadTop - PadBottom;
        if (plotWidth <= 0 || plotHeight <= 0) return;

        var plot = new Rect(PadX, PadTop, plotWidth, plotHeight);
        Palette palette = _dark ? DarkPalette : LightPalette;
        DrawGrid(drawingContext, plot, palette);

        // 空数据或全部为断点时只保留网格。
        if (_count == 0 || double.IsNaN(_max)) return;

        BuildSeries(_down, _count, plot, _max, out StreamGeometry? downLine, out StreamGeometry? downFill);
        BuildSeries(_up, _count, plot, _max, out StreamGeometry? upLine, out StreamGeometry? upFill);

        if (downFill is not null) drawingContext.DrawGeometry(palette.DownFill, null, downFill);
        if (upFill is not null) drawingContext.DrawGeometry(palette.UpFill, null, upFill);
        if (downLine is not null) drawingContext.DrawGeometry(null, palette.DownPen, downLine);
        if (upLine is not null) drawingContext.DrawGeometry(null, palette.UpPen, upLine);

        DrawDots(drawingContext, _down, _count, plot, _max, palette.DownBrush, palette.SurfaceBrush);
        DrawDots(drawingContext, _up, _count, plot, _max, palette.UpBrush, palette.SurfaceBrush);
    }

    private static double Normalize(double? value)
    {
        if (value is not double v) return double.NaN;
        if (!double.IsFinite(v) || v < 0) return double.NaN;
        return v == 0 ? 0 : v; // 统一 -0 为 0
    }

    private static void DrawGrid(DrawingContext dc, in Rect plot, Palette palette)
    {
        double left = plot.Left;
        double right = plot.Right;
        double top = plot.Top;
        double bottom = plot.Bottom;

        for (int i = 1; i < 4; i++)
        {
            double y = top + plot.Height * i / 4.0;
            dc.DrawLine(palette.GridPen, new Point(left, y), new Point(right, y));
        }

        for (int i = 1; i < 8; i++)
        {
            double x = left + plot.Width * i / 8.0;
            dc.DrawLine(palette.GridPen, new Point(x, top), new Point(x, bottom));
        }

        dc.DrawLine(palette.AxisPen, new Point(left, bottom), new Point(right, bottom));
    }

    private void BuildSeries(
        double[] data,
        int count,
        in Rect plot,
        double max,
        out StreamGeometry? lineGeometry,
        out StreamGeometry? fillGeometry)
    {
        StreamGeometry? line = null;
        StreamGeometry? fill = null;
        StreamGeometryContext? lineContext = null;
        StreamGeometryContext? fillContext = null;
        bool inRun = false;
        double baseY = plot.Bottom;

        for (int i = 0; i < count; i++)
        {
            double value = data[i];
            if (double.IsNaN(value))
            {
                inRun = false;
                continue;
            }

            Point p = PointAt(i, count, plot, value, max);
            if (!inRun)
            {
                if (line is null)
                {
                    line = new StreamGeometry();
                    lineContext = line.Open();
                }
                lineContext!.BeginFigure(p, false, false);

                if (fill is null)
                {
                    fill = new StreamGeometry();
                    fillContext = fill.Open();
                }
                fillContext!.BeginFigure(new Point(p.X, baseY), true, true);
                fillContext.LineTo(p, false, false);
                inRun = true;
            }
            else
            {
                lineContext!.LineTo(p, true, false);
                fillContext!.LineTo(p, true, false);
            }

            // 下一个样本缺失或已到末尾时闭合当前填充区段；断点处不产生跨区段连线。
            if (i == count - 1 || double.IsNaN(data[i + 1]))
            {
                fillContext!.LineTo(new Point(p.X, baseY), true, false);
                inRun = false;
            }
        }

        lineContext?.Close();
        fillContext?.Close();
        line?.Freeze();
        fill?.Freeze();
        lineGeometry = line;
        fillGeometry = fill;
    }

    private void DrawDots(
        DrawingContext dc,
        double[] data,
        int count,
        in Rect plot,
        double max,
        Brush dotBrush,
        Brush surfaceBrush)
    {
        int lastValid = -1;
        for (int i = count - 1; i >= 0; i--)
        {
            if (!double.IsNaN(data[i]))
            {
                lastValid = i;
                break;
            }
        }
        if (lastValid < 0) return;

        // 孤立有效样本没有可连线邻居，用一个小圆点保留该数据点。
        for (int i = 0; i < count; i++)
        {
            if (i == lastValid || double.IsNaN(data[i])) continue;
            bool prevValid = i > 0 && !double.IsNaN(data[i - 1]);
            bool nextValid = i + 1 < count && !double.IsNaN(data[i + 1]);
            if (!prevValid && !nextValid)
            {
                Point p = PointAt(i, count, plot, data[i], max);
                dc.DrawEllipse(dotBrush, null, p, 1.7, 1.7);
            }
        }

        // 最近一个有效样本作为端点，带背景色描边环避免与另一条线混淆。
        Point end = PointAt(lastValid, count, plot, data[lastValid], max);
        dc.DrawEllipse(surfaceBrush, null, end, 3.4, 3.4);
        dc.DrawEllipse(dotBrush, null, end, 2.1, 2.1);
    }

    private Point PointAt(int index, int count, in Rect plot, double value, double max)
    {
        double x = XAt(index, count, plot);
        double y = plot.Bottom;
        if (max > 0 && plot.Height > 0)
        {
            double ratio = value / max;
            if (ratio < 0) ratio = 0;
            else if (ratio > 1) ratio = 1;
            y -= ratio * plot.Height;
        }
        if (y < plot.Top) y = plot.Top;
        else if (y > plot.Bottom) y = plot.Bottom;
        return new Point(x, y);
    }

    private double XAt(int index, int count, in Rect plot)
    {
        return plot.Left + plot.Width * _x[index];
    }

    private static SolidColorBrush CreateSolid(uint argb)
    {
        var brush = new SolidColorBrush(Color.FromArgb(
            (byte)(argb >> 24),
            (byte)(argb >> 16),
            (byte)(argb >> 8),
            (byte)argb));
        brush.Freeze();
        return brush;
    }

    private static Pen CreatePen(Brush brush, double thickness, bool rounded)
    {
        var pen = new Pen(brush, thickness);
        if (rounded)
        {
            pen.StartLineCap = PenLineCap.Round;
            pen.EndLineCap = PenLineCap.Round;
            pen.LineJoin = PenLineJoin.Round;
        }
        pen.Freeze();
        return pen;
    }

    private static Brush CreateFade(uint rgb, byte topAlpha)
    {
        byte r = (byte)(rgb >> 16);
        byte g = (byte)(rgb >> 8);
        byte b = (byte)rgb;
        var stops = new GradientStopCollection
        {
            new GradientStop(Color.FromArgb(topAlpha, r, g, b), 0.0),
            new GradientStop(Color.FromArgb(0, r, g, b), 1.0)
        };
        var brush = new LinearGradientBrush(stops)
        {
            StartPoint = new Point(0, 0),
            EndPoint = new Point(0, 1),
            MappingMode = BrushMappingMode.RelativeToBoundingBox
        };
        brush.Freeze();
        return brush;
    }

    private sealed class Palette
    {
        internal readonly Pen GridPen;
        internal readonly Pen AxisPen;
        internal readonly Pen DownPen;
        internal readonly Pen UpPen;
        internal readonly Brush DownFill;
        internal readonly Brush UpFill;
        internal readonly Brush DownBrush;
        internal readonly Brush UpBrush;
        internal readonly Brush SurfaceBrush;

        internal Palette(
            uint grid,
            uint axis,
            uint down,
            uint up,
            uint downFill,
            byte downFillAlpha,
            uint upFill,
            byte upFillAlpha,
            uint surface)
        {
            SurfaceBrush = CreateSolid(surface);
            DownBrush = CreateSolid(down);
            UpBrush = CreateSolid(up);
            GridPen = CreatePen(CreateSolid(grid), 1.0, false);
            AxisPen = CreatePen(CreateSolid(axis), 1.0, false);
            DownPen = CreatePen(DownBrush, 2.0, true);
            UpPen = CreatePen(UpBrush, 2.0, true);
            DownFill = CreateFade(downFill, downFillAlpha);
            UpFill = CreateFade(upFill, upFillAlpha);
        }
    }
}

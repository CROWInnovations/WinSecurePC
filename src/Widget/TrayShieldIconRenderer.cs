using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;

namespace WinSecurePC.Widget
{
    public enum ShieldVisualState
    {
        Enforcing = 0,
        TrackingStandalone = 1,
        MonitorOrAlert = 2,
        Offline = 3
    }

    public static class TrayShieldIconRenderer
    {
        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool DestroyIcon(IntPtr hIcon);

        public static Icon CreateTrayIcon(ShieldVisualState state)
        {
            System.Drawing.Color rimColor;
            System.Drawing.Color coreAccent;
            switch (state)
            {
                case ShieldVisualState.Enforcing:
                    rimColor = System.Drawing.Color.FromArgb(255, 16, 185, 129);
                    coreAccent = System.Drawing.Color.FromArgb(255, 52, 211, 153);
                    break;
                case ShieldVisualState.MonitorOrAlert:
                    rimColor = System.Drawing.Color.FromArgb(255, 245, 158, 11);
                    coreAccent = System.Drawing.Color.FromArgb(255, 251, 191, 36);
                    break;
                case ShieldVisualState.Offline:
                    rimColor = System.Drawing.Color.FromArgb(255, 239, 68, 68);
                    coreAccent = System.Drawing.Color.FromArgb(255, 248, 113, 113);
                    break;
                default:
                    rimColor = System.Drawing.Color.FromArgb(255, 56, 189, 248);
                    coreAccent = System.Drawing.Color.FromArgb(255, 16, 185, 129);
                    break;
            }

            using (Bitmap bmp = new Bitmap(32, 32))
            using (Graphics g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.Clear(System.Drawing.Color.Transparent);

                PointF[] outer = new PointF[]
                {
                    new PointF(16f, 2f),
                    new PointF(28f, 6f),
                    new PointF(27f, 17f),
                    new PointF(16f, 30f),
                    new PointF(5f, 17f),
                    new PointF(4f, 6f)
                };

                using (SolidBrush fill = new SolidBrush(System.Drawing.Color.FromArgb(255, 13, 21, 36)))
                using (System.Drawing.Pen rimPen = new System.Drawing.Pen(rimColor, 2.4f))
                using (System.Drawing.Pen innerPen = new System.Drawing.Pen(coreAccent, 1.8f))
                {
                    g.FillPolygon(fill, outer);
                    g.DrawPolygon(rimPen, outer);
                    g.DrawEllipse(innerPen, 11f, 10f, 10f, 10f);
                    g.DrawLine(innerPen, 16f, 7f, 16f, 23f);
                    g.DrawLine(innerPen, 9f, 15f, 23f, 15f);
                }

                IntPtr hIcon = bmp.GetHicon();
                try
                {
                    return (Icon)Icon.FromHandle(hIcon).Clone();
                }
                finally
                {
                    DestroyIcon(hIcon);
                }
            }
        }

        public static UIElement CreateVectorShieldGraphic(double size, SolidColorBrush accentBrush)
        {
            Canvas canvas = new Canvas
            {
                Width = size,
                Height = size,
                SnapsToDevicePixels = true
            };

            double scale = size / 32.0;
            ScaleTransform st = new ScaleTransform(scale, scale);

            Polygon shield = new Polygon
            {
                Points = new PointCollection
                {
                    new System.Windows.Point(16, 2),
                    new System.Windows.Point(28.5, 6.2),
                    new System.Windows.Point(27.2, 17.5),
                    new System.Windows.Point(16, 30),
                    new System.Windows.Point(4.8, 17.5),
                    new System.Windows.Point(3.5, 6.2)
                },
                Fill = new SolidColorBrush(System.Windows.Media.Color.FromRgb(15, 25, 44)),
                Stroke = accentBrush,
                StrokeThickness = 2.2,
                StrokeLineJoin = PenLineJoin.Round,
                RenderTransform = st
            };

            Ellipse radarRing = new Ellipse
            {
                Width = 10.5,
                Height = 10.5,
                Stroke = accentBrush,
                StrokeThickness = 1.6,
                RenderTransform = st
            };
            Canvas.SetLeft(radarRing, 10.75 * scale);
            Canvas.SetTop(radarRing, 9.75 * scale);
            radarRing.RenderTransform = null;
            radarRing.Width = 10.5 * scale;
            radarRing.Height = 10.5 * scale;

            Line vLine = new Line
            {
                X1 = 16 * scale,
                Y1 = 7 * scale,
                X2 = 16 * scale,
                Y2 = 23 * scale,
                Stroke = WidgetTheme.BrushCyan,
                StrokeThickness = Math.Max(1.2, 1.5 * scale)
            };

            Line hLine = new Line
            {
                X1 = 9 * scale,
                Y1 = 15 * scale,
                X2 = 23 * scale,
                Y2 = 15 * scale,
                Stroke = WidgetTheme.BrushCyan,
                StrokeThickness = Math.Max(1.2, 1.5 * scale)
            };

            canvas.Children.Add(shield);
            canvas.Children.Add(radarRing);
            canvas.Children.Add(vLine);
            canvas.Children.Add(hLine);
            return canvas;
        }
    }
}

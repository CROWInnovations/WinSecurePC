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
        Offline = 3,
        BlockedOutboundAlert = 4,
        BlockedInboundAlert = 5
    }

    public static class TrayShieldIconRenderer
    {
        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool DestroyIcon(IntPtr hIcon);

        public static Icon CreateTrayIcon(ShieldVisualState state)
        {
            System.Drawing.Color rimColor;
            System.Drawing.Color paneColor;
            System.Drawing.Color fillColor = System.Drawing.Color.FromArgb(255, 8, 14, 22);

            switch (state)
            {
                case ShieldVisualState.Enforcing:
                    rimColor = System.Drawing.Color.FromArgb(255, 0, 224, 112);
                    paneColor = System.Drawing.Color.FromArgb(255, 74, 242, 158);
                    break;
                case ShieldVisualState.BlockedOutboundAlert:
                    rimColor = System.Drawing.Color.FromArgb(255, 255, 76, 106);
                    paneColor = System.Drawing.Color.FromArgb(255, 255, 190, 200);
                    fillColor = System.Drawing.Color.FromArgb(255, 42, 10, 18);
                    break;
                case ShieldVisualState.BlockedInboundAlert:
                case ShieldVisualState.MonitorOrAlert:
                    rimColor = System.Drawing.Color.FromArgb(255, 250, 176, 16);
                    paneColor = System.Drawing.Color.FromArgb(255, 254, 226, 118);
                    fillColor = state == ShieldVisualState.BlockedInboundAlert
                        ? System.Drawing.Color.FromArgb(255, 42, 24, 6)
                        : System.Drawing.Color.FromArgb(255, 10, 16, 26);
                    break;
                case ShieldVisualState.Offline:
                    rimColor = System.Drawing.Color.FromArgb(255, 239, 68, 68);
                    paneColor = System.Drawing.Color.FromArgb(255, 248, 113, 113);
                    break;
                default:
                    rimColor = System.Drawing.Color.FromArgb(255, 56, 189, 248);
                    paneColor = System.Drawing.Color.FromArgb(255, 0, 224, 112);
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
                    new PointF(28.5f, 6.2f),
                    new PointF(27.0f, 18.0f),
                    new PointF(16f, 30f),
                    new PointF(5.0f, 18.0f),
                    new PointF(3.5f, 6.2f)
                };

                using (SolidBrush fill = new SolidBrush(fillColor))
                using (System.Drawing.Pen rimPen = new System.Drawing.Pen(rimColor, 2.5f))
                using (SolidBrush paneBrush = new SolidBrush(paneColor))
                {
                    rimPen.LineJoin = LineJoin.Round;
                    g.FillPolygon(fill, outer);
                    g.DrawPolygon(rimPen, outer);

                    // WinSentinel-style 4-pane Windows shield emblem inside
                    PointF[] tl = new PointF[] { new PointF(10.0f, 10.6f), new PointF(15.1f, 9.7f), new PointF(15.1f, 14.5f), new PointF(10.0f, 14.5f) };
                    PointF[] tr = new PointF[] { new PointF(16.5f, 9.5f), new PointF(22.2f, 8.6f), new PointF(22.2f, 14.5f), new PointF(16.5f, 14.5f) };
                    PointF[] bl = new PointF[] { new PointF(10.0f, 15.8f), new PointF(15.1f, 15.8f), new PointF(15.1f, 20.6f), new PointF(10.0f, 19.7f) };
                    PointF[] br = new PointF[] { new PointF(16.5f, 15.8f), new PointF(22.2f, 15.8f), new PointF(22.2f, 21.7f), new PointF(16.5f, 20.8f) };

                    g.FillPolygon(paneBrush, tl);
                    g.FillPolygon(paneBrush, tr);
                    g.FillPolygon(paneBrush, bl);
                    g.FillPolygon(paneBrush, br);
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
                    new System.Windows.Point(27.0, 18.0),
                    new System.Windows.Point(16, 30),
                    new System.Windows.Point(5.0, 18.0),
                    new System.Windows.Point(3.5, 6.2)
                },
                Fill = new SolidColorBrush(System.Windows.Media.Color.FromRgb(9, 16, 26)),
                Stroke = accentBrush,
                StrokeThickness = 2.4,
                StrokeLineJoin = PenLineJoin.Round,
                RenderTransform = st
            };
            canvas.Children.Add(shield);

            // WinSentinel-style 4-pane perspective Windows emblem inside the shield
            System.Windows.Point[][] panes = new System.Windows.Point[][]
            {
                new System.Windows.Point[] { new System.Windows.Point(10.0, 10.7), new System.Windows.Point(15.1, 9.8), new System.Windows.Point(15.1, 14.5), new System.Windows.Point(10.0, 14.5) },
                new System.Windows.Point[] { new System.Windows.Point(16.5, 9.5), new System.Windows.Point(22.2, 8.6), new System.Windows.Point(22.2, 14.5), new System.Windows.Point(16.5, 14.5) },
                new System.Windows.Point[] { new System.Windows.Point(10.0, 15.8), new System.Windows.Point(15.1, 15.8), new System.Windows.Point(15.1, 20.5), new System.Windows.Point(10.0, 19.6) },
                new System.Windows.Point[] { new System.Windows.Point(16.5, 15.8), new System.Windows.Point(22.2, 15.8), new System.Windows.Point(22.2, 21.7), new System.Windows.Point(16.5, 20.8) }
            };

            for (int i = 0; i < panes.Length; i++)
            {
                Polygon pane = new Polygon
                {
                    Points = new PointCollection(panes[i]),
                    Fill = accentBrush,
                    Opacity = 0.92,
                    RenderTransform = st
                };
                canvas.Children.Add(pane);
            }

            return canvas;
        }
    }
}

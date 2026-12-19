using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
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
        private static readonly int[] StandardIcoSizes = new int[] { 16, 20, 24, 32, 48, 64, 256 };

        private static void GetPalette(
            ShieldVisualState state,
            out System.Drawing.Color rimColor,
            out System.Drawing.Color paneColor,
            out System.Drawing.Color fillColor)
        {
            fillColor = System.Drawing.Color.FromArgb(255, 8, 15, 24);
            switch (state)
            {
                case ShieldVisualState.Enforcing:
                    rimColor = System.Drawing.Color.FromArgb(255, 0, 230, 118);
                    paneColor = System.Drawing.Color.FromArgb(255, 82, 246, 164);
                    break;
                case ShieldVisualState.BlockedOutboundAlert:
                    rimColor = System.Drawing.Color.FromArgb(255, 255, 72, 102);
                    paneColor = System.Drawing.Color.FromArgb(255, 255, 196, 206);
                    fillColor = System.Drawing.Color.FromArgb(255, 46, 10, 18);
                    break;
                case ShieldVisualState.BlockedInboundAlert:
                case ShieldVisualState.MonitorOrAlert:
                    rimColor = System.Drawing.Color.FromArgb(255, 252, 180, 18);
                    paneColor = System.Drawing.Color.FromArgb(255, 255, 230, 124);
                    fillColor = state == ShieldVisualState.BlockedInboundAlert
                        ? System.Drawing.Color.FromArgb(255, 44, 24, 6)
                        : System.Drawing.Color.FromArgb(255, 10, 16, 26);
                    break;
                case ShieldVisualState.Offline:
                    rimColor = System.Drawing.Color.FromArgb(255, 242, 68, 68);
                    paneColor = System.Drawing.Color.FromArgb(255, 252, 130, 130);
                    break;
                default:
                    rimColor = System.Drawing.Color.FromArgb(255, 56, 189, 248);
                    paneColor = System.Drawing.Color.FromArgb(255, 0, 230, 118);
                    break;
            }
        }

        /// <summary>
        /// Renders a crisp, full-bleed (96% edge-to-edge canvas fill) shield bitmap at any target pixel dimension
        /// so both the Windows 11 System Tray icon and Open-Window Taskbar icon appear full-size like standard OS icons.
        /// </summary>
        public static Bitmap RenderFullBleedShieldBitmap(int pxSize, ShieldVisualState state)
        {
            int sz = Math.Max(16, pxSize);
            System.Drawing.Color rimColor;
            System.Drawing.Color paneColor;
            System.Drawing.Color fillColor;
            GetPalette(state, out rimColor, out paneColor, out fillColor);

            Bitmap bmp = new Bitmap(sz, sz, System.Drawing.Imaging.PixelFormat.Format32bppArgb);
            using (Graphics g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.HighQuality;
                g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                g.Clear(System.Drawing.Color.Transparent);

                float s = sz / 32.0f;
                float strokeW = Math.Max(1.55f, 2.55f * s);
                float halfStroke = strokeW * 0.5f;

                // Full-bleed edge-to-edge shield silhouette (fills ~96% of icon box width & height!)
                float topY = Math.Max(halfStroke, 0.55f * s);
                float shoulderY = 4.9f * s;
                float bellyY = 19.3f * s;
                float botY = Math.Min(sz - halfStroke, 31.45f * s);
                float leftShoulderX = Math.Max(halfStroke, 0.95f * s);
                float rightShoulderX = Math.Min(sz - halfStroke, 31.05f * s);
                float leftBellyX = Math.Max(halfStroke + 0.4f * s, 2.35f * s);
                float rightBellyX = Math.Min(sz - halfStroke - 0.4f * s, 29.65f * s);

                PointF[] outer = new PointF[]
                {
                    new PointF(16.0f * s, topY),
                    new PointF(rightShoulderX, shoulderY),
                    new PointF(rightBellyX, bellyY),
                    new PointF(16.0f * s, botY),
                    new PointF(leftBellyX, bellyY),
                    new PointF(leftShoulderX, shoulderY)
                };

                using (SolidBrush fill = new SolidBrush(fillColor))
                using (System.Drawing.Pen rimPen = new System.Drawing.Pen(rimColor, strokeW))
                using (SolidBrush paneBrush = new SolidBrush(paneColor))
                {
                    rimPen.LineJoin = LineJoin.Round;
                    g.FillPolygon(fill, outer);
                    g.DrawPolygon(rimPen, outer);

                    // Proportionally enlarged 4-pane Windows shield emblem inside full-bleed shield
                    PointF[] tl = new PointF[] { new PointF(7.6f * s, 9.2f * s), new PointF(14.8f * s, 8.0f * s), new PointF(14.8f * s, 14.4f * s), new PointF(7.6f * s, 14.4f * s) };
                    PointF[] tr = new PointF[] { new PointF(16.8f * s, 7.8f * s), new PointF(24.6f * s, 6.6f * s), new PointF(24.6f * s, 14.4f * s), new PointF(16.8f * s, 14.4f * s) };
                    PointF[] bl = new PointF[] { new PointF(7.6f * s, 16.2f * s), new PointF(14.8f * s, 16.2f * s), new PointF(14.8f * s, 22.6f * s), new PointF(7.6f * s, 21.4f * s) };
                    PointF[] br = new PointF[] { new PointF(16.8f * s, 16.2f * s), new PointF(24.6f * s, 16.2f * s), new PointF(24.6f * s, 24.0f * s), new PointF(16.8f * s, 22.8f * s) };

                    g.FillPolygon(paneBrush, tl);
                    g.FillPolygon(paneBrush, tr);
                    g.FillPolygon(paneBrush, bl);
                    g.FillPolygon(paneBrush, br);
                }
            }
            return bmp;
        }

        private static byte[] Encode32BppDibFrame(Bitmap bmp)
        {
            int w = bmp.Width;
            int h = bmp.Height;
            int xorStride = w * 4;
            int andStride = ((w + 31) / 32) * 4;

            using (MemoryStream ms = new MemoryStream(40 + (xorStride * h) + (andStride * h)))
            using (BinaryWriter bw = new BinaryWriter(ms))
            {
                // BITMAPINFOHEADER (height is doubled for XOR + AND masks in ICO format)
                bw.Write((uint)40);                  // biSize
                bw.Write((int)w);                    // biWidth
                bw.Write((int)(h * 2));              // biHeight
                bw.Write((ushort)1);                 // biPlanes
                bw.Write((ushort)32);                // biBitCount
                bw.Write((uint)0);                   // biCompression = BI_RGB
                bw.Write((uint)(xorStride * h + andStride * h));
                bw.Write((int)0);
                bw.Write((int)0);
                bw.Write((uint)0);
                bw.Write((uint)0);

                // Bottom-up 32-bit BGRA XOR bitmap
                System.Drawing.Rectangle rect = new System.Drawing.Rectangle(0, 0, w, h);
                BitmapData bd = bmp.LockBits(rect, ImageLockMode.ReadOnly, System.Drawing.Imaging.PixelFormat.Format32bppArgb);
                try
                {
                    byte[] rowBuf = new byte[xorStride];
                    for (int y = h - 1; y >= 0; y--)
                    {
                        IntPtr rowPtr = IntPtr.Add(bd.Scan0, y * bd.Stride);
                        Marshal.Copy(rowPtr, rowBuf, 0, xorStride);
                        bw.Write(rowBuf);
                    }
                }
                finally
                {
                    bmp.UnlockBits(bd);
                }

                // Bottom-up 1-bpp AND transparency mask (1 = transparent where alpha == 0)
                byte[] andRow = new byte[andStride];
                for (int y = h - 1; y >= 0; y--)
                {
                    Array.Clear(andRow, 0, andRow.Length);
                    for (int x = 0; x < w; x++)
                    {
                        if (bmp.GetPixel(x, y).A == 0)
                        {
                            andRow[x >> 3] |= (byte)(0x80 >> (x & 7));
                        }
                    }
                    bw.Write(andRow);
                }

                bw.Flush();
                return ms.ToArray();
            }
        }

        /// <summary>
        /// Encodes a spec-compliant multi-resolution Windows .ICO (16..64 px native 32-bit ARGB DIB frames + 256 px PNG frame)
        /// so Windows 10/11 Explorer, Taskbar, Alt-Tab, GDI+, and System Tray always pick an exact native full-bleed frame.
        /// </summary>
        public static byte[] BuildMultiResolutionIcoBytes(ShieldVisualState state)
        {
            byte[][] rawFrames = new byte[StandardIcoSizes.Length][];
            for (int i = 0; i < StandardIcoSizes.Length; i++)
            {
                int sz = StandardIcoSizes[i];
                using (Bitmap bmp = RenderFullBleedShieldBitmap(sz, state))
                {
                    if (sz >= 256)
                    {
                        using (MemoryStream pms = new MemoryStream())
                        {
                            bmp.Save(pms, ImageFormat.Png);
                            rawFrames[i] = pms.ToArray();
                        }
                    }
                    else
                    {
                        rawFrames[i] = Encode32BppDibFrame(bmp);
                    }
                }
            }

            using (MemoryStream icoStream = new MemoryStream())
            using (BinaryWriter bw = new BinaryWriter(icoStream))
            {
                // ICONDIR header
                bw.Write((ushort)0); // Reserved
                bw.Write((ushort)1); // Type 1 = ICO
                bw.Write((ushort)StandardIcoSizes.Length);

                int dataOffset = 6 + (16 * StandardIcoSizes.Length);
                for (int i = 0; i < StandardIcoSizes.Length; i++)
                {
                    int sz = StandardIcoSizes[i];
                    byte dimByte = sz >= 256 ? (byte)0 : (byte)sz;
                    bw.Write(dimByte);                    // bWidth
                    bw.Write(dimByte);                    // bHeight
                    bw.Write((byte)0);                    // bColorCount
                    bw.Write((byte)0);                    // bReserved
                    bw.Write((ushort)1);                  // wPlanes
                    bw.Write((ushort)32);                 // wBitCount
                    bw.Write((uint)rawFrames[i].Length);  // dwBytesInRes
                    bw.Write((uint)dataOffset);           // dwImageOffset
                    dataOffset += rawFrames[i].Length;
                }

                for (int i = 0; i < rawFrames.Length; i++)
                {
                    bw.Write(rawFrames[i]);
                }
                bw.Flush();
                return icoStream.ToArray();
            }
        }

        public static Icon CreateTrayIcon(ShieldVisualState state)
        {
            int targetPx = 32;
            try
            {
                int sysSmall = System.Windows.Forms.SystemInformation.SmallIconSize.Width;
                if (sysSmall >= 16 && sysSmall <= 64)
                {
                    targetPx = Math.Max(32, sysSmall);
                }
            }
            catch { }

            byte[] icoBytes = BuildMultiResolutionIcoBytes(state);
            using (MemoryStream ms = new MemoryStream(icoBytes))
            {
                return new Icon(ms, new System.Drawing.Size(targetPx, targetPx));
            }
        }

        public static ImageSource CreateWindowTaskbarIconSource(ShieldVisualState state)
        {
            using (Bitmap bmp = RenderFullBleedShieldBitmap(256, state))
            using (MemoryStream ms = new MemoryStream())
            {
                bmp.Save(ms, ImageFormat.Png);
                ms.Position = 0;
                BitmapImage bi = new BitmapImage();
                bi.BeginInit();
                bi.CacheOption = BitmapCacheOption.OnLoad;
                bi.StreamSource = ms;
                bi.EndInit();
                bi.Freeze();
                return bi;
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
                    new System.Windows.Point(16.0, 0.9),
                    new System.Windows.Point(30.6, 5.0),
                    new System.Windows.Point(29.2, 19.0),
                    new System.Windows.Point(16.0, 31.1),
                    new System.Windows.Point(2.8, 19.0),
                    new System.Windows.Point(1.4, 5.0)
                },
                Fill = new SolidColorBrush(System.Windows.Media.Color.FromRgb(9, 16, 26)),
                Stroke = accentBrush,
                StrokeThickness = 2.4,
                StrokeLineJoin = PenLineJoin.Round,
                RenderTransform = st
            };
            canvas.Children.Add(shield);

            System.Windows.Point[][] panes = new System.Windows.Point[][]
            {
                new System.Windows.Point[] { new System.Windows.Point(7.8, 9.4), new System.Windows.Point(14.8, 8.2), new System.Windows.Point(14.8, 14.4), new System.Windows.Point(7.8, 14.4) },
                new System.Windows.Point[] { new System.Windows.Point(16.7, 8.0), new System.Windows.Point(24.3, 6.8), new System.Windows.Point(24.3, 14.4), new System.Windows.Point(16.7, 14.4) },
                new System.Windows.Point[] { new System.Windows.Point(7.8, 16.1), new System.Windows.Point(14.8, 16.1), new System.Windows.Point(14.8, 22.3), new System.Windows.Point(7.8, 21.1) },
                new System.Windows.Point[] { new System.Windows.Point(16.7, 16.1), new System.Windows.Point(24.3, 16.1), new System.Windows.Point(24.3, 23.7), new System.Windows.Point(16.7, 22.5) }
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

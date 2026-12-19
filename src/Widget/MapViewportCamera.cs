using System;
using System.Collections.Generic;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Shapes;
using System.Windows.Threading;
using WinSecurePC.Core;

namespace WinSecurePC.Widget
{
    /// <summary>
    /// Unified 60fps smooth Flow Map camera & stage host (SecurePC v2.4 parity).
    /// Drives an unclipped world stage via pure C# CubicEase-Out matrix interpolation (never locking
    /// WPF animation clocks), supporting Fit auto-sizing, zero-jump +/-10% stepped zoom, cursor-anchored
    /// mouse-wheel zoom, rubber-band marquee multi-selection, and 8px magnetic formation snap guides.
    /// </summary>
    public sealed class MapViewportCamera
    {
        public const double MinZoom = 0.25;
        public const double MaxZoom = 2.40;
        private const double AnimDurationMs = 200.0;

        private readonly Grid _viewportHost;
        private readonly Canvas _worldStage;
        private readonly Canvas _backdropLayer;
        private readonly Canvas _edgeLayer;
        private readonly Canvas _nodeLayer;
        private readonly Canvas _snapGuideLayer;
        private readonly Canvas _screenOverlayLayer;

        private readonly ScaleTransform _scaleTransform;
        private readonly TranslateTransform _translateTransform;

        private readonly Line _snapLineV;
        private readonly Line _snapLineH;
        private readonly Border _marqueeRect;

        private double _centerX = 480.0;
        private double _centerY = 240.0;
        private double _zoom = 1.0;
        private bool _autoFit = true;

        // 60fps C# CubicEase-Out animation state (never locks WPF DependencyProperties)
        private readonly DispatcherTimer _animTimer;
        private DateTime _animStartUtc;
        private double _fromCenterX;
        private double _fromCenterY;
        private double _fromZoom;
        private double _toCenterX;
        private double _toCenterY;
        private double _toZoom;

        // Empty-canvas pan & rubber-band marquee selection state
        private bool _marqueeModeEnabled;
        private bool _isPanning;
        private bool _isMarqueeDragging;
        private Point _pointerDownScreenPt;
        private double _panStartCenterX;
        private double _panStartCenterY;

        private Button _zoomReadoutBtn;
        private string _lastZoomText = "";
        private Func<Rect> _getVisibleWorldBounds;
        private Action<Size> _onExplicitFitSpreadLayout;
        private Action<Rect, bool> _onMarqueeCompleted;
        private Action _onEmptyCanvasClicked;
        private Action _onDoubleClickFit;

        public Grid ViewportHost { get { return _viewportHost; } }
        public Canvas WorldStage { get { return _worldStage; } }
        public Canvas BackdropLayer { get { return _backdropLayer; } }
        public Canvas EdgeLayer { get { return _edgeLayer; } }
        public Canvas NodeLayer { get { return _nodeLayer; } }
        public Canvas SnapGuideLayer { get { return _snapGuideLayer; } }

        public double Zoom { get { return _zoom; } }
        public double TargetOrCurrentZoom { get { return _animTimer != null && _animTimer.IsEnabled ? _toZoom : _zoom; } }
        public double CenterX { get { return _centerX; } }
        public double CenterY { get { return _centerY; } }
        public bool AutoFit
        {
            get { return _autoFit; }
            set { _autoFit = value; }
        }
        public bool MarqueeModeEnabled
        {
            get { return _marqueeModeEnabled; }
            set
            {
                _marqueeModeEnabled = value;
                _viewportHost.Cursor = _marqueeModeEnabled ? Cursors.Cross : Cursors.Arrow;
            }
        }

        public MapViewportCamera(
            Func<Rect> getVisibleWorldBounds,
            Action<Rect, bool> onMarqueeCompleted,
            Action onEmptyCanvasClicked,
            Action onDoubleClickFit)
        {
            _getVisibleWorldBounds = getVisibleWorldBounds;
            _onMarqueeCompleted = onMarqueeCompleted;
            _onEmptyCanvasClicked = onEmptyCanvasClicked;
            _onDoubleClickFit = onDoubleClickFit;

            _viewportHost = new Grid
            {
                Background = WidgetTheme.BrushInputBg,
                ClipToBounds = true,
                Focusable = true
            };
            SurfaceThemePalette.SetIsShadedCanvasTarget(_viewportHost, true);

            _scaleTransform = new ScaleTransform(1.0, 1.0);
            _translateTransform = new TranslateTransform(0.0, 0.0);
            TransformGroup tg = new TransformGroup();
            tg.Children.Add(_scaleTransform);
            tg.Children.Add(_translateTransform);

            _worldStage = new Canvas
            {
                Width = 1,
                Height = 1,
                HorizontalAlignment = HorizontalAlignment.Left,
                VerticalAlignment = VerticalAlignment.Top,
                ClipToBounds = false,
                RenderTransform = tg
            };

            _backdropLayer = new Canvas { IsHitTestVisible = false, ClipToBounds = false };
            _edgeLayer = new Canvas { IsHitTestVisible = false, ClipToBounds = false };
            _nodeLayer = new Canvas { ClipToBounds = false };
            _snapGuideLayer = new Canvas { IsHitTestVisible = false, ClipToBounds = false };

            Panel.SetZIndex(_backdropLayer, 0);
            Panel.SetZIndex(_edgeLayer, 10);
            Panel.SetZIndex(_nodeLayer, 20);
            Panel.SetZIndex(_snapGuideLayer, 60);

            _snapLineV = new Line
            {
                Stroke = WidgetTheme.BrushCyan,
                StrokeThickness = 1.4,
                StrokeDashArray = new DoubleCollection(new double[] { 4.0, 3.0 }),
                Visibility = Visibility.Collapsed
            };
            _snapLineH = new Line
            {
                Stroke = WidgetTheme.BrushCyan,
                StrokeThickness = 1.4,
                StrokeDashArray = new DoubleCollection(new double[] { 4.0, 3.0 }),
                Visibility = Visibility.Collapsed
            };
            _snapGuideLayer.Children.Add(_snapLineV);
            _snapGuideLayer.Children.Add(_snapLineH);

            _worldStage.Children.Add(_backdropLayer);
            _worldStage.Children.Add(_edgeLayer);
            _worldStage.Children.Add(_nodeLayer);
            _worldStage.Children.Add(_snapGuideLayer);
            _viewportHost.Children.Add(_worldStage);

            _screenOverlayLayer = new Canvas
            {
                IsHitTestVisible = false,
                ClipToBounds = true
            };
            Panel.SetZIndex(_screenOverlayLayer, 95);

            SolidColorBrush goldStroke = new SolidColorBrush(Color.FromRgb(250, 204, 21));
            goldStroke.Freeze();
            SolidColorBrush goldFill = new SolidColorBrush(Color.FromArgb(38, 250, 204, 21));
            goldFill.Freeze();

            _marqueeRect = new Border
            {
                BorderBrush = goldStroke,
                BorderThickness = new Thickness(1.6),
                Background = goldFill,
                CornerRadius = new CornerRadius(3),
                Visibility = Visibility.Collapsed
            };
            _screenOverlayLayer.Children.Add(_marqueeRect);
            _viewportHost.Children.Add(_screenOverlayLayer);

            _animTimer = new DispatcherTimer(DispatcherPriority.Render);
            _animTimer.Interval = TimeSpan.FromMilliseconds(16);
            _animTimer.Tick += OnAnimTick;

            WireViewportInput();
        }

        public void BindZoomReadoutButton(Button readoutBtn)
        {
            _zoomReadoutBtn = readoutBtn;
            SyncZoomReadoutText();
        }

        public void SetExplicitFitSpreadHandler(Action<Size> onSpreadToWorldViewport)
        {
            _onExplicitFitSpreadLayout = onSpreadToWorldViewport;
        }

        /// <summary>
        /// Explicit 2D "Fit" action: redistributes cards in BOTH width (X) and height (Y) to maximize
        /// viewing capacity of the window at its current zoom level (fitting all cards cleanly if needed).
        /// </summary>
        public void TriggerExplicitFit(bool animate)
        {
            double curZ = Math.Max(MinZoom, TargetOrCurrentZoom);
            Size vp = GetViewportSize();
            if (_onExplicitFitSpreadLayout != null)
            {
                Size availWorld = new Size(
                    Math.Max(780.0, (vp.Width / curZ) - 56.0),
                    Math.Max(380.0, (vp.Height / curZ) - 52.0));
                _onExplicitFitSpreadLayout(availWorld);
            }
            FitToBounds(animate, false);
        }

        public Point ScreenToWorld(Point viewportPt)
        {
            double z = Math.Max(MinZoom, _zoom);
            double wx = (viewportPt.X - _translateTransform.X) / z;
            double wy = (viewportPt.Y - _translateTransform.Y) / z;
            return new Point(wx, wy);
        }

        public Size GetViewportSize()
        {
            double vw = _viewportHost.ActualWidth;
            double vh = _viewportHost.ActualHeight;
            if (vw < 40.0) vw = 820.0;
            if (vh < 40.0) vh = 460.0;
            return new Size(vw, vh);
        }

        public void ShowSnapGuides(double? worldX, double? worldY, Rect worldSpan)
        {
            if (worldX.HasValue)
            {
                _snapLineV.X1 = worldX.Value;
                _snapLineV.X2 = worldX.Value;
                _snapLineV.Y1 = worldSpan.Top - 80.0;
                _snapLineV.Y2 = worldSpan.Bottom + 80.0;
                _snapLineV.Visibility = Visibility.Visible;
            }
            else
            {
                _snapLineV.Visibility = Visibility.Collapsed;
            }

            if (worldY.HasValue)
            {
                _snapLineH.Y1 = worldY.Value;
                _snapLineH.Y2 = worldY.Value;
                _snapLineH.X1 = worldSpan.Left - 80.0;
                _snapLineH.X2 = worldSpan.Right + 80.0;
                _snapLineH.Visibility = Visibility.Visible;
            }
            else
            {
                _snapLineH.Visibility = Visibility.Collapsed;
            }
        }

        public void HideSnapGuides()
        {
            _snapLineV.Visibility = Visibility.Collapsed;
            _snapLineH.Visibility = Visibility.Collapsed;
        }

        public void FitToBounds(bool animate)
        {
            FitToBounds(animate, true);
        }

        public void FitToBounds(bool animate, bool allowZoomIn)
        {
            if (_getVisibleWorldBounds == null) return;
            Rect bounds = _getVisibleWorldBounds();
            if (bounds.IsEmpty || bounds.Width <= 1.0 || bounds.Height <= 1.0)
            {
                _autoFit = allowZoomIn;
                AnimateOrSnapTo(420.0, 200.0, allowZoomIn ? 1.0 : TargetOrCurrentZoom, false);
                return;
            }

            Size vp = GetViewportSize();
            double boxW = Math.Max(40.0, bounds.Width + 56.0);  // +28px X margin each side for clean card breathing room
            double boxH = Math.Max(40.0, bounds.Height + 52.0); // +26px Y margin each side

            double fitZoom = WidgetTheme.ClampSafe(Math.Min(vp.Width / boxW, vp.Height / boxH), MinZoom, MaxZoom);
            double curZ = Math.Max(MinZoom, TargetOrCurrentZoom);
            double finalZoom = allowZoomIn ? fitZoom : Math.Min(curZ, fitZoom);
            _autoFit = allowZoomIn || (Math.Abs(finalZoom - fitZoom) < 0.004);

            double targetCx = bounds.Left + (bounds.Width * 0.5);
            double targetCy = bounds.Top + (bounds.Height * 0.5);

            AnimateOrSnapTo(targetCx, targetCy, finalZoom, animate);
        }

        public void StepZoomPercent(int deltaPct, bool animate)
        {
            _autoFit = false;
            double curTargetZoom = _animTimer.IsEnabled ? _toZoom : _zoom;
            int basePct = (int)Math.Round(curTargetZoom * 100.0);
            int nextPct = basePct + deltaPct;
            double nextZoom = WidgetTheme.ClampSafe(nextPct / 100.0, MinZoom, MaxZoom);
            double cx = _animTimer.IsEnabled ? _toCenterX : _centerX;
            double cy = _animTimer.IsEnabled ? _toCenterY : _centerY;
            AnimateOrSnapTo(cx, cy, nextZoom, animate);
        }

        public void ResetZoomTo100(bool animate)
        {
            _autoFit = false;
            double cx = _animTimer.IsEnabled ? _toCenterX : _centerX;
            double cy = _animTimer.IsEnabled ? _toCenterY : _centerY;
            AnimateOrSnapTo(cx, cy, 1.0, animate);
        }

        public void ZoomAtViewportPoint(Point cursorViewportPt, double factor)
        {
            _autoFit = false;
            _animTimer.Stop();

            Point worldUnderCursor = ScreenToWorld(cursorViewportPt);
            double nextZoom = WidgetTheme.ClampSafe(_zoom * factor, MinZoom, MaxZoom);
            Size vp = GetViewportSize();

            // Keep worldUnderCursor locked directly under cursorViewportPt:
            // cursorViewportPt.X = (vp.Width * 0.5) + (worldUnderCursor.X - nextCx) * nextZoom
            double nextCx = worldUnderCursor.X - ((cursorViewportPt.X - (vp.Width * 0.5)) / nextZoom);
            double nextCy = worldUnderCursor.Y - ((cursorViewportPt.Y - (vp.Height * 0.5)) / nextZoom);

            _centerX = nextCx;
            _centerY = nextCy;
            _zoom = nextZoom;
            ApplyMatrixNow();
        }

        public bool HandleShortcutKey(KeyEventArgs e)
        {
            if (e == null) return false;
            IInputElement focused = Keyboard.FocusedElement;
            if (focused is TextBox || focused is ComboBox || focused is DataGridCell || focused is PasswordBox)
            {
                return false;
            }

            if (e.Key == Key.OemPlus || e.Key == Key.Add)
            {
                StepZoomPercent(10, true);
                e.Handled = true;
                return true;
            }
            if (e.Key == Key.OemMinus || e.Key == Key.Subtract)
            {
                StepZoomPercent(-10, true);
                e.Handled = true;
                return true;
            }
            if (e.Key == Key.D0 || e.Key == Key.NumPad0)
            {
                ResetZoomTo100(true);
                e.Handled = true;
                return true;
            }
            if (e.Key == Key.F)
            {
                TriggerExplicitFit(true);
                e.Handled = true;
                return true;
            }
            return false;
        }

        public RenderTargetBitmap ExportVisibleWorldBitmap()
        {
            if (_getVisibleWorldBounds == null) return null;
            HideSnapGuides();
            Rect bounds = _getVisibleWorldBounds();
            if (bounds.IsEmpty || bounds.Width <= 2.0 || bounds.Height <= 2.0)
            {
                bounds = new Rect(0, 0, 720, 320);
            }

            double padWorld = 18.0;
            Rect crop = new Rect(
                Math.Floor(bounds.Left - padWorld),
                Math.Floor(bounds.Top - padWorld),
                Math.Max(220.0, Math.Ceiling(bounds.Width + (padWorld * 2.0))),
                Math.Max(110.0, Math.Ceiling(bounds.Height + (padWorld * 2.0))));

            double prevW = _worldStage.Width;
            double prevH = _worldStage.Height;
            try
            {
                _worldStage.Width = Math.Max(320.0, crop.Right + 24.0);
                _worldStage.Height = Math.Max(180.0, crop.Bottom + 24.0);
                _worldStage.UpdateLayout();

                Rect desc = VisualTreeHelper.GetDescendantBounds(_worldStage);
                if (desc.IsEmpty || desc.Width <= 1.0 || desc.Height <= 1.0)
                {
                    desc = crop;
                }

                double exportScale = WidgetTheme.ClampSafe(Math.Max(1.18, _zoom), 1.0, 1.85);
                int padPx = 14;
                int bodyW = (int)WidgetTheme.ClampSafe(Math.Round(crop.Width * exportScale), 240.0, 4000.0);
                int bodyH = (int)WidgetTheme.ClampSafe(Math.Round(crop.Height * exportScale), 110.0, 4000.0);
                int totalW = bodyW + (padPx * 2);
                int totalH = bodyH + (padPx * 2);

                DrawingVisual dv = new DrawingVisual();
                using (DrawingContext dc = dv.RenderOpen())
                {
                    dc.DrawRectangle(WidgetTheme.BrushInputBg, new Pen(WidgetTheme.BrushBorderBright, 1.5), new Rect(0, 0, totalW, totalH));
                    dc.PushClip(new RectangleGeometry(new Rect(padPx, padPx, bodyW, bodyH)));
                    dc.PushTransform(new TranslateTransform(padPx, padPx));
                    dc.PushTransform(new ScaleTransform(bodyW / crop.Width, bodyH / crop.Height));
                    dc.PushTransform(new TranslateTransform(-crop.Left, -crop.Top));

                    VisualBrush vb = new VisualBrush(_worldStage)
                    {
                        Stretch = Stretch.Fill
                    };
                    dc.DrawRectangle(vb, null, desc);

                    dc.Pop();
                    dc.Pop();
                    dc.Pop();
                    dc.Pop();
                }

                RenderTargetBitmap rtb = new RenderTargetBitmap(totalW, totalH, 96, 96, PixelFormats.Pbgra32);
                rtb.Render(dv);
                return rtb;
            }
            finally
            {
                _worldStage.Width = prevW;
                _worldStage.Height = prevH;
                _worldStage.UpdateLayout();
            }
        }

        private void AnimateOrSnapTo(double targetCx, double targetCy, double targetZoom, bool animate)
        {
            targetZoom = WidgetTheme.ClampSafe(targetZoom, MinZoom, MaxZoom);
            if (!animate || !_viewportHost.IsVisible)
            {
                _animTimer.Stop();
                _centerX = targetCx;
                _centerY = targetCy;
                _zoom = targetZoom;
                ApplyMatrixNow();
                return;
            }

            _fromCenterX = _centerX;
            _fromCenterY = _centerY;
            _fromZoom = _zoom;
            _toCenterX = targetCx;
            _toCenterY = targetCy;
            _toZoom = targetZoom;
            _animStartUtc = DateTime.UtcNow;
            if (!_animTimer.IsEnabled)
            {
                _animTimer.Start();
            }
        }

        private void OnAnimTick(object sender, EventArgs e)
        {
            double elapsed = (DateTime.UtcNow - _animStartUtc).TotalMilliseconds;
            double t = elapsed / AnimDurationMs;
            if (t >= 1.0)
            {
                _animTimer.Stop();
                _centerX = _toCenterX;
                _centerY = _toCenterY;
                _zoom = _toZoom;
                ApplyMatrixNow();
                return;
            }

            if (t < 0.0) t = 0.0;
            // CubicEase EaseOut: 1 - (1 - t)^3
            double inv = 1.0 - t;
            double ease = 1.0 - (inv * inv * inv);

            _centerX = _fromCenterX + ((_toCenterX - _fromCenterX) * ease);
            _centerY = _fromCenterY + ((_toCenterY - _fromCenterY) * ease);
            _zoom = _fromZoom + ((_toZoom - _fromZoom) * ease);
            ApplyMatrixNow();
        }

        private void ApplyMatrixNow()
        {
            Size vp = GetViewportSize();
            double z = WidgetTheme.ClampSafe(_zoom, MinZoom, MaxZoom);
            _scaleTransform.ScaleX = z;
            _scaleTransform.ScaleY = z;
            _translateTransform.X = (vp.Width * 0.5) - (_centerX * z);
            _translateTransform.Y = (vp.Height * 0.5) - (_centerY * z);
            SyncZoomReadoutText();
        }

        private void SyncZoomReadoutText()
        {
            if (_zoomReadoutBtn == null) return;
            int pct = (int)Math.Round(_zoom * 100.0);
            string txt = pct + "%";
            if (!string.Equals(_lastZoomText, txt, StringComparison.Ordinal))
            {
                _lastZoomText = txt;
                Button fresh = WidgetTheme.MakeTacticalButton(txt, _zoomReadoutBtn.Foreground, _zoomReadoutBtn.Background, _zoomReadoutBtn.BorderBrush, _zoomReadoutBtn.Padding);
                _zoomReadoutBtn.Template = fresh.Template;
            }
        }

        private void WireViewportInput()
        {
            _viewportHost.SizeChanged += delegate
            {
                if (_autoFit)
                {
                    // Update camera matrix in-place at 60fps on window or GridSplitter resize without rebuilding child visuals
                    FitToBounds(false);
                }
                else
                {
                    ApplyMatrixNow();
                }
            };

            // Strictly scoped to _viewportHost so right-dock ScrollViewer / DataGrid wheel scrolling is never intercepted
            _viewportHost.PreviewMouseWheel += delegate(object s, MouseWheelEventArgs e)
            {
                Point pt = e.GetPosition(_viewportHost);
                double factor = e.Delta > 0 ? 1.08 : (1.0 / 1.08);
                ZoomAtViewportPoint(pt, factor);
                e.Handled = true;
            };

            _viewportHost.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                // Only start pan / marquee when clicking empty map background (cards handle their own MouseLeftButtonDown)
                if (e.OriginalSource != _viewportHost && e.OriginalSource != _worldStage && e.OriginalSource != _nodeLayer)
                {
                    return;
                }

                _viewportHost.Focus();
                if (e.ClickCount == 2)
                {
                    if (_onDoubleClickFit != null) _onDoubleClickFit();
                    else TriggerExplicitFit(true);
                    e.Handled = true;
                    return;
                }

                _pointerDownScreenPt = e.GetPosition(_viewportHost);
                bool startMarquee = _marqueeModeEnabled || ((Keyboard.Modifiers & ModifierKeys.Shift) != 0);
                if (startMarquee)
                {
                    _isMarqueeDragging = true;
                    Canvas.SetLeft(_marqueeRect, _pointerDownScreenPt.X);
                    Canvas.SetTop(_marqueeRect, _pointerDownScreenPt.Y);
                    _marqueeRect.Width = 0;
                    _marqueeRect.Height = 0;
                    _marqueeRect.Visibility = Visibility.Visible;
                    _viewportHost.CaptureMouse();
                    e.Handled = true;
                }
                else
                {
                    _isPanning = true;
                    _animTimer.Stop();
                    _panStartCenterX = _centerX;
                    _panStartCenterY = _centerY;
                    _viewportHost.Cursor = Cursors.SizeAll;
                    _viewportHost.CaptureMouse();
                    e.Handled = true;
                }
            };

            _viewportHost.MouseMove += delegate(object s, MouseEventArgs e)
            {
                if (_isMarqueeDragging)
                {
                    Point cur = e.GetPosition(_viewportHost);
                    double x = Math.Min(_pointerDownScreenPt.X, cur.X);
                    double y = Math.Min(_pointerDownScreenPt.Y, cur.Y);
                    double w = Math.Abs(cur.X - _pointerDownScreenPt.X);
                    double h = Math.Abs(cur.Y - _pointerDownScreenPt.Y);
                    Canvas.SetLeft(_marqueeRect, x);
                    Canvas.SetTop(_marqueeRect, y);
                    _marqueeRect.Width = w;
                    _marqueeRect.Height = h;
                }
                else if (_isPanning)
                {
                    Point cur = e.GetPosition(_viewportHost);
                    Vector deltaScreen = cur - _pointerDownScreenPt;
                    if (deltaScreen.Length >= 2.0)
                    {
                        _autoFit = false;
                    }
                    double z = Math.Max(MinZoom, _zoom);
                    _centerX = _panStartCenterX - (deltaScreen.X / z);
                    _centerY = _panStartCenterY - (deltaScreen.Y / z);
                    ApplyMatrixNow();
                }
            };

            _viewportHost.MouseLeftButtonUp += delegate(object s, MouseButtonEventArgs e)
            {
                if (_isMarqueeDragging)
                {
                    _isMarqueeDragging = false;
                    _viewportHost.ReleaseMouseCapture();
                    _marqueeRect.Visibility = Visibility.Collapsed;

                    Point endPt = e.GetPosition(_viewportHost);
                    if ((endPt - _pointerDownScreenPt).Length < 4.0)
                    {
                        if (_onEmptyCanvasClicked != null) _onEmptyCanvasClicked();
                    }
                    else if (_onMarqueeCompleted != null)
                    {
                        Point w1 = ScreenToWorld(_pointerDownScreenPt);
                        Point w2 = ScreenToWorld(endPt);
                        Rect worldBox = new Rect(
                            Math.Min(w1.X, w2.X),
                            Math.Min(w1.Y, w2.Y),
                            Math.Abs(w2.X - w1.X),
                            Math.Abs(w2.Y - w1.Y));
                        bool additive = (Keyboard.Modifiers & ModifierKeys.Control) != 0;
                        _onMarqueeCompleted(worldBox, additive);
                    }
                    e.Handled = true;
                }
                else if (_isPanning)
                {
                    _isPanning = false;
                    _viewportHost.ReleaseMouseCapture();
                    _viewportHost.Cursor = _marqueeModeEnabled ? Cursors.Cross : Cursors.Arrow;

                    Point endPt = e.GetPosition(_viewportHost);
                    if ((endPt - _pointerDownScreenPt).Length < 4.0 && _onEmptyCanvasClicked != null)
                    {
                        _onEmptyCanvasClicked();
                    }
                    e.Handled = true;
                }
            };
        }
    }
}

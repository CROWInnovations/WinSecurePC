using System;
using System.Collections.Generic;
using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Shapes;
using WinSecurePC.Core;

namespace WinSecurePC.Widget
{
    /// <summary>
    /// Thin 36px WARMACHINE-style Bottom System Resource, LLM Ready &amp; Context Window Banner
    /// plus Upward-Expanding Interactive Hardware/Context/Power Report Cards, Temp (°C/°F) Toggle,
    /// Global Dark/Light Mode Button, and Pin/Hide Pull-Up Tag.
    /// - Strictly excludes WORKSPACE, COMMANDS, PROJECT, and MEMORY per WinSecurePC specification.
    /// - Visible exclusively when Activate LLM is enabled (matching the LLM page visibility).
    /// - Docked at the very bottom of the window so it never interferes with open windows or maps.
    /// </summary>
    public sealed class WarmachineBottomResourceBannerControl
    {
        private static readonly string[] PowerRangeKeys = new string[] { "30m", "1h", "4h", "12h", "1d", "1w", "1m" };
        private static readonly string[] PowerRangeLabels = new string[] { "30 min", "1hr", "4hr", "12hr", "1D", "1Week", "1M" };

        private readonly Action<string, long, long, bool> _requestTelemetryRefresh;
        private readonly Action _requestResetContextCounter;
        private readonly Action<string> _setFooterNotice;

        // Bottom row bar & unpinned pull-up tag
        private readonly Grid _bottomRowHost;
        private Border _barBorder;
        private Border _pullUpTagBorder;

        // Upward-expanding popover overlay layer (placed in MainWidgetWindow above the 36px bottom row)
        private readonly Grid _popoverBackdrop;
        private Border _popoverCardBorder;
        private TextBlock _popoverTitleText;
        private StackPanel _popoverHeaderRightHost;
        private ScrollViewer _popoverBodyScroll;
        private StackPanel _popoverBodyHost;

        // Left Group Pills: ENGINE READY + CONTEXT WINDOW
        private Border _modelPill;
        private Ellipse _modelDot;
        private TextBlock _modelStateText;
        private TextBlock _modelNameText;

        private Border _ctxPill;
        private TextBlock _ctxValText;

        // Right Group Pills: CPU, MEM, DISK, GPU/VRAM, TEMP, PWR, THEME, PIN, PEEK-COLLAPSE
        private Border _cpuPill;
        private TextBlock _cpuValText;

        private Border _memPill;
        private TextBlock _memValText;

        private Border _diskPill;
        private TextBlock _diskValText;

        private Border _gpuPill;
        private TextBlock _gpuLblText;
        private TextBlock _gpuValText;
        private TextBlock _vramLblText;
        private TextBlock _vramValText;

        private Border _tempPill;
        private TextBlock _tempValText;

        private Border _pwrPill;
        private TextBlock _pwrValText;

        private Button _themeBtn;
        private Button _tagThemeBtn;
        private Button _tagPeekBtn;
        private Button _tagRepinBtn;
        private Button _pinBtn;
        private RotateTransform _pinRotate;
        private Button _collapsePeekBtn;

        // State
        private bool _isLlmEnabled;
        private bool _isPinned = true;
        private bool _isPeekOpen;
        private string _openCardKey = ""; // "", "ctx", "cpu", "mem", "disk", "gpu", "pwr"
        private WarmachineBannerTelemetrySnapshot _lastSnap;

        // Power Card interactive state
        private string _selectedPowerRange = "1h";
        private long _powerZoomStartTs;
        private long _powerZoomEndTs;
        private bool _showPeakSeries = true;
        private bool _showGpuSeries = true;
        private bool _showCpuSeries = true;
        private bool _psuEditorOpen;

        public Grid BottomRowElement
        {
            get { return _bottomRowHost; }
        }

        public Grid PopoverOverlayElement
        {
            get { return _popoverBackdrop; }
        }

        public string ActiveOpenCardKey
        {
            get { return _openCardKey; }
        }

        public bool IsPinned
        {
            get { return _isPinned; }
        }

        public WarmachineBottomResourceBannerControl(
            Action<string, long, long, bool> requestTelemetryRefresh,
            Action requestResetContextCounter,
            Action<string> setFooterNotice)
        {
            _requestTelemetryRefresh = requestTelemetryRefresh;
            _requestResetContextCounter = requestResetContextCounter;
            _setFooterNotice = setFooterNotice;

            _isPinned = UserDisplaySettings.Current.LlmBottomBarPinned;
            _selectedPowerRange = UserDisplaySettings.Current.PowerHistoryRange ?? "1h";

            _bottomRowHost = new Grid
            {
                Visibility = Visibility.Collapsed
            };
            WidgetTheme.SetExcludeFromAppFontScaling(_bottomRowHost, true);

            _popoverBackdrop = BuildPopoverOverlay();
            WidgetTheme.SetExcludeFromAppFontScaling(_popoverBackdrop, true);

            BuildBottomBarAndPullTag();
            SyncThemeVisuals();
            SyncPinAndVisibilityState();
        }

        public void SetLlmEnabled(bool enabled)
        {
            bool changed = (_isLlmEnabled != enabled);
            _isLlmEnabled = enabled;
            if (!enabled)
            {
                CloseAllPopovers();
            }
            if (changed)
            {
                SyncPinAndVisibilityState();
            }
        }

        public bool ShouldPollLiveTelemetry
        {
            get { return _isLlmEnabled && (_isPinned || _isPeekOpen); }
        }

        public string SelectedPowerRange
        {
            get { return _selectedPowerRange; }
        }

        public long PowerZoomStartTs
        {
            get { return _powerZoomStartTs; }
        }

        public long PowerZoomEndTs
        {
            get { return _powerZoomEndTs; }
        }

        public void OpenCardForVerification(string cardKey)
        {
            string k = (cardKey ?? "").Trim().ToLowerInvariant();
            if (string.IsNullOrEmpty(k))
            {
                CloseAllPopovers();
                return;
            }
            if (!_isPinned && !_isPeekOpen)
            {
                _isPeekOpen = true;
                SyncPinAndVisibilityState();
            }
            Border anchor = ResolvePillForKey(k);
            OpenOrTogglePopover(k, anchor, true);
        }

        public void SetPinnedState(bool pinned)
        {
            _isPinned = pinned;
            _isPeekOpen = false;
            UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
            {
                s.LlmBottomBarPinned = pinned;
            }, false);
            if (!pinned)
            {
                CloseAllPopovers();
            }
            SyncPinAndVisibilityState();
        }

        public void ToggleTemperatureUnit()
        {
            bool nextF = !UserDisplaySettings.Current.UseFahrenheitTemp;
            UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
            {
                s.UseFahrenheitTemp = nextF;
            }, false);
            RenderBannerTemperature();
            if (!string.IsNullOrEmpty(_openCardKey) && _lastSnap != null)
            {
                RebuildOpenPopoverContent();
            }
            if (_setFooterNotice != null)
            {
                _setFooterNotice("Telemetry temperature display switched to " + (nextF ? "Fahrenheit (°F)." : "Celsius (°C)."));
            }
        }

        public void ToggleDarkLightMode()
        {
            bool nextLight = !UserDisplaySettings.Current.IsLightMode;
            UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
            {
                s.IsLightMode = nextLight;
            }, true);
            SyncThemeVisuals();
            if (_setFooterNotice != null)
            {
                _setFooterNotice("Display Mode switched to " + (nextLight ? "Light Mode." : "Dark Mode."));
            }
        }

        public void CloseAllPopovers()
        {
            _openCardKey = "";
            if (_popoverBackdrop != null)
            {
                _popoverBackdrop.Visibility = Visibility.Collapsed;
            }
        }

        public void SyncThemeVisuals()
        {
            bool light = UserDisplaySettings.Current.IsLightMode;

            Color barBg = light ? Color.FromRgb(226, 232, 240) : Color.FromRgb(9, 14, 26);
            Color barBd = light ? Color.FromArgb(140, 2, 132, 199) : Color.FromArgb(56, 56, 189, 248);
            Color cardBg = light ? Color.FromRgb(248, 250, 252) : Color.FromRgb(8, 13, 24);
            Color cardBd = light ? Color.FromArgb(150, 2, 132, 199) : Color.FromArgb(78, 56, 189, 248);

            if (_barBorder != null)
            {
                _barBorder.Background = WidgetTheme.FreezeBrush(barBg);
                _barBorder.BorderBrush = WidgetTheme.FreezeBrush(barBd);
            }
            if (_pullUpTagBorder != null)
            {
                _pullUpTagBorder.Background = WidgetTheme.FreezeBrush(barBg);
                _pullUpTagBorder.BorderBrush = WidgetTheme.FreezeBrush(cardBd);
            }
            if (_popoverCardBorder != null)
            {
                _popoverCardBorder.Background = WidgetTheme.FreezeBrush(cardBg);
                _popoverCardBorder.BorderBrush = WidgetTheme.FreezeBrush(cardBd);
            }
            if (_popoverTitleText != null)
            {
                _popoverTitleText.Foreground = light
                    ? WidgetTheme.FreezeBrush(Color.FromRgb(15, 23, 42))
                    : WidgetTheme.FreezeBrush(Color.FromRgb(241, 245, 249));
            }

            Border[] pills = new Border[] { _modelPill, _ctxPill, _cpuPill, _memPill, _diskPill, _gpuPill, _tempPill, _pwrPill };
            for (int i = 0; i < pills.Length; i++)
            {
                if (pills[i] == null) continue;
                pills[i].Background = light
                    ? WidgetTheme.FreezeBrush(Color.FromArgb(210, 255, 255, 255))
                    : WidgetTheme.FreezeBrush(Color.FromArgb(14, 255, 255, 255));
                pills[i].BorderBrush = ReferenceEquals(pills[i], _ctxPill)
                    ? WidgetTheme.FreezeBrush(light ? Color.FromArgb(145, 5, 150, 105) : Color.FromArgb(108, 52, 211, 153))
                    : WidgetTheme.FreezeBrush(light ? Color.FromArgb(180, 188, 200, 216) : Color.FromArgb(26, 255, 255, 255));
            }

            UpdateThemeButtonVisual(_themeBtn, light, false);
            UpdateThemeButtonVisual(_tagThemeBtn, light, true);
            if (_tagPeekBtn != null)
            {
                _tagPeekBtn.Foreground = light
                    ? WidgetTheme.FreezeBrush(Color.FromRgb(2, 132, 199))
                    : WidgetTheme.FreezeBrush(Color.FromRgb(186, 230, 253));
            }
            if (_tagRepinBtn != null)
            {
                _tagRepinBtn.Foreground = WidgetTheme.FreezeBrush(Color.FromRgb(239, 68, 68));
            }

            if (_lastSnap != null)
            {
                ApplyTelemetrySnapshot(_lastSnap);
            }
        }

        public void ApplyTelemetrySnapshot(WarmachineBannerTelemetrySnapshot snap)
        {
            if (snap == null) return;
            _lastSnap = snap;
            bool light = UserDisplaySettings.Current.IsLightMode;

            // 1. Left Group: LLM Engine Ready / State Pill
            LlmBannerEngineStatusDto eng = snap.Engine ?? new LlmBannerEngineStatusDto();
            if (_modelStateText != null) _modelStateText.Text = (eng.BadgeLabel ?? "STANDBY").ToUpperInvariant();
            if (_modelNameText != null) _modelNameText.Text = eng.ModelShort ?? "STANDBY";

            if (eng.IsSwappingOrActive || eng.State == "loading" || eng.State == "analyzing")
            {
                _modelDot.Fill = GetAmberBrush(light);
                _modelNameText.Foreground = GetYellowBrush(light);
                _modelPill.BorderBrush = WidgetTheme.FreezeBrush(Color.FromArgb(165, 251, 191, 36));
                _modelPill.Background = WidgetTheme.FreezeBrush(Color.FromArgb(light ? (byte)42 : (byte)30, 251, 191, 36));
            }
            else if (eng.State == "loaded")
            {
                if (eng.IsCloudEgress)
                {
                    _modelDot.Fill = GetAmberBrush(light);
                    _modelNameText.Foreground = GetYellowBrush(light);
                }
                else
                {
                    _modelDot.Fill = GetGreenBrush(light);
                    _modelNameText.Foreground = GetGreenBrush(light);
                }
            }
            else if (eng.State == "offline")
            {
                _modelDot.Fill = GetRedBrush(light);
                _modelNameText.Foreground = GetRedBrush(light);
            }
            else
            {
                _modelDot.Fill = GetMutedBrush(light);
                _modelNameText.Foreground = GetCyanBrush(light);
            }

            // 2. Left Group: Context Window Pill (<Used> / <Max>)
            LlmBannerContextStatusDto ctx = snap.Context ?? new LlmBannerContextStatusDto();
            string usedFmt = ctx.UsedTokens.ToString("N0", CultureInfo.InvariantCulture);
            string maxFmt = Math.Max(1024, ctx.MaxTokens).ToString("N0", CultureInfo.InvariantCulture);
            _ctxValText.Text = string.Format(CultureInfo.InvariantCulture, "{0} / {1}{2}",
                usedFmt, maxFmt, ctx.IsProcessing ? " ⚡" : "");
            _ctxValText.Foreground = GetThresholdBrush(ctx.UsedPct, light);
            _ctxPill.ToolTip = string.Format(CultureInfo.InvariantCulture,
                "Context Window: {0} / {1} tokens ({2:0.0}%) — Engine: {3} — Click to inspect or reset counter",
                usedFmt, maxFmt, ctx.UsedPct, ctx.EngineDisplay ?? "Standby");

            // 3. Right Group: CPU, MEM, DISK, GPU/VRAM, TEMP, PWR
            CpuTelemetryCardDto cpu = snap.Cpu ?? new CpuTelemetryCardDto();
            _cpuValText.Text = string.Format(CultureInfo.InvariantCulture, "{0:0.0}%", cpu.TotalUtilPct);
            _cpuValText.Foreground = GetThresholdBrush(cpu.TotalUtilPct, light);

            MemoryTelemetryCardDto mem = snap.Memory ?? new MemoryTelemetryCardDto();
            _memValText.Text = string.Format(CultureInfo.InvariantCulture, "{0:0.0}% ({1:0.0}G)", mem.UsedPct, mem.UsedGb);
            _memValText.Foreground = GetThresholdBrush(mem.UsedPct, light);

            DiskTelemetryCardDto disk = snap.Disk ?? new DiskTelemetryCardDto();
            _diskValText.Text = string.Format(CultureInfo.InvariantCulture, "{0:0.0}%", disk.PrimaryUsedPct);
            _diskValText.Foreground = GetThresholdBrush(disk.PrimaryUsedPct, light);

            GpuTelemetryCardDto gpu = snap.Gpu ?? new GpuTelemetryCardDto();
            if (gpu.Count > 0)
            {
                _gpuLblText.Text = (gpu.Count > 1 ? (gpu.Count + "x ") : "") + "GPU";
                _gpuValText.Text = string.Format(CultureInfo.InvariantCulture, "{0:0.0}%", gpu.AvgUtilPct);
                _gpuValText.Foreground = GetThresholdBrush(gpu.AvgUtilPct, light);
                _vramLblText.Visibility = Visibility.Visible;
                _vramValText.Visibility = Visibility.Visible;
                _vramValText.Text = string.Format(CultureInfo.InvariantCulture, "{0:0.0}G/{1:0.0}G", gpu.VramUsedGb, gpu.VramTotalGb);
                _vramValText.Foreground = GetThresholdBrush(gpu.VramPct, light);
            }
            else
            {
                _gpuLblText.Text = "COMPUTE";
                _gpuValText.Text = string.Format(CultureInfo.InvariantCulture, "CPU ({0}T)", cpu.LogicalThreads);
                _gpuValText.Foreground = GetCyanBrush(light);
                _vramLblText.Visibility = Visibility.Collapsed;
                _vramValText.Visibility = Visibility.Collapsed;
            }

            RenderBannerTemperature();

            PowerTelemetryReportDto pwr = snap.Power ?? new PowerTelemetryReportDto();
            _pwrValText.Text = string.Format(CultureInfo.InvariantCulture, "{0:0}W", Math.Round(pwr.CurrentWatts));
            _pwrValText.Foreground = GetPsuBrush(pwr.PsuPct, light);

            if (!string.IsNullOrEmpty(_openCardKey) && _popoverBackdrop.Visibility == Visibility.Visible)
            {
                RebuildOpenPopoverContent();
            }
        }

        private void RenderBannerTemperature()
        {
            if (_tempValText == null) return;
            bool light = UserDisplaySettings.Current.IsLightMode;
            bool useF = UserDisplaySettings.Current.UseFahrenheitTemp;
            double? tempC = _lastSnap != null ? _lastSnap.ThermalTempC : null;

            if (!tempC.HasValue || double.IsNaN(tempC.Value))
            {
                _tempValText.Text = "N/A";
                _tempValText.Foreground = GetMutedBrush(light);
                return;
            }

            double c = tempC.Value;
            _tempValText.Text = FormatTemperature(c, useF);
            _tempValText.Foreground = c > 65.0 ? GetOrangeBrush(light) : GetGreenBrush(light);
        }

        private static string FormatTemperature(double tempC, bool useF)
        {
            if (useF)
            {
                double f = Math.Round((tempC * 1.8) + 32.0, 1);
                return string.Format(CultureInfo.InvariantCulture, "{0:0.0}°F", f);
            }
            return string.Format(CultureInfo.InvariantCulture, "{0:0.0}°C", Math.Round(tempC, 1));
        }

        private void BuildBottomBarAndPullTag()
        {
            // 1. Main 36px Thin Bottom Telemetry Bar
            _barBorder = new Border
            {
                Height = 36,
                BorderThickness = new Thickness(0, 1, 0, 0),
                Padding = new Thickness(12, 0, 12, 0),
                CornerRadius = new CornerRadius(0, 0, 9, 9)
            };

            Grid barGrid = new Grid();
            barGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            barGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            barGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            // LEFT GROUP (Engine Ready + Context Window ONLY — WORKSPACE, COMMANDS, PROJECT & MEMORY excluded)
            StackPanel leftGroup = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center
            };

            _modelDot = new Ellipse
            {
                Width = 7,
                Height = 7,
                Fill = GetGreenBrush(false),
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 5, 0)
            };
            _modelStateText = MakePillLabel("READY", false);
            _modelNameText = MakePillVal("Checking...");
            StackPanel modelInner = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            modelInner.Children.Add(_modelDot);
            modelInner.Children.Add(_modelStateText);
            modelInner.Children.Add(_modelNameText);
            _modelPill = MakePillContainer(modelInner, false, "Assigned LLM Engine Status (Ready / Analyzing / Offline)");
            _modelPill.Margin = new Thickness(0, 0, 7, 0);
            leftGroup.Children.Add(_modelPill);

            StackPanel ctxInner = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            ctxInner.Children.Add(MakeEmojiGlyph("📏"));
            ctxInner.Children.Add(MakePillLabel("CONTEXT", true));
            _ctxValText = MakePillVal("0 / 8,192");
            ctxInner.Children.Add(_ctxValText);
            ctxInner.Children.Add(MakeDropChevron());
            _ctxPill = MakePillContainer(ctxInner, true, "Live Context Window (<Used> / <Max>) — Click to inspect token usage or reset session counter");
            WidgetTheme.WireSafeSingleClick(_ctxPill, delegate { OpenOrTogglePopover("ctx", _ctxPill, false); }, false, true);
            leftGroup.Children.Add(_ctxPill);

            Grid.SetColumn(leftGroup, 0);
            barGrid.Children.Add(leftGroup);

            // RIGHT GROUP (CPU, MEM, DISK, GPU+VRAM, TEMP °C/°F, PWR, DARK/LIGHT, PIN, COLLAPSE)
            StackPanel rightGroup = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                HorizontalAlignment = HorizontalAlignment.Right,
                VerticalAlignment = VerticalAlignment.Center
            };

            _cpuPill = BuildSimpleResourcePill("CPU", "--%", "Click for installed CPU sockets, cores, clocks, caches & per-thread telemetry", out _cpuValText);
            WidgetTheme.WireSafeSingleClick(_cpuPill, delegate { OpenOrTogglePopover("cpu", _cpuPill, false); }, false, true);
            rightGroup.Children.Add(_cpuPill);

            _memPill = BuildSimpleResourcePill("MEM", "--%", "Click for installed DIMM modules, memory type/style/model & max motherboard capacity", out _memValText);
            WidgetTheme.WireSafeSingleClick(_memPill, delegate { OpenOrTogglePopover("mem", _memPill, false); }, false, true);
            rightGroup.Children.Add(_memPill);

            _diskPill = BuildSimpleResourcePill("DISK", "--%", "Click for installed physical drives, RAID/Storage Spaces configuration & volume capacity", out _diskValText);
            WidgetTheme.WireSafeSingleClick(_diskPill, delegate { OpenOrTogglePopover("disk", _diskPill, false); }, false, true);
            rightGroup.Children.Add(_diskPill);

            StackPanel gpuInner = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _gpuLblText = MakePillLabel("GPU", false);
            _gpuValText = MakePillVal("--%");
            _vramLblText = MakePillLabel("VRAM", false);
            _vramLblText.Margin = new Thickness(5, 0, 4, 0);
            _vramValText = MakePillVal("--%");
            gpuInner.Children.Add(_gpuLblText);
            gpuInner.Children.Add(_gpuValText);
            gpuInner.Children.Add(_vramLblText);
            gpuInner.Children.Add(_vramValText);
            gpuInner.Children.Add(MakeDropChevron());
            _gpuPill = MakePillContainer(gpuInner, true, "Click for installed GPU / accelerator VRAM, load, thermal & power telemetry");
            _gpuPill.Margin = new Thickness(0, 0, 7, 0);
            WidgetTheme.WireSafeSingleClick(_gpuPill, delegate { OpenOrTogglePopover("gpu", _gpuPill, false); }, false, true);
            rightGroup.Children.Add(_gpuPill);

            StackPanel tempInner = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            tempInner.Children.Add(MakePillLabel("TEMP", false));
            _tempValText = MakePillVal("--°C");
            tempInner.Children.Add(_tempValText);
            _tempPill = MakePillContainer(tempInner, true, "Click to toggle °C / °F");
            _tempPill.Margin = new Thickness(0, 0, 7, 0);
            WidgetTheme.WireSafeSingleClick(_tempPill, delegate { ToggleTemperatureUnit(); }, false, true);
            rightGroup.Children.Add(_tempPill);

            _pwrPill = BuildSimpleResourcePill("PWR", "--W", "Click for live power draw, PSU capacity gauge & 30-day historical power report", out _pwrValText);
            WidgetTheme.WireSafeSingleClick(_pwrPill, delegate { OpenOrTogglePopover("pwr", _pwrPill, false); }, false, true);
            rightGroup.Children.Add(_pwrPill);

            // Dark / Light Mode Button (#sb-theme-btn)
            _themeBtn = BuildSquareIconButton(24, 22, new Thickness(0, 0, 6, 0));
            _themeBtn.Click += delegate { ToggleDarkLightMode(); };
            rightGroup.Children.Add(_themeBtn);

            // Pin / Hide Button (#sb-pin-btn)
            _pinRotate = new RotateTransform(0);
            TextBlock pinGlyph = new TextBlock
            {
                Text = "📌",
                FontSize = 11.5,
                Foreground = WidgetTheme.FreezeBrush(Color.FromRgb(239, 68, 68)),
                VerticalAlignment = VerticalAlignment.Center,
                HorizontalAlignment = HorizontalAlignment.Center,
                RenderTransformOrigin = new Point(0.5, 0.5),
                RenderTransform = _pinRotate
            };
            _pinBtn = BuildSquareIconButton(25, 22, new Thickness(0));
            _pinBtn.Content = pinGlyph;
            _pinBtn.Click += delegate
            {
                SetPinnedState(!_isPinned);
                if (_isPinned && _requestTelemetryRefresh != null)
                {
                    _requestTelemetryRefresh(_selectedPowerRange, _powerZoomStartTs, _powerZoomEndTs, false);
                }
            };
            rightGroup.Children.Add(_pinBtn);

            // Temporary Peek Tuck-Down Button (shown only while unpinned + peeking)
            _collapsePeekBtn = WidgetTheme.MakeTacticalButton("▾", WidgetTheme.BrushTextSecondary, Brushes.Transparent, Brushes.Transparent, new Thickness(5, 1, 5, 1));
            _collapsePeekBtn.MinHeight = 20;
            _collapsePeekBtn.Margin = new Thickness(4, 0, 0, 0);
            _collapsePeekBtn.ToolTip = "Tuck bottom telemetry banner back down";
            _collapsePeekBtn.Visibility = Visibility.Collapsed;
            _collapsePeekBtn.Click += delegate
            {
                _isPeekOpen = false;
                CloseAllPopovers();
                SyncPinAndVisibilityState();
            };
            rightGroup.Children.Add(_collapsePeekBtn);

            Grid.SetColumn(rightGroup, 2);
            barGrid.Children.Add(rightGroup);

            _barBorder.Child = barGrid;
            _bottomRowHost.Children.Add(_barBorder);

            // 2. Unpinned Bottom-Center Pull-Up Tag (#server-status-toggle inverted cleanly for bottom edge)
            _pullUpTagBorder = new Border
            {
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Bottom,
                BorderThickness = new Thickness(1, 1, 1, 0),
                CornerRadius = new CornerRadius(8, 8, 0, 0),
                Padding = new Thickness(4, 1, 4, 1),
                Visibility = Visibility.Collapsed
            };
            StackPanel tagRow = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };

            _tagPeekBtn = MakeTagButton("🛡️ Telemetry Banner ▴", "Raise bottom system telemetry banner temporarily");
            _tagPeekBtn.Click += delegate
            {
                _isPeekOpen = true;
                SyncPinAndVisibilityState();
                if (_requestTelemetryRefresh != null)
                {
                    _requestTelemetryRefresh(_selectedPowerRange, _powerZoomStartTs, _powerZoomEndTs, false);
                }
            };
            tagRow.Children.Add(_tagPeekBtn);
            tagRow.Children.Add(MakeTagDivider());

            _tagThemeBtn = BuildSquareIconButton(22, 19, new Thickness(2, 0, 2, 0));
            _tagThemeBtn.BorderThickness = new Thickness(0);
            _tagThemeBtn.Background = Brushes.Transparent;
            _tagThemeBtn.Click += delegate { ToggleDarkLightMode(); };
            tagRow.Children.Add(_tagThemeBtn);
            tagRow.Children.Add(MakeTagDivider());

            _tagRepinBtn = MakeTagButton("📌", "Pin bottom telemetry banner so it stays visible");
            _tagRepinBtn.Click += delegate
            {
                SetPinnedState(true);
                if (_requestTelemetryRefresh != null)
                {
                    _requestTelemetryRefresh(_selectedPowerRange, _powerZoomStartTs, _powerZoomEndTs, false);
                }
            };
            tagRow.Children.Add(_tagRepinBtn);

            _pullUpTagBorder.Child = tagRow;
            _bottomRowHost.Children.Add(_pullUpTagBorder);
        }

        private Grid BuildPopoverOverlay()
        {
            Grid backdrop = new Grid
            {
                Background = new SolidColorBrush(Color.FromArgb(18, 0, 0, 0)),
                Visibility = Visibility.Collapsed
            };
            backdrop.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                if (ReferenceEquals(e.OriginalSource, backdrop))
                {
                    e.Handled = true;
                    CloseAllPopovers();
                }
            };

            _popoverCardBorder = new Border
            {
                BorderThickness = new Thickness(1.2),
                CornerRadius = new CornerRadius(8),
                Padding = new Thickness(13, 11, 13, 12),
                Width = 640,
                MaxHeight = 560,
                HorizontalAlignment = HorizontalAlignment.Right,
                VerticalAlignment = VerticalAlignment.Bottom,
                Margin = new Thickness(12, 12, 14, 6)
            };

            Grid cardGrid = new Grid();
            cardGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            cardGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            Border hdrBorder = new Border
            {
                BorderBrush = WidgetTheme.FreezeBrush(Color.FromArgb(35, 148, 163, 184)),
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(0, 0, 0, 7),
                Margin = new Thickness(0, 0, 0, 9)
            };
            Grid hdrGrid = new Grid();
            hdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            hdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _popoverTitleText = WidgetTheme.MakeSingleLineText("Telemetry", 12.2, FontWeights.Bold, WidgetTheme.BrushSoftWhite, WidgetTheme.FontUi);
            Grid.SetColumn(_popoverTitleText, 0);
            hdrGrid.Children.Add(_popoverTitleText);

            _popoverHeaderRightHost = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            Grid.SetColumn(_popoverHeaderRightHost, 1);
            hdrGrid.Children.Add(_popoverHeaderRightHost);

            hdrBorder.Child = hdrGrid;
            Grid.SetRow(hdrBorder, 0);
            cardGrid.Children.Add(hdrBorder);

            _popoverBodyScroll = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled
            };
            _popoverBodyHost = new StackPanel();
            _popoverBodyScroll.Content = _popoverBodyHost;
            Grid.SetRow(_popoverBodyScroll, 1);
            cardGrid.Children.Add(_popoverBodyScroll);

            _popoverCardBorder.Child = cardGrid;
            backdrop.Children.Add(_popoverCardBorder);
            return backdrop;
        }

        private void SyncPinAndVisibilityState()
        {
            if (!_isLlmEnabled)
            {
                _bottomRowHost.Visibility = Visibility.Collapsed;
                CloseAllPopovers();
                return;
            }

            _bottomRowHost.Visibility = Visibility.Visible;
            if (_isPinned)
            {
                _barBorder.Visibility = Visibility.Visible;
                _pullUpTagBorder.Visibility = Visibility.Collapsed;
                _collapsePeekBtn.Visibility = Visibility.Collapsed;
                _pinRotate.Angle = 0;
                _pinBtn.Background = WidgetTheme.FreezeBrush(Color.FromArgb(32, 56, 189, 248));
                _pinBtn.BorderBrush = WidgetTheme.FreezeBrush(Color.FromArgb(95, 56, 189, 248));
                _pinBtn.ToolTip = "Unpin bottom telemetry banner to hide it into the compact pull-up tag";
            }
            else if (_isPeekOpen)
            {
                _barBorder.Visibility = Visibility.Visible;
                _pullUpTagBorder.Visibility = Visibility.Collapsed;
                _collapsePeekBtn.Visibility = Visibility.Visible;
                _pinRotate.Angle = 35;
                _pinBtn.Background = WidgetTheme.FreezeBrush(Color.FromArgb(38, 251, 191, 36));
                _pinBtn.BorderBrush = WidgetTheme.FreezeBrush(Color.FromArgb(120, 251, 191, 36));
                _pinBtn.ToolTip = "Pin bottom telemetry banner permanently";
            }
            else
            {
                _barBorder.Visibility = Visibility.Collapsed;
                _pullUpTagBorder.Visibility = Visibility.Visible;
                CloseAllPopovers();
            }
        }

        private Border ResolvePillForKey(string key)
        {
            switch (key)
            {
                case "ctx": return _ctxPill;
                case "cpu": return _cpuPill;
                case "mem": return _memPill;
                case "disk": return _diskPill;
                case "gpu": return _gpuPill;
                case "pwr": return _pwrPill;
                default: return null;
            }
        }

        private void OpenOrTogglePopover(string key, Border anchorPill, bool forceOpen)
        {
            if (!forceOpen && string.Equals(_openCardKey, key, StringComparison.OrdinalIgnoreCase) &&
                _popoverBackdrop.Visibility == Visibility.Visible)
            {
                CloseAllPopovers();
                return;
            }

            _openCardKey = key;
            double targetWidth = key == "ctx" ? 480 : (key == "gpu" ? 600 : (key == "pwr" ? 736 : 640));
            _popoverCardBorder.Width = targetWidth;

            PositionCardAbovePill(anchorPill, targetWidth);
            _popoverBackdrop.Visibility = Visibility.Visible;
            RebuildOpenPopoverContent();

            if (_requestTelemetryRefresh != null)
            {
                _requestTelemetryRefresh(_selectedPowerRange, _powerZoomStartTs, _powerZoomEndTs, true);
            }
        }

        private void PositionCardAbovePill(Border pill, double cardWidth)
        {
            try
            {
                FrameworkElement hostParent = _popoverBackdrop.Parent as FrameworkElement;
                double hostW = hostParent != null && hostParent.ActualWidth > 300 ? hostParent.ActualWidth : 1600;
                double hostH = hostParent != null && hostParent.ActualHeight > 260 ? hostParent.ActualHeight : 820;
                _popoverCardBorder.MaxHeight = Math.Max(260, hostH - 120);

                if (pill != null && hostParent != null && pill.IsVisible)
                {
                    Point pt = pill.TransformToAncestor(hostParent).Transform(new Point(0, 0));
                    double maxLeft = Math.Max(10.0, hostW - cardWidth - 12.0);
                    double left = WidgetTheme.ClampSafe(pt.X, 10.0, maxLeft);
                    _popoverCardBorder.HorizontalAlignment = HorizontalAlignment.Left;
                    _popoverCardBorder.Margin = new Thickness(left, 12, 12, 6);
                    return;
                }
            }
            catch { }

            _popoverCardBorder.HorizontalAlignment = _openCardKey == "ctx" ? HorizontalAlignment.Left : HorizontalAlignment.Right;
            _popoverCardBorder.Margin = new Thickness(14, 12, 14, 6);
        }

        private void RebuildOpenPopoverContent()
        {
            if (_popoverBodyHost == null || _popoverHeaderRightHost == null) return;
            _popoverBodyHost.Children.Clear();
            _popoverHeaderRightHost.Children.Clear();

            WarmachineBannerTelemetrySnapshot snap = _lastSnap ?? new WarmachineBannerTelemetrySnapshot();
            bool light = UserDisplaySettings.Current.IsLightMode;
            bool useF = UserDisplaySettings.Current.UseFahrenheitTemp;

            if (_openCardKey == "ctx")
            {
                BuildContextPopoverCard(snap.Context ?? new LlmBannerContextStatusDto(), light);
            }
            else if (_openCardKey == "cpu")
            {
                BuildCpuPopoverCard(snap.Cpu ?? new CpuTelemetryCardDto(), light, useF);
            }
            else if (_openCardKey == "mem")
            {
                BuildMemoryPopoverCard(snap.Memory ?? new MemoryTelemetryCardDto(), light);
            }
            else if (_openCardKey == "disk")
            {
                BuildDiskPopoverCard(snap.Disk ?? new DiskTelemetryCardDto(), light, useF);
            }
            else if (_openCardKey == "gpu")
            {
                BuildGpuPopoverCard(snap.Gpu ?? new GpuTelemetryCardDto(), snap.Cpu ?? new CpuTelemetryCardDto(), light, useF);
            }
            else if (_openCardKey == "pwr")
            {
                BuildPowerPopoverCard(snap.Power ?? new PowerTelemetryReportDto(), light);
            }

            Button closeBtn = WidgetTheme.MakeTacticalButton("✕", GetSecondaryTextBrush(light), Brushes.Transparent, Brushes.Transparent, new Thickness(6, 1, 6, 1));
            closeBtn.MinHeight = 20;
            closeBtn.Margin = new Thickness(6, 0, 0, 0);
            closeBtn.Click += delegate { CloseAllPopovers(); };
            _popoverHeaderRightHost.Children.Add(closeBtn);
        }

        // =====================================================================
        // 1. CONTEXT WINDOW TRACKER POPOVER CARD
        // =====================================================================
        private void BuildContextPopoverCard(LlmBannerContextStatusDto ctx, bool light)
        {
            _popoverTitleText.Text = "📏 Context Window Tracker & Session Continuity";

            Border box = MakeInnerSubCard(light, true);
            StackPanel sp = new StackPanel();

            Grid topLine = MakeTwoColHeader(
                "ACTIVE CONTEXT USAGE",
                string.Format(CultureInfo.InvariantCulture, "{0:N0} / {1:N0} ({2:0.0}%){3}",
                    ctx.UsedTokens, Math.Max(1024, ctx.MaxTokens), ctx.UsedPct, ctx.IsProcessing ? " ⚡" : ""),
                GetSecondaryTextBrush(light),
                GetThresholdBrush(ctx.UsedPct, light));
            sp.Children.Add(topLine);
            sp.Children.Add(MakeProgressBar(ctx.UsedPct, GetThresholdBrush(ctx.UsedPct, light), 7, light));

            sp.Children.Add(MakeMetaLine(
                "Engine: " + (ctx.EngineDisplay ?? "Standby"),
                "Vault: " + (ctx.VaultStatusDisplay ?? "CNSA 2.0 Dual-PQC Sealed"),
                light));
            sp.Children.Add(MakeMetaLine(
                string.Format(CultureInfo.InvariantCulture, "Last Prompt: {0:N0} tok  ·  Last Reply: {1:N0} tok", ctx.LastPromptTokens, ctx.LastCompletionTokens),
                string.Format(CultureInfo.InvariantCulture, "Queries Completed: {0}", ctx.CompletedSweepsCount),
                light));

            if (!string.IsNullOrEmpty(ctx.ActiveActivityText))
            {
                sp.Children.Add(MakeMetaLine("Active Agent: " + ctx.ActiveActivityText, "Processing...", light));
            }

            box.Child = sp;
            _popoverBodyHost.Children.Add(box);

            TextBlock note = new TextBlock
            {
                Text = "Each Multi-Agent sweep executes in an isolated stateless forensic prompt window sealed into the CNSA 2.0 Post-Quantum Vault so token usage never overflows long-running autonomous defense.",
                FontFamily = WidgetTheme.FontUi,
                FontSize = 11.0,
                Foreground = GetSecondaryTextBrush(light),
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 6, 0, 8)
            };
            _popoverBodyHost.Children.Add(note);

            Button resetBtn = WidgetTheme.MakeTacticalButton(
                "↺ Reset Session Context Counter",
                GetCyanBrush(light),
                WidgetTheme.FreezeBrush(Color.FromArgb(36, 56, 189, 248)),
                GetCyanBrush(light),
                new Thickness(12, 5, 12, 5));
            resetBtn.HorizontalAlignment = HorizontalAlignment.Left;
            resetBtn.Click += delegate
            {
                if (_requestResetContextCounter != null) _requestResetContextCounter();
            };
            _popoverBodyHost.Children.Add(resetBtn);
        }

        // =====================================================================
        // 2. INSTALLED CPU & PER-THREAD TELEMETRY POPOVER CARD
        // =====================================================================
        private void BuildCpuPopoverCard(CpuTelemetryCardDto cpu, bool light, bool useF)
        {
            string sockPrefix = cpu.PopulatedSockets > 1 ? (cpu.PopulatedSockets + "x ") : "";
            _popoverTitleText.Text = string.Format(CultureInfo.InvariantCulture, "{0}{1} ({2}C / {3}T)",
                sockPrefix, cpu.ModelName ?? "Processor", cpu.PhysicalCores, cpu.LogicalThreads);

            Border mainCard = MakeInnerSubCard(light, true);
            StackPanel sp = new StackPanel();
            sp.Children.Add(MakeTwoColHeader(
                string.Format(CultureInfo.InvariantCulture, "{0} · {1} Socket{2} · {3} Cores / {4} Threads",
                    cpu.Architecture ?? "x64",
                    cpu.PopulatedSockets,
                    cpu.PopulatedSockets == 1 ? "" : "s",
                    cpu.PhysicalCores,
                    cpu.LogicalThreads),
                string.Format(CultureInfo.InvariantCulture, "{0:0.0}% Total", cpu.TotalUtilPct),
                GetPrimaryTextBrush(light),
                GetThresholdBrush(cpu.TotalUtilPct, light)));
            sp.Children.Add(MakeProgressBar(cpu.TotalUtilPct, GetCyanBrush(light), 6, light));

            string curGhz = cpu.CurrentMhz > 0 ? string.Format(CultureInfo.InvariantCulture, "{0:0.00} GHz", cpu.CurrentMhz / 1000.0) : "--";
            string maxGhz = cpu.MaxMhz > 0 ? string.Format(CultureInfo.InvariantCulture, " / {0:0.00} GHz max", cpu.MaxMhz / 1000.0) : "";
            string tempPart = cpu.PackageTempC.HasValue ? (" | Temp: " + FormatTemperature(cpu.PackageTempC.Value, useF)) : "";
            sp.Children.Add(MakeMetaLine(
                "Clock: " + curGhz + maxGhz + tempPart,
                !string.IsNullOrEmpty(cpu.SocketType) ? ("Package: " + cpu.SocketType) : ("Vendor: " + (cpu.Vendor ?? "")),
                light));

            if (!string.IsNullOrEmpty(cpu.CachesSummary) || !string.IsNullOrEmpty(cpu.FeaturesSummary))
            {
                sp.Children.Add(MakeMetaLine(
                    !string.IsNullOrEmpty(cpu.CachesSummary) ? ("Cache: " + cpu.CachesSummary) : "",
                    !string.IsNullOrEmpty(cpu.FeaturesSummary) ? ("ISA: " + cpu.FeaturesSummary) : "",
                    light));
            }
            mainCard.Child = sp;
            _popoverBodyHost.Children.Add(mainCard);

            if (cpu.Cores != null && cpu.Cores.Count > 0)
            {
                _popoverBodyHost.Children.Add(MakeSectionHeader(
                    string.Format(CultureInfo.InvariantCulture, "LOGICAL THREADS ({0})", cpu.Cores.Count),
                    "LIVE LOAD & CLOCK",
                    light));

                WrapPanel coreGrid = new WrapPanel();
                for (int i = 0; i < cpu.Cores.Count; i++)
                {
                    CpuLogicalCoreSampleDto c = cpu.Cores[i];
                    Border cell = new Border
                    {
                        Width = 94,
                        Background = WidgetTheme.FreezeBrush(light ? Color.FromRgb(241, 245, 249) : Color.FromArgb(14, 255, 255, 255)),
                        BorderBrush = WidgetTheme.FreezeBrush(light ? Color.FromRgb(203, 213, 225) : Color.FromArgb(24, 255, 255, 255)),
                        BorderThickness = new Thickness(1),
                        CornerRadius = new CornerRadius(4),
                        Padding = new Thickness(6, 4, 6, 4),
                        Margin = new Thickness(0, 0, 5, 5)
                    };
                    StackPanel csp = new StackPanel();
                    csp.Children.Add(MakeTwoColHeader(
                        "T" + c.Id,
                        string.Format(CultureInfo.InvariantCulture, "{0:0.0}%", c.UtilPct),
                        GetPrimaryTextBrush(light),
                        GetThresholdBrush(c.UtilPct, light)));
                    csp.Children.Add(MakeProgressBar(c.UtilPct, GetCyanBrush(light), 3.5, light));
                    TextBlock mhzTb = WidgetTheme.MakeSingleLineText(
                        c.Mhz > 0 ? string.Format(CultureInfo.InvariantCulture, "{0:0.00} GHz", c.Mhz / 1000.0) : "--",
                        9.2, FontWeights.Normal, GetMutedBrush(light), WidgetTheme.FontMono);
                    csp.Children.Add(mhzTb);
                    cell.Child = csp;
                    coreGrid.Children.Add(cell);
                }
                _popoverBodyHost.Children.Add(coreGrid);
            }
        }

        // =====================================================================
        // 3. INSTALLED MEMORY & DIMM MODULES POPOVER CARD
        // =====================================================================
        private void BuildMemoryPopoverCard(MemoryTelemetryCardDto mem, bool light)
        {
            string slotStr = mem.SlotsTotal > 0
                ? string.Format(CultureInfo.InvariantCulture, " · {0}/{1} Slots", mem.SlotsPopulated, mem.SlotsTotal)
                : "";
            _popoverTitleText.Text = string.Format(CultureInfo.InvariantCulture,
                "Memory Telemetry — {0} {1} {2} (Max {3}{4})",
                mem.InstalledIec, mem.MemType, mem.MemStyle, mem.MaxCapacityIec, slotStr);

            // Card 1: Installed Physical Capacity vs System Max
            Border capCard = MakeInnerSubCard(light, true);
            StackPanel capSp = new StackPanel();
            capSp.Children.Add(MakeTwoColHeader(
                "Installed Physical Capacity vs System Max",
                string.Format(CultureInfo.InvariantCulture, "{0} / {1} ({2:0.0}%)", mem.InstalledIec, mem.MaxCapacityIec, mem.CapacityInstalledPct),
                GetPrimaryTextBrush(light),
                GetCyanBrush(light)));
            capSp.Children.Add(MakeProgressBar(Math.Max(2.0, mem.CapacityInstalledPct), GetCyanBrush(light), 6, light));

            string spdTxt = mem.SpeedMts > 0
                ? string.Format(CultureInfo.InvariantCulture, "{0} MT/s{1}", mem.SpeedMts,
                    (mem.RatedSpeedMts > 0 && mem.RatedSpeedMts != mem.SpeedMts) ? (" (" + mem.RatedSpeedMts + " rated)") : "")
                : "--";
            capSp.Children.Add(MakeMetaLine(
                string.Format(CultureInfo.InvariantCulture, "Type & Style: {0} · {1} ({2})", mem.MemType, mem.MemStyle, spdTxt),
                "Headroom: +" + mem.HeadroomIec,
                light));
            capSp.Children.Add(MakeMetaLine(
                "Installed Model: " + (mem.PrimaryModel ?? "System RAM"),
                string.Format(CultureInfo.InvariantCulture, "Slots: {0} / {1} ({2} open)", mem.SlotsPopulated, mem.SlotsTotal, mem.SlotsEmpty),
                light));
            capSp.Children.Add(MakeMetaLine(
                "ECC: " + (mem.EccMode ?? "Non-ECC"),
                (mem.MaxCapacityNote ?? "") + (!string.IsNullOrEmpty(mem.BoardModel) ? (" · Board: " + mem.BoardModel) : ""),
                light));
            capCard.Child = capSp;
            _popoverBodyHost.Children.Add(capCard);

            // Card 2: Live OS Memory & Pagefile/Swap Utilization
            Border liveCard = MakeInnerSubCard(light, false);
            StackPanel liveSp = new StackPanel();
            liveSp.Children.Add(MakeTwoColHeader(
                string.Format(CultureInfo.InvariantCulture, "Live OS Memory Utilization ({0} Usable)", mem.UsableIec),
                string.Format(CultureInfo.InvariantCulture, "{0} Used ({1:0.0}%)", mem.UsedIec, mem.UsedPct),
                GetPrimaryTextBrush(light),
                GetThresholdBrush(mem.UsedPct, light)));
            liveSp.Children.Add(MakeProgressBar(mem.UsedPct, GetThresholdBrush(mem.UsedPct, light), 5.5, light));
            liveSp.Children.Add(MakeMetaLine(
                "Available: " + mem.AvailIec,
                string.Format(CultureInfo.InvariantCulture, "Pagefile/Swap: {0} / {1} ({2:0.0}%)", mem.SwapUsedIec, mem.SwapTotalIec, mem.SwapPct),
                light));
            liveCard.Child = liveSp;
            _popoverBodyHost.Children.Add(liveCard);

            // Installed DIMM Modules 2-Column Grid
            if (mem.Modules != null && mem.Modules.Count > 0)
            {
                _popoverBodyHost.Children.Add(MakeSectionHeader(
                    string.Format(CultureInfo.InvariantCulture, "INSTALLED MEMORY MODULES ({0} OF {1} SLOTS)", mem.SlotsPopulated, mem.SlotsTotal),
                    mem.InstalledIec + " / " + mem.MaxCapacityIec + " MAX",
                    light));

                Grid modGrid = MakeTwoColumnUniformGrid(mem.Modules.Count);
                for (int i = 0; i < mem.Modules.Count; i++)
                {
                    DimmModuleCardDto m = mem.Modules[i];
                    Border mc = MakeInnerSubCard(light, false);
                    mc.Margin = new Thickness(i % 2 == 0 ? 0 : 4, 0, i % 2 == 0 ? 4 : 0, 6);
                    StackPanel msp = new StackPanel();
                    string slotTitle = "📗 " + m.Slot + (!string.IsNullOrEmpty(m.Bank) ? (" (" + m.Bank + ")") : "");
                    msp.Children.Add(MakeTwoColHeader(slotTitle, m.SizeIec, GetPrimaryTextBrush(light), GetCyanBrush(light)));
                    msp.Children.Add(WidgetTheme.MakeSingleLineText(m.ModelLabel, 10.6, FontWeights.SemiBold, GetPrimaryTextBrush(light), WidgetTheme.FontMono));
                    msp.Children.Add(MakeMetaLine(
                        m.MemType + " · " + m.Style,
                        m.ConfiguredSpeedMts > 0 ? (m.ConfiguredSpeedMts + " MT/s") : "",
                        light));
                    mc.Child = msp;
                    PlaceInTwoColGrid(modGrid, mc, i);
                }
                _popoverBodyHost.Children.Add(modGrid);
            }
        }

        // =====================================================================
        // 4. INSTALLED STORAGE, VOLUMES & RAID POPOVER CARD
        // =====================================================================
        private void BuildDiskPopoverCard(DiskTelemetryCardDto disk, bool light, bool useF)
        {
            _popoverTitleText.Text = string.Format(CultureInfo.InvariantCulture,
                "Storage & RAID Telemetry — {0} {1} ({2} / {3} Raw)",
                disk.DriveCount, disk.DriveCount == 1 ? "Drive" : "Drives", disk.RawTotalIec, disk.RawTotalSi);

            _popoverBodyHost.Children.Add(MakeSectionHeader(
                "RAID / STORAGE SPACES CONFIGURATION",
                disk.RaidArrays.Count > 0 ? (disk.RaidArrays.Count + " ARRAY(S)") : "NO RAID",
                light));

            if (disk.RaidArrays.Count > 0)
            {
                for (int i = 0; i < disk.RaidArrays.Count; i++)
                {
                    StorageRaidArrayDto r = disk.RaidArrays[i];
                    Border rc = MakeInnerSubCard(light, true);
                    StackPanel rsp = new StackPanel();
                    rsp.Children.Add(MakeTwoColHeader(
                        "🛡️ " + r.Name + " — " + r.Level,
                        r.Healthy ? "OPTIMAL" : "DEGRADED",
                        GetPrimaryTextBrush(light),
                        r.Healthy ? GetGreenBrush(light) : GetRedBrush(light)));
                    rsp.Children.Add(MakeMetaLine("Capacity: " + r.SizeIec + " (" + r.SizeSi + ")", "State: " + r.State, light));
                    rsp.Children.Add(MakeMetaLine("Members: " + r.MembersSummary, "", light));
                    rc.Child = rsp;
                    _popoverBodyHost.Children.Add(rc);
                }
            }
            else
            {
                Border noRaid = MakeInnerSubCard(light, false);
                noRaid.Child = WidgetTheme.MakeSingleLineText(
                    "RAID Configuration: None detected (Standalone Physical Drives)",
                    10.5, FontWeights.Normal, GetSecondaryTextBrush(light), WidgetTheme.FontMono);
                _popoverBodyHost.Children.Add(noRaid);
            }

            if (disk.Volumes.Count > 0)
            {
                _popoverBodyHost.Children.Add(MakeSectionHeader(
                    string.Format(CultureInfo.InvariantCulture, "LOGICAL VOLUMES & FILESYSTEMS ({0})", disk.Volumes.Count),
                    "USED / CAPACITY",
                    light));
                Grid volGrid = MakeTwoColumnUniformGrid(disk.Volumes.Count);
                for (int i = 0; i < disk.Volumes.Count; i++)
                {
                    LogicalVolumeCardDto v = disk.Volumes[i];
                    Border vc = MakeInnerSubCard(light, false);
                    vc.Margin = new Thickness(i % 2 == 0 ? 0 : 4, 0, i % 2 == 0 ? 4 : 0, 6);
                    StackPanel vsp = new StackPanel();
                    string mountLbl = v.Mount + (!string.IsNullOrEmpty(v.FsType) ? (" (" + v.FsType + ")") : "");
                    vsp.Children.Add(MakeTwoColHeader(
                        mountLbl,
                        string.Format(CultureInfo.InvariantCulture, "{0:0.0}% Used", v.UsedPct),
                        GetPrimaryTextBrush(light),
                        GetThresholdBrush(v.UsedPct, light)));
                    vsp.Children.Add(MakeProgressBar(v.UsedPct, GetThresholdBrush(v.UsedPct, light), 5.5, light));
                    vsp.Children.Add(MakeMetaLine(v.UsedIec + " / " + v.TotalIec, v.AvailIec + " free", light));
                    vc.Child = vsp;
                    PlaceInTwoColGrid(volGrid, vc, i);
                }
                _popoverBodyHost.Children.Add(volGrid);
            }

            if (disk.Drives.Count > 0)
            {
                _popoverBodyHost.Children.Add(MakeSectionHeader(
                    string.Format(CultureInfo.InvariantCulture, "PHYSICAL DRIVES ({0})", disk.Drives.Count),
                    "RAW TOTAL: " + disk.RawTotalIec + " (" + disk.RawTotalSi + ")",
                    light));
                Grid drvGrid = MakeTwoColumnUniformGrid(disk.Drives.Count);
                for (int i = 0; i < disk.Drives.Count; i++)
                {
                    PhysicalDriveCardDto d = disk.Drives[i];
                    Border dc = MakeInnerSubCard(light, false);
                    dc.Margin = new Thickness(i % 2 == 0 ? 0 : 4, 0, i % 2 == 0 ? 4 : 0, 6);
                    StackPanel dsp = new StackPanel();
                    dsp.Children.Add(MakeTwoColHeader(
                        "💽 " + d.DeviceName + " [" + d.MediaType + "]",
                        d.SizeIec + " (" + d.SizeSi + ")",
                        GetPrimaryTextBrush(light),
                        GetCyanBrush(light)));
                    dsp.Children.Add(WidgetTheme.MakeSingleLineText(d.Model, 10.6, FontWeights.SemiBold, GetPrimaryTextBrush(light), WidgetTheme.FontMono));
                    string stPart = (d.TempC.HasValue ? (FormatTemperature(d.TempC.Value, useF) + " · ") : "") + d.State;
                    dsp.Children.Add(MakeMetaLine("Role: " + d.RoleSummary, stPart, light));
                    dc.Child = dsp;
                    PlaceInTwoColGrid(drvGrid, dc, i);
                }
                _popoverBodyHost.Children.Add(drvGrid);
            }
        }

        // =====================================================================
        // 5. INSTALLED GPU / ACCELERATOR TELEMETRY POPOVER CARD
        // =====================================================================
        private void BuildGpuPopoverCard(GpuTelemetryCardDto gpu, CpuTelemetryCardDto cpu, bool light, bool useF)
        {
            if (gpu.Count == 0 || gpu.Devices.Count == 0)
            {
                _popoverTitleText.Text = "CPU Inference Mode";
                Border info = MakeInnerSubCard(light, false);
                info.Child = WidgetTheme.MakeSingleLineText(
                    string.Format(CultureInfo.InvariantCulture, "Running in CPU inference mode ({0} · {1} logical threads).",
                        cpu.Architecture ?? "x64", cpu.LogicalThreads),
                    11.0, FontWeights.Normal, GetSecondaryTextBrush(light), WidgetTheme.FontMono);
                _popoverBodyHost.Children.Add(info);
                return;
            }

            _popoverTitleText.Text = string.Format(CultureInfo.InvariantCulture,
                "{0}x {1} Telemetry ({2:0.0} GB VRAM)",
                gpu.Count, string.IsNullOrEmpty(gpu.ModelLabel) ? "GPU" : gpu.ModelLabel, gpu.VramTotalGb);

            Grid gGrid = MakeTwoColumnUniformGrid(gpu.Devices.Count);
            for (int i = 0; i < gpu.Devices.Count; i++)
            {
                GpuDeviceCardDto d = gpu.Devices[i];
                Border gc = MakeInnerSubCard(light, true);
                gc.Margin = new Thickness(i % 2 == 0 ? 0 : 4, 0, i % 2 == 0 ? 4 : 0, 6);
                StackPanel gsp = new StackPanel();
                gsp.Children.Add(MakeTwoColHeader(
                    d.Name,
                    string.Format(CultureInfo.InvariantCulture, "{0:0.0}% VRAM", d.VramPct),
                    GetPrimaryTextBrush(light),
                    GetThresholdBrush(d.VramPct, light)));
                gsp.Children.Add(MakeProgressBar(d.VramPct, GetCyanBrush(light), 5.5, light));

                string tempTxt = d.TempC.HasValue ? FormatTemperature(d.TempC.Value, useF) : "N/A";
                string pwrTxt = d.PowerWatts.HasValue ? string.Format(CultureInfo.InvariantCulture, "{0:0.0}W", d.PowerWatts.Value) : "N/A";
                gsp.Children.Add(MakeMetaLine(
                    string.Format(CultureInfo.InvariantCulture, "{0:N0} MB / {1:N0} MB", d.VramUsedMb, d.VramTotalMb),
                    string.Format(CultureInfo.InvariantCulture, "Load: {0:0.0}% | {1} | {2}", d.UtilPct, tempTxt, pwrTxt),
                    light));
                if (!string.IsNullOrEmpty(d.DriverVersion))
                {
                    gsp.Children.Add(MakeMetaLine(
                        "Driver: " + d.DriverVersion,
                        d.PowerLimitWatts.HasValue && d.PowerLimitWatts.Value > 0 ? string.Format(CultureInfo.InvariantCulture, "TDP Limit: {0:0}W", d.PowerLimitWatts.Value) : "",
                        light));
                }
                gc.Child = gsp;
                PlaceInTwoColGrid(gGrid, gc, i);
            }
            _popoverBodyHost.Children.Add(gGrid);
        }

        // =====================================================================
        // 6. CURRENT & 30-DAY HISTORICAL POWER REPORT WINDOW CARD
        // =====================================================================
        private void BuildPowerPopoverCard(PowerTelemetryReportDto pwr, bool light)
        {
            string shortMeter = (pwr.MeterSource ?? "Live").IndexOf("GPU", StringComparison.OrdinalIgnoreCase) >= 0
                ? "GPU SMI + CPU"
                : (pwr.MeterSource ?? "CPU TDP");
            _popoverTitleText.Text = "⚡ System Power & PSU Telemetry  ·  " + shortMeter;

            // Timeframe selector bar in header right (30 min, 1hr, 4hr, 12hr, 1D, 1Week, 1M)
            Border tfBar = new Border
            {
                Background = WidgetTheme.FreezeBrush(light ? Color.FromRgb(226, 232, 240) : Color.FromRgb(15, 23, 42)),
                BorderBrush = WidgetTheme.FreezeBrush(Color.FromArgb(75, 56, 189, 248)),
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(2)
            };
            StackPanel tfRow = new StackPanel { Orientation = Orientation.Horizontal };
            for (int i = 0; i < PowerRangeKeys.Length; i++)
            {
                string rk = PowerRangeKeys[i];
                bool active = string.Equals(_selectedPowerRange, rk, StringComparison.OrdinalIgnoreCase);
                Button tb = WidgetTheme.MakeTacticalButton(
                    PowerRangeLabels[i],
                    active ? GetCyanBrush(light) : GetSecondaryTextBrush(light),
                    active ? WidgetTheme.FreezeBrush(Color.FromArgb(55, 56, 189, 248)) : Brushes.Transparent,
                    active ? GetCyanBrush(light) : Brushes.Transparent,
                    new Thickness(6, 2, 6, 2));
                tb.MinHeight = 20;
                tb.Click += delegate
                {
                    _selectedPowerRange = rk;
                    _powerZoomStartTs = 0;
                    _powerZoomEndTs = 0;
                    UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s) { s.PowerHistoryRange = rk; }, false);
                    if (_requestTelemetryRefresh != null) _requestTelemetryRefresh(_selectedPowerRange, 0, 0, true);
                };
                tfRow.Children.Add(tb);
            }
            tfBar.Child = tfRow;
            _popoverHeaderRightHost.Children.Add(tfBar);

            // Top 2-Column Summary Grid (Card 1: Live Draw & Sparkline | Card 2: % of PSU Capacity Bullet + Arc Gauge)
            Grid topGrid = new Grid { Margin = new Thickness(0, 0, 0, 8) };
            topGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.05, GridUnitType.Star) });
            topGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.0, GridUnitType.Star) });

            // Card 1: Wattage (W) Live Draw + High-Res Sparkline
            Border liveCard = MakeInnerSubCard(light, false);
            liveCard.Margin = new Thickness(0, 0, 5, 0);
            StackPanel lcSp = new StackPanel();
            double delta = pwr.DeltaVsAvgWatts;
            string deltaTxt = Math.Abs(delta) <= 4.0
                ? "Steady vs avg"
                : (delta > 0 ? string.Format(CultureInfo.InvariantCulture, "+{0:0}W vs avg", delta) : string.Format(CultureInfo.InvariantCulture, "{0:0}W vs avg", delta));
            Brush deltaBr = Math.Abs(delta) <= 4.0 ? GetSecondaryTextBrush(light) : (delta > 0 ? GetAmberBrush(light) : GetGreenBrush(light));
            lcSp.Children.Add(MakeTwoColHeader("WATTAGE (W) · LIVE DRAW & SPARKLINE", deltaTxt, GetSecondaryTextBrush(light), deltaBr));

            Grid midLive = new Grid { Margin = new Thickness(0, 3, 0, 5) };
            midLive.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            midLive.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            StackPanel bigLeft = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 10, 0) };
            bigLeft.Children.Add(WidgetTheme.MakeSingleLineText(
                string.Format(CultureInfo.InvariantCulture, "{0:N0} W", Math.Round(pwr.CurrentWatts)),
                22.0, FontWeights.ExtraBold, GetPrimaryTextBrush(light), WidgetTheme.FontMono));
            bigLeft.Children.Add(WidgetTheme.MakeSingleLineText(
                pwr.GpuWatts > 0
                    ? string.Format(CultureInfo.InvariantCulture, "GPU: {0:0}W · CPU/Sys: {1:0}W", pwr.GpuWatts, pwr.SystemWatts)
                    : string.Format(CultureInfo.InvariantCulture, "CPU/Sys Draw: {0:0}W", pwr.CurrentWatts),
                10.0, FontWeights.Normal, GetSecondaryTextBrush(light), WidgetTheme.FontMono));
            Grid.SetColumn(bigLeft, 0);
            midLive.Children.Add(bigLeft);

            Canvas sparkCanvas = BuildSparklineCanvas(pwr.SparklineWatts, 188, 46, light);
            sparkCanvas.HorizontalAlignment = HorizontalAlignment.Right;
            Grid.SetColumn(sparkCanvas, 1);
            midLive.Children.Add(sparkCanvas);
            lcSp.Children.Add(midLive);

            lcSp.Children.Add(MakeMetaLine(
                string.Format(CultureInfo.InvariantCulture, "Peak: {0:0}W · Avg: {1:0}W · Min: {2:0}W", pwr.PeakWatts, pwr.AvgWatts, pwr.MinWatts),
                string.Format(CultureInfo.InvariantCulture, "Energy: {0:0.000} kWh", pwr.EnergyKwh),
                light));
            liveCard.Child = lcSp;
            Grid.SetColumn(liveCard, 0);
            topGrid.Children.Add(liveCard);

            // Card 2: Wattage (% of PSU Capacity) Bullet + Semi-Circular Arc Gauge + PSU Override
            Border psuCard = MakeInnerSubCard(light, false);
            psuCard.Margin = new Thickness(5, 0, 0, 0);
            StackPanel psuSp = new StackPanel();
            string psuStatus = pwr.PsuPct >= 85.0 ? "HIGH LOAD (>85%)" : (pwr.PsuPct >= 65.0 ? "ELEVATED (65-85%)" : "OPTIMAL (<65%)");
            Brush psuBrush = GetPsuBrush(pwr.PsuPct, light);
            psuSp.Children.Add(MakeTwoColHeader("WATTAGE (% OF PSU CAPACITY)", psuStatus, GetSecondaryTextBrush(light), psuBrush));

            Grid midPsu = new Grid { Margin = new Thickness(0, 2, 0, 4) };
            midPsu.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            midPsu.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            StackPanel psuNums = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            psuNums.Children.Add(WidgetTheme.MakeSingleLineText(
                string.Format(CultureInfo.InvariantCulture, "{0:0.0}%", pwr.PsuPct),
                21.0, FontWeights.ExtraBold, psuBrush, WidgetTheme.FontMono));
            psuNums.Children.Add(WidgetTheme.MakeSingleLineText(
                string.Format(CultureInfo.InvariantCulture, "{0:N0} W of {1:N0} W PSU", Math.Round(pwr.CurrentWatts), pwr.PsuCapacityWatts),
                10.0, FontWeights.Normal, GetSecondaryTextBrush(light), WidgetTheme.FontMono));
            Grid.SetColumn(psuNums, 0);
            midPsu.Children.Add(psuNums);

            Canvas arcGauge = BuildSemiCircleArcGauge(pwr.PsuPct, psuBrush, light);
            Grid.SetColumn(arcGauge, 1);
            midPsu.Children.Add(arcGauge);
            psuSp.Children.Add(midPsu);

            psuSp.Children.Add(BuildPsuBulletBar(pwr.PsuPct, pwr.PeakPsuPct, psuBrush, light));

            Grid psuFooter = new Grid { Margin = new Thickness(0, 4, 0, 0) };
            psuFooter.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            psuFooter.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            TextBlock psuSrcTb = WidgetTheme.MakeSingleLineText(
                string.Format(CultureInfo.InvariantCulture, "PSU: {0}W ({1})", pwr.PsuCapacityWatts, pwr.PsuSource == "custom" ? "Custom Override" : "Auto-Sized TDP"),
                9.8, FontWeights.Normal, GetSecondaryTextBrush(light), WidgetTheme.FontMono);
            Grid.SetColumn(psuSrcTb, 0);
            psuFooter.Children.Add(psuSrcTb);

            Button editPsuBtn = WidgetTheme.MakeTacticalButton("⚙ PSU W", GetSecondaryTextBrush(light), Brushes.Transparent, WidgetTheme.BrushBorder, new Thickness(6, 1, 6, 1));
            editPsuBtn.MinHeight = 19;
            editPsuBtn.Click += delegate
            {
                _psuEditorOpen = !_psuEditorOpen;
                RebuildOpenPopoverContent();
            };
            Grid.SetColumn(editPsuBtn, 1);
            psuFooter.Children.Add(editPsuBtn);
            psuSp.Children.Add(psuFooter);

            if (_psuEditorOpen)
            {
                StackPanel edRow = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 5, 0, 0) };
                TextBox psuBox = new TextBox
                {
                    Width = 96,
                    Height = 22,
                    Text = pwr.PsuCapacityWatts.ToString(CultureInfo.InvariantCulture),
                    FontFamily = WidgetTheme.FontMono,
                    FontSize = 10.5,
                    Background = WidgetTheme.BrushInputBg,
                    Foreground = GetPrimaryTextBrush(light),
                    BorderBrush = GetCyanBrush(light),
                    BorderThickness = new Thickness(1),
                    Padding = new Thickness(5, 2, 5, 2),
                    MaxLength = 6
                };
                edRow.Children.Add(psuBox);

                Button savePsu = WidgetTheme.MakeTacticalButton("Save", GetGreenBrush(light), Brushes.Transparent, GetGreenBrush(light), new Thickness(7, 1, 7, 1));
                savePsu.MinHeight = 22;
                savePsu.Margin = new Thickness(5, 0, 4, 0);
                savePsu.Click += delegate
                {
                    int parsedW;
                    if (int.TryParse((psuBox.Text ?? "").Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out parsedW) && parsedW >= 100 && parsedW <= 50000)
                    {
                        _psuEditorOpen = false;
                        UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s) { s.CustomPsuWatts = parsedW; }, false);
                        if (_requestTelemetryRefresh != null) _requestTelemetryRefresh(_selectedPowerRange, _powerZoomStartTs, _powerZoomEndTs, true);
                    }
                };
                edRow.Children.Add(savePsu);

                Button autoPsu = WidgetTheme.MakeTacticalButton("Auto", GetSecondaryTextBrush(light), Brushes.Transparent, WidgetTheme.BrushBorder, new Thickness(7, 1, 7, 1));
                autoPsu.MinHeight = 22;
                autoPsu.Click += delegate
                {
                    _psuEditorOpen = false;
                    UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s) { s.CustomPsuWatts = 0; }, false);
                    if (_requestTelemetryRefresh != null) _requestTelemetryRefresh(_selectedPowerRange, _powerZoomStartTs, _powerZoomEndTs, true);
                };
                edRow.Children.Add(autoPsu);
                psuSp.Children.Add(edRow);
            }

            psuCard.Child = psuSp;
            Grid.SetColumn(psuCard, 1);
            topGrid.Children.Add(psuCard);
            _popoverBodyHost.Children.Add(topGrid);

            // Card 3: Wattage (Historical) Interactive Time-Series Chart
            Border histCard = MakeInnerSubCard(light, false);
            StackPanel hsp = new StackPanel();

            Grid histHdr = new Grid { Margin = new Thickness(0, 0, 0, 6) };
            histHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            histHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            StackPanel titleLeft = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            titleLeft.Children.Add(WidgetTheme.MakeSingleLineText(
                pwr.IsZoomed ? "WATTAGE (HISTORICAL) — ZOOMED WINDOW" : ("WATTAGE (HISTORICAL) — " + DescribeRangeLabel(_selectedPowerRange).ToUpperInvariant()),
                10.4, FontWeights.Bold, GetPrimaryTextBrush(light), WidgetTheme.FontMono));

            if (pwr.IsZoomed)
            {
                Button resetZoomBtn = WidgetTheme.MakeTacticalButton("↺ Reset Zoom", GetAmberBrush(light), Brushes.Transparent, GetAmberBrush(light), new Thickness(7, 1, 7, 1));
                resetZoomBtn.MinHeight = 19;
                resetZoomBtn.Margin = new Thickness(8, 0, 0, 0);
                resetZoomBtn.Click += delegate
                {
                    _powerZoomStartTs = 0;
                    _powerZoomEndTs = 0;
                    if (_requestTelemetryRefresh != null) _requestTelemetryRefresh(_selectedPowerRange, 0, 0, true);
                };
                titleLeft.Children.Add(resetZoomBtn);
            }
            Grid.SetColumn(titleLeft, 0);
            histHdr.Children.Add(titleLeft);

            StackPanel legendRow = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            legendRow.Children.Add(BuildSeriesTogglePill("Peak W", Color.FromRgb(251, 191, 36), _showPeakSeries, light, delegate
            {
                _showPeakSeries = !_showPeakSeries;
                RebuildOpenPopoverContent();
            }));
            legendRow.Children.Add(BuildSeriesTogglePill("GPU %", Color.FromRgb(74, 222, 128), _showGpuSeries, light, delegate
            {
                _showGpuSeries = !_showGpuSeries;
                RebuildOpenPopoverContent();
            }));
            legendRow.Children.Add(BuildSeriesTogglePill("CPU %", Color.FromRgb(192, 132, 252), _showCpuSeries, light, delegate
            {
                _showCpuSeries = !_showCpuSeries;
                RebuildOpenPopoverContent();
            }));
            Grid.SetColumn(legendRow, 1);
            histHdr.Children.Add(legendRow);
            hsp.Children.Add(histHdr);

            hsp.Children.Add(BuildHistoricalPowerChart(pwr, 696, 198, light));
            hsp.Children.Add(MakeMetaLine(
                "Rolling 30-day (1-month) local retention · Drag horizontally on chart to zoom into spikes",
                string.Format(CultureInfo.InvariantCulture, "{0:N0} samples ({1}s resolution)", pwr.SampleCount, pwr.BucketSeconds),
                light));

            histCard.Child = hsp;
            _popoverBodyHost.Children.Add(histCard);
        }

        private FrameworkElement BuildHistoricalPowerChart(PowerTelemetryReportDto pwr, double w, double h, bool light)
        {
            List<PowerHistoryPointDto> series = pwr.Series ?? new List<PowerHistoryPointDto>();
            Grid host = new Grid { Width = w, Height = h, ClipToBounds = true };
            Canvas canvas = new Canvas
            {
                Width = w,
                Height = h,
                Background = Brushes.Transparent,
                Cursor = Cursors.Cross
            };
            host.Children.Add(canvas);

            if (series.Count == 0)
            {
                TextBlock empty = WidgetTheme.MakeSingleLineText("Collecting initial power history samples...", 10.8, FontWeights.Normal, GetSecondaryTextBrush(light), WidgetTheme.FontMono);
                empty.HorizontalAlignment = HorizontalAlignment.Center;
                empty.VerticalAlignment = VerticalAlignment.Center;
                host.Children.Add(empty);
                return host;
            }

            double padL = 46;
            double padR = 36;
            double padT = 12;
            double padB = 24;
            double plotW = w - padL - padR;
            double plotH = h - padT - padB;

            long tMin = series[0].TsUnix;
            long tMax = series.Count > 1 ? series[series.Count - 1].TsUnix : (tMin + 60);
            double tSpan = Math.Max(10.0, (double)(tMax - tMin));

            double maxDataW = 50.0;
            for (int i = 0; i < series.Count; i++)
            {
                if (series[i].AvgWatts > maxDataW) maxDataW = series[i].AvgWatts;
                if (_showPeakSeries && series[i].MaxWatts > maxDataW) maxDataW = series[i].MaxWatts;
            }
            double yMaxW = Math.Ceiling((maxDataW * 1.15) / 50.0) * 50.0;

            // 4 Horizontal Gridlines
            double[] fracs = new double[] { 0.0, 0.33, 0.66, 1.0 };
            for (int i = 0; i < fracs.Length; i++)
            {
                double f = fracs[i];
                double wv = Math.Round(f * yMaxW);
                double y = padT + plotH - ((wv / yMaxW) * plotH);
                Line gl = new Line
                {
                    X1 = padL, Y1 = y, X2 = w - padR, Y2 = y,
                    Stroke = WidgetTheme.FreezeBrush(Color.FromArgb(light ? (byte)65 : (byte)32, 148, 163, 184)),
                    StrokeThickness = 1
                };
                canvas.Children.Add(gl);

                TextBlock lLbl = WidgetTheme.MakeSingleLineText(wv.ToString("0", CultureInfo.InvariantCulture) + "W", 9.2, FontWeights.Normal, GetSecondaryTextBrush(light), WidgetTheme.FontMono);
                Canvas.SetLeft(lLbl, 2);
                Canvas.SetTop(lLbl, y - 7);
                canvas.Children.Add(lLbl);

                TextBlock rLbl = WidgetTheme.MakeSingleLineText(Math.Round(f * 100.0).ToString("0", CultureInfo.InvariantCulture) + "%", 8.8, FontWeights.Normal, GetMutedBrush(light), WidgetTheme.FontMono);
                Canvas.SetLeft(rLbl, w - padR + 4);
                Canvas.SetTop(rLbl, y - 7);
                canvas.Children.Add(rLbl);
            }

            // 85% PSU Warning Line if within Y scale
            double warn85W = pwr.PsuCapacityWatts * 0.85;
            if (warn85W > 0 && warn85W <= yMaxW)
            {
                double wy = padT + plotH - ((warn85W / yMaxW) * plotH);
                Line wl = new Line
                {
                    X1 = padL, Y1 = wy, X2 = w - padR, Y2 = wy,
                    Stroke = WidgetTheme.FreezeBrush(Color.FromArgb(130, 248, 113, 113)),
                    StrokeThickness = 1,
                    StrokeDashArray = new DoubleCollection { 4, 3 }
                };
                canvas.Children.Add(wl);
            }

            // X-axis time ticks
            int xTicks = Math.Min(5, Math.Max(2, series.Count));
            for (int i = 0; i < xTicks; i++)
            {
                double frac = xTicks == 1 ? 0.5 : ((double)i / (xTicks - 1));
                long tsVal = (long)Math.Round(tMin + (frac * tSpan));
                double x = padL + (frac * plotW);
                TextBlock xt = WidgetTheme.MakeSingleLineText(FormatAxisTimestamp(tsVal, tSpan), 9.0, FontWeights.Normal, GetSecondaryTextBrush(light), WidgetTheme.FontMono);
                Canvas.SetLeft(xt, Math.Max(padL - 10, Math.Min(w - padR - 46, x - 22)));
                Canvas.SetTop(xt, h - 16);
                canvas.Children.Add(xt);
            }

            PointCollection avgPts = new PointCollection();
            PointCollection areaPts = new PointCollection();
            PointCollection peakPts = new PointCollection();
            PointCollection gpuPts = new PointCollection();
            PointCollection cpuPts = new PointCollection();

            for (int i = 0; i < series.Count; i++)
            {
                PowerHistoryPointDto pt = series[i];
                double x = series.Count == 1 ? (padL + (plotW / 2.0)) : (padL + (((pt.TsUnix - tMin) / tSpan) * plotW));
                double yAvg = padT + plotH - ((Math.Max(0, Math.Min(yMaxW, pt.AvgWatts)) / yMaxW) * plotH);
                double yPeak = padT + plotH - ((Math.Max(0, Math.Min(yMaxW, pt.MaxWatts)) / yMaxW) * plotH);
                double yGpu = padT + plotH - ((Math.Max(0, Math.Min(100.0, pt.GpuPct)) / 100.0) * plotH);
                double yCpu = padT + plotH - ((Math.Max(0, Math.Min(100.0, pt.CpuPct)) / 100.0) * plotH);

                if (i == 0) areaPts.Add(new Point(x, padT + plotH));
                avgPts.Add(new Point(x, yAvg));
                areaPts.Add(new Point(x, yAvg));
                if (i == series.Count - 1) areaPts.Add(new Point(x, padT + plotH));

                peakPts.Add(new Point(x, yPeak));
                gpuPts.Add(new Point(x, yGpu));
                cpuPts.Add(new Point(x, yCpu));
            }

            if (series.Count > 1)
            {
                LinearGradientBrush areaGrad = new LinearGradientBrush(
                    Color.FromArgb(86, 56, 189, 248),
                    Color.FromArgb(5, 56, 189, 248),
                    90.0);
                areaGrad.Freeze();
                canvas.Children.Add(new Polygon { Points = areaPts, Fill = areaGrad });

                if (_showGpuSeries)
                {
                    canvas.Children.Add(new Polyline
                    {
                        Points = gpuPts,
                        Stroke = WidgetTheme.FreezeBrush(Color.FromArgb(170, 74, 222, 128)),
                        StrokeThickness = 1.3,
                        StrokeDashArray = new DoubleCollection { 3, 2 }
                    });
                }
                if (_showCpuSeries)
                {
                    canvas.Children.Add(new Polyline
                    {
                        Points = cpuPts,
                        Stroke = WidgetTheme.FreezeBrush(Color.FromArgb(170, 192, 132, 252)),
                        StrokeThickness = 1.3,
                        StrokeDashArray = new DoubleCollection { 3, 2 }
                    });
                }
                if (_showPeakSeries)
                {
                    canvas.Children.Add(new Polyline
                    {
                        Points = peakPts,
                        Stroke = WidgetTheme.FreezeBrush(Color.FromArgb(215, 251, 191, 36)),
                        StrokeThickness = 1.3,
                        StrokeDashArray = new DoubleCollection { 4, 2 }
                    });
                }
                canvas.Children.Add(new Polyline
                {
                    Points = avgPts,
                    Stroke = GetCyanBrush(light),
                    StrokeThickness = 2.1,
                    StrokeLineJoin = PenLineJoin.Round
                });
            }
            else
            {
                Ellipse singleDot = new Ellipse { Width = 8, Height = 8, Fill = GetCyanBrush(light) };
                Canvas.SetLeft(singleDot, avgPts[0].X - 4);
                Canvas.SetTop(singleDot, avgPts[0].Y - 4);
                canvas.Children.Add(singleDot);
            }

            // Interactive Hover Crosshair, Tooltip & Horizontal Drag-Zoom Brush
            Rectangle dragBrush = new Rectangle
            {
                Height = plotH,
                Fill = WidgetTheme.FreezeBrush(Color.FromArgb(48, 56, 189, 248)),
                Stroke = GetCyanBrush(light),
                StrokeThickness = 1,
                Visibility = Visibility.Collapsed
            };
            Canvas.SetTop(dragBrush, padT);
            canvas.Children.Add(dragBrush);

            Line xhair = new Line
            {
                Y1 = padT, Y2 = padT + plotH,
                Stroke = GetPrimaryTextBrush(light),
                StrokeThickness = 1,
                StrokeDashArray = new DoubleCollection { 2, 2 },
                Visibility = Visibility.Collapsed
            };
            canvas.Children.Add(xhair);

            Ellipse xdot = new Ellipse
            {
                Width = 8, Height = 8,
                Fill = GetCyanBrush(light),
                Stroke = WidgetTheme.FreezeBrush(light ? Colors.White : Color.FromRgb(8, 13, 24)),
                StrokeThickness = 1.5,
                Visibility = Visibility.Collapsed
            };
            canvas.Children.Add(xdot);

            TextBlock tipTb = new TextBlock
            {
                FontFamily = WidgetTheme.FontMono,
                FontSize = 9.8,
                Foreground = GetPrimaryTextBrush(light)
            };
            Border tipBd = new Border
            {
                Background = WidgetTheme.FreezeBrush(light ? Color.FromArgb(242, 255, 255, 255) : Color.FromArgb(238, 8, 13, 24)),
                BorderBrush = GetCyanBrush(light),
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(7, 4, 7, 4),
                Visibility = Visibility.Collapsed,
                IsHitTestVisible = false,
                Child = tipTb
            };
            Canvas.SetTop(tipBd, 14);
            canvas.Children.Add(tipBd);

            double? dragStartX = null;

            canvas.MouseMove += delegate(object s, MouseEventArgs e)
            {
                Point pos = e.GetPosition(canvas);
                double cx = WidgetTheme.ClampSafe(pos.X, padL, padL + plotW);
                long targetTs = tMin + (long)Math.Round(((cx - padL) / plotW) * tSpan);

                int bestIdx = 0;
                long bestDist = Math.Abs(series[0].TsUnix - targetTs);
                for (int i = 1; i < series.Count; i++)
                {
                    long d = Math.Abs(series[i].TsUnix - targetTs);
                    if (d < bestDist) { bestDist = d; bestIdx = i; }
                }

                PowerHistoryPointDto hit = series[bestIdx];
                Point hitPt = avgPts[bestIdx];
                xhair.X1 = hitPt.X;
                xhair.X2 = hitPt.X;
                xhair.Visibility = Visibility.Visible;
                Canvas.SetLeft(xdot, hitPt.X - 4);
                Canvas.SetTop(xdot, hitPt.Y - 4);
                xdot.Visibility = Visibility.Visible;

                DateTime dtUtc = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(hit.TsUnix);
                double psuP = pwr.PsuCapacityWatts > 0 ? ((hit.AvgWatts * 100.0) / pwr.PsuCapacityWatts) : 0.0;
                tipTb.Text = string.Format(CultureInfo.InvariantCulture,
                    "{0}\n{1:0} W (Peak {2:0}W) · {3:0.0}% PSU\nGPU: {4:0}W ({5:0}%) · CPU/Sys: {6:0}W ({7:0}%)",
                    UserDisplaySettings.Current.FormatDateTime(dtUtc),
                    hit.AvgWatts, hit.MaxWatts, psuP,
                    hit.GpuWatts, hit.GpuPct, hit.SystemWatts, hit.CpuPct);
                tipBd.Visibility = Visibility.Visible;
                Canvas.SetLeft(tipBd, hitPt.X < (w * 0.54) ? (hitPt.X + 10) : Math.Max(padL, hitPt.X - 230));

                if (dragStartX.HasValue)
                {
                    double bx = Math.Min(dragStartX.Value, cx);
                    double bw = Math.Abs(cx - dragStartX.Value);
                    Canvas.SetLeft(dragBrush, bx);
                    dragBrush.Width = bw;
                    dragBrush.Visibility = bw > 6 ? Visibility.Visible : Visibility.Collapsed;
                }
            };

            canvas.MouseLeave += delegate
            {
                xhair.Visibility = Visibility.Collapsed;
                xdot.Visibility = Visibility.Collapsed;
                tipBd.Visibility = Visibility.Collapsed;
                dragStartX = null;
                dragBrush.Visibility = Visibility.Collapsed;
            };

            canvas.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                if (e.ClickCount == 2 && pwr.IsZoomed)
                {
                    _powerZoomStartTs = 0;
                    _powerZoomEndTs = 0;
                    if (_requestTelemetryRefresh != null) _requestTelemetryRefresh(_selectedPowerRange, 0, 0, true);
                    return;
                }
                if (series.Count >= 3)
                {
                    dragStartX = WidgetTheme.ClampSafe(e.GetPosition(canvas).X, padL, padL + plotW);
                }
            };

            canvas.MouseLeftButtonUp += delegate(object s, MouseButtonEventArgs e)
            {
                if (!dragStartX.HasValue) return;
                double endX = WidgetTheme.ClampSafe(e.GetPosition(canvas).X, padL, padL + plotW);
                double x0 = Math.Min(dragStartX.Value, endX);
                double x1 = Math.Max(dragStartX.Value, endX);
                dragStartX = null;
                dragBrush.Visibility = Visibility.Collapsed;
                if ((x1 - x0) >= 14.0 && series.Count >= 3)
                {
                    long zs = tMin + (long)Math.Floor(((x0 - padL) / plotW) * tSpan);
                    long ze = tMin + (long)Math.Ceiling(((x1 - padL) / plotW) * tSpan);
                    if ((ze - zs) >= 20)
                    {
                        _powerZoomStartTs = zs;
                        _powerZoomEndTs = ze;
                        if (_requestTelemetryRefresh != null) _requestTelemetryRefresh(_selectedPowerRange, zs, ze, true);
                    }
                }
            };

            return host;
        }

        private static Canvas BuildSparklineCanvas(List<double> vals, double w, double h, bool light)
        {
            Canvas c = new Canvas { Width = w, Height = h, ClipToBounds = false };
            if (vals == null || vals.Count == 0) return c;

            double padX = 5;
            double padY = 6;
            double minV = double.MaxValue;
            double maxV = 0.0;
            int maxIdx = 0;
            for (int i = 0; i < vals.Count; i++)
            {
                if (vals[i] < minV) minV = vals[i];
                if (vals[i] > maxV) { maxV = vals[i]; maxIdx = i; }
            }
            double span = Math.Max(12.0, maxV - minV);
            double lo = Math.Max(0.0, minV - (span * 0.15));
            double hi = maxV + (span * 0.15);

            PointCollection linePts = new PointCollection();
            PointCollection areaPts = new PointCollection();
            for (int i = 0; i < vals.Count; i++)
            {
                double x = vals.Count == 1 ? (w - padX) : (padX + ((double)i / (vals.Count - 1)) * (w - (padX * 2)));
                double y = h - padY - (((vals[i] - lo) / Math.Max(1.0, hi - lo)) * (h - (padY * 2)));
                if (i == 0) areaPts.Add(new Point(x, h - 2));
                linePts.Add(new Point(x, y));
                areaPts.Add(new Point(x, y));
                if (i == vals.Count - 1) areaPts.Add(new Point(x, h - 2));
            }

            if (vals.Count > 1)
            {
                LinearGradientBrush grad = new LinearGradientBrush(
                    Color.FromArgb(92, 56, 189, 248),
                    Color.FromArgb(4, 56, 189, 248),
                    90.0);
                grad.Freeze();
                c.Children.Add(new Polygon { Points = areaPts, Fill = grad });
                c.Children.Add(new Polyline
                {
                    Points = linePts,
                    Stroke = GetCyanBrush(light),
                    StrokeThickness = 1.8,
                    StrokeLineJoin = PenLineJoin.Round
                });
            }

            if (vals.Count > 2)
            {
                Ellipse pk = new Ellipse { Width = 4.6, Height = 4.6, Fill = GetAmberBrush(light) };
                Canvas.SetLeft(pk, linePts[maxIdx].X - 2.3);
                Canvas.SetTop(pk, linePts[maxIdx].Y - 2.3);
                c.Children.Add(pk);
            }

            Point last = linePts[linePts.Count - 1];
            Ellipse dot = new Ellipse
            {
                Width = 6.4, Height = 6.4,
                Fill = GetCyanBrush(light),
                Stroke = WidgetTheme.FreezeBrush(light ? Colors.White : Color.FromRgb(8, 13, 24)),
                StrokeThickness = 1.2
            };
            Canvas.SetLeft(dot, last.X - 3.2);
            Canvas.SetTop(dot, last.Y - 3.2);
            c.Children.Add(dot);
            return c;
        }

        private static Canvas BuildSemiCircleArcGauge(double pct, Brush fillBrush, bool light)
        {
            double clamped = WidgetTheme.ClampSafe(pct, 0.0, 100.0);
            Canvas c = new Canvas { Width = 86, Height = 48 };
            double r = 33.0;
            double cx = 43.0;
            double cy = 41.0;

            Path track = new Path
            {
                Stroke = WidgetTheme.FreezeBrush(Color.FromArgb(light ? (byte)55 : (byte)32, 148, 163, 184)),
                StrokeThickness = 6.5,
                StrokeStartLineCap = PenLineCap.Round,
                StrokeEndLineCap = PenLineCap.Round,
                Data = BuildSemiArcGeometry(cx, cy, r, 100.0)
            };
            c.Children.Add(track);

            if (clamped > 0.4)
            {
                Path active = new Path
                {
                    Stroke = fillBrush,
                    StrokeThickness = 6.5,
                    StrokeStartLineCap = PenLineCap.Round,
                    StrokeEndLineCap = PenLineCap.Round,
                    Data = BuildSemiArcGeometry(cx, cy, r, clamped)
                };
                c.Children.Add(active);
            }

            TextBlock lbl = WidgetTheme.MakeSingleLineText(
                Math.Round(clamped).ToString("0", CultureInfo.InvariantCulture) + "%",
                10.2, FontWeights.Bold, GetPrimaryTextBrush(light), WidgetTheme.FontMono);
            Canvas.SetLeft(lbl, clamped >= 100 ? 27 : (clamped >= 10 ? 31 : 34));
            Canvas.SetTop(lbl, 24);
            c.Children.Add(lbl);
            return c;
        }

        private static Geometry BuildSemiArcGeometry(double cx, double cy, double r, double pct)
        {
            double frac = WidgetTheme.ClampSafe(pct / 100.0, 0.01, 1.0);
            double theta = Math.PI * (1.0 - frac); // PI (left) -> 0 (right)
            Point start = new Point(cx - r, cy);
            Point end = new Point(cx + (r * Math.Cos(theta)), cy - (r * Math.Sin(theta)));

            PathFigure fig = new PathFigure { StartPoint = start, IsClosed = false, IsFilled = false };
            fig.Segments.Add(new ArcSegment
            {
                Point = end,
                Size = new Size(r, r),
                SweepDirection = SweepDirection.Clockwise,
                IsLargeArc = false
            });
            PathGeometry pg = new PathGeometry();
            pg.Figures.Add(fig);
            pg.Freeze();
            return pg;
        }

        private static FrameworkElement BuildPsuBulletBar(double curPct, double peakPct, Brush fillBrush, bool light)
        {
            StackPanel wrap = new StackPanel();
            Border outer = new Border
            {
                Height = 16,
                CornerRadius = new CornerRadius(4),
                BorderBrush = WidgetTheme.FreezeBrush(Color.FromArgb(48, 148, 163, 184)),
                BorderThickness = new Thickness(1),
                ClipToBounds = true
            };
            Grid g = new Grid();

            Grid zones = new Grid();
            zones.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(65, GridUnitType.Star) });
            zones.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(20, GridUnitType.Star) });
            zones.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(15, GridUnitType.Star) });
            Border z0 = new Border { Background = WidgetTheme.FreezeBrush(Color.FromArgb(38, 74, 222, 128)) };
            Border z1 = new Border { Background = WidgetTheme.FreezeBrush(Color.FromArgb(48, 250, 204, 21)) };
            Border z2 = new Border { Background = WidgetTheme.FreezeBrush(Color.FromArgb(56, 248, 113, 113)) };
            Grid.SetColumn(z0, 0); Grid.SetColumn(z1, 1); Grid.SetColumn(z2, 2);
            zones.Children.Add(z0); zones.Children.Add(z1); zones.Children.Add(z2);
            g.Children.Add(zones);

            double cFrac = WidgetTheme.ClampSafe(curPct / 100.0, 0.005, 1.0);
            Grid fillGrid = new Grid { Margin = new Thickness(0, 3.5, 0, 3.5) };
            fillGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(cFrac, GridUnitType.Star) });
            fillGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(Math.Max(0.0, 1.0 - cFrac), GridUnitType.Star) });
            Border fill = new Border { Background = fillBrush, CornerRadius = new CornerRadius(2) };
            Grid.SetColumn(fill, 0);
            fillGrid.Children.Add(fill);
            g.Children.Add(fillGrid);

            double pFrac = WidgetTheme.ClampSafe(peakPct / 100.0, 0.0, 0.992);
            Grid pkGrid = new Grid();
            pkGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(pFrac, GridUnitType.Star) });
            pkGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            pkGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(Math.Max(0.001, 1.0 - pFrac), GridUnitType.Star) });
            Border pkTick = new Border { Width = 2.4, Background = GetPrimaryTextBrush(light), Margin = new Thickness(0, 1, 0, 1) };
            Grid.SetColumn(pkTick, 1);
            pkGrid.Children.Add(pkTick);
            g.Children.Add(pkGrid);

            outer.Child = g;
            wrap.Children.Add(outer);

            Grid ticks = new Grid { Margin = new Thickness(0, 2, 0, 0) };
            ticks.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(65, GridUnitType.Star) });
            ticks.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(20, GridUnitType.Star) });
            ticks.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(15, GridUnitType.Star) });
            ticks.Children.Add(WidgetTheme.MakeSingleLineText("0%", 8.6, FontWeights.Normal, GetMutedBrush(light), WidgetTheme.FontMono));
            TextBlock t65 = WidgetTheme.MakeSingleLineText("65%", 8.6, FontWeights.Normal, GetMutedBrush(light), WidgetTheme.FontMono);
            Grid.SetColumn(t65, 1);
            ticks.Children.Add(t65);
            Grid lastCol = new Grid();
            lastCol.Children.Add(WidgetTheme.MakeSingleLineText("85%", 8.6, FontWeights.Normal, GetMutedBrush(light), WidgetTheme.FontMono));
            TextBlock t100 = WidgetTheme.MakeSingleLineText("100%", 8.6, FontWeights.Normal, GetMutedBrush(light), WidgetTheme.FontMono);
            t100.HorizontalAlignment = HorizontalAlignment.Right;
            lastCol.Children.Add(t100);
            Grid.SetColumn(lastCol, 2);
            ticks.Children.Add(lastCol);
            wrap.Children.Add(ticks);
            return wrap;
        }

        private static Border BuildSeriesTogglePill(string label, Color dotColor, bool enabled, bool light, Action onClick)
        {
            StackPanel sp = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            sp.Children.Add(new Ellipse
            {
                Width = 7, Height = 7,
                Fill = WidgetTheme.FreezeBrush(dotColor),
                Margin = new Thickness(0, 0, 4, 0),
                VerticalAlignment = VerticalAlignment.Center
            });
            sp.Children.Add(WidgetTheme.MakeSingleLineText(label, 9.6, FontWeights.SemiBold, GetPrimaryTextBrush(light), WidgetTheme.FontMono));

            Border bd = new Border
            {
                Background = WidgetTheme.FreezeBrush(Color.FromArgb(18, 148, 163, 184)),
                BorderBrush = WidgetTheme.FreezeBrush(Color.FromArgb(55, 148, 163, 184)),
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(6, 2, 6, 2),
                Margin = new Thickness(5, 0, 0, 0),
                Opacity = enabled ? 1.0 : 0.42,
                Cursor = Cursors.Hand,
                Child = sp
            };
            WidgetTheme.WireSafeSingleClick(bd, onClick, false, true);
            return bd;
        }

        // =====================================================================
        // SHARED STYLING & VECTOR ICON HELPERS
        // =====================================================================
        private static void UpdateThemeButtonVisual(Button btn, bool isLight, bool isCompactTag)
        {
            if (btn == null) return;
            Brush iconStroke = isLight
                ? WidgetTheme.FreezeBrush(Color.FromRgb(217, 119, 6))
                : WidgetTheme.FreezeBrush(Color.FromRgb(56, 189, 248));

            if (!isCompactTag)
            {
                btn.Background = isLight
                    ? WidgetTheme.FreezeBrush(Color.FromArgb(42, 245, 158, 11))
                    : WidgetTheme.FreezeBrush(Color.FromArgb(32, 56, 189, 248));
                btn.BorderBrush = isLight
                    ? WidgetTheme.FreezeBrush(Color.FromArgb(135, 217, 119, 6))
                    : WidgetTheme.FreezeBrush(Color.FromArgb(95, 56, 189, 248));
            }

            btn.ToolTip = isLight
                ? "Display Mode: Light — Click to switch to Dark Mode"
                : "Display Mode: Dark — Click to switch to Light Mode";
            btn.Content = isLight ? BuildSunVectorCanvas(iconStroke) : BuildMoonVectorCanvas(iconStroke);
        }

        private static Canvas BuildMoonVectorCanvas(Brush stroke)
        {
            Canvas c = new Canvas { Width = 14, Height = 14 };
            Path p = new Path
            {
                Stroke = stroke,
                StrokeThickness = 1.6,
                StrokeStartLineCap = PenLineCap.Round,
                StrokeEndLineCap = PenLineCap.Round,
                StrokeLineJoin = PenLineJoin.Round,
                Data = Geometry.Parse("M 12.2,8.4 A 5.2,5.2 0 1 1 5.6,1.8 A 4.0,4.0 0 0 0 12.2,8.4 Z")
            };
            c.Children.Add(p);
            return c;
        }

        private static Canvas BuildSunVectorCanvas(Brush stroke)
        {
            Canvas c = new Canvas { Width = 14, Height = 14 };
            Ellipse core = new Ellipse { Width = 5.4, Height = 5.4, Stroke = stroke, StrokeThickness = 1.5 };
            Canvas.SetLeft(core, 4.3);
            Canvas.SetTop(core, 4.3);
            c.Children.Add(core);
            Path rays = new Path
            {
                Stroke = stroke,
                StrokeThickness = 1.5,
                StrokeStartLineCap = PenLineCap.Round,
                StrokeEndLineCap = PenLineCap.Round,
                Data = Geometry.Parse("M 7,1 L 7,2.6 M 7,11.4 L 7,13 M 2.7,2.7 L 3.9,3.9 M 10.1,10.1 L 11.3,11.3 M 1,7 L 2.6,7 M 11.4,7 L 13,7 M 2.7,11.3 L 3.9,10.1 M 10.1,3.9 L 11.3,2.7")
            };
            c.Children.Add(rays);
            return c;
        }

        private static Button BuildSquareIconButton(double w, double h, Thickness margin)
        {
            Button btn = new Button
            {
                Width = w,
                Height = h,
                Margin = margin,
                Cursor = Cursors.Hand,
                VerticalAlignment = VerticalAlignment.Center,
                Background = WidgetTheme.FreezeBrush(Color.FromArgb(32, 56, 189, 248)),
                BorderBrush = WidgetTheme.FreezeBrush(Color.FromArgb(95, 56, 189, 248)),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(0)
            };
            FrameworkElementFactory bd = new FrameworkElementFactory(typeof(Border));
            bd.Name = "IcBd";
            bd.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
            bd.SetValue(Border.BorderBrushProperty, new TemplateBindingExtension(Control.BorderBrushProperty));
            bd.SetValue(Border.BorderThicknessProperty, new TemplateBindingExtension(Control.BorderThicknessProperty));
            bd.SetValue(Border.CornerRadiusProperty, new CornerRadius(4));
            FrameworkElementFactory cp = new FrameworkElementFactory(typeof(ContentPresenter));
            cp.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Center);
            cp.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            bd.AppendChild(cp);
            ControlTemplate tmpl = new ControlTemplate(typeof(Button));
            tmpl.VisualTree = bd;
            btn.Template = tmpl;
            return btn;
        }

        private static Button MakeTagButton(string text, string tooltip)
        {
            Button b = WidgetTheme.MakeTacticalButton(
                text,
                WidgetTheme.FreezeBrush(Color.FromRgb(125, 211, 252)),
                Brushes.Transparent,
                Brushes.Transparent,
                new Thickness(8, 2, 8, 2));
            b.MinHeight = 20;
            b.ToolTip = tooltip;
            return b;
        }

        private static Border MakeTagDivider()
        {
            return new Border
            {
                Width = 1,
                Height = 12,
                Background = WidgetTheme.FreezeBrush(Color.FromArgb(75, 56, 189, 248)),
                Margin = new Thickness(2, 0, 2, 0),
                VerticalAlignment = VerticalAlignment.Center
            };
        }

        private static Border BuildSimpleResourcePill(string label, string initVal, string tooltip, out TextBlock valTb)
        {
            StackPanel sp = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            sp.Children.Add(MakePillLabel(label, false));
            valTb = MakePillVal(initVal);
            sp.Children.Add(valTb);
            sp.Children.Add(MakeDropChevron());
            Border pill = MakePillContainer(sp, true, tooltip);
            pill.Margin = new Thickness(0, 0, 7, 0);
            return pill;
        }

        private static Border MakePillContainer(UIElement child, bool clickable, string tooltip)
        {
            Border bd = new Border
            {
                Background = WidgetTheme.FreezeBrush(Color.FromArgb(14, 255, 255, 255)),
                BorderBrush = WidgetTheme.FreezeBrush(Color.FromArgb(26, 255, 255, 255)),
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(7, 3, 7, 3),
                VerticalAlignment = VerticalAlignment.Center,
                Cursor = clickable ? Cursors.Hand : Cursors.Arrow,
                ToolTip = tooltip,
                Child = child
            };
            return bd;
        }

        private static TextBlock MakePillLabel(string text, bool bright)
        {
            TextBlock tb = WidgetTheme.MakeSingleLineText(
                text,
                9.5,
                FontWeights.SemiBold,
                bright ? WidgetTheme.BrushTextPrimary : WidgetTheme.FreezeBrush(Color.FromRgb(148, 163, 184)),
                WidgetTheme.FontUi);
            tb.Margin = new Thickness(0, 0, 5, 0);
            return tb;
        }

        private static TextBlock MakePillVal(string text)
        {
            return WidgetTheme.MakeSingleLineText(
                text,
                10.8,
                FontWeights.SemiBold,
                WidgetTheme.FreezeBrush(Color.FromRgb(56, 189, 248)),
                WidgetTheme.FontMono);
        }

        private static TextBlock MakeEmojiGlyph(string glyph)
        {
            TextBlock tb = WidgetTheme.MakeSingleLineText(glyph, 10.5, FontWeights.Normal, WidgetTheme.BrushTextPrimary, WidgetTheme.FontUi);
            tb.Margin = new Thickness(0, 0, 4, 0);
            return tb;
        }

        private static TextBlock MakeDropChevron()
        {
            TextBlock tb = WidgetTheme.MakeSingleLineText("▾", 8.8, FontWeights.Bold, WidgetTheme.FreezeBrush(Color.FromRgb(148, 163, 184)), WidgetTheme.FontUi);
            tb.Margin = new Thickness(4, 0, 0, 0);
            return tb;
        }

        private static Border MakeInnerSubCard(bool light, bool cyanAccentBorder)
        {
            return new Border
            {
                Background = WidgetTheme.FreezeBrush(light ? Color.FromRgb(241, 245, 249) : Color.FromArgb(18, 255, 255, 255)),
                BorderBrush = cyanAccentBorder
                    ? WidgetTheme.FreezeBrush(Color.FromArgb(light ? (byte)130 : (byte)75, 56, 189, 248))
                    : WidgetTheme.FreezeBrush(light ? Color.FromRgb(203, 213, 225) : Color.FromArgb(26, 255, 255, 255)),
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(10, 7, 10, 7),
                Margin = new Thickness(0, 0, 0, 6)
            };
        }

        private static Grid MakeTwoColHeader(string left, string right, Brush leftBrush, Brush rightBrush)
        {
            Grid g = new Grid { Margin = new Thickness(0, 0, 0, 4) };
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            TextBlock l = WidgetTheme.MakeSingleLineText(left, 10.8, FontWeights.SemiBold, leftBrush, WidgetTheme.FontMono);
            TextBlock r = WidgetTheme.MakeSingleLineText(right, 10.8, FontWeights.Bold, rightBrush, WidgetTheme.FontMono);
            r.Margin = new Thickness(8, 0, 0, 0);
            Grid.SetColumn(l, 0);
            Grid.SetColumn(r, 1);
            g.Children.Add(l);
            g.Children.Add(r);
            return g;
        }

        private static Grid MakeSectionHeader(string left, string right, bool light)
        {
            Grid g = new Grid { Margin = new Thickness(0, 6, 0, 4) };
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            TextBlock l = WidgetTheme.MakeSingleLineText(left, 9.8, FontWeights.Bold, GetSecondaryTextBrush(light), WidgetTheme.FontUi);
            TextBlock r = WidgetTheme.MakeSingleLineText(right, 9.6, FontWeights.SemiBold, GetMutedBrush(light), WidgetTheme.FontMono);
            Grid.SetColumn(l, 0);
            Grid.SetColumn(r, 1);
            g.Children.Add(l);
            g.Children.Add(r);
            return g;
        }

        private static Grid MakeMetaLine(string left, string right, bool light)
        {
            Grid g = new Grid { Margin = new Thickness(0, 2, 0, 0) };
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            TextBlock l = WidgetTheme.MakeSingleLineText(left ?? "", 9.9, FontWeights.Normal, GetSecondaryTextBrush(light), WidgetTheme.FontMono);
            TextBlock r = WidgetTheme.MakeSingleLineText(right ?? "", 9.9, FontWeights.Normal, GetSecondaryTextBrush(light), WidgetTheme.FontMono);
            if (!string.IsNullOrEmpty(right)) r.Margin = new Thickness(8, 0, 0, 0);
            Grid.SetColumn(l, 0);
            Grid.SetColumn(r, 1);
            g.Children.Add(l);
            g.Children.Add(r);
            return g;
        }

        private static Border MakeProgressBar(double pct, Brush fillBrush, double height, bool light)
        {
            double frac = WidgetTheme.ClampSafe(pct / 100.0, 0.0, 1.0);
            Border track = new Border
            {
                Height = height,
                Background = WidgetTheme.FreezeBrush(light ? Color.FromRgb(218, 226, 236) : Color.FromArgb(30, 255, 255, 255)),
                CornerRadius = new CornerRadius(height / 2.0),
                Margin = new Thickness(0, 1, 0, 4),
                ClipToBounds = true
            };
            Grid g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(frac, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(Math.Max(0.0, 1.0 - frac), GridUnitType.Star) });
            Border fill = new Border { Background = fillBrush, CornerRadius = new CornerRadius(height / 2.0) };
            Grid.SetColumn(fill, 0);
            g.Children.Add(fill);
            track.Child = g;
            return track;
        }

        private static Grid MakeTwoColumnUniformGrid(int itemCount)
        {
            Grid g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            int rows = (itemCount + 1) / 2;
            for (int r = 0; r < rows; r++)
            {
                g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            }
            return g;
        }

        private static void PlaceInTwoColGrid(Grid g, UIElement el, int index)
        {
            Grid.SetRow(el, index / 2);
            Grid.SetColumn(el, index % 2);
            g.Children.Add(el);
        }

        private static string DescribeRangeLabel(string rk)
        {
            switch ((rk ?? "1h").ToLowerInvariant())
            {
                case "30m": return "Last 30 Minutes";
                case "4h": return "Last 4 Hours";
                case "12h": return "Last 12 Hours";
                case "1d": return "Last 24 Hours (1 Day)";
                case "1w": return "Last 7 Days (1 Week)";
                case "1m": return "Last 30 Days (1 Month)";
                default: return "Last 1 Hour";
            }
        }

        private static string FormatAxisTimestamp(long tsSec, double spanSec)
        {
            DateTime utc = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(tsSec);
            DateTime disp = UserDisplaySettings.Current.ConvertUtcToDisplayZone(utc);
            if (spanSec <= 3600) return disp.ToString("HH:mm:ss", CultureInfo.InvariantCulture);
            if (spanSec <= 90000) return disp.ToString("HH:mm", CultureInfo.InvariantCulture);
            return disp.ToString("MM/dd HH:mm", CultureInfo.InvariantCulture);
        }

        private static Brush GetThresholdBrush(double pct, bool light)
        {
            if (pct < 60.0) return GetGreenBrush(light);
            if (pct < 80.0) return GetYellowBrush(light);
            if (pct < 90.0) return GetOrangeBrush(light);
            return GetRedBrush(light);
        }

        private static Brush GetPsuBrush(double pct, bool light)
        {
            if (pct >= 85.0) return GetRedBrush(light);
            if (pct >= 65.0) return GetYellowBrush(light);
            return GetGreenBrush(light);
        }

        private static Brush GetGreenBrush(bool light)
        {
            return WidgetTheme.FreezeBrush(light ? Color.FromRgb(5, 150, 105) : Color.FromRgb(74, 222, 128));
        }

        private static Brush GetYellowBrush(bool light)
        {
            return WidgetTheme.FreezeBrush(light ? Color.FromRgb(180, 83, 9) : Color.FromRgb(250, 204, 21));
        }

        private static Brush GetAmberBrush(bool light)
        {
            return WidgetTheme.FreezeBrush(light ? Color.FromRgb(217, 119, 6) : Color.FromRgb(251, 191, 36));
        }

        private static Brush GetOrangeBrush(bool light)
        {
            return WidgetTheme.FreezeBrush(light ? Color.FromRgb(217, 93, 14) : Color.FromRgb(251, 146, 60));
        }

        private static Brush GetRedBrush(bool light)
        {
            return WidgetTheme.FreezeBrush(light ? Color.FromRgb(220, 38, 38) : Color.FromRgb(248, 113, 113));
        }

        private static Brush GetCyanBrush(bool light)
        {
            return WidgetTheme.FreezeBrush(light ? Color.FromRgb(2, 132, 199) : Color.FromRgb(56, 189, 248));
        }

        private static Brush GetPrimaryTextBrush(bool light)
        {
            return WidgetTheme.FreezeBrush(light ? Color.FromRgb(15, 23, 42) : Color.FromRgb(235, 241, 248));
        }

        private static Brush GetSecondaryTextBrush(bool light)
        {
            return WidgetTheme.FreezeBrush(light ? Color.FromRgb(71, 85, 105) : Color.FromRgb(148, 163, 184));
        }

        private static Brush GetMutedBrush(bool light)
        {
            return WidgetTheme.FreezeBrush(light ? Color.FromRgb(100, 116, 139) : Color.FromRgb(100, 116, 139));
        }
    }
}

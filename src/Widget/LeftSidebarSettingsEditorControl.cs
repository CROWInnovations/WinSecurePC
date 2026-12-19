using System;
using System.Collections.Generic;
using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using WinSecurePC.Core;

namespace WinSecurePC.Widget
{
    /// <summary>
    /// Independent 3-Section Sidebar Customization Workspace (v6.6.4):
    ///   - Sidebar Position Toggle (Left <-> Right)
    ///   - Section 1 (Top): Dashboard, Live Connections, Local Network, Blocked, Allowlist &amp; System, Ignored, Logging
    ///   - Section 2 (Middle): Policies, Forensics, Threat Vault, LLM
    ///   - Section 3 (Bottom): Admin, Settings, About
    /// Supports multi-section checkbox targeting (modify 1, 2, or all 3 sections live),
    /// Clone Source -&gt; Apply Targets / Apply to All, Font Size/Color/Standout,
    /// Horizontal &amp; Vertical Alignment + Distribute Horizontally / Distribute Vertically,
    /// Button Height/Padding (down to 1px)/Spacing, and Glow (OFF), Box (OFF), and Shading (OFF).
    /// </summary>
    public sealed class LeftSidebarSettingsEditorControl : Grid
    {
        private static readonly string[] SectionDisplayNames = new string[]
        {
            "Section 1: Top (Dashboard – Logging)",
            "Section 2: Middle (Policies – Threat Vault / LLM)",
            "Section 3: Bottom (Admin, Settings & About)"
        };

        private static readonly string[] SectionShortNames = new string[]
        {
            "Section 1 (Top)",
            "Section 2 (Middle)",
            "Section 3 (Bottom)"
        };

        private static readonly string[] QuickSwatchHexes = new string[]
        {
            "#22D3EE", "#38BDF8", "#10B981", "#A855F7", "#F59E0B", "#F87171", "#F8FAFC", "#94A3B8", "#0F243C", "#163858"
        };

        private readonly Action<string> _setFooterNotice;
        private bool _suppressUiEvents;

        // Top Bar 1: Sidebar Left/Right Toggle + Target Section CheckBoxes (which sections edits modify right now)
        private Button _btnToggleSidebarDockSide;
        private readonly CheckBox[] _targetSectionChecks = new CheckBox[3];
        private TextBlock _editingTargetSummaryBadge;

        // Top Bar 2: Clone Source -> Apply Destination CheckBoxes + Apply to All
        private ComboBox _cloneSourceCombo;
        private readonly CheckBox[] _cloneTargetChecks = new CheckBox[3];
        private Button _btnCloneToSelected;
        private Button _btnApplyToAll;

        // Column 1: Font, Colors & Active Standout
        private Slider _sldFontSize;
        private TextBlock _lblFontSizeVal;
        private Slider _sldActiveBoost;
        private TextBlock _lblActiveBoostVal;
        private Slider _sldBarWidth;
        private TextBlock _lblBarWidthVal;
        private CheckBox _chkBoldSelected;
        private CheckBox _chkBottomUnderline;
        private CheckBox _chkUseCustomColors;
        private TextBox _txtSelectedColorHex;
        private Border _swSelectedColorPreview;
        private TextBox _txtAccentBarHex;
        private Border _swAccentBarPreview;

        // Divider Lines Between Top, Middle & Bottom Sidebar Sections
        private TextBox _txtDividerColorHex;
        private Border _swDividerColorPreview;
        private Slider _sldDividerLengthPct;
        private TextBlock _lblDividerLengthVal;
        private Slider _sldDividerWidthPx;
        private TextBlock _lblDividerWidthVal;
        private Slider _sldDividerHeightPx;
        private TextBlock _lblDividerHeightVal;

        // Column 2: Horizontal & Vertical Alignment / Distribution, Button Sizing & Spacing
        private Button _btnAlignLeft;
        private Button _btnAlignCenter;
        private Button _btnAlignRight;
        private Button _btnDistributeHoriz;
        private Button _btnAlignTop;
        private Button _btnAlignMiddle;
        private Button _btnAlignBottom;
        private Button _btnDistributeVert;
        private Slider _sldSpacing;
        private TextBlock _lblSpacingVal;
        private Slider _sldMinHeight;
        private TextBlock _lblMinHeightVal;
        private Slider _sldPadX;
        private TextBlock _lblPadXVal;

        // Column 3: Glow (OFF), Box (OFF), and Shading (OFF)
        private CheckBox _chkEnableGlow;
        private CheckBox _chkGlowSelectedOnly;
        private TextBox _txtGlowHex;
        private Border _swGlowPreview;
        private Slider _sldGlowRadius;
        private TextBlock _lblGlowRadiusVal;
        private Slider _sldGlowOpacity;
        private TextBlock _lblGlowOpacityVal;

        private CheckBox _chkEnableBox;
        private CheckBox _chkBoxSelectedOnly;
        private TextBox _txtBoxHex;
        private Border _swBoxPreview;
        private Slider _sldBoxThickness;
        private TextBlock _lblBoxThicknessVal;
        private Slider _sldBoxCorner;
        private TextBlock _lblBoxCornerVal;

        private CheckBox _chkEnableSectionShading;
        private TextBox _txtSectionShadeHex;
        private Border _swSectionShadePreview;
        private Slider _sldSectionShadeOpacity;
        private TextBlock _lblSectionShadeOpacityVal;

        private CheckBox _chkEnableButtonShading;
        private CheckBox _chkButtonShadeSelectedOnly;
        private TextBox _txtButtonShadeHex;
        private Border _swButtonShadePreview;
        private Slider _sldButtonShadeOpacity;
        private TextBlock _lblButtonShadeOpacityVal;

        public Button SidebarPositionToggleButton { get { return _btnToggleSidebarDockSide; } }
        public CheckBox[] TargetSectionCheckBoxes { get { return _targetSectionChecks; } }
        public ComboBox CloneSourceComboBox { get { return _cloneSourceCombo; } }
        public CheckBox[] CloneTargetCheckBoxes { get { return _cloneTargetChecks; } }
        public Button CloneToSelectedButton { get { return _btnCloneToSelected; } }
        public Button ApplyToAllButton { get { return _btnApplyToAll; } }
        public Button AlignLeftButton { get { return _btnAlignLeft; } }
        public Button AlignCenterButton { get { return _btnAlignCenter; } }
        public Button AlignRightButton { get { return _btnAlignRight; } }
        public Button DistributeHorizontallyButton { get { return _btnDistributeHoriz; } }
        public Button AlignTopButton { get { return _btnAlignTop; } }
        public Button AlignMiddleButton { get { return _btnAlignMiddle; } }
        public Button AlignBottomButton { get { return _btnAlignBottom; } }
        public Button DistributeVerticallyButton { get { return _btnDistributeVert; } }
        public Slider SidePaddingSlider { get { return _sldPadX; } }
        public CheckBox UseCustomSelectedColorsCheckBox { get { return _chkUseCustomColors; } }
        public TextBox DividerColorTextBoxForVerify { get { return _txtDividerColorHex; } }
        public Slider DividerLengthSliderForVerify { get { return _sldDividerLengthPct; } }
        public Slider DividerWidthSliderForVerify { get { return _sldDividerWidthPx; } }
        public Slider DividerHeightSliderForVerify { get { return _sldDividerHeightPx; } }

        public LeftSidebarSettingsEditorControl(Action<string> setFooterNotice)
        {
            _setFooterNotice = setFooterNotice;

            RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            UIElement targetBar = BuildSectionTargetBar();
            SetRow(targetBar, 0);
            Children.Add(targetBar);

            UIElement cloneBar = BuildCloneAndApplyBar();
            SetRow(cloneBar, 1);
            Children.Add(cloneBar);

            ScrollViewer bodyScroll = new ScrollViewer
            {
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                Margin = new Thickness(0, 4, 0, 0)
            };
            bodyScroll.Content = BuildThreeColumnCustomizationGrid();
            SetRow(bodyScroll, 2);
            Children.Add(bodyScroll);

            SyncFromSettings();
        }

        private UIElement BuildSectionTargetBar()
        {
            Border bar = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 8, 12, 8),
                Margin = new Thickness(0, 0, 0, 6)
            };

            StackPanel stack = new StackPanel();

            Grid hdr = new Grid { Margin = new Thickness(0, 0, 0, 6) };
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock title = WidgetTheme.MakeSingleLineText(
                "1 · SIDEBAR POSITION & SECTIONS TO MODIFY",
                10.8,
                FontWeights.Bold,
                WidgetTheme.BrushCyan,
                WidgetTheme.FontMono);
            title.VerticalAlignment = VerticalAlignment.Center;
            SetColumn(title, 0);
            hdr.Children.Add(title);

            _btnToggleSidebarDockSide = WidgetTheme.MakeTacticalButton(
                "◧ Sidebar: Left (Switch to Right)",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushCyan,
                new Thickness(10, 3, 10, 3));
            _btnToggleSidebarDockSide.Background = WidgetTheme.BrushCyanDim;
            _btnToggleSidebarDockSide.BorderBrush = WidgetTheme.BrushCyan;
            _btnToggleSidebarDockSide.BorderThickness = new Thickness(1, 1, 1, 2.2);
            _btnToggleSidebarDockSide.Height = 28;
            _btnToggleSidebarDockSide.Margin = new Thickness(12, 0, 8, 0);
            _btnToggleSidebarDockSide.ToolTip = "Toggle the main navigation sidebar between the Left side and Right side of the console";
            _btnToggleSidebarDockSide.Click += delegate
            {
                if (_suppressUiEvents) return;
                bool moveRight = !UserDisplaySettings.Current.IsSidebarDockedRight;
                UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
                {
                    s.SidebarDockSide = moveRight ? "right" : "left";
                });
                SyncSidebarDockToggleVisual();
                NotifyFooter(moveRight
                    ? "Switched main navigation sidebar to the Right side."
                    : "Switched main navigation sidebar to the Left side.");
            };
            SetColumn(_btnToggleSidebarDockSide, 1);
            hdr.Children.Add(_btnToggleSidebarDockSide);

            TextBlock hint = WidgetTheme.MakeSingleLineText(
                "Check 1, 2, or all 3 sections — every adjustment below updates checked sections live",
                10.0,
                FontWeights.Normal,
                WidgetTheme.BrushTextMuted,
                WidgetTheme.FontUi);
            hint.Margin = new Thickness(8, 0, 10, 0);
            hint.VerticalAlignment = VerticalAlignment.Center;
            SetColumn(hint, 2);
            hdr.Children.Add(hint);

            _editingTargetSummaryBadge = WidgetTheme.MakeSingleLineText(
                "Editing: Section 1 (Top)",
                9.8,
                FontWeights.Bold,
                WidgetTheme.BrushEmerald,
                WidgetTheme.FontMono);
            Border badgeWrap = new Border
            {
                Background = WidgetTheme.BrushEmeraldDim,
                BorderBrush = WidgetTheme.BrushEmerald,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(8, 2, 8, 2),
                VerticalAlignment = VerticalAlignment.Center,
                Child = _editingTargetSummaryBadge
            };
            SetColumn(badgeWrap, 3);
            hdr.Children.Add(badgeWrap);
            stack.Children.Add(hdr);

            WrapPanel chkRow = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };
            for (int i = 0; i < 3; i++)
            {
                int captured = i;
                CheckBox cb = WidgetTheme.MakeColoredCheckBox(
                    SectionDisplayNames[i],
                    WidgetTheme.BrushCyan,
                    WidgetTheme.BrushCyanDim,
                    WidgetTheme.BrushTextPrimary);
                cb.IsChecked = (i == 0);
                cb.Margin = new Thickness(0, 2, 16, 2);
                cb.Checked += delegate { OnTargetSectionChecksChanged(captured); };
                cb.Unchecked += delegate { OnTargetSectionChecksChanged(captured); };
                _targetSectionChecks[i] = cb;
                chkRow.Children.Add(cb);
            }

            Button btnCheckAll = WidgetTheme.MakeTacticalButton(
                "Check All 3",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushCyan,
                new Thickness(10, 3, 10, 3));
            btnCheckAll.Height = 28;
            btnCheckAll.Margin = new Thickness(4, 1, 6, 1);
            btnCheckAll.ToolTip = "Select all three sidebar sections so adjustments modify all three together";
            btnCheckAll.Click += delegate
            {
                _suppressUiEvents = true;
                try
                {
                    for (int i = 0; i < 3; i++) _targetSectionChecks[i].IsChecked = true;
                }
                finally { _suppressUiEvents = false; }
                UpdateTargetSummaryBadge();
                LoadControlsFromSection(GetPrimaryCheckedSectionIndex());
            };
            chkRow.Children.Add(btnCheckAll);

            Button btnResetChecked = WidgetTheme.MakeTacticalButton(
                "Reset Checked",
                WidgetTheme.BrushTextPrimary,
                WidgetTheme.BrushCardAltBg,
                WidgetTheme.BrushBorderBright,
                new Thickness(10, 3, 10, 3));
            btnResetChecked.Height = 28;
            btnResetChecked.Margin = new Thickness(0, 1, 6, 1);
            btnResetChecked.ToolTip = "Restore default style on currently checked sidebar section(s)";
            btnResetChecked.Click += delegate
            {
                ApplyMutationToCheckedSections("Reset checked sidebar section(s) to clean defaults.", delegate(LeftSidebarSectionStyleConfig cfg)
                {
                    cfg.ResetToDefault(cfg.SectionIndex);
                });
                SyncFromSettings();
            };
            chkRow.Children.Add(btnResetChecked);

            Button btnResetAll = WidgetTheme.MakeTacticalButton(
                "Reset All 3",
                WidgetTheme.BrushAmberBright,
                WidgetTheme.BrushAmberDim,
                WidgetTheme.BrushAmber,
                new Thickness(10, 3, 10, 3));
            btnResetAll.Height = 28;
            btnResetAll.Margin = new Thickness(0, 1, 0, 1);
            btnResetAll.ToolTip = "Restore factory default styling across all 3 sidebar sections (Glow OFF, Box OFF, Shading OFF)";
            btnResetAll.Click += delegate
            {
                UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
                {
                    s.LeftSidebarSections = UserDisplaySettings.BuildDefaultLeftSidebarSections();
                    s.ResetSidebarDividerDefaults();
                });
                SyncFromSettings();
                NotifyFooter("Reset all 3 sidebar sections to default (Glow OFF, Box OFF, Shading OFF).");
            };
            chkRow.Children.Add(btnResetAll);

            stack.Children.Add(chkRow);
            bar.Child = stack;
            return bar;
        }

        private UIElement BuildCloneAndApplyBar()
        {
            Border bar = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 7, 12, 7),
                Margin = new Thickness(0, 0, 0, 4)
            };

            WrapPanel row = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };

            TextBlock title = WidgetTheme.MakeSingleLineText(
                "2 · CLONE & APPLY:",
                10.4,
                FontWeights.Bold,
                WidgetTheme.BrushEmerald,
                WidgetTheme.FontMono);
            title.VerticalAlignment = VerticalAlignment.Center;
            title.Margin = new Thickness(0, 2, 10, 2);
            row.Children.Add(title);

            TextBlock srcLbl = WidgetTheme.MakeSingleLineText("Clone From:", 10.2, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
            srcLbl.VerticalAlignment = VerticalAlignment.Center;
            srcLbl.Margin = new Thickness(0, 2, 6, 2);
            row.Children.Add(srcLbl);

            _cloneSourceCombo = WidgetTheme.MakeDarkComboBox(false, "Choose which sidebar section's settings to clone");
            _cloneSourceCombo.Width = 250;
            _cloneSourceCombo.Height = 28;
            _cloneSourceCombo.Margin = new Thickness(0, 2, 14, 2);
            for (int i = 0; i < 3; i++)
            {
                _cloneSourceCombo.Items.Add(SectionDisplayNames[i]);
            }
            _cloneSourceCombo.SelectedIndex = 0;
            row.Children.Add(_cloneSourceCombo);

            TextBlock dstLbl = WidgetTheme.MakeSingleLineText("Apply To:", 10.2, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
            dstLbl.VerticalAlignment = VerticalAlignment.Center;
            dstLbl.Margin = new Thickness(0, 2, 8, 2);
            row.Children.Add(dstLbl);

            for (int i = 0; i < 3; i++)
            {
                CheckBox cb = WidgetTheme.MakeColoredCheckBox(
                    SectionShortNames[i],
                    WidgetTheme.BrushEmerald,
                    WidgetTheme.BrushEmeraldDim,
                    WidgetTheme.BrushTextPrimary);
                cb.IsChecked = (i != 0);
                cb.Margin = new Thickness(0, 2, 12, 2);
                _cloneTargetChecks[i] = cb;
                row.Children.Add(cb);
            }

            _btnCloneToSelected = WidgetTheme.MakeTacticalButton(
                "Clone to Checked Targets",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushCyan,
                new Thickness(11, 4, 11, 4));
            _btnCloneToSelected.Height = 30;
            _btnCloneToSelected.Margin = new Thickness(4, 1, 8, 1);
            _btnCloneToSelected.ToolTip = "Copy all font, standout, alignment, spacing, glow, box, and shading settings from the source section onto the checked target sections";
            _btnCloneToSelected.Click += delegate
            {
                int srcIdx = Math.Max(0, Math.Min(2, _cloneSourceCombo.SelectedIndex));
                bool a0 = _cloneTargetChecks[0].IsChecked == true;
                bool a1 = _cloneTargetChecks[1].IsChecked == true;
                bool a2 = _cloneTargetChecks[2].IsChecked == true;
                if (!a0 && !a1 && !a2)
                {
                    NotifyFooter("Check at least one 'Apply To' target section before cloning.");
                    return;
                }
                UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
                {
                    s.CloneLeftSidebarSectionToTargets(srcIdx, a0, a1, a2);
                });
                SyncFromSettings();
                NotifyFooter("Cloned " + SectionShortNames[srcIdx] + " settings onto selected sidebar section(s).");
            };
            row.Children.Add(_btnCloneToSelected);

            _btnApplyToAll = WidgetTheme.MakeTacticalButton(
                "Apply Source to All 3 Sections",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushEmerald,
                new Thickness(11, 4, 11, 4));
            _btnApplyToAll.Height = 30;
            _btnApplyToAll.Margin = new Thickness(0, 1, 0, 1);
            _btnApplyToAll.ToolTip = "Clone the chosen source section's settings onto all three sidebar sections at once";
            _btnApplyToAll.Click += delegate
            {
                int srcIdx = Math.Max(0, Math.Min(2, _cloneSourceCombo.SelectedIndex));
                _suppressUiEvents = true;
                try
                {
                    for (int i = 0; i < 3; i++) _cloneTargetChecks[i].IsChecked = true;
                }
                finally { _suppressUiEvents = false; }
                UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
                {
                    s.ApplyLeftSidebarSectionToAll(srcIdx);
                });
                SyncFromSettings();
                NotifyFooter("Applied " + SectionShortNames[srcIdx] + " settings across all 3 sidebar sections.");
            };
            row.Children.Add(_btnApplyToAll);

            bar.Child = row;
            return bar;
        }

        private UIElement BuildThreeColumnCustomizationGrid()
        {
            Grid cols = new Grid();
            cols.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            cols.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
            cols.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            cols.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
            cols.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.12, GridUnitType.Star) });

            UIElement c0 = BuildColumn1FontAndStandout();
            SetColumn(c0, 0);
            cols.Children.Add(c0);

            UIElement c1 = BuildColumn2AlignmentAndSpacing();
            SetColumn(c1, 2);
            cols.Children.Add(c1);

            UIElement c2 = BuildColumn3GlowBoxAndShading();
            SetColumn(c2, 4);
            cols.Children.Add(c2);

            return cols;
        }

        private UIElement BuildColumn1FontAndStandout()
        {
            StackPanel sp;
            Border card = MakeColumnCard("A · FONT, COLORS & SELECTED STANDOUT", WidgetTheme.BrushCyan, out sp);

            sp.Children.Add(MakeNumericSliderRow(
                "Font Size",
                10.0, 22.0, 0.5, "0.0", " px",
                WidgetTheme.BrushCyan,
                "True 1:1 font size (px) for buttons in the checked section(s)",
                out _sldFontSize,
                out _lblFontSizeVal,
                delegate(double v)
                {
                    ApplyMutationToCheckedSections("Updated sidebar font size to " + v.ToString("0.0", CultureInfo.InvariantCulture) + " px.",
                        delegate(LeftSidebarSectionStyleConfig c) { c.FontSize = v; });
                }));

            sp.Children.Add(MakeNumericSliderRow(
                "Selected Boost",
                0.0, 4.0, 0.5, "+0.0", " px",
                WidgetTheme.BrushEmerald,
                "Extra font size boost on the currently selected menu item so it stands out immediately",
                out _sldActiveBoost,
                out _lblActiveBoostVal,
                delegate(double v)
                {
                    ApplyMutationToCheckedSections("Updated selected item font boost to +" + v.ToString("0.0", CultureInfo.InvariantCulture) + " px.",
                        delegate(LeftSidebarSectionStyleConfig c) { c.ActiveFontBoostPx = v; });
                }));

            sp.Children.Add(MakeNumericSliderRow(
                "Active Bar Width",
                2.0, 7.0, 0.5, "0.0", " px",
                WidgetTheme.BrushCyan,
                "Width of the vertical left highlight bar on the active menu button",
                out _sldBarWidth,
                out _lblBarWidthVal,
                delegate(double v)
                {
                    ApplyMutationToCheckedSections("Updated active bar width to " + v.ToString("0.0", CultureInfo.InvariantCulture) + " px.",
                        delegate(LeftSidebarSectionStyleConfig c) { c.ActiveBarWidthPx = v; });
                }));

            WrapPanel toggles = new WrapPanel { Margin = new Thickness(0, 4, 0, 6) };
            _chkBoldSelected = WidgetTheme.MakeColoredCheckBox("Extra-Bold Selected", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushTextPrimary);
            _chkBoldSelected.Margin = new Thickness(0, 2, 14, 2);
            _chkBoldSelected.Checked += delegate { if (!_suppressUiEvents) ApplyMutationToCheckedSections("Enabled Extra-Bold on selected sidebar button.", delegate(LeftSidebarSectionStyleConfig c) { c.BoldWhenSelected = true; }); };
            _chkBoldSelected.Unchecked += delegate { if (!_suppressUiEvents) ApplyMutationToCheckedSections("Disabled Extra-Bold on selected sidebar button.", delegate(LeftSidebarSectionStyleConfig c) { c.BoldWhenSelected = false; }); };
            toggles.Children.Add(_chkBoldSelected);

            _chkBottomUnderline = WidgetTheme.MakeColoredCheckBox("Active Bottom Underline", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushTextPrimary);
            _chkBottomUnderline.Margin = new Thickness(0, 2, 0, 2);
            _chkBottomUnderline.Checked += delegate { if (!_suppressUiEvents) ApplyMutationToCheckedSections("Enabled bold bottom underline on active sidebar item.", delegate(LeftSidebarSectionStyleConfig c) { c.ShowActiveBottomUnderline = true; }); };
            _chkBottomUnderline.Unchecked += delegate { if (!_suppressUiEvents) ApplyMutationToCheckedSections("Disabled bottom underline on active sidebar item.", delegate(LeftSidebarSectionStyleConfig c) { c.ShowActiveBottomUnderline = false; }); };
            toggles.Children.Add(_chkBottomUnderline);
            sp.Children.Add(toggles);

            Border colorSubBox = MakeSubGroupBox();
            StackPanel colorSp = new StackPanel();

            _chkUseCustomColors = WidgetTheme.MakeColoredCheckBox(
                "Custom Selected Button Font & Bar Colors",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushTextPrimary);
            _chkUseCustomColors.ToolTip = "Override per-page theme colors strictly on the currently selected sidebar button (unselected buttons keep standard theme colors)";
            _chkUseCustomColors.Margin = new Thickness(0, 0, 0, 6);
            _chkUseCustomColors.Checked += delegate { if (!_suppressUiEvents) ApplyMutationToCheckedSections("Enabled custom selected button font & bar colors for checked section(s).", delegate(LeftSidebarSectionStyleConfig c) { c.UseCustomColors = true; }); };
            _chkUseCustomColors.Unchecked += delegate { if (!_suppressUiEvents) ApplyMutationToCheckedSections("Restored per-page theme colors on selected button for checked section(s).", delegate(LeftSidebarSectionStyleConfig c) { c.UseCustomColors = false; }); };
            colorSp.Children.Add(_chkUseCustomColors);

            colorSp.Children.Add(MakeHexColorPickerRow(
                "Selected Font:",
                "#22D3EE",
                out _txtSelectedColorHex,
                out _swSelectedColorPreview,
                delegate(string hex)
                {
                    ApplyMutationToCheckedSections("Updated selected button font color to " + hex + ".",
                        delegate(LeftSidebarSectionStyleConfig c) { c.UseCustomColors = true; c.CustomSelectedTextHex = hex; });
                    SyncCustomColorsCheckboxOnly(true);
                }));

            colorSp.Children.Add(MakeHexColorPickerRow(
                "Selected Bar:",
                "#22D3EE",
                out _txtAccentBarHex,
                out _swAccentBarPreview,
                delegate(string hex)
                {
                    ApplyMutationToCheckedSections("Updated selected button bar/underline color to " + hex + ".",
                        delegate(LeftSidebarSectionStyleConfig c) { c.UseCustomColors = true; c.CustomAccentBarHex = hex; });
                    SyncCustomColorsCheckboxOnly(true);
                }));

            colorSubBox.Child = colorSp;
            sp.Children.Add(colorSubBox);

            // Section Divider Lines (Top / Middle / Bottom Separator Line Color, Length, Width & Height)
            Border divBox = MakeSubGroupBox();
            StackPanel divSp = new StackPanel();
            TextBlock divHdr = WidgetTheme.MakeSingleLineText(
                "SECTION DIVIDER LINES (TOP / MIDDLE / BOTTOM)",
                9.8,
                FontWeights.Bold,
                WidgetTheme.BrushCyan,
                WidgetTheme.FontMono);
            divHdr.Margin = new Thickness(0, 0, 0, 6);
            divSp.Children.Add(divHdr);

            divSp.Children.Add(MakeHexColorPickerRow(
                "Line Color:",
                UserDisplaySettings.DefaultSidebarDividerColorHex,
                out _txtDividerColorHex,
                out _swDividerColorPreview,
                delegate(string hex)
                {
                    UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
                    {
                        s.SidebarDividerColorHex = hex;
                    });
                    NotifyFooter("Updated sidebar section divider line color to " + hex + ".");
                }));

            divSp.Children.Add(MakeNumericSliderRow(
                "Line Length",
                10.0, 100.0, 5.0, "0", "%",
                WidgetTheme.BrushCyan,
                "Horizontal length percentage (10% to 100%) of the divider line across its width",
                out _sldDividerLengthPct,
                out _lblDividerLengthVal,
                delegate(double v)
                {
                    UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
                    {
                        s.SidebarDividerLengthPct = v;
                    });
                    NotifyFooter("Updated sidebar divider line length to " + v.ToString("0", CultureInfo.InvariantCulture) + "%.");
                }));

            divSp.Children.Add(MakeNumericSliderRow(
                "Line Width",
                20.0, 265.0, 5.0, "0", " px",
                WidgetTheme.BrushEmerald,
                "Base horizontal width (20 px to 265 px) of the divider line separating Top, Middle, and Bottom sections",
                out _sldDividerWidthPx,
                out _lblDividerWidthVal,
                delegate(double v)
                {
                    UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
                    {
                        s.SidebarDividerWidthPx = v;
                    });
                    NotifyFooter("Updated sidebar divider line width to " + v.ToString("0", CultureInfo.InvariantCulture) + " px.");
                }));

            divSp.Children.Add(MakeNumericSliderRow(
                "Line Height",
                1.0, 14.0, 0.5, "0.0", " px",
                WidgetTheme.BrushAmberBright,
                "Vertical height / thickness (1.0 px to 14.0 px) of the divider line separating Top, Middle, and Bottom sections",
                out _sldDividerHeightPx,
                out _lblDividerHeightVal,
                delegate(double v)
                {
                    UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
                    {
                        s.SidebarDividerHeightPx = v;
                    });
                    NotifyFooter("Updated sidebar divider line height to " + v.ToString("0.0", CultureInfo.InvariantCulture) + " px.");
                }));

            divBox.Child = divSp;
            sp.Children.Add(divBox);
            return card;
        }

        private UIElement BuildColumn2AlignmentAndSpacing()
        {
            StackPanel sp;
            Border card = MakeColumnCard("B · ALIGNMENT, BUTTON SIZING & SPACING", WidgetTheme.BrushEmerald, out sp);

            // Horizontal & Vertical Alignment + Distribution Bar
            Border alignBox = MakeSubGroupBox();
            StackPanel alignSp = new StackPanel();

            TextBlock alignLbl = WidgetTheme.MakeSingleLineText(
                "HORIZONTAL ALIGNMENT & DISTRIBUTION",
                9.8,
                FontWeights.Bold,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.FontMono);
            alignLbl.Margin = new Thickness(0, 0, 0, 5);
            alignSp.Children.Add(alignLbl);

            Grid alignBtnsGrid = new Grid { Margin = new Thickness(0, 0, 0, 5) };
            alignBtnsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            alignBtnsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(5) });
            alignBtnsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            alignBtnsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(5) });
            alignBtnsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            _btnAlignLeft = MakeHorizontalAlignmentChoiceButton("⬅ Left", "left");
            _btnAlignCenter = MakeHorizontalAlignmentChoiceButton("⬌ Center", "center");
            _btnAlignRight = MakeHorizontalAlignmentChoiceButton("➡ Right", "right");

            SetColumn(_btnAlignLeft, 0);
            SetColumn(_btnAlignCenter, 2);
            SetColumn(_btnAlignRight, 4);
            alignBtnsGrid.Children.Add(_btnAlignLeft);
            alignBtnsGrid.Children.Add(_btnAlignCenter);
            alignBtnsGrid.Children.Add(_btnAlignRight);
            alignSp.Children.Add(alignBtnsGrid);

            _btnDistributeHoriz = MakeHorizontalAlignmentChoiceButton("⇔ Distribute Horizontally", "distribute_h");
            _btnDistributeHoriz.Margin = new Thickness(0, 0, 0, 8);
            alignSp.Children.Add(_btnDistributeHoriz);

            TextBlock vAlignLbl = WidgetTheme.MakeSingleLineText(
                "VERTICAL ALIGNMENT & DISTRIBUTION",
                9.8,
                FontWeights.Bold,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.FontMono);
            vAlignLbl.Margin = new Thickness(0, 0, 0, 5);
            alignSp.Children.Add(vAlignLbl);

            Grid vAlignBtnsGrid = new Grid { Margin = new Thickness(0, 0, 0, 5) };
            vAlignBtnsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            vAlignBtnsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(5) });
            vAlignBtnsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            vAlignBtnsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(5) });
            vAlignBtnsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            _btnAlignTop = MakeVerticalAlignmentChoiceButton("⬆ Top", "top");
            _btnAlignMiddle = MakeVerticalAlignmentChoiceButton("⬍ Middle", "middle");
            _btnAlignBottom = MakeVerticalAlignmentChoiceButton("⬇ Bottom", "bottom");

            SetColumn(_btnAlignTop, 0);
            SetColumn(_btnAlignMiddle, 2);
            SetColumn(_btnAlignBottom, 4);
            vAlignBtnsGrid.Children.Add(_btnAlignTop);
            vAlignBtnsGrid.Children.Add(_btnAlignMiddle);
            vAlignBtnsGrid.Children.Add(_btnAlignBottom);
            alignSp.Children.Add(vAlignBtnsGrid);

            _btnDistributeVert = MakeVerticalAlignmentChoiceButton("⇕ Distribute Vertically", "distribute_v");
            alignSp.Children.Add(_btnDistributeVert);

            alignBox.Child = alignSp;
            sp.Children.Add(alignBox);

            sp.Children.Add(MakeNumericSliderRow(
                "Button Spacing",
                0.0, 18.0, 1.0, "0", " px",
                WidgetTheme.BrushEmerald,
                "Vertical spacing (px) between buttons inside the checked section(s)",
                out _sldSpacing,
                out _lblSpacingVal,
                delegate(double v)
                {
                    ApplyMutationToCheckedSections("Updated spacing between buttons to " + v.ToString("0", CultureInfo.InvariantCulture) + " px.",
                        delegate(LeftSidebarSectionStyleConfig c) { c.ButtonSpacingPx = v; });
                }));

            sp.Children.Add(MakeNumericSliderRow(
                "Button Height",
                26.0, 46.0, 1.0, "0", " px",
                WidgetTheme.BrushCyan,
                "Minimum height (px) of each button in the checked section(s)",
                out _sldMinHeight,
                out _lblMinHeightVal,
                delegate(double v)
                {
                    ApplyMutationToCheckedSections("Updated button height to " + v.ToString("0", CultureInfo.InvariantCulture) + " px.",
                        delegate(LeftSidebarSectionStyleConfig c) { c.ButtonMinHeightPx = v; });
                }));

            sp.Children.Add(MakeNumericSliderRow(
                "Side Padding",
                1.0, 20.0, 1.0, "0", " px",
                WidgetTheme.BrushTextPrimary,
                "Horizontal left/right padding inside buttons (1 px to 20 px) in the checked section(s)",
                out _sldPadX,
                out _lblPadXVal,
                delegate(double v)
                {
                    ApplyMutationToCheckedSections("Updated horizontal button padding to " + v.ToString("0", CultureInfo.InvariantCulture) + " px.",
                        delegate(LeftSidebarSectionStyleConfig c) { c.ButtonPadX = v; });
                }));

            Border tipCard = MakeSubGroupBox();
            TextBlock tipTxt = new TextBlock
            {
                Text = "Tip: Use the checkboxes in Bar 1 above to adjust spacing, alignment, or font size for one section (for example compact bottom Admin/Settings/About buttons) or check all 3 sections to tune the entire sidebar together.",
                FontFamily = WidgetTheme.FontUi,
                FontSize = 10.2,
                Foreground = WidgetTheme.BrushTextMuted,
                TextWrapping = TextWrapping.Wrap,
                LineHeight = 15.0
            };
            tipCard.Child = tipTxt;
            sp.Children.Add(tipCard);

            return card;
        }

        private UIElement BuildColumn3GlowBoxAndShading()
        {
            StackPanel sp;
            Border card = MakeColumnCard("C · GLOW, BOX & SHADING (OFF BY DEFAULT)", WidgetTheme.BrushAmberBright, out sp);

            // 1. GLOW (OFF right now by default)
            Border glowCard = MakeSubGroupBox();
            StackPanel glowSp = new StackPanel();
            WrapPanel glowHdr = new WrapPanel { Margin = new Thickness(0, 0, 0, 4) };
            _chkEnableGlow = WidgetTheme.MakeColoredCheckBox("Button Glow (Default: OFF)", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushTextPrimary);
            _chkEnableGlow.Margin = new Thickness(0, 0, 12, 2);
            _chkEnableGlow.Checked += delegate { if (!_suppressUiEvents) ApplyMutationToCheckedSections("Enabled sidebar button glow.", delegate(LeftSidebarSectionStyleConfig c) { c.EnableGlow = true; }); };
            _chkEnableGlow.Unchecked += delegate { if (!_suppressUiEvents) ApplyMutationToCheckedSections("Turned sidebar button glow OFF.", delegate(LeftSidebarSectionStyleConfig c) { c.EnableGlow = false; }); };
            glowHdr.Children.Add(_chkEnableGlow);

            _chkGlowSelectedOnly = WidgetTheme.MakeColoredCheckBox("Selected Only", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushTextSecondary);
            _chkGlowSelectedOnly.Checked += delegate { if (!_suppressUiEvents) ApplyMutationToCheckedSections("Set glow to selected button only.", delegate(LeftSidebarSectionStyleConfig c) { c.GlowSelectedOnly = true; }); };
            _chkGlowSelectedOnly.Unchecked += delegate { if (!_suppressUiEvents) ApplyMutationToCheckedSections("Set glow to all buttons in section.", delegate(LeftSidebarSectionStyleConfig c) { c.GlowSelectedOnly = false; }); };
            glowHdr.Children.Add(_chkGlowSelectedOnly);
            glowSp.Children.Add(glowHdr);

            glowSp.Children.Add(MakeHexColorPickerRow(
                "Glow Color:",
                "#22D3EE",
                out _txtGlowHex,
                out _swGlowPreview,
                delegate(string hex)
                {
                    ApplyMutationToCheckedSections("Updated glow color to " + hex + ".",
                        delegate(LeftSidebarSectionStyleConfig c) { c.GlowColorHex = hex; });
                }));
            glowSp.Children.Add(MakeNumericSliderRow(
                "Glow Radius",
                2.0, 24.0, 1.0, "0", " px",
                WidgetTheme.BrushCyan,
                "Blur radius of button glow effect",
                out _sldGlowRadius,
                out _lblGlowRadiusVal,
                delegate(double v)
                {
                    ApplyMutationToCheckedSections("Updated glow radius to " + v.ToString("0", CultureInfo.InvariantCulture) + " px.",
                        delegate(LeftSidebarSectionStyleConfig c) { c.GlowRadiusPx = v; });
                }));
            glowSp.Children.Add(MakeNumericSliderRow(
                "Glow Intensity",
                15.0, 100.0, 5.0, "0", "%",
                WidgetTheme.BrushCyan,
                "Opacity / brightness of button glow effect",
                out _sldGlowOpacity,
                out _lblGlowOpacityVal,
                delegate(double v)
                {
                    ApplyMutationToCheckedSections("Updated glow intensity to " + v.ToString("0", CultureInfo.InvariantCulture) + "%.",
                        delegate(LeftSidebarSectionStyleConfig c) { c.GlowOpacityPct = v; });
                }));
            glowCard.Child = glowSp;
            sp.Children.Add(glowCard);

            // 2. BUTTON BOX / BORDER (OFF right now by default)
            Border boxCard = MakeSubGroupBox();
            StackPanel boxSp = new StackPanel();
            WrapPanel boxHdr = new WrapPanel { Margin = new Thickness(0, 0, 0, 4) };
            _chkEnableBox = WidgetTheme.MakeColoredCheckBox("Button Box (Default: OFF)", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushTextPrimary);
            _chkEnableBox.Margin = new Thickness(0, 0, 12, 2);
            _chkEnableBox.Checked += delegate { if (!_suppressUiEvents) ApplyMutationToCheckedSections("Enabled sidebar button box outline.", delegate(LeftSidebarSectionStyleConfig c) { c.EnableBox = true; }); };
            _chkEnableBox.Unchecked += delegate { if (!_suppressUiEvents) ApplyMutationToCheckedSections("Turned sidebar button box outline OFF.", delegate(LeftSidebarSectionStyleConfig c) { c.EnableBox = false; }); };
            boxHdr.Children.Add(_chkEnableBox);

            _chkBoxSelectedOnly = WidgetTheme.MakeColoredCheckBox("Selected Only", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushTextSecondary);
            _chkBoxSelectedOnly.Checked += delegate { if (!_suppressUiEvents) ApplyMutationToCheckedSections("Set box outline to selected button only.", delegate(LeftSidebarSectionStyleConfig c) { c.BoxSelectedOnly = true; }); };
            _chkBoxSelectedOnly.Unchecked += delegate { if (!_suppressUiEvents) ApplyMutationToCheckedSections("Set box outline to all buttons in section.", delegate(LeftSidebarSectionStyleConfig c) { c.BoxSelectedOnly = false; }); };
            boxHdr.Children.Add(_chkBoxSelectedOnly);
            boxSp.Children.Add(boxHdr);

            boxSp.Children.Add(MakeHexColorPickerRow(
                "Box Color:",
                "#38BDF8",
                out _txtBoxHex,
                out _swBoxPreview,
                delegate(string hex)
                {
                    ApplyMutationToCheckedSections("Updated box border color to " + hex + ".",
                        delegate(LeftSidebarSectionStyleConfig c) { c.BoxColorHex = hex; });
                }));
            boxSp.Children.Add(MakeNumericSliderRow(
                "Box Thickness",
                1.0, 3.5, 0.5, "0.0", " px",
                WidgetTheme.BrushCyan,
                "Outline thickness (px) when button box is enabled",
                out _sldBoxThickness,
                out _lblBoxThicknessVal,
                delegate(double v)
                {
                    ApplyMutationToCheckedSections("Updated box border thickness to " + v.ToString("0.0", CultureInfo.InvariantCulture) + " px.",
                        delegate(LeftSidebarSectionStyleConfig c) { c.BoxThicknessPx = v; });
                }));
            boxSp.Children.Add(MakeNumericSliderRow(
                "Corner Radius",
                0.0, 12.0, 1.0, "0", " px",
                WidgetTheme.BrushTextPrimary,
                "Corner rounding (px) for button box and shading fill",
                out _sldBoxCorner,
                out _lblBoxCornerVal,
                delegate(double v)
                {
                    ApplyMutationToCheckedSections("Updated button corner radius to " + v.ToString("0", CultureInfo.InvariantCulture) + " px.",
                        delegate(LeftSidebarSectionStyleConfig c) { c.BoxCornerRadiusPx = v; });
                }));
            boxCard.Child = boxSp;
            sp.Children.Add(boxCard);

            // 3. SECTION & BUTTON SHADING (OFF right now by default)
            Border shadeCard = MakeSubGroupBox();
            StackPanel shadeSp = new StackPanel();

            _chkEnableSectionShading = WidgetTheme.MakeColoredCheckBox("Section Shading (Default: OFF)", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushTextPrimary);
            _chkEnableSectionShading.Margin = new Thickness(0, 0, 0, 4);
            _chkEnableSectionShading.Checked += delegate { if (!_suppressUiEvents) ApplyMutationToCheckedSections("Enabled section background shading.", delegate(LeftSidebarSectionStyleConfig c) { c.EnableSectionShading = true; }); };
            _chkEnableSectionShading.Unchecked += delegate { if (!_suppressUiEvents) ApplyMutationToCheckedSections("Turned section background shading OFF.", delegate(LeftSidebarSectionStyleConfig c) { c.EnableSectionShading = false; }); };
            shadeSp.Children.Add(_chkEnableSectionShading);

            shadeSp.Children.Add(MakeHexColorPickerRow(
                "Section Shade:",
                "#0F243C",
                out _txtSectionShadeHex,
                out _swSectionShadePreview,
                delegate(string hex)
                {
                    ApplyMutationToCheckedSections("Updated section shading color to " + hex + ".",
                        delegate(LeftSidebarSectionStyleConfig c) { c.SectionShadingHex = hex; });
                }));
            shadeSp.Children.Add(MakeNumericSliderRow(
                "Section Opacity",
                5.0, 85.0, 5.0, "0", "%",
                WidgetTheme.BrushEmerald,
                "Opacity of the section container background shading",
                out _sldSectionShadeOpacity,
                out _lblSectionShadeOpacityVal,
                delegate(double v)
                {
                    ApplyMutationToCheckedSections("Updated section shading opacity to " + v.ToString("0", CultureInfo.InvariantCulture) + "%.",
                        delegate(LeftSidebarSectionStyleConfig c) { c.SectionShadingOpacityPct = v; });
                }));

            Border sep = new Border
            {
                Height = 1,
                Background = WidgetTheme.BrushBorder,
                Margin = new Thickness(0, 6, 0, 6)
            };
            shadeSp.Children.Add(sep);

            WrapPanel btnShadeHdr = new WrapPanel { Margin = new Thickness(0, 0, 0, 4) };
            _chkEnableButtonShading = WidgetTheme.MakeColoredCheckBox("Button Shading (Default: OFF)", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushTextPrimary);
            _chkEnableButtonShading.Margin = new Thickness(0, 0, 12, 2);
            _chkEnableButtonShading.Checked += delegate { if (!_suppressUiEvents) ApplyMutationToCheckedSections("Enabled button fill shading.", delegate(LeftSidebarSectionStyleConfig c) { c.EnableButtonShading = true; }); };
            _chkEnableButtonShading.Unchecked += delegate { if (!_suppressUiEvents) ApplyMutationToCheckedSections("Turned button fill shading OFF.", delegate(LeftSidebarSectionStyleConfig c) { c.EnableButtonShading = false; }); };
            btnShadeHdr.Children.Add(_chkEnableButtonShading);

            _chkButtonShadeSelectedOnly = WidgetTheme.MakeColoredCheckBox("Selected Only", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushTextSecondary);
            _chkButtonShadeSelectedOnly.Checked += delegate { if (!_suppressUiEvents) ApplyMutationToCheckedSections("Set button shading to selected item only.", delegate(LeftSidebarSectionStyleConfig c) { c.ButtonShadingSelectedOnly = true; }); };
            _chkButtonShadeSelectedOnly.Unchecked += delegate { if (!_suppressUiEvents) ApplyMutationToCheckedSections("Set button shading to all buttons in section.", delegate(LeftSidebarSectionStyleConfig c) { c.ButtonShadingSelectedOnly = false; }); };
            btnShadeHdr.Children.Add(_chkButtonShadeSelectedOnly);
            shadeSp.Children.Add(btnShadeHdr);

            shadeSp.Children.Add(MakeHexColorPickerRow(
                "Button Shade:",
                "#163858",
                out _txtButtonShadeHex,
                out _swButtonShadePreview,
                delegate(string hex)
                {
                    ApplyMutationToCheckedSections("Updated button shading color to " + hex + ".",
                        delegate(LeftSidebarSectionStyleConfig c) { c.ButtonShadingHex = hex; });
                }));
            shadeSp.Children.Add(MakeNumericSliderRow(
                "Button Opacity",
                5.0, 90.0, 5.0, "0", "%",
                WidgetTheme.BrushCyan,
                "Opacity of button fill shading",
                out _sldButtonShadeOpacity,
                out _lblButtonShadeOpacityVal,
                delegate(double v)
                {
                    ApplyMutationToCheckedSections("Updated button shading opacity to " + v.ToString("0", CultureInfo.InvariantCulture) + "%.",
                        delegate(LeftSidebarSectionStyleConfig c) { c.ButtonShadingOpacityPct = v; });
                }));

            shadeCard.Child = shadeSp;
            sp.Children.Add(shadeCard);

            return card;
        }

        private Button MakeHorizontalAlignmentChoiceButton(string label, string modeValue)
        {
            Button btn = WidgetTheme.MakeTacticalButton(
                label,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.BrushCardAltBg,
                WidgetTheme.BrushBorder,
                new Thickness(8, 4, 8, 4));
            btn.Height = 31;
            btn.HorizontalAlignment = HorizontalAlignment.Stretch;
            btn.Tag = modeValue;
            btn.Click += delegate
            {
                if (_suppressUiEvents) return;
                ApplyMutationToCheckedSections("Updated horizontal alignment to " + label + ".",
                    delegate(LeftSidebarSectionStyleConfig c) { c.TextAlignmentMode = modeValue; });
                SyncHorizontalAlignmentButtonsVisual(modeValue);
            };
            return btn;
        }

        private Button MakeVerticalAlignmentChoiceButton(string label, string modeValue)
        {
            Button btn = WidgetTheme.MakeTacticalButton(
                label,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.BrushCardAltBg,
                WidgetTheme.BrushBorder,
                new Thickness(8, 4, 8, 4));
            btn.Height = 31;
            btn.HorizontalAlignment = HorizontalAlignment.Stretch;
            btn.Tag = modeValue;
            btn.Click += delegate
            {
                if (_suppressUiEvents) return;
                ApplyMutationToCheckedSections("Updated vertical alignment to " + label + ".",
                    delegate(LeftSidebarSectionStyleConfig c) { c.VerticalAlignmentMode = modeValue; });
                SyncVerticalAlignmentButtonsVisual(modeValue);
            };
            return btn;
        }

        private void SyncHorizontalAlignmentButtonsVisual(string activeMode)
        {
            string m = (activeMode ?? "left").Trim().ToLowerInvariant();
            Button[] btns = new Button[] { _btnAlignLeft, _btnAlignCenter, _btnAlignRight, _btnDistributeHoriz };
            string[] modes = new string[] { "left", "center", "right", "distribute_h" };
            for (int i = 0; i < btns.Length; i++)
            {
                if (btns[i] == null) continue;
                bool act = string.Equals(m, modes[i], StringComparison.Ordinal);
                btns[i].Foreground = act ? WidgetTheme.BrushCyan : WidgetTheme.BrushTextSecondary;
                btns[i].Background = act ? WidgetTheme.BrushCyanDim : WidgetTheme.BrushCardAltBg;
                btns[i].BorderBrush = act ? WidgetTheme.BrushCyan : WidgetTheme.BrushBorder;
                btns[i].BorderThickness = new Thickness(1, 1, 1, 2.5);
                btns[i].FontWeight = act ? FontWeights.Bold : FontWeights.SemiBold;
            }
        }

        private void SyncVerticalAlignmentButtonsVisual(string activeMode)
        {
            string m = (activeMode ?? "middle").Trim().ToLowerInvariant();
            Button[] btns = new Button[] { _btnAlignTop, _btnAlignMiddle, _btnAlignBottom, _btnDistributeVert };
            string[] modes = new string[] { "top", "middle", "bottom", "distribute_v" };
            for (int i = 0; i < btns.Length; i++)
            {
                if (btns[i] == null) continue;
                bool act = string.Equals(m, modes[i], StringComparison.Ordinal);
                btns[i].Foreground = act ? WidgetTheme.BrushEmerald : WidgetTheme.BrushTextSecondary;
                btns[i].Background = act ? WidgetTheme.BrushEmeraldDim : WidgetTheme.BrushCardAltBg;
                btns[i].BorderBrush = act ? WidgetTheme.BrushEmerald : WidgetTheme.BrushBorder;
                btns[i].BorderThickness = new Thickness(1, 1, 1, 2.5);
                btns[i].FontWeight = act ? FontWeights.Bold : FontWeights.SemiBold;
            }
        }

        private void SyncSidebarDockToggleVisual()
        {
            if (_btnToggleSidebarDockSide == null) return;
            bool isRight = UserDisplaySettings.Current.IsSidebarDockedRight;
            _btnToggleSidebarDockSide.Content = isRight
                ? "◨ Position: Right (Switch to Left)"
                : "◧ Position: Left (Switch to Right)";
            _btnToggleSidebarDockSide.Foreground = isRight ? WidgetTheme.BrushEmerald : WidgetTheme.BrushCyan;
            _btnToggleSidebarDockSide.Background = isRight ? WidgetTheme.BrushEmeraldDim : WidgetTheme.BrushCyanDim;
            _btnToggleSidebarDockSide.BorderBrush = isRight ? WidgetTheme.BrushEmerald : WidgetTheme.BrushCyan;
            _btnToggleSidebarDockSide.BorderThickness = new Thickness(1, 1, 1, 2.2);
        }

        private static Border MakeColumnCard(string title, Brush accent, out StackPanel bodyStack)
        {
            Border card = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 9, 12, 10)
            };
            StackPanel sp = new StackPanel();
            TextBlock hdr = WidgetTheme.MakeSingleLineText(title, 10.2, FontWeights.Bold, accent, WidgetTheme.FontMono);
            hdr.Margin = new Thickness(0, 0, 0, 8);
            sp.Children.Add(hdr);
            bodyStack = sp;
            card.Child = sp;
            return card;
        }

        private static Border MakeSubGroupBox()
        {
            return new Border
            {
                Background = WidgetTheme.BrushCardAltBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(9, 7, 9, 7),
                Margin = new Thickness(0, 5, 0, 3)
            };
        }

        private Border MakeNumericSliderRow(
            string label,
            double minVal,
            double maxVal,
            double step,
            string numFmt,
            string unitSuffix,
            Brush accent,
            string tooltip,
            out Slider sliderOut,
            out TextBlock readoutOut,
            Action<double> onChanged)
        {
            Border cell = new Border
            {
                Background = WidgetTheme.BrushInputBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(7, 3, 7, 3),
                MinHeight = 30,
                Margin = new Thickness(0, 0, 0, 5),
                ToolTip = tooltip
            };

            Grid g = new Grid { VerticalAlignment = VerticalAlignment.Center };
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(108) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star), MinWidth = 60 });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(54) });

            TextBlock lbl = WidgetTheme.MakeSingleLineText(label, 10.2, FontWeights.SemiBold, WidgetTheme.BrushTextPrimary, WidgetTheme.FontUi);
            lbl.VerticalAlignment = VerticalAlignment.Center;
            SetColumn(lbl, 0);
            g.Children.Add(lbl);

            Slider sld = new Slider
            {
                Minimum = minVal,
                Maximum = Math.Max(minVal, maxVal),
                Value = minVal,
                TickFrequency = step,
                SmallChange = step,
                LargeChange = step * 2.0,
                IsSnapToTickEnabled = true,
                IsMoveToPointEnabled = true,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(3, 0, 3, 0),
                Cursor = Cursors.Hand
            };

            Button minusBtn = WidgetTheme.MakeTacticalButton("−", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(6, 1, 6, 1));
            minusBtn.MinHeight = 22;
            minusBtn.Margin = new Thickness(0, 0, 2, 0);
            minusBtn.Click += delegate
            {
                sld.Value = WidgetTheme.ClampSafe(sld.Value - step, minVal, Math.Max(minVal, maxVal));
            };
            SetColumn(minusBtn, 1);
            g.Children.Add(minusBtn);

            SetColumn(sld, 2);
            g.Children.Add(sld);

            Button plusBtn = WidgetTheme.MakeTacticalButton("+", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(6, 1, 6, 1));
            plusBtn.MinHeight = 22;
            plusBtn.Margin = new Thickness(2, 0, 4, 0);
            plusBtn.Click += delegate
            {
                sld.Value = WidgetTheme.ClampSafe(sld.Value + step, minVal, Math.Max(minVal, maxVal));
            };
            SetColumn(plusBtn, 3);
            g.Children.Add(plusBtn);

            TextBlock valTb = WidgetTheme.MakeSingleLineText(
                sld.Value.ToString(numFmt, CultureInfo.InvariantCulture) + unitSuffix,
                10.2,
                FontWeights.Bold,
                accent,
                WidgetTheme.FontMono);
            valTb.TextAlignment = TextAlignment.Right;
            valTb.VerticalAlignment = VerticalAlignment.Center;
            SetColumn(valTb, 4);
            g.Children.Add(valTb);

            TextBlock capturedVal = valTb;
            sld.ValueChanged += delegate(object sender, RoutedPropertyChangedEventArgs<double> e)
            {
                double snapped = Math.Round(e.NewValue / step) * step;
                snapped = WidgetTheme.ClampSafe(snapped, minVal, Math.Max(minVal, maxVal));
                capturedVal.Text = snapped.ToString(numFmt, CultureInfo.InvariantCulture) + unitSuffix;
                if (_suppressUiEvents) return;
                if (onChanged != null) onChanged(snapped);
            };

            sliderOut = sld;
            readoutOut = valTb;
            cell.Child = g;
            return cell;
        }

        private UIElement MakeHexColorPickerRow(
            string label,
            string defaultHex,
            out TextBox hexBoxOut,
            out Border previewOut,
            Action<string> onValidHexSelected)
        {
            StackPanel wrap = new StackPanel { Margin = new Thickness(0, 0, 0, 5) };

            Grid top = new Grid();
            top.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(106) });
            top.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            top.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(78) });
            top.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            TextBlock lbl = WidgetTheme.MakeSingleLineText(label, 10.0, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
            lbl.VerticalAlignment = VerticalAlignment.Center;
            SetColumn(lbl, 0);
            top.Children.Add(lbl);

            Border swatchPreview = new Border
            {
                Width = 22,
                Height = 22,
                CornerRadius = new CornerRadius(4),
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                Margin = new Thickness(0, 0, 6, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Background = ParseHexBrush(defaultHex)
            };
            SetColumn(swatchPreview, 1);
            top.Children.Add(swatchPreview);

            TextBox tb = new TextBox
            {
                Text = defaultHex,
                Width = 78,
                MaxLength = 9,
                Height = 25,
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCyan,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(5, 2, 5, 2),
                FontFamily = WidgetTheme.FontMono,
                FontSize = 10.2,
                VerticalContentAlignment = VerticalAlignment.Center
            };
            SetColumn(tb, 2);
            top.Children.Add(tb);

            WrapPanel quickSwatches = new WrapPanel
            {
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(6, 0, 0, 0)
            };
            TextBox capturedTb = tb;
            Border capturedPrev = swatchPreview;
            for (int i = 0; i < QuickSwatchHexes.Length; i++)
            {
                string swHex = QuickSwatchHexes[i];
                Border dot = new Border
                {
                    Width = 15,
                    Height = 15,
                    CornerRadius = new CornerRadius(3),
                    Background = ParseHexBrush(swHex),
                    BorderBrush = WidgetTheme.BrushBorderBright,
                    BorderThickness = new Thickness(1),
                    Margin = new Thickness(0, 1, 3, 1),
                    Cursor = Cursors.Hand,
                    ToolTip = "Apply " + swHex
                };
                dot.MouseLeftButtonDown += delegate
                {
                    _suppressUiEvents = true;
                    try
                    {
                        capturedTb.Text = swHex;
                        capturedPrev.Background = ParseHexBrush(swHex);
                    }
                    finally { _suppressUiEvents = false; }
                    if (onValidHexSelected != null) onValidHexSelected(swHex);
                };
                quickSwatches.Children.Add(dot);
            }
            SetColumn(quickSwatches, 3);
            top.Children.Add(quickSwatches);

            tb.TextChanged += delegate
            {
                if (_suppressUiEvents) return;
                byte r, g, b;
                if (SurfaceColorCatalog.TryParseHexRgb(capturedTb.Text, out r, out g, out b))
                {
                    string norm = SurfaceColorCatalog.FormatHexRgb(r, g, b);
                    capturedPrev.Background = ParseHexBrush(norm);
                    if (onValidHexSelected != null) onValidHexSelected(norm);
                }
            };

            wrap.Children.Add(top);
            hexBoxOut = tb;
            previewOut = swatchPreview;
            return wrap;
        }

        private static SolidColorBrush ParseHexBrush(string hex)
        {
            byte r, g, b;
            if (!SurfaceColorCatalog.TryParseHexRgb(hex, out r, out g, out b))
            {
                r = 34; g = 211; b = 238;
            }
            return WidgetTheme.FreezeBrush(Color.FromRgb(r, g, b));
        }

        private void SyncCustomColorsCheckboxOnly(bool isChecked)
        {
            if (_chkUseCustomColors == null) return;
            _suppressUiEvents = true;
            try
            {
                _chkUseCustomColors.IsChecked = isChecked;
            }
            finally { _suppressUiEvents = false; }
        }

        private void OnTargetSectionChecksChanged(int toggledIdx)
        {
            if (_suppressUiEvents) return;
            // Ensure at least one section remains checked so edits always have a clear target
            bool anyChecked = (_targetSectionChecks[0].IsChecked == true) ||
                              (_targetSectionChecks[1].IsChecked == true) ||
                              (_targetSectionChecks[2].IsChecked == true);
            if (!anyChecked)
            {
                _suppressUiEvents = true;
                try
                {
                    _targetSectionChecks[Math.Max(0, Math.Min(2, toggledIdx))].IsChecked = true;
                }
                finally { _suppressUiEvents = false; }
            }
            UpdateTargetSummaryBadge();
            LoadControlsFromSection(GetPrimaryCheckedSectionIndex());
        }

        private int GetPrimaryCheckedSectionIndex()
        {
            for (int i = 0; i < 3; i++)
            {
                if (_targetSectionChecks[i] != null && _targetSectionChecks[i].IsChecked == true) return i;
            }
            return 0;
        }

        private void UpdateTargetSummaryBadge()
        {
            if (_editingTargetSummaryBadge == null) return;
            List<string> activeNames = new List<string>(3);
            for (int i = 0; i < 3; i++)
            {
                if (_targetSectionChecks[i] != null && _targetSectionChecks[i].IsChecked == true)
                {
                    activeNames.Add(SectionShortNames[i]);
                }
            }
            if (activeNames.Count == 3)
            {
                _editingTargetSummaryBadge.Text = "Editing: ALL 3 SECTIONS";
            }
            else if (activeNames.Count > 0)
            {
                _editingTargetSummaryBadge.Text = "Editing: " + string.Join(" + ", activeNames.ToArray());
            }
            else
            {
                _editingTargetSummaryBadge.Text = "Editing: Section 1 (Top)";
            }
        }

        private void ApplyMutationToCheckedSections(string footerMessage, Action<LeftSidebarSectionStyleConfig> mutator)
        {
            if (_suppressUiEvents || mutator == null) return;
            bool m0 = _targetSectionChecks[0] != null && _targetSectionChecks[0].IsChecked == true;
            bool m1 = _targetSectionChecks[1] != null && _targetSectionChecks[1].IsChecked == true;
            bool m2 = _targetSectionChecks[2] != null && _targetSectionChecks[2].IsChecked == true;
            if (!m0 && !m1 && !m2) m0 = true;

            UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
            {
                if (m0) mutator(s.GetLeftSidebarSection(0));
                if (m1) mutator(s.GetLeftSidebarSection(1));
                if (m2) mutator(s.GetLeftSidebarSection(2));
            });

            if (!string.IsNullOrEmpty(footerMessage))
            {
                NotifyFooter(footerMessage);
            }
        }

        private void NotifyFooter(string msg)
        {
            if (_setFooterNotice != null && !string.IsNullOrEmpty(msg))
            {
                _setFooterNotice(msg);
            }
        }

        public void SyncFromSettings()
        {
            SyncSidebarDockToggleVisual();
            UpdateTargetSummaryBadge();
            LoadControlsFromSection(GetPrimaryCheckedSectionIndex());
        }

        private void LoadControlsFromSection(int sectionIdx)
        {
            LeftSidebarSectionStyleConfig cfg = UserDisplaySettings.Current.GetLeftSidebarSection(sectionIdx);
            if (cfg == null) return;

            _suppressUiEvents = true;
            try
            {
                if (_sldFontSize != null) _sldFontSize.Value = cfg.FontSize;
                if (_lblFontSizeVal != null) _lblFontSizeVal.Text = cfg.FontSize.ToString("0.0", CultureInfo.InvariantCulture) + " px";

                if (_sldActiveBoost != null) _sldActiveBoost.Value = cfg.ActiveFontBoostPx;
                if (_lblActiveBoostVal != null) _lblActiveBoostVal.Text = cfg.ActiveFontBoostPx.ToString("+0.0", CultureInfo.InvariantCulture) + " px";

                if (_sldBarWidth != null) _sldBarWidth.Value = cfg.ActiveBarWidthPx;
                if (_lblBarWidthVal != null) _lblBarWidthVal.Text = cfg.ActiveBarWidthPx.ToString("0.0", CultureInfo.InvariantCulture) + " px";

                if (_chkBoldSelected != null) _chkBoldSelected.IsChecked = cfg.BoldWhenSelected;
                if (_chkBottomUnderline != null) _chkBottomUnderline.IsChecked = cfg.ShowActiveBottomUnderline;
                if (_chkUseCustomColors != null) _chkUseCustomColors.IsChecked = cfg.UseCustomColors;

                SetHexControl(_txtSelectedColorHex, _swSelectedColorPreview, cfg.CustomSelectedTextHex);
                SetHexControl(_txtAccentBarHex, _swAccentBarPreview, cfg.CustomAccentBarHex);

                UserDisplaySettings curS = UserDisplaySettings.Current;
                SetHexControl(_txtDividerColorHex, _swDividerColorPreview, curS.SidebarDividerColorHex);
                if (_sldDividerLengthPct != null) _sldDividerLengthPct.Value = curS.SidebarDividerLengthPct;
                if (_lblDividerLengthVal != null) _lblDividerLengthVal.Text = curS.SidebarDividerLengthPct.ToString("0", CultureInfo.InvariantCulture) + "%";
                if (_sldDividerWidthPx != null) _sldDividerWidthPx.Value = curS.SidebarDividerWidthPx;
                if (_lblDividerWidthVal != null) _lblDividerWidthVal.Text = curS.SidebarDividerWidthPx.ToString("0", CultureInfo.InvariantCulture) + " px";
                if (_sldDividerHeightPx != null) _sldDividerHeightPx.Value = curS.SidebarDividerHeightPx;
                if (_lblDividerHeightVal != null) _lblDividerHeightVal.Text = curS.SidebarDividerHeightPx.ToString("0.0", CultureInfo.InvariantCulture) + " px";

                SyncHorizontalAlignmentButtonsVisual(cfg.TextAlignmentMode);
                SyncVerticalAlignmentButtonsVisual(cfg.VerticalAlignmentMode);

                if (_sldSpacing != null) _sldSpacing.Value = cfg.ButtonSpacingPx;
                if (_lblSpacingVal != null) _lblSpacingVal.Text = cfg.ButtonSpacingPx.ToString("0", CultureInfo.InvariantCulture) + " px";

                if (_sldMinHeight != null) _sldMinHeight.Value = cfg.ButtonMinHeightPx;
                if (_lblMinHeightVal != null) _lblMinHeightVal.Text = cfg.ButtonMinHeightPx.ToString("0", CultureInfo.InvariantCulture) + " px";

                if (_sldPadX != null) _sldPadX.Value = cfg.ButtonPadX;
                if (_lblPadXVal != null) _lblPadXVal.Text = cfg.ButtonPadX.ToString("0", CultureInfo.InvariantCulture) + " px";

                if (_chkEnableGlow != null) _chkEnableGlow.IsChecked = cfg.EnableGlow;
                if (_chkGlowSelectedOnly != null) _chkGlowSelectedOnly.IsChecked = cfg.GlowSelectedOnly;
                SetHexControl(_txtGlowHex, _swGlowPreview, cfg.GlowColorHex);
                if (_sldGlowRadius != null) _sldGlowRadius.Value = cfg.GlowRadiusPx;
                if (_lblGlowRadiusVal != null) _lblGlowRadiusVal.Text = cfg.GlowRadiusPx.ToString("0", CultureInfo.InvariantCulture) + " px";
                if (_sldGlowOpacity != null) _sldGlowOpacity.Value = cfg.GlowOpacityPct;
                if (_lblGlowOpacityVal != null) _lblGlowOpacityVal.Text = cfg.GlowOpacityPct.ToString("0", CultureInfo.InvariantCulture) + "%";

                if (_chkEnableBox != null) _chkEnableBox.IsChecked = cfg.EnableBox;
                if (_chkBoxSelectedOnly != null) _chkBoxSelectedOnly.IsChecked = cfg.BoxSelectedOnly;
                SetHexControl(_txtBoxHex, _swBoxPreview, cfg.BoxColorHex);
                if (_sldBoxThickness != null) _sldBoxThickness.Value = cfg.BoxThicknessPx;
                if (_lblBoxThicknessVal != null) _lblBoxThicknessVal.Text = cfg.BoxThicknessPx.ToString("0.0", CultureInfo.InvariantCulture) + " px";
                if (_sldBoxCorner != null) _sldBoxCorner.Value = cfg.BoxCornerRadiusPx;
                if (_lblBoxCornerVal != null) _lblBoxCornerVal.Text = cfg.BoxCornerRadiusPx.ToString("0", CultureInfo.InvariantCulture) + " px";

                if (_chkEnableSectionShading != null) _chkEnableSectionShading.IsChecked = cfg.EnableSectionShading;
                SetHexControl(_txtSectionShadeHex, _swSectionShadePreview, cfg.SectionShadingHex);
                if (_sldSectionShadeOpacity != null) _sldSectionShadeOpacity.Value = cfg.SectionShadingOpacityPct;
                if (_lblSectionShadeOpacityVal != null) _lblSectionShadeOpacityVal.Text = cfg.SectionShadingOpacityPct.ToString("0", CultureInfo.InvariantCulture) + "%";

                if (_chkEnableButtonShading != null) _chkEnableButtonShading.IsChecked = cfg.EnableButtonShading;
                if (_chkButtonShadeSelectedOnly != null) _chkButtonShadeSelectedOnly.IsChecked = cfg.ButtonShadingSelectedOnly;
                SetHexControl(_txtButtonShadeHex, _swButtonShadePreview, cfg.ButtonShadingHex);
                if (_sldButtonShadeOpacity != null) _sldButtonShadeOpacity.Value = cfg.ButtonShadingOpacityPct;
                if (_lblButtonShadeOpacityVal != null) _lblButtonShadeOpacityVal.Text = cfg.ButtonShadingOpacityPct.ToString("0", CultureInfo.InvariantCulture) + "%";
            }
            finally
            {
                _suppressUiEvents = false;
            }
        }

        private static void SetHexControl(TextBox tb, Border preview, string hex)
        {
            string norm = SurfaceColorCatalog.NormalizeHexColor(hex, "#22D3EE");
            if (tb != null) tb.Text = norm;
            if (preview != null) preview.Background = ParseHexBrush(norm);
        }
    }
}

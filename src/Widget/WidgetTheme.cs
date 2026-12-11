using System;
using System.ComponentModel;
using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Data;
using System.Windows.Media;

namespace WinSecurePC.Widget
{
    public static class WidgetTheme
    {
        // WinSentinel Obsidian & Cyber-Emerald Theme Palette
        public static readonly SolidColorBrush BrushWindowBg = Frozen(7, 11, 18);
        public static readonly SolidColorBrush BrushHeaderBg = Frozen(11, 17, 27);
        public static readonly SolidColorBrush BrushCardBg = Frozen(14, 22, 34);
        public static readonly SolidColorBrush BrushCardAltBg = Frozen(18, 29, 44);
        public static readonly SolidColorBrush BrushInputBg = Frozen(9, 15, 24);
        public static readonly SolidColorBrush BrushRowAltBg = Frozen(12, 19, 30);
        public static readonly SolidColorBrush BrushRowSelectBg = Frozen(16, 56, 46);
        public static readonly SolidColorBrush BrushBorder = Frozen(26, 46, 56);
        public static readonly SolidColorBrush BrushBorderBright = Frozen(32, 108, 78);

        public static readonly SolidColorBrush BrushTextPrimary = Frozen(243, 247, 250);
        public static readonly SolidColorBrush BrushTextSecondary = Frozen(154, 170, 188);
        public static readonly SolidColorBrush BrushTextMuted = Frozen(104, 122, 142);

        public static readonly SolidColorBrush BrushEmerald = Frozen(0, 224, 112);
        public static readonly SolidColorBrush BrushEmeraldDim = FrozenAlpha(40, 0, 224, 112);
        public static readonly SolidColorBrush BrushCrimson = Frozen(244, 63, 94);
        public static readonly SolidColorBrush BrushCrimsonBright = Frozen(255, 86, 114);
        public static readonly SolidColorBrush BrushCrimsonDim = FrozenAlpha(44, 244, 63, 94);
        public static readonly SolidColorBrush BrushCrimsonFlashFill = FrozenAlpha(228, 244, 63, 94);
        public static readonly SolidColorBrush BrushBannerCrimsonTintBg = Frozen(38, 10, 18);
        public static readonly SolidColorBrush BrushAmber = Frozen(245, 158, 11);
        public static readonly SolidColorBrush BrushAmberBright = Frozen(252, 200, 38);
        public static readonly SolidColorBrush BrushAmberDim = FrozenAlpha(44, 245, 158, 11);
        public static readonly SolidColorBrush BrushAmberFlashFill = FrozenAlpha(232, 245, 158, 11);
        public static readonly SolidColorBrush BrushBannerAmberTintBg = Frozen(38, 23, 7);
        public static readonly SolidColorBrush BrushFlashDarkText = Frozen(8, 12, 18);
        public static readonly SolidColorBrush BrushCyan = Frozen(56, 189, 248);
        public static readonly SolidColorBrush BrushCyanDim = FrozenAlpha(35, 56, 189, 248);

        // Gentle warm orange for operator-added custom region & block policy checkboxes
        public static readonly SolidColorBrush BrushGentleOrange = Frozen(251, 146, 60);
        public static readonly SolidColorBrush BrushGentleOrangeSoft = Frozen(253, 186, 116);
        public static readonly SolidColorBrush BrushGentleOrangeDim = FrozenAlpha(44, 251, 146, 60);

        public static readonly FontFamily FontUi = new FontFamily("Segoe UI");
        public static readonly FontFamily FontMono = new FontFamily("Consolas");

        private static SolidColorBrush Frozen(byte r, byte g, byte b)
        {
            SolidColorBrush br = new SolidColorBrush(Color.FromRgb(r, g, b));
            br.Freeze();
            return br;
        }

        private static SolidColorBrush FrozenAlpha(byte a, byte r, byte g, byte b)
        {
            SolidColorBrush br = new SolidColorBrush(Color.FromArgb(a, r, g, b));
            br.Freeze();
            return br;
        }

        /// <summary>
        /// Safe range clamping: guarantees maxVal >= minVal before clamping.
        /// </summary>
        public static double ClampSafe(double val, double minVal, double maxVal)
        {
            double hi = maxVal >= minVal ? maxVal : minVal;
            if (val < minVal) return minVal;
            if (val > hi) return hi;
            return val;
        }

        public static TextBlock MakeSingleLineText(string text, double fontSize, FontWeight weight, Brush fg, FontFamily family)
        {
            return new TextBlock
            {
                Text = text ?? "",
                FontSize = fontSize,
                FontWeight = weight,
                Foreground = fg,
                FontFamily = family ?? FontUi,
                TextWrapping = TextWrapping.NoWrap,
                TextTrimming = TextTrimming.CharacterEllipsis,
                VerticalAlignment = VerticalAlignment.Center
            };
        }

        public static Button MakeTacticalButton(string label, Brush accentFg, Brush bgBrush, Brush borderBrush, Thickness padding)
        {
            Button btn = new Button
            {
                Cursor = System.Windows.Input.Cursors.Hand,
                Foreground = accentFg ?? BrushTextPrimary,
                Background = bgBrush ?? BrushCardAltBg,
                BorderBrush = borderBrush ?? BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = padding,
                MinHeight = 23,
                VerticalAlignment = VerticalAlignment.Center
            };

            FrameworkElementFactory borderFactory = new FrameworkElementFactory(typeof(Border));
            borderFactory.Name = "Bd";
            borderFactory.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
            borderFactory.SetValue(Border.BorderBrushProperty, new TemplateBindingExtension(Control.BorderBrushProperty));
            borderFactory.SetValue(Border.BorderThicknessProperty, new TemplateBindingExtension(Control.BorderThicknessProperty));
            borderFactory.SetValue(Border.CornerRadiusProperty, new CornerRadius(4));
            borderFactory.SetValue(Border.PaddingProperty, new TemplateBindingExtension(Control.PaddingProperty));

            FrameworkElementFactory textFactory = new FrameworkElementFactory(typeof(TextBlock));
            textFactory.SetValue(TextBlock.TextProperty, label);
            textFactory.SetValue(TextBlock.FontFamilyProperty, FontUi);
            textFactory.SetValue(TextBlock.FontSizeProperty, 11.1);
            textFactory.SetValue(TextBlock.FontWeightProperty, FontWeights.SemiBold);
            textFactory.SetValue(TextBlock.ForegroundProperty, new TemplateBindingExtension(Control.ForegroundProperty));
            textFactory.SetValue(TextBlock.HorizontalAlignmentProperty, HorizontalAlignment.Center);
            textFactory.SetValue(TextBlock.VerticalAlignmentProperty, VerticalAlignment.Center);
            textFactory.SetValue(TextBlock.TextWrappingProperty, TextWrapping.NoWrap);
            textFactory.SetValue(TextBlock.TextTrimmingProperty, TextTrimming.CharacterEllipsis);

            borderFactory.AppendChild(textFactory);

            ControlTemplate tmpl = new ControlTemplate(typeof(Button));
            tmpl.VisualTree = borderFactory;

            Trigger hover = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            hover.Setters.Add(new Setter(Border.BorderBrushProperty, BrushEmerald, "Bd"));
            tmpl.Triggers.Add(hover);

            btn.Template = tmpl;
            return btn;
        }

        /// <summary>
        /// Creates a folder-style tab button mounted flush onto the top edge of a Card Deck.
        /// </summary>
        public static Button MakeCardDeckTabButton(string label, Brush accentFg, Brush bgBrush, Brush borderBrush, Thickness padding)
        {
            Button btn = new Button
            {
                Cursor = System.Windows.Input.Cursors.Hand,
                Foreground = accentFg ?? BrushTextSecondary,
                Background = bgBrush ?? BrushHeaderBg,
                BorderBrush = borderBrush ?? BrushBorder,
                BorderThickness = new Thickness(1, 1, 1, 0),
                Padding = padding,
                MinHeight = 26,
                VerticalAlignment = VerticalAlignment.Bottom
            };

            FrameworkElementFactory borderFactory = new FrameworkElementFactory(typeof(Border));
            borderFactory.Name = "DeckTabBd";
            borderFactory.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
            borderFactory.SetValue(Border.BorderBrushProperty, new TemplateBindingExtension(Control.BorderBrushProperty));
            borderFactory.SetValue(Border.BorderThicknessProperty, new TemplateBindingExtension(Control.BorderThicknessProperty));
            borderFactory.SetValue(Border.CornerRadiusProperty, new CornerRadius(5, 5, 0, 0));
            borderFactory.SetValue(Border.PaddingProperty, new TemplateBindingExtension(Control.PaddingProperty));

            FrameworkElementFactory textFactory = new FrameworkElementFactory(typeof(TextBlock));
            textFactory.SetValue(TextBlock.TextProperty, label);
            textFactory.SetValue(TextBlock.FontFamilyProperty, FontUi);
            textFactory.SetValue(TextBlock.FontSizeProperty, 11.2);
            textFactory.SetValue(TextBlock.FontWeightProperty, FontWeights.SemiBold);
            textFactory.SetValue(TextBlock.ForegroundProperty, new TemplateBindingExtension(Control.ForegroundProperty));
            textFactory.SetValue(TextBlock.HorizontalAlignmentProperty, HorizontalAlignment.Center);
            textFactory.SetValue(TextBlock.VerticalAlignmentProperty, VerticalAlignment.Center);
            textFactory.SetValue(TextBlock.TextWrappingProperty, TextWrapping.NoWrap);
            textFactory.SetValue(TextBlock.TextTrimmingProperty, TextTrimming.CharacterEllipsis);

            borderFactory.AppendChild(textFactory);

            ControlTemplate tmpl = new ControlTemplate(typeof(Button));
            tmpl.VisualTree = borderFactory;

            Trigger hover = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            hover.Setters.Add(new Setter(Border.BorderBrushProperty, BrushEmerald, "DeckTabBd"));
            tmpl.Triggers.Add(hover);

            btn.Template = tmpl;
            return btn;
        }

        /// <summary>
        /// Creates a themed CheckBox rendered in gentle orange (or emerald/cyan for built-in defaults).
        /// </summary>
        public static CheckBox MakeColoredCheckBox(string label, Brush accentBrush, Brush accentDimBrush, Brush labelBrush)
        {
            CheckBox cb = new CheckBox
            {
                Content = label,
                Foreground = labelBrush ?? BrushTextPrimary,
                FontFamily = FontUi,
                FontSize = 12,
                FontWeight = FontWeights.SemiBold,
                Cursor = System.Windows.Input.Cursors.Hand,
                Margin = new Thickness(0, 3, 16, 3),
                VerticalAlignment = VerticalAlignment.Center,
                VerticalContentAlignment = VerticalAlignment.Center
            };

            FrameworkElementFactory root = new FrameworkElementFactory(typeof(StackPanel));
            root.SetValue(StackPanel.OrientationProperty, Orientation.Horizontal);
            root.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);

            FrameworkElementFactory box = new FrameworkElementFactory(typeof(Border));
            box.Name = "ChkBox";
            box.SetValue(FrameworkElement.WidthProperty, 16.0);
            box.SetValue(FrameworkElement.HeightProperty, 16.0);
            box.SetValue(Border.CornerRadiusProperty, new CornerRadius(3.5));
            box.SetValue(Border.BorderThicknessProperty, new Thickness(1.4));
            box.SetValue(Border.BorderBrushProperty, accentBrush);
            box.SetValue(Border.BackgroundProperty, BrushInputBg);
            box.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            box.SetValue(FrameworkElement.MarginProperty, new Thickness(0, 0, 7, 0));

            FrameworkElementFactory glyph = new FrameworkElementFactory(typeof(TextBlock));
            glyph.Name = "ChkMark";
            glyph.SetValue(TextBlock.TextProperty, "✓");
            glyph.SetValue(TextBlock.FontSizeProperty, 11.0);
            glyph.SetValue(TextBlock.FontWeightProperty, FontWeights.Bold);
            glyph.SetValue(TextBlock.ForegroundProperty, accentBrush);
            glyph.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Center);
            glyph.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            glyph.SetValue(UIElement.VisibilityProperty, Visibility.Collapsed);
            box.AppendChild(glyph);

            FrameworkElementFactory content = new FrameworkElementFactory(typeof(ContentPresenter));
            content.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);

            root.AppendChild(box);
            root.AppendChild(content);

            ControlTemplate ct = new ControlTemplate(typeof(CheckBox));
            ct.VisualTree = root;

            Trigger checkedTrig = new Trigger { Property = ToggleButton.IsCheckedProperty, Value = true };
            checkedTrig.Setters.Add(new Setter(UIElement.VisibilityProperty, Visibility.Visible, "ChkMark"));
            checkedTrig.Setters.Add(new Setter(Border.BackgroundProperty, accentDimBrush, "ChkBox"));
            checkedTrig.Setters.Add(new Setter(Border.BorderBrushProperty, accentBrush, "ChkBox"));
            ct.Triggers.Add(checkedTrig);

            Trigger uncheckedTrig = new Trigger { Property = ToggleButton.IsCheckedProperty, Value = false };
            uncheckedTrig.Setters.Add(new Setter(Border.OpacityProperty, 0.72, "ChkBox"));
            ct.Triggers.Add(uncheckedTrig);

            Trigger hoverTrig = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            hoverTrig.Setters.Add(new Setter(Border.OpacityProperty, 1.0, "ChkBox"));
            ct.Triggers.Add(hoverTrig);

            cb.Template = ct;
            return cb;
        }

        public static ComboBox MakeDarkComboBox(bool isEditable, string tooltip)
        {
            ComboBox cb = new ComboBox
            {
                IsEditable = isEditable,
                Background = BrushInputBg,
                Foreground = BrushTextPrimary,
                BorderBrush = BrushBorder,
                BorderThickness = new Thickness(1),
                MinHeight = 26,
                Padding = new Thickness(6, 2, 6, 2),
                FontFamily = isEditable ? FontMono : FontUi,
                FontSize = 11.3,
                ToolTip = tooltip,
                VerticalContentAlignment = VerticalAlignment.Center
            };

            // Style dropdown items dark
            Style itemStyle = new Style(typeof(ComboBoxItem));
            itemStyle.Setters.Add(new Setter(Control.BackgroundProperty, BrushCardBg));
            itemStyle.Setters.Add(new Setter(Control.ForegroundProperty, BrushTextPrimary));
            itemStyle.Setters.Add(new Setter(Control.BorderThicknessProperty, new Thickness(0)));
            itemStyle.Setters.Add(new Setter(Control.PaddingProperty, new Thickness(8, 4, 8, 4)));
            Trigger itemHover = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            itemHover.Setters.Add(new Setter(Control.BackgroundProperty, BrushRowSelectBg));
            itemHover.Setters.Add(new Setter(Control.ForegroundProperty, Brushes.White));
            itemStyle.Triggers.Add(itemHover);
            Trigger itemSel = new Trigger { Property = ListBoxItem.IsSelectedProperty, Value = true };
            itemSel.Setters.Add(new Setter(Control.BackgroundProperty, BrushEmeraldDim));
            itemSel.Setters.Add(new Setter(Control.ForegroundProperty, BrushEmerald));
            itemStyle.Triggers.Add(itemSel);
            cb.ItemContainerStyle = itemStyle;

            // Custom dark ControlTemplate for ComboBox so Aero2 never paints a white button face
            FrameworkElementFactory root = new FrameworkElementFactory(typeof(Grid));

            FrameworkElementFactory mainBd = new FrameworkElementFactory(typeof(Border));
            mainBd.Name = "MainBd";
            mainBd.SetValue(Border.BackgroundProperty, BrushInputBg);
            mainBd.SetValue(Border.BorderBrushProperty, BrushBorder);
            mainBd.SetValue(Border.BorderThicknessProperty, new Thickness(1));
            mainBd.SetValue(Border.CornerRadiusProperty, new CornerRadius(4));

            FrameworkElementFactory innerGrid = new FrameworkElementFactory(typeof(Grid));
            FrameworkElementFactory c0 = new FrameworkElementFactory(typeof(ColumnDefinition));
            c0.SetValue(ColumnDefinition.WidthProperty, new GridLength(1, GridUnitType.Star));
            innerGrid.AppendChild(c0);
            FrameworkElementFactory c1 = new FrameworkElementFactory(typeof(ColumnDefinition));
            c1.SetValue(ColumnDefinition.WidthProperty, new GridLength(24));
            innerGrid.AppendChild(c1);

            if (isEditable)
            {
                FrameworkElementFactory partEdit = new FrameworkElementFactory(typeof(TextBox));
                partEdit.Name = "PART_EditableTextBox";
                partEdit.SetValue(Grid.ColumnProperty, 0);
                partEdit.SetValue(Control.BackgroundProperty, Brushes.Transparent);
                partEdit.SetValue(Control.ForegroundProperty, BrushTextPrimary);
                partEdit.SetValue(TextBoxBase.CaretBrushProperty, BrushCyan);
                partEdit.SetValue(Control.BorderThicknessProperty, new Thickness(0));
                partEdit.SetValue(Control.PaddingProperty, new Thickness(6, 2, 2, 2));
                partEdit.SetValue(Control.FontFamilyProperty, FontMono);
                partEdit.SetValue(Control.FontSizeProperty, 11.3);
                partEdit.SetValue(Control.VerticalContentAlignmentProperty, VerticalAlignment.Center);
                innerGrid.AppendChild(partEdit);
            }
            else
            {
                FrameworkElementFactory cp = new FrameworkElementFactory(typeof(ContentPresenter));
                cp.Name = "ContentSite";
                cp.SetValue(Grid.ColumnProperty, 0);
                cp.SetValue(ContentPresenter.IsHitTestVisibleProperty, false);
                cp.SetValue(ContentPresenter.ContentProperty, new TemplateBindingExtension(ComboBox.SelectionBoxItemProperty));
                cp.SetValue(ContentPresenter.ContentTemplateProperty, new TemplateBindingExtension(ComboBox.SelectionBoxItemTemplateProperty));
                cp.SetValue(FrameworkElement.MarginProperty, new Thickness(7, 2, 2, 2));
                cp.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
                innerGrid.AppendChild(cp);
            }

            FrameworkElementFactory dropToggle = new FrameworkElementFactory(typeof(ToggleButton));
            dropToggle.Name = "ToggleButton";
            dropToggle.SetValue(Grid.ColumnProperty, isEditable ? 1 : 0);
            if (!isEditable)
            {
                dropToggle.SetValue(Grid.ColumnSpanProperty, 2);
            }
            dropToggle.SetValue(Control.FocusableProperty, false);
            dropToggle.SetValue(ToggleButton.ClickModeProperty, ClickMode.Press);
            dropToggle.SetBinding(ToggleButton.IsCheckedProperty, new Binding("IsDropDownOpen")
            {
                Mode = BindingMode.TwoWay,
                RelativeSource = new RelativeSource(RelativeSourceMode.TemplatedParent)
            });

            FrameworkElementFactory toggleBd = new FrameworkElementFactory(typeof(Border));
            toggleBd.SetValue(Border.BackgroundProperty, Brushes.Transparent);
            FrameworkElementFactory arrowTxt = new FrameworkElementFactory(typeof(TextBlock));
            arrowTxt.SetValue(TextBlock.TextProperty, "▾");
            arrowTxt.SetValue(TextBlock.ForegroundProperty, BrushEmerald);
            arrowTxt.SetValue(TextBlock.FontSizeProperty, 11.0);
            arrowTxt.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Right);
            arrowTxt.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            arrowTxt.SetValue(FrameworkElement.MarginProperty, new Thickness(0, 0, 7, 0));
            toggleBd.AppendChild(arrowTxt);
            ControlTemplate toggleTmpl = new ControlTemplate(typeof(ToggleButton));
            toggleTmpl.VisualTree = toggleBd;
            dropToggle.SetValue(Control.TemplateProperty, toggleTmpl);
            innerGrid.AppendChild(dropToggle);

            mainBd.AppendChild(innerGrid);
            root.AppendChild(mainBd);

            FrameworkElementFactory popup = new FrameworkElementFactory(typeof(Popup));
            popup.Name = "Popup";
            popup.SetValue(Popup.PlacementProperty, PlacementMode.Bottom);
            popup.SetBinding(Popup.IsOpenProperty, new Binding("IsDropDownOpen")
            {
                RelativeSource = new RelativeSource(RelativeSourceMode.TemplatedParent)
            });
            popup.SetValue(Popup.AllowsTransparencyProperty, true);
            popup.SetValue(Control.FocusableProperty, false);
            popup.SetValue(Popup.PopupAnimationProperty, PopupAnimation.Slide);

            FrameworkElementFactory popBd = new FrameworkElementFactory(typeof(Border));
            popBd.SetValue(Border.BackgroundProperty, BrushCardBg);
            popBd.SetValue(Border.BorderBrushProperty, BrushBorderBright);
            popBd.SetValue(Border.BorderThicknessProperty, new Thickness(1));
            popBd.SetValue(Border.CornerRadiusProperty, new CornerRadius(4));
            popBd.SetBinding(FrameworkElement.MinWidthProperty, new Binding("ActualWidth")
            {
                RelativeSource = new RelativeSource(RelativeSourceMode.TemplatedParent)
            });
            popBd.SetValue(FrameworkElement.MaxHeightProperty, 260.0);

            FrameworkElementFactory sv = new FrameworkElementFactory(typeof(ScrollViewer));
            sv.SetValue(ScrollViewer.VerticalScrollBarVisibilityProperty, ScrollBarVisibility.Auto);
            FrameworkElementFactory itemsHost = new FrameworkElementFactory(typeof(StackPanel));
            itemsHost.SetValue(Panel.IsItemsHostProperty, true);
            itemsHost.SetValue(System.Windows.Input.KeyboardNavigation.DirectionalNavigationProperty, System.Windows.Input.KeyboardNavigationMode.Contained);
            sv.AppendChild(itemsHost);
            popBd.AppendChild(sv);
            popup.AppendChild(popBd);
            root.AppendChild(popup);

            ControlTemplate cbTmpl = new ControlTemplate(typeof(ComboBox));
            cbTmpl.VisualTree = root;
            Trigger hoverBd = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            hoverBd.Setters.Add(new Setter(Border.BorderBrushProperty, BrushEmerald, "MainBd"));
            cbTmpl.Triggers.Add(hoverBd);
            cb.Template = cbTmpl;

            return cb;
        }

        public static void StyleDarkDataGrid(DataGrid grid)
        {
            grid.Background = BrushCardBg;
            grid.RowBackground = BrushCardBg;
            grid.AlternatingRowBackground = BrushRowAltBg;
            grid.Foreground = BrushTextPrimary;
            grid.BorderBrush = BrushBorder;
            grid.BorderThickness = new Thickness(1);
            grid.GridLinesVisibility = DataGridGridLinesVisibility.Horizontal;
            grid.HorizontalGridLinesBrush = BrushBorder;
            grid.HeadersVisibility = DataGridHeadersVisibility.Column;
            grid.AutoGenerateColumns = false;
            grid.IsReadOnly = true;
            grid.SelectionMode = DataGridSelectionMode.Single;
            grid.SelectionUnit = DataGridSelectionUnit.FullRow;
            grid.CanUserAddRows = false;
            grid.CanUserDeleteRows = false;
            grid.CanUserReorderColumns = false;
            grid.CanUserResizeRows = false;
            grid.CanUserResizeColumns = true;
            grid.CanUserSortColumns = true;
            grid.HorizontalScrollBarVisibility = ScrollBarVisibility.Auto;
            grid.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
            grid.RowHeaderWidth = 0;
            grid.MinRowHeight = 25;
            grid.FontFamily = FontUi;
            grid.FontSize = 11.4;
            VirtualizingPanel.SetIsVirtualizing(grid, true);
            VirtualizingPanel.SetVirtualizationMode(grid, VirtualizationMode.Recycling);

            grid.ColumnHeaderStyle = BuildSortableColumnHeaderStyle();

            Style cellStyle = new Style(typeof(DataGridCell));
            cellStyle.Setters.Add(new Setter(Control.PaddingProperty, new Thickness(6, 3, 6, 3)));
            cellStyle.Setters.Add(new Setter(Control.BorderThicknessProperty, new Thickness(0)));
            cellStyle.Setters.Add(new Setter(Control.ForegroundProperty, BrushTextPrimary));
            Trigger selTrigger = new Trigger { Property = DataGridCell.IsSelectedProperty, Value = true };
            selTrigger.Setters.Add(new Setter(Control.BackgroundProperty, BrushRowSelectBg));
            selTrigger.Setters.Add(new Setter(Control.ForegroundProperty, Brushes.White));
            cellStyle.Triggers.Add(selTrigger);
            grid.CellStyle = cellStyle;

            Style elementStyle = new Style(typeof(TextBlock));
            elementStyle.Setters.Add(new Setter(TextBlock.TextWrappingProperty, TextWrapping.NoWrap));
            elementStyle.Setters.Add(new Setter(TextBlock.TextTrimmingProperty, TextTrimming.CharacterEllipsis));
            elementStyle.Setters.Add(new Setter(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center));
            elementStyle.Setters.Add(new Setter(TextBlock.PaddingProperty, new Thickness(6, 2, 6, 2)));
            grid.Resources[typeof(TextBlock)] = elementStyle;
        }

        /// <summary>
        /// Column header style displaying standard up/down sort arrows (▲/▼) on every column header,
        /// highlighting the active direction when sorted ascending or descending.
        /// </summary>
        private static Style BuildSortableColumnHeaderStyle()
        {
            Style headerStyle = new Style(typeof(DataGridColumnHeader));
            headerStyle.Setters.Add(new Setter(Control.BackgroundProperty, BrushHeaderBg));
            headerStyle.Setters.Add(new Setter(Control.ForegroundProperty, BrushTextSecondary));
            headerStyle.Setters.Add(new Setter(Control.FontWeightProperty, FontWeights.SemiBold));
            headerStyle.Setters.Add(new Setter(Control.FontSizeProperty, 10.6));
            headerStyle.Setters.Add(new Setter(Control.PaddingProperty, new Thickness(7, 4, 6, 4)));
            headerStyle.Setters.Add(new Setter(Control.BorderBrushProperty, BrushBorder));
            headerStyle.Setters.Add(new Setter(Control.BorderThicknessProperty, new Thickness(0, 0, 1, 1)));
            headerStyle.Setters.Add(new Setter(FrameworkElement.MinHeightProperty, 26.0));
            headerStyle.Setters.Add(new Setter(FrameworkElement.CursorProperty, System.Windows.Input.Cursors.Hand));

            FrameworkElementFactory bd = new FrameworkElementFactory(typeof(Border));
            bd.Name = "HdrBd";
            bd.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
            bd.SetValue(Border.BorderBrushProperty, new TemplateBindingExtension(Control.BorderBrushProperty));
            bd.SetValue(Border.BorderThicknessProperty, new TemplateBindingExtension(Control.BorderThicknessProperty));
            bd.SetValue(Border.PaddingProperty, new TemplateBindingExtension(Control.PaddingProperty));

            FrameworkElementFactory grid = new FrameworkElementFactory(typeof(Grid));
            grid.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);

            FrameworkElementFactory colTitle = new FrameworkElementFactory(typeof(ColumnDefinition));
            colTitle.SetValue(ColumnDefinition.WidthProperty, new GridLength(1, GridUnitType.Star));
            grid.AppendChild(colTitle);

            FrameworkElementFactory colArrows = new FrameworkElementFactory(typeof(ColumnDefinition));
            colArrows.SetValue(ColumnDefinition.WidthProperty, GridLength.Auto);
            grid.AppendChild(colArrows);

            FrameworkElementFactory cp = new FrameworkElementFactory(typeof(ContentPresenter));
            cp.SetValue(Grid.ColumnProperty, 0);
            cp.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            cp.SetValue(FrameworkElement.MarginProperty, new Thickness(0, 0, 5, 0));
            grid.AppendChild(cp);

            FrameworkElementFactory arrowStack = new FrameworkElementFactory(typeof(StackPanel));
            arrowStack.Name = "SortArrows";
            arrowStack.SetValue(Grid.ColumnProperty, 1);
            arrowStack.SetValue(StackPanel.OrientationProperty, Orientation.Vertical);
            arrowStack.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);

            FrameworkElementFactory upArrow = new FrameworkElementFactory(typeof(TextBlock));
            upArrow.Name = "UpArrow";
            upArrow.SetValue(TextBlock.TextProperty, "▲");
            upArrow.SetValue(TextBlock.FontSizeProperty, 6.8);
            upArrow.SetValue(TextBlock.LineHeightProperty, 7.2);
            upArrow.SetValue(TextBlock.LineStackingStrategyProperty, LineStackingStrategy.BlockLineHeight);
            upArrow.SetValue(TextBlock.ForegroundProperty, BrushTextMuted);
            upArrow.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Center);

            FrameworkElementFactory downArrow = new FrameworkElementFactory(typeof(TextBlock));
            downArrow.Name = "DownArrow";
            downArrow.SetValue(TextBlock.TextProperty, "▼");
            downArrow.SetValue(TextBlock.FontSizeProperty, 6.8);
            downArrow.SetValue(TextBlock.LineHeightProperty, 7.2);
            downArrow.SetValue(TextBlock.LineStackingStrategyProperty, LineStackingStrategy.BlockLineHeight);
            downArrow.SetValue(TextBlock.ForegroundProperty, BrushTextMuted);
            downArrow.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Center);

            arrowStack.AppendChild(upArrow);
            arrowStack.AppendChild(downArrow);
            grid.AppendChild(arrowStack);

            bd.AppendChild(grid);

            ControlTemplate tmpl = new ControlTemplate(typeof(DataGridColumnHeader));
            tmpl.VisualTree = bd;

            Trigger fillerColTrig = new Trigger { Property = DataGridColumnHeader.CanUserSortProperty, Value = false };
            fillerColTrig.Setters.Add(new Setter(UIElement.VisibilityProperty, Visibility.Collapsed, "SortArrows"));
            fillerColTrig.Setters.Add(new Setter(FrameworkElement.CursorProperty, System.Windows.Input.Cursors.Arrow));
            tmpl.Triggers.Add(fillerColTrig);

            Trigger nullHeaderTrig = new Trigger { Property = ContentControl.ContentProperty, Value = null };
            nullHeaderTrig.Setters.Add(new Setter(UIElement.VisibilityProperty, Visibility.Collapsed, "SortArrows"));
            nullHeaderTrig.Setters.Add(new Setter(Border.BorderThicknessProperty, new Thickness(0, 0, 0, 1), "HdrBd"));
            nullHeaderTrig.Setters.Add(new Setter(UIElement.IsHitTestVisibleProperty, false));
            nullHeaderTrig.Setters.Add(new Setter(FrameworkElement.CursorProperty, System.Windows.Input.Cursors.Arrow));
            tmpl.Triggers.Add(nullHeaderTrig);

            Trigger hoverTrig = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            hoverTrig.Setters.Add(new Setter(Border.BackgroundProperty, BrushCardAltBg, "HdrBd"));
            hoverTrig.Setters.Add(new Setter(Control.ForegroundProperty, BrushTextPrimary));
            tmpl.Triggers.Add(hoverTrig);

            Trigger ascTrig = new Trigger { Property = DataGridColumnHeader.SortDirectionProperty, Value = ListSortDirection.Ascending };
            ascTrig.Setters.Add(new Setter(Control.ForegroundProperty, BrushEmerald));
            ascTrig.Setters.Add(new Setter(TextBlock.ForegroundProperty, BrushEmerald, "UpArrow"));
            ascTrig.Setters.Add(new Setter(UIElement.OpacityProperty, 0.25, "DownArrow"));
            tmpl.Triggers.Add(ascTrig);

            Trigger descTrig = new Trigger { Property = DataGridColumnHeader.SortDirectionProperty, Value = ListSortDirection.Descending };
            descTrig.Setters.Add(new Setter(Control.ForegroundProperty, BrushEmerald));
            descTrig.Setters.Add(new Setter(TextBlock.ForegroundProperty, BrushEmerald, "DownArrow"));
            descTrig.Setters.Add(new Setter(UIElement.OpacityProperty, 0.25, "UpArrow"));
            tmpl.Triggers.Add(descTrig);

            headerStyle.Setters.Add(new Setter(Control.TemplateProperty, tmpl));
            return headerStyle;
        }

        public static DataGridTextColumn MakeGridCol(string header, string bindingPath, DataGridLength width, bool monoFont)
        {
            return MakeAutoCol(header, bindingPath, monoFont, 44, 420);
        }

        public static DataGridTextColumn MakeAutoCol(string header, string bindingPath, bool monoFont, double minWidth, double maxWidth)
        {
            Style txtStyle = new Style(typeof(TextBlock));
            txtStyle.Setters.Add(new Setter(TextBlock.TextWrappingProperty, TextWrapping.NoWrap));
            txtStyle.Setters.Add(new Setter(TextBlock.TextTrimmingProperty, TextTrimming.CharacterEllipsis));
            txtStyle.Setters.Add(new Setter(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center));
            txtStyle.Setters.Add(new Setter(TextBlock.PaddingProperty, new Thickness(6, 2, 6, 2)));
            txtStyle.Setters.Add(new Setter(FrameworkElement.ToolTipProperty, new Binding(bindingPath)));
            if (monoFont)
            {
                txtStyle.Setters.Add(new Setter(TextBlock.FontFamilyProperty, FontMono));
                txtStyle.Setters.Add(new Setter(TextBlock.FontSizeProperty, 11.5));
            }

            return new DataGridTextColumn
            {
                Header = header,
                Binding = new Binding(bindingPath),
                SortMemberPath = bindingPath,
                CanUserSort = true,
                Width = DataGridLength.Auto,
                MinWidth = minWidth,
                MaxWidth = maxWidth > minWidth ? maxWidth : double.PositiveInfinity,
                ElementStyle = txtStyle
            };
        }

        public static DataGridTextColumn MakeStarCol(string header, string bindingPath, bool monoFont, double minWidth)
        {
            Style txtStyle = new Style(typeof(TextBlock));
            txtStyle.Setters.Add(new Setter(TextBlock.TextWrappingProperty, TextWrapping.NoWrap));
            txtStyle.Setters.Add(new Setter(TextBlock.TextTrimmingProperty, TextTrimming.CharacterEllipsis));
            txtStyle.Setters.Add(new Setter(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center));
            txtStyle.Setters.Add(new Setter(TextBlock.PaddingProperty, new Thickness(6, 2, 6, 2)));
            txtStyle.Setters.Add(new Setter(FrameworkElement.ToolTipProperty, new Binding(bindingPath)));
            if (monoFont)
            {
                txtStyle.Setters.Add(new Setter(TextBlock.FontFamilyProperty, FontMono));
                txtStyle.Setters.Add(new Setter(TextBlock.FontSizeProperty, 11.5));
            }

            return new DataGridTextColumn
            {
                Header = header,
                Binding = new Binding(bindingPath),
                SortMemberPath = bindingPath,
                CanUserSort = true,
                Width = new DataGridLength(1, DataGridLengthUnitType.Star),
                MinWidth = minWidth,
                MaxWidth = double.PositiveInfinity,
                ElementStyle = txtStyle
            };
        }

        public static ContextMenu MakeBlueTeamContextMenu()
        {
            ContextMenu cm = new ContextMenu
            {
                Background = BrushCardBg,
                BorderBrush = BrushBorderBright,
                BorderThickness = new Thickness(1.2),
                Padding = new Thickness(3)
            };

            FrameworkElementFactory bd = new FrameworkElementFactory(typeof(Border));
            bd.SetValue(Border.BackgroundProperty, BrushHeaderBg);
            bd.SetValue(Border.BorderBrushProperty, BrushBorderBright);
            bd.SetValue(Border.BorderThicknessProperty, new Thickness(1.2));
            bd.SetValue(Border.CornerRadiusProperty, new CornerRadius(5));
            bd.SetValue(Border.PaddingProperty, new Thickness(3));

            FrameworkElementFactory sp = new FrameworkElementFactory(typeof(StackPanel));
            sp.SetValue(Panel.IsItemsHostProperty, true);
            sp.SetValue(System.Windows.Input.KeyboardNavigation.DirectionalNavigationProperty, System.Windows.Input.KeyboardNavigationMode.Cycle);
            bd.AppendChild(sp);

            ControlTemplate tmpl = new ControlTemplate(typeof(ContextMenu));
            tmpl.VisualTree = bd;
            cm.Template = tmpl;
            return cm;
        }

        public static Border MakeBlueTeamMenuSeparator()
        {
            return new Border
            {
                Height = 1,
                Background = BrushBorder,
                Margin = new Thickness(4, 3, 4, 3),
                IsHitTestVisible = false
            };
        }

        public static MenuItem MakeBlueTeamMenuItem(string text, Brush fg, bool enabled, RoutedEventHandler onClick)
        {
            MenuItem mi = new MenuItem
            {
                Header = text,
                Foreground = fg ?? BrushTextPrimary,
                IsEnabled = enabled,
                Cursor = enabled ? System.Windows.Input.Cursors.Hand : System.Windows.Input.Cursors.Arrow
            };
            if (onClick != null)
            {
                mi.Click += onClick;
            }

            FrameworkElementFactory bd = new FrameworkElementFactory(typeof(Border));
            bd.Name = "ItemBd";
            bd.SetValue(Border.BackgroundProperty, Brushes.Transparent);
            bd.SetValue(Border.CornerRadiusProperty, new CornerRadius(3.5));
            bd.SetValue(Border.PaddingProperty, new Thickness(9, 4.5, 11, 4.5));

            FrameworkElementFactory tb = new FrameworkElementFactory(typeof(TextBlock));
            tb.SetValue(TextBlock.TextProperty, text);
            tb.SetValue(TextBlock.FontFamilyProperty, FontUi);
            tb.SetValue(TextBlock.FontSizeProperty, 11.2);
            tb.SetValue(TextBlock.FontWeightProperty, enabled ? FontWeights.SemiBold : FontWeights.Normal);
            tb.SetValue(TextBlock.ForegroundProperty, new TemplateBindingExtension(Control.ForegroundProperty));
            tb.SetValue(TextBlock.TextWrappingProperty, TextWrapping.NoWrap);
            bd.AppendChild(tb);

            ControlTemplate tmpl = new ControlTemplate(typeof(MenuItem));
            tmpl.VisualTree = bd;

            if (enabled)
            {
                Trigger hover = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
                hover.Setters.Add(new Setter(Border.BackgroundProperty, BrushRowSelectBg, "ItemBd"));
                tmpl.Triggers.Add(hover);
            }

            mi.Template = tmpl;
            return mi;
        }
    }

    public sealed class CertStatusForegroundConverter : IValueConverter
    {
        public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        {
            string s = (value as string) ?? "";
            if (string.Equals(s, "OK", StringComparison.OrdinalIgnoreCase))
                return WidgetTheme.BrushEmerald;
            if (string.Equals(s, "BAD", StringComparison.OrdinalIgnoreCase))
                return WidgetTheme.BrushCrimson;
            return WidgetTheme.BrushAmber;
        }

        public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        {
            return Binding.DoNothing;
        }
    }

    public sealed class CertStatusBackgroundConverter : IValueConverter
    {
        public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        {
            string s = (value as string) ?? "";
            if (string.Equals(s, "OK", StringComparison.OrdinalIgnoreCase))
                return WidgetTheme.BrushEmeraldDim;
            if (string.Equals(s, "BAD", StringComparison.OrdinalIgnoreCase))
                return WidgetTheme.BrushCrimsonDim;
            return WidgetTheme.BrushAmberDim;
        }

        public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        {
            return Binding.DoNothing;
        }
    }
}

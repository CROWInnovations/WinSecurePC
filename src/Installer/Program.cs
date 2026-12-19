using System;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using WinSecurePC.Core;

[assembly: AssemblyTitle("WinSecurePC Commercial Setup")]
[assembly: AssemblyProduct("WinSecurePC Endpoint Firewall & Threat Defense")]
[assembly: AssemblyCompany("CROW Innovations")]
[assembly: AssemblyVersion("6.6.11.0")]
[assembly: AssemblyFileVersion("6.6.11.0")]
[assembly: AssemblyInformationalVersion("6.6.11")]

namespace WinSecurePC.Installer
{
    internal static class Program
    {
        [STAThread]
        private static int Main(string[] args)
        {
            AppDomain.CurrentDomain.AssemblyResolve += ResolveEmbeddedCoreAssembly;
            return RunInstaller(args);
        }

        private static Assembly ResolveEmbeddedCoreAssembly(object sender, ResolveEventArgs args)
        {
            if (args == null || string.IsNullOrEmpty(args.Name)) return null;
            string resName = null;
            if (args.Name.StartsWith("WinSecurePC.Core", StringComparison.OrdinalIgnoreCase))
            {
                resName = "WinSecurePC.Core.dll";
            }
            else if (args.Name.StartsWith("BouncyCastle.Cryptography", StringComparison.OrdinalIgnoreCase))
            {
                resName = "BouncyCastle.Cryptography.dll";
            }
            if (resName == null) return null;

            Assembly self = Assembly.GetExecutingAssembly();
            using (Stream s = self.GetManifestResourceStream(resName))
            {
                if (s == null) return null;
                byte[] raw = new byte[s.Length];
                int off = 0;
                while (off < raw.Length)
                {
                    int n = s.Read(raw, off, raw.Length - off);
                    if (n <= 0) break;
                    off += n;
                }
                return Assembly.Load(raw);
            }
        }

        internal static byte[] ReadEmbeddedPayloadBytes()
        {
            Assembly self = Assembly.GetExecutingAssembly();
            using (Stream s = self.GetManifestResourceStream("WinSecurePC.Payload.zip"))
            {
                if (s == null) return null;
                byte[] buf = new byte[s.Length];
                int off = 0;
                while (off < buf.Length)
                {
                    int n = s.Read(buf, off, buf.Length - off);
                    if (n <= 0) break;
                    off += n;
                }
                return buf;
            }
        }

        [MethodImpl(MethodImplOptions.NoInlining)]
        private static int RunInstaller(string[] args)
        {
            bool silent = false;
            bool cleanInstall = false;
            bool noLaunch = false;
            bool noDesktopShortcut = false;
            string customDir = null;
            string verifyUiDir = null;

            if (args != null)
            {
                for (int i = 0; i < args.Length; i++)
                {
                    string a = args[i] ?? "";
                    if (string.Equals(a, "--silent", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(a, "/S", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(a, "/quiet", StringComparison.OrdinalIgnoreCase))
                    {
                        silent = true;
                    }
                    else if (string.Equals(a, "--clean", StringComparison.OrdinalIgnoreCase))
                    {
                        cleanInstall = true;
                    }
                    else if (string.Equals(a, "--no-launch", StringComparison.OrdinalIgnoreCase))
                    {
                        noLaunch = true;
                    }
                    else if (string.Equals(a, "--no-desktop-shortcut", StringComparison.OrdinalIgnoreCase))
                    {
                        noDesktopShortcut = true;
                    }
                    else if (string.Equals(a, "--dir", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                    {
                        customDir = args[++i];
                    }
                    else if (string.Equals(a, "--verify-ui", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                    {
                        verifyUiDir = args[++i];
                    }
                }
            }

            if (silent && string.IsNullOrEmpty(verifyUiDir))
            {
                byte[] payload = ReadEmbeddedPayloadBytes();
                CommercialInstallOptions opts = new CommercialInstallOptions
                {
                    TargetInstallDirectory = !string.IsNullOrWhiteSpace(customDir)
                        ? customDir
                        : DeploymentLifecycleManager.GetDefaultInstallDirectory(),
                    PreserveExistingUserData = !cleanInstall,
                    CreateDesktopShortcut = !noDesktopShortcut,
                    CreateStartMenuShortcuts = true,
                    LaunchAfterInstall = !noLaunch
                };
                DeploymentOperationResult res = DeploymentLifecycleManager.PerformCommercialInstall(
                    payload,
                    GeneratedPayloadManifest.PayloadSha384Hex,
                    opts,
                    null);
                if (!res.Success)
                {
                    try { Console.Error.WriteLine("[WinSecurePC-Setup] ERROR: " + res.SummaryMessage); } catch { }
                    return 1;
                }
                return 0;
            }

            Application app = new Application();
            InstallerWindow win = new InstallerWindow(customDir, verifyUiDir);
            app.Run(win);
            return win.ExitCodeResult;
        }
    }

    internal sealed class InstallerWindow : Window
    {
        private static readonly Brush BgWindow = FreezeBrush("#0B1220");
        private static readonly Brush BgHeader = FreezeBrush("#0F1A2E");
        private static readonly Brush BgCard = FreezeBrush("#111C2E");
        private static readonly Brush BgBannerUpgrade = FreezeBrush("#12263F");
        private static readonly Brush BgInput = FreezeBrush("#09101D");
        private static readonly Brush BgTabActive = FreezeBrush("#162842");
        private static readonly Brush BorderSubtle = FreezeBrush("#1E3352");
        private static readonly Brush BorderCyan = FreezeBrush("#0891B2");
        private static readonly Brush AccentCyan = FreezeBrush("#22D3EE");
        private static readonly Brush AccentGreen = FreezeBrush("#10B981");
        private static readonly Brush AccentAmber = FreezeBrush("#F59E0B");
        private static readonly Brush AccentRed = FreezeBrush("#EF4444");
        private static readonly Brush TextPrimary = FreezeBrush("#F1F5F9");
        private static readonly Brush TextSecondary = FreezeBrush("#CBD5E1");
        private static readonly Brush TextMuted = FreezeBrush("#94A3B8");

        private readonly string _verifyUiDir;
        private readonly ExistingInstallDetection _existing;

        private Border[] _tabBorders;
        private TextBlock[] _tabLabels;

        private Grid _step1Panel;
        private Grid _step2Panel;
        private Grid _step3Panel;

        private TextBox _installDirBox;
        private TextBlock _diskSpaceLabel;
        private CheckBox _preserveDataCheck;
        private CheckBox _desktopShortcutCheck;
        private CheckBox _startMenuShortcutCheck;
        private CheckBox _launchAfterCheck;
        private TextBlock _validationErrorText;

        private ProgressBar _progressBar;
        private TextBox _logBox;

        private TextBlock _completeHeadline;
        private TextBlock _completePathVal;
        private TextBlock _completeServiceVal;
        private TextBlock _completeAiVal;
        private TextBlock _completeUninstallVal;

        private Button _cancelBtn;
        private Button _installBtn;
        private Button _finishBtn;

        public int ExitCodeResult { get; private set; }

        public InstallerWindow(string initialDirOverride, string verifyUiDir)
        {
            _verifyUiDir = verifyUiDir;
            _existing = DeploymentLifecycleManager.DetectExistingInstallation();
            ExitCodeResult = 0;

            string defaultDir = !string.IsNullOrWhiteSpace(initialDirOverride)
                ? initialDirOverride
                : (_existing.Found && !_existing.IsDeveloperWorkspace && !string.IsNullOrEmpty(_existing.InstallDirectory)
                    ? _existing.InstallDirectory
                    : DeploymentLifecycleManager.GetDefaultInstallDirectory());

            Title = "WinSecurePC v" + AppConstants.Version + " Setup";
            Width = 660;
            Height = 500;
            MinWidth = 600;
            MinHeight = 460;
            WindowStartupLocation = WindowStartupLocation.CenterScreen;
            Background = BgWindow;
            Foreground = TextPrimary;
            FontFamily = new FontFamily("Segoe UI");
            FontSize = 13;
            UseLayoutRounding = true;
            SnapsToDevicePixels = true;

            BuildLayout(defaultDir);
            UpdateDiskSpaceIndicator();
            SetActiveStep(0);

            if (!string.IsNullOrEmpty(_verifyUiDir))
            {
                ContentRendered += OnVerifyUiRendered;
            }
        }

        private void BuildLayout(string defaultDir)
        {
            Grid root = new Grid { Background = BgWindow };
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            // 1. Top Header Bar
            Border header = new Border
            {
                Background = BgHeader,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(18, 12, 18, 12)
            };
            Grid headerGrid = new Grid();
            headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            StackPanel titleStack = new StackPanel();
            titleStack.Children.Add(new TextBlock
            {
                Text = "WinSecurePC Endpoint Firewall & Threat Defense",
                FontSize = 15.5,
                FontWeight = FontWeights.SemiBold,
                Foreground = TextPrimary,
                TextWrapping = TextWrapping.NoWrap,
                TextTrimming = TextTrimming.CharacterEllipsis
            });
            titleStack.Children.Add(new TextBlock
            {
                Text = "Kernel WFP GeoIP Guard · PQC Telemetry Vault · Multi-Profile Deception Suite",
                FontSize = 12,
                Foreground = TextMuted,
                Margin = new Thickness(0, 2, 0, 0),
                TextWrapping = TextWrapping.NoWrap,
                TextTrimming = TextTrimming.CharacterEllipsis
            });
            Grid.SetColumn(titleStack, 0);
            headerGrid.Children.Add(titleStack);

            Border verPill = new Border
            {
                Background = BgTabActive,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(10, 4, 10, 4),
                VerticalAlignment = VerticalAlignment.Center
            };
            verPill.Child = new TextBlock
            {
                Text = "Setup v" + AppConstants.Version + " (x64)",
                FontFamily = new FontFamily("Consolas"),
                FontSize = 12,
                FontWeight = FontWeights.SemiBold,
                Foreground = AccentCyan,
                TextWrapping = TextWrapping.NoWrap
            };
            Grid.SetColumn(verPill, 1);
            headerGrid.Children.Add(verPill);
            header.Child = headerGrid;
            Grid.SetRow(header, 0);
            root.Children.Add(header);

            // 2. Multi-Page Step Tab Bar (2.5px bold active bottom underline + transparent inactive border)
            Border tabBar = new Border
            {
                Background = BgHeader,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(18, 0, 18, 0)
            };
            StackPanel tabRow = new StackPanel { Orientation = Orientation.Horizontal };
            string[] tabs = new string[] { "1. Configuration", "2. Installation", "3. Complete" };
            _tabBorders = new Border[tabs.Length];
            _tabLabels = new TextBlock[tabs.Length];
            for (int i = 0; i < tabs.Length; i++)
            {
                TextBlock lbl = new TextBlock
                {
                    Text = tabs[i],
                    FontSize = 12.5,
                    TextWrapping = TextWrapping.NoWrap,
                    VerticalAlignment = VerticalAlignment.Center
                };
                Border tb = new Border
                {
                    Padding = new Thickness(14, 8, 14, 8),
                    Margin = new Thickness(0, 0, 6, 0),
                    BorderThickness = new Thickness(0, 0, 0, 2.5),
                    BorderBrush = Brushes.Transparent,
                    Child = lbl
                };
                _tabBorders[i] = tb;
                _tabLabels[i] = lbl;
                tabRow.Children.Add(tb);
            }
            tabBar.Child = tabRow;
            Grid.SetRow(tabBar, 1);
            root.Children.Add(tabBar);

            // 3. Body Container
            Grid bodyHost = new Grid { Margin = new Thickness(18, 14, 18, 14) };
            _step1Panel = BuildStep1ConfigPanel(defaultDir);
            _step2Panel = BuildStep2ProgressPanel();
            _step3Panel = BuildStep3CompletePanel();
            bodyHost.Children.Add(_step1Panel);
            bodyHost.Children.Add(_step2Panel);
            bodyHost.Children.Add(_step3Panel);
            Grid.SetRow(bodyHost, 2);
            root.Children.Add(bodyHost);

            // 4. Footer Bar
            Border footer = new Border
            {
                Background = BgHeader,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(0, 1, 0, 0),
                Padding = new Thickness(18, 10, 18, 10)
            };
            Grid footerGrid = new Grid();
            footerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            footerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock shaLabel = new TextBlock
            {
                Text = "SHA-384 Payload Verified · Includes Built-In Uninstall.exe",
                FontSize = 11.5,
                Foreground = TextMuted,
                VerticalAlignment = VerticalAlignment.Center,
                TextWrapping = TextWrapping.NoWrap,
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            Grid.SetColumn(shaLabel, 0);
            footerGrid.Children.Add(shaLabel);

            StackPanel btnRow = new StackPanel { Orientation = Orientation.Horizontal };
            _cancelBtn = CreateSleekButton("Cancel", BgCard, TextSecondary, BorderSubtle);
            _cancelBtn.Margin = new Thickness(0, 0, 10, 0);
            _cancelBtn.Click += delegate { ExitCodeResult = 2; Close(); };

            string installLabel = _existing.Found ? "Upgrade / Install Now" : "Install WinSecurePC";
            _installBtn = CreateSleekButton(installLabel, AccentCyan, FreezeBrush("#06131F"), AccentCyan);
            _installBtn.Click += OnInstallClicked;

            _finishBtn = CreateSleekButton("Finish", AccentGreen, FreezeBrush("#041A12"), AccentGreen);
            _finishBtn.Visibility = Visibility.Collapsed;
            _finishBtn.Click += OnFinishClicked;

            btnRow.Children.Add(_cancelBtn);
            btnRow.Children.Add(_installBtn);
            btnRow.Children.Add(_finishBtn);
            Grid.SetColumn(btnRow, 1);
            footerGrid.Children.Add(btnRow);
            footer.Child = footerGrid;
            Grid.SetRow(footer, 3);
            root.Children.Add(footer);

            Content = root;
        }

        private Grid BuildStep1ConfigPanel(string defaultDir)
        {
            Grid g = new Grid();
            g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            // Card A: Destination Folder + Tabular Disk Space
            Border dirCard = CreateCard(BgCard, BorderSubtle);
            StackPanel dirStack = new StackPanel();

            Grid dirHeaderRow = new Grid();
            dirHeaderRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            dirHeaderRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            dirHeaderRow.Children.Add(new TextBlock
            {
                Text = "Destination Folder",
                FontSize = 12.5,
                FontWeight = FontWeights.SemiBold,
                Foreground = TextPrimary,
                VerticalAlignment = VerticalAlignment.Center
            });

            _diskSpaceLabel = new TextBlock
            {
                Text = "",
                FontFamily = new FontFamily("Consolas"),
                FontSize = 11.5,
                Foreground = TextMuted,
                HorizontalAlignment = HorizontalAlignment.Right,
                VerticalAlignment = VerticalAlignment.Center
            };
            Grid.SetColumn(_diskSpaceLabel, 1);
            dirHeaderRow.Children.Add(_diskSpaceLabel);
            dirStack.Children.Add(dirHeaderRow);

            Grid inputRow = new Grid { Margin = new Thickness(0, 8, 0, 0) };
            inputRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            inputRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _installDirBox = new TextBox
            {
                Text = defaultDir,
                Height = 34,
                VerticalContentAlignment = VerticalAlignment.Center,
                Background = BgInput,
                Foreground = TextPrimary,
                CaretBrush = AccentCyan,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(10, 0, 10, 0),
                FontSize = 12.5
            };
            _installDirBox.TextChanged += delegate { UpdateDiskSpaceIndicator(); };
            Grid.SetColumn(_installDirBox, 0);
            inputRow.Children.Add(_installDirBox);

            Button browseBtn = CreateSleekButton("Browse...", BgHeader, TextSecondary, BorderSubtle);
            browseBtn.Margin = new Thickness(8, 0, 0, 0);
            browseBtn.Click += OnBrowseClicked;
            Grid.SetColumn(browseBtn, 1);
            inputRow.Children.Add(browseBtn);

            dirStack.Children.Add(inputRow);
            dirCard.Child = dirStack;
            Grid.SetRow(dirCard, 0);
            g.Children.Add(dirCard);

            // Card B: Previous Installation Handling (shown whenever a previous service/install exists)
            Border prevCard = CreateCard(BgBannerUpgrade, BorderCyan);
            prevCard.Margin = new Thickness(0, 10, 0, 0);
            StackPanel prevStack = new StackPanel();
            string prevSummary = _existing.Found
                ? string.Format(
                    CultureInfo.InvariantCulture,
                    "Previous Installation Detected:  {0}  at  {1}",
                    string.IsNullOrEmpty(_existing.DetectedVersion) ? "Existing Service" : _existing.DetectedVersion,
                    _existing.InstallDirectory)
                : "Clean System Detected — No prior WinSecurePC service registered";

            prevStack.Children.Add(new TextBlock
            {
                Text = prevSummary,
                FontSize = 12,
                FontWeight = FontWeights.SemiBold,
                Foreground = AccentCyan,
                TextWrapping = TextWrapping.NoWrap,
                TextTrimming = TextTrimming.CharacterEllipsis
            });

            _preserveDataCheck = new CheckBox
            {
                IsChecked = true,
                Margin = new Thickness(0, 6, 0, 0),
                VerticalContentAlignment = VerticalAlignment.Center,
                Content = new TextBlock
                {
                    Text = "Remove previous version binaries cleanly & preserve existing security policies / PQC vault",
                    FontSize = 12,
                    Foreground = TextSecondary,
                    TextWrapping = TextWrapping.NoWrap,
                    TextTrimming = TextTrimming.CharacterEllipsis
                }
            };
            if (!_existing.Found)
            {
                _preserveDataCheck.Visibility = Visibility.Collapsed;
            }
            prevStack.Children.Add(_preserveDataCheck);
            prevCard.Child = prevStack;
            Grid.SetRow(prevCard, 1);
            g.Children.Add(prevCard);

            // Card C: Shortcuts, Startup & Optional On-Demand AI Notice
            Border optCard = CreateCard(BgCard, BorderSubtle);
            optCard.Margin = new Thickness(0, 10, 0, 0);
            StackPanel optStack = new StackPanel();

            Grid chkGrid = new Grid();
            chkGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            chkGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            _desktopShortcutCheck = new CheckBox
            {
                IsChecked = true,
                VerticalContentAlignment = VerticalAlignment.Center,
                Content = new TextBlock { Text = "Create Desktop shortcut", FontSize = 12.5, Foreground = TextPrimary }
            };
            _startMenuShortcutCheck = new CheckBox
            {
                IsChecked = true,
                VerticalContentAlignment = VerticalAlignment.Center,
                Content = new TextBlock { Text = "Create Start Menu & Uninstaller shortcuts", FontSize = 12.5, Foreground = TextPrimary }
            };
            Grid.SetColumn(_desktopShortcutCheck, 0);
            Grid.SetColumn(_startMenuShortcutCheck, 1);
            chkGrid.Children.Add(_desktopShortcutCheck);
            chkGrid.Children.Add(_startMenuShortcutCheck);
            optStack.Children.Add(chkGrid);

            _launchAfterCheck = new CheckBox
            {
                IsChecked = true,
                Margin = new Thickness(0, 8, 0, 0),
                VerticalContentAlignment = VerticalAlignment.Center,
                Content = new TextBlock
                {
                    Text = "Start WinSecurePCService (Automatic) & launch System Tray Dashboard when finished",
                    FontSize = 12.5,
                    Foreground = TextPrimary
                }
            };
            optStack.Children.Add(_launchAfterCheck);

            optStack.Children.Add(new TextBlock
            {
                Text = "Note: Local AI / GGUF models are optional and OFF by default on new installs (download on demand in Settings → LLM).",
                FontSize = 11.5,
                Foreground = TextMuted,
                Margin = new Thickness(0, 8, 0, 0),
                TextWrapping = TextWrapping.Wrap
            });

            optCard.Child = optStack;
            Grid.SetRow(optCard, 2);
            g.Children.Add(optCard);

            _validationErrorText = new TextBlock
            {
                Text = "",
                FontSize = 12,
                Foreground = AccentRed,
                Margin = new Thickness(2, 8, 2, 0),
                TextWrapping = TextWrapping.Wrap
            };
            Grid.SetRow(_validationErrorText, 3);
            g.Children.Add(_validationErrorText);

            return g;
        }

        private Grid BuildStep2ProgressPanel()
        {
            Grid g = new Grid();
            g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            g.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            _progressBar = new ProgressBar
            {
                Height = 8,
                IsIndeterminate = true,
                Background = BgCard,
                Foreground = AccentCyan,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(1),
                Margin = new Thickness(0, 0, 0, 12)
            };
            Grid.SetRow(_progressBar, 0);
            g.Children.Add(_progressBar);

            _logBox = new TextBox
            {
                Background = BgInput,
                Foreground = TextSecondary,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(10, 8, 10, 8),
                FontFamily = new FontFamily("Consolas"),
                FontSize = 12,
                IsReadOnly = true,
                TextWrapping = TextWrapping.Wrap,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto
            };
            Grid.SetRow(_logBox, 1);
            g.Children.Add(_logBox);

            return g;
        }

        private Grid BuildStep3CompletePanel()
        {
            Grid g = new Grid();
            Border card = CreateCard(BgCard, BorderSubtle);
            card.VerticalAlignment = VerticalAlignment.Top;
            StackPanel sp = new StackPanel();

            _completeHeadline = new TextBlock
            {
                Text = "WinSecurePC v" + AppConstants.Version + " Installed Successfully",
                FontSize = 15,
                FontWeight = FontWeights.SemiBold,
                Foreground = AccentGreen
            };
            sp.Children.Add(_completeHeadline);

            Grid table = new Grid { Margin = new Thickness(0, 12, 0, 0) };
            table.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(170) });
            table.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            for (int r = 0; r < 4; r++)
            {
                table.RowDefinitions.Add(new RowDefinition { Height = new GridLength(32) });
            }

            _completePathVal = AddSummaryRow(table, 0, "Installed Location", DeploymentLifecycleManager.GetDefaultInstallDirectory());
            _completeServiceVal = AddSummaryRow(table, 1, "Background Protection", "WinSecurePCService Running (Automatic)");
            _completeAiVal = AddSummaryRow(table, 2, "Local AI / GGUF State", "Off by Default (On-Demand in Settings → LLM)");
            _completeUninstallVal = AddSummaryRow(table, 3, "Windows Uninstaller", "Registered in Settings → Installed Apps (Uninstall.exe)");

            sp.Children.Add(table);
            card.Child = sp;
            g.Children.Add(card);
            return g;
        }

        private TextBlock AddSummaryRow(Grid table, int row, string label, string val)
        {
            TextBlock k = new TextBlock
            {
                Text = label,
                FontSize = 12,
                Foreground = TextMuted,
                VerticalAlignment = VerticalAlignment.Center
            };
            TextBlock v = new TextBlock
            {
                Text = val,
                FontSize = 12.5,
                FontWeight = FontWeights.SemiBold,
                Foreground = TextPrimary,
                VerticalAlignment = VerticalAlignment.Center,
                TextWrapping = TextWrapping.NoWrap,
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            Grid.SetRow(k, row);
            Grid.SetColumn(k, 0);
            Grid.SetRow(v, row);
            Grid.SetColumn(v, 1);
            table.Children.Add(k);
            table.Children.Add(v);
            return v;
        }

        private void SetActiveStep(int stepIndex)
        {
            _step1Panel.Visibility = stepIndex == 0 ? Visibility.Visible : Visibility.Collapsed;
            _step2Panel.Visibility = stepIndex == 1 ? Visibility.Visible : Visibility.Collapsed;
            _step3Panel.Visibility = stepIndex == 2 ? Visibility.Visible : Visibility.Collapsed;

            for (int i = 0; i < _tabBorders.Length; i++)
            {
                bool active = (i == stepIndex);
                _tabBorders[i].Background = active ? BgTabActive : Brushes.Transparent;
                _tabBorders[i].BorderBrush = active ? AccentCyan : Brushes.Transparent;
                _tabLabels[i].Foreground = active ? TextPrimary : TextMuted;
                _tabLabels[i].FontWeight = active ? FontWeights.SemiBold : FontWeights.Normal;
            }
        }

        private void UpdateDiskSpaceIndicator()
        {
            if (_diskSpaceLabel == null || _installDirBox == null) return;
            double reqMb = GeneratedPayloadManifest.UncompressedBytes / (1024.0 * 1024.0);
            string freeText = "—";
            try
            {
                string raw = (_installDirBox.Text ?? "").Trim().Trim('"');
                if (raw.Length >= 2 && raw[1] == ':')
                {
                    DriveInfo di = new DriveInfo(raw.Substring(0, 1));
                    if (di.IsReady)
                    {
                        double freeGb = di.AvailableFreeSpace / (1024.0 * 1024.0 * 1024.0);
                        freeText = string.Format(CultureInfo.InvariantCulture, "{0:N1} GB free", freeGb);
                    }
                }
            }
            catch { }

            _diskSpaceLabel.Text = string.Format(
                CultureInfo.InvariantCulture,
                "Required: {0:N1} MB  ·  {1}",
                reqMb,
                freeText);
        }

        private void OnBrowseClicked(object sender, RoutedEventArgs e)
        {
            using (System.Windows.Forms.FolderBrowserDialog dlg = new System.Windows.Forms.FolderBrowserDialog())
            {
                dlg.Description = "Select destination folder for WinSecurePC";
                dlg.ShowNewFolderButton = true;
                if (!string.IsNullOrWhiteSpace(_installDirBox.Text) && Directory.Exists(_installDirBox.Text))
                {
                    dlg.SelectedPath = _installDirBox.Text;
                }
                if (dlg.ShowDialog() == System.Windows.Forms.DialogResult.OK && !string.IsNullOrWhiteSpace(dlg.SelectedPath))
                {
                    string picked = dlg.SelectedPath.Trim();
                    string pf = (Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles) ?? "").TrimEnd('\\', '/');
                    string pfx86 = (Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86) ?? "").TrimEnd('\\', '/');
                    if (string.Equals(picked.TrimEnd('\\', '/'), pf, StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(picked.TrimEnd('\\', '/'), pfx86, StringComparison.OrdinalIgnoreCase) ||
                        picked.TrimEnd('\\', '/').Length <= 3)
                    {
                        picked = Path.Combine(picked, "WinSecurePC");
                    }
                    _installDirBox.Text = picked;
                }
            }
        }

        private void OnInstallClicked(object sender, RoutedEventArgs e)
        {
            _validationErrorText.Text = "";
            string canonDir;
            string err;
            if (!DeploymentLifecycleManager.TryValidateInstallDirectory(_installDirBox.Text, out canonDir, out err))
            {
                _validationErrorText.Text = err;
                return;
            }

            if (!AdminPrivilegeGuard.IsCurrentProcessElevated())
            {
                _validationErrorText.Text = "Please run WinSecurePC-Setup.exe as Windows Administrator.";
                return;
            }

            CommercialInstallOptions opts = new CommercialInstallOptions
            {
                TargetInstallDirectory = canonDir,
                PreserveExistingUserData = !_existing.Found || (_preserveDataCheck.IsChecked == true),
                CreateDesktopShortcut = _desktopShortcutCheck.IsChecked == true,
                CreateStartMenuShortcuts = _startMenuShortcutCheck.IsChecked == true,
                LaunchAfterInstall = false // Launched cleanly when user clicks Finish (or immediately if desired)
            };
            bool launchOnFinish = _launchAfterCheck.IsChecked == true;

            _installBtn.IsEnabled = false;
            _cancelBtn.IsEnabled = false;
            SetActiveStep(1);
            AppendLog("Starting WinSecurePC v" + AppConstants.Version + " installation to " + canonDir + "...");

            Thread worker = new Thread(delegate()
            {
                byte[] payload = Program.ReadEmbeddedPayloadBytes();
                DeploymentOperationResult res = DeploymentLifecycleManager.PerformCommercialInstall(
                    payload,
                    GeneratedPayloadManifest.PayloadSha384Hex,
                    opts,
                    delegate(string msg)
                    {
                        Dispatcher.BeginInvoke(new Action(delegate { AppendLog(msg); }));
                    });

                Dispatcher.BeginInvoke(new Action(delegate
                {
                    _progressBar.IsIndeterminate = false;
                    _progressBar.Value = 100;
                    ExitCodeResult = res.Success ? 0 : 1;

                    if (res.Success)
                    {
                        _completeHeadline.Text = "WinSecurePC v" + AppConstants.Version + " Installed Successfully";
                        _completeHeadline.Foreground = AccentGreen;
                        _completePathVal.Text = res.InstalledDirectory;
                        _completeServiceVal.Text = string.Format(
                            CultureInfo.InvariantCulture,
                            "WinSecurePCService Running ({0} files · {1:N1} MB)",
                            res.ExtractedFilesCount,
                            res.ExtractedBytesTotal / (1024.0 * 1024.0));
                        _completeUninstallVal.Text = Path.Combine(res.InstalledDirectory, "Uninstall.exe");
                        _finishBtn.Tag = launchOnFinish ? Path.Combine(res.InstalledDirectory, "bin", "WinSecurePC.exe") : null;
                    }
                    else
                    {
                        _completeHeadline.Text = "Installation Failed";
                        _completeHeadline.Foreground = AccentRed;
                        _completePathVal.Text = res.SummaryMessage;
                        _completeServiceVal.Text = "Aborted";
                        _finishBtn.Tag = null;
                    }

                    _cancelBtn.Visibility = Visibility.Collapsed;
                    _installBtn.Visibility = Visibility.Collapsed;
                    _finishBtn.Visibility = Visibility.Visible;
                    SetActiveStep(2);
                }));
            });
            worker.IsBackground = true;
            worker.Start();
        }

        private void OnFinishClicked(object sender, RoutedEventArgs e)
        {
            string launchTarget = _finishBtn.Tag as string;
            if (!string.IsNullOrEmpty(launchTarget) && File.Exists(launchTarget))
            {
                DeploymentLifecycleManager.LaunchDeElevatedViaExplorer(launchTarget);
            }
            Close();
        }

        private void AppendLog(string line)
        {
            if (_logBox == null || string.IsNullOrEmpty(line)) return;
            string ts = DateTime.Now.ToString("HH:mm:ss", CultureInfo.InvariantCulture);
            _logBox.AppendText("[" + ts + "] " + line + Environment.NewLine);
            _logBox.ScrollToEnd();
        }

        private void OnVerifyUiRendered(object sender, EventArgs e)
        {
            ContentRendered -= OnVerifyUiRendered;
            try
            {
                Directory.CreateDirectory(_verifyUiDir);
                UpdateLayout();
                SaveWindowPng(Path.Combine(_verifyUiDir, "installer-step1-config.png"));

                SetActiveStep(1);
                _cancelBtn.IsEnabled = false;
                _installBtn.IsEnabled = false;
                AppendLog("Stopping previous WinSecurePCService and releasing file locks...");
                AppendLog("Verified SHA-384 payload signature (" + GeneratedPayloadManifest.PayloadSha384Hex.Substring(0, 24) + "...).");
                AppendLog("Extracted bin\\WinSecurePC.exe, bin\\WinSecurePC.Service.exe, Uninstall.exe, and offline GeoIP maps.");
                AppendLog("Applied SYSTEM/Administrators ACLs and started WinSecurePCService.");
                _progressBar.IsIndeterminate = false;
                _progressBar.Value = 78;
                UpdateLayout();
                Dispatcher.Invoke(new Action(delegate { }), DispatcherPriority.Render);
                SaveWindowPng(Path.Combine(_verifyUiDir, "installer-step2-progress.png"));

                SetActiveStep(2);
                _cancelBtn.Visibility = Visibility.Collapsed;
                _installBtn.Visibility = Visibility.Collapsed;
                _finishBtn.Visibility = Visibility.Visible;
                UpdateLayout();
                Dispatcher.Invoke(new Action(delegate { }), DispatcherPriority.Render);
                SaveWindowPng(Path.Combine(_verifyUiDir, "installer-step3-complete.png"));
            }
            catch { }
            finally
            {
                Close();
            }
        }

        private void SaveWindowPng(string filePath)
        {
            FrameworkElement fe = Content as FrameworkElement;
            if (fe == null) return;
            int w = Math.Max(1, (int)Math.Ceiling(fe.ActualWidth));
            int h = Math.Max(1, (int)Math.Ceiling(fe.ActualHeight));
            RenderTargetBitmap rtb = new RenderTargetBitmap(w, h, 96, 96, PixelFormats.Pbgra32);
            rtb.Render(fe);
            PngBitmapEncoder enc = new PngBitmapEncoder();
            enc.Frames.Add(BitmapFrame.Create(rtb));
            using (FileStream fs = new FileStream(filePath, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                enc.Save(fs);
            }
        }

        private static Border CreateCard(Brush bg, Brush border)
        {
            return new Border
            {
                Background = bg,
                BorderBrush = border,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(7),
                Padding = new Thickness(14, 11, 14, 11)
            };
        }

        private static Button CreateSleekButton(string text, Brush bg, Brush fg, Brush borderBrush)
        {
            Button b = new Button
            {
                Content = text,
                Height = 34,
                Padding = new Thickness(14, 0, 14, 0),
                Background = bg,
                Foreground = fg,
                BorderBrush = borderBrush,
                BorderThickness = new Thickness(1),
                FontSize = 12.5,
                FontWeight = FontWeights.SemiBold,
                Cursor = System.Windows.Input.Cursors.Hand
            };

            ControlTemplate tpl = new ControlTemplate(typeof(Button));
            FrameworkElementFactory bd = new FrameworkElementFactory(typeof(Border));
            bd.Name = "Bd";
            bd.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
            bd.SetValue(Border.BorderBrushProperty, new TemplateBindingExtension(Control.BorderBrushProperty));
            bd.SetValue(Border.BorderThicknessProperty, new TemplateBindingExtension(Control.BorderThicknessProperty));
            bd.SetValue(Border.CornerRadiusProperty, new CornerRadius(6));
            bd.SetValue(Border.PaddingProperty, new TemplateBindingExtension(Control.PaddingProperty));

            FrameworkElementFactory cp = new FrameworkElementFactory(typeof(ContentPresenter));
            cp.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Center);
            cp.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            bd.AppendChild(cp);
            tpl.VisualTree = bd;

            Trigger dis = new Trigger { Property = UIElement.IsEnabledProperty, Value = false };
            dis.Setters.Add(new Setter(UIElement.OpacityProperty, 0.5));
            tpl.Triggers.Add(dis);

            b.Template = tpl;
            return b;
        }

        private static Brush FreezeBrush(string hex)
        {
            SolidColorBrush b = (SolidColorBrush)new BrushConverter().ConvertFromInvariantString(hex);
            b.Freeze();
            return b;
        }
    }
}

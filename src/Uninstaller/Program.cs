using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using WinSecurePC.Core;

[assembly: AssemblyTitle("WinSecurePC Uninstaller")]
[assembly: AssemblyProduct("WinSecurePC Endpoint Firewall & Threat Defense")]
[assembly: AssemblyCompany("CROW Innovations")]
[assembly: AssemblyVersion("6.6.11.0")]
[assembly: AssemblyFileVersion("6.6.11.0")]
[assembly: AssemblyInformationalVersion("6.6.11")]

namespace WinSecurePC.Uninstaller
{
    internal static class Program
    {
        [STAThread]
        private static int Main(string[] args)
        {
            AppDomain.CurrentDomain.AssemblyResolve += ResolveEmbeddedCoreAssembly;
            return RunUninstaller(args);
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

        [MethodImpl(MethodImplOptions.NoInlining)]
        private static int RunUninstaller(string[] args)
        {
            bool silent = false;
            bool purgeData = false;
            string bouncedInstallDir = null;
            string explicitDir = null;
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
                    else if (string.Equals(a, "--purge-data", StringComparison.OrdinalIgnoreCase))
                    {
                        purgeData = true;
                    }
                    else if (string.Equals(a, "--bounced-install-dir", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                    {
                        bouncedInstallDir = args[++i];
                    }
                    else if (string.Equals(a, "--dir", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                    {
                        explicitDir = args[++i];
                    }
                    else if (string.Equals(a, "--verify-ui", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                    {
                        verifyUiDir = args[++i];
                    }
                }
            }

            string selfExePath = "";
            try { selfExePath = Assembly.GetExecutingAssembly().Location; } catch { }

            string targetInstallDir = !string.IsNullOrWhiteSpace(bouncedInstallDir)
                ? bouncedInstallDir
                : (!string.IsNullOrWhiteSpace(explicitDir) ? explicitDir : GuessInstallRootFromSelf(selfExePath));

            if (string.IsNullOrWhiteSpace(targetInstallDir))
            {
                ExistingInstallDetection det = DeploymentLifecycleManager.DetectExistingInstallation();
                targetInstallDir = det.InstallDirectory;
            }

            // Self-bounce to %SystemRoot%\Temp Admin-only folder when launched from inside targetInstallDir
            if (string.IsNullOrEmpty(verifyUiDir) &&
                string.IsNullOrEmpty(bouncedInstallDir) &&
                !string.IsNullOrEmpty(selfExePath) &&
                !string.IsNullOrEmpty(targetInstallDir) &&
                AdminPrivilegeGuard.IsCurrentProcessElevated())
            {
                try
                {
                    string fullSelf = Path.GetFullPath(selfExePath);
                    string fullTarget = Path.GetFullPath(targetInstallDir).TrimEnd('\\', '/') + Path.DirectorySeparatorChar;
                    if (fullSelf.StartsWith(fullTarget, StringComparison.OrdinalIgnoreCase) &&
                        !DeploymentLifecycleManager.IsDeveloperSourceWorkspace(targetInstallDir))
                    {
                        if (DeploymentLifecycleManager.TryBounceUninstallerToProtectedSystemTemp(fullSelf, targetInstallDir, args))
                        {
                            return 0;
                        }
                    }
                }
                catch { }
            }

            if (silent && string.IsNullOrEmpty(verifyUiDir))
            {
                if (!AdminPrivilegeGuard.IsCurrentProcessElevated()) return 5;
                CommercialUninstallOptions opts = new CommercialUninstallOptions
                {
                    InstallDirectory = targetInstallDir,
                    PurgeSavedDataAndLogs = purgeData
                };
                DeploymentOperationResult res = DeploymentLifecycleManager.PerformCommercialUninstall(opts, null);
                return res.Success ? 0 : 1;
            }

            Application app = new Application();
            UninstallerWindow win = new UninstallerWindow(targetInstallDir, purgeData, verifyUiDir);
            app.Run(win);
            return win.ExitCodeResult;
        }

        private static string GuessInstallRootFromSelf(string selfExePath)
        {
            if (string.IsNullOrEmpty(selfExePath)) return "";
            try
            {
                string dir = Path.GetDirectoryName(Path.GetFullPath(selfExePath)) ?? "";
                if (string.Equals(Path.GetFileName(dir), "bin", StringComparison.OrdinalIgnoreCase))
                {
                    DirectoryInfo p = Directory.GetParent(dir);
                    if (p != null) dir = p.FullName;
                }
                if (File.Exists(Path.Combine(dir, "bin", "WinSecurePC.Service.exe")) ||
                    File.Exists(Path.Combine(dir, "bin", "WinSecurePC.exe")))
                {
                    return dir;
                }
            }
            catch { }
            return "";
        }
    }

    internal sealed class UninstallerWindow : Window
    {
        private static readonly Brush BgWindow = FreezeBrush("#0B1220");
        private static readonly Brush BgHeader = FreezeBrush("#0F1A2E");
        private static readonly Brush BgCard = FreezeBrush("#111C2E");
        private static readonly Brush BgInput = FreezeBrush("#09101D");
        private static readonly Brush BgTabActive = FreezeBrush("#162842");
        private static readonly Brush BorderSubtle = FreezeBrush("#1E3352");
        private static readonly Brush AccentCyan = FreezeBrush("#22D3EE");
        private static readonly Brush AccentRed = FreezeBrush("#EF4444");
        private static readonly Brush AccentRedHover = FreezeBrush("#DC2626");
        private static readonly Brush AccentGreen = FreezeBrush("#10B981");
        private static readonly Brush TextPrimary = FreezeBrush("#F1F5F9");
        private static readonly Brush TextSecondary = FreezeBrush("#CBD5E1");
        private static readonly Brush TextMuted = FreezeBrush("#94A3B8");

        private readonly string _installDir;
        private readonly string _verifyUiDir;

        private Border[] _tabBorders;
        private TextBlock[] _tabLabels;
        private Grid _step1Panel;
        private Grid _step2Panel;
        private Grid _step3Panel;

        private CheckBox _purgeDataCheck;
        private TextBlock _authWarningText;
        private ProgressBar _progressBar;
        private TextBox _logBox;
        private TextBlock _completeTitle;
        private TextBlock _completeDetail;

        private Button _cancelBtn;
        private Button _uninstallBtn;
        private Button _finishBtn;

        public int ExitCodeResult { get; private set; }

        public UninstallerWindow(string installDir, bool defaultPurge, string verifyUiDir)
        {
            _installDir = string.IsNullOrWhiteSpace(installDir)
                ? DeploymentLifecycleManager.GetDefaultInstallDirectory()
                : installDir;
            _verifyUiDir = verifyUiDir;
            ExitCodeResult = 0;

            Title = "Uninstall WinSecurePC v" + AppConstants.Version;
            Width = 600;
            Height = 440;
            MinWidth = 540;
            MinHeight = 400;
            WindowStartupLocation = WindowStartupLocation.CenterScreen;
            Background = BgWindow;
            Foreground = TextPrimary;
            FontFamily = new FontFamily("Segoe UI");
            FontSize = 13;
            UseLayoutRounding = true;
            SnapsToDevicePixels = true;

            BuildLayout(defaultPurge);
            SetActiveStep(0);

            if (!string.IsNullOrEmpty(_verifyUiDir))
            {
                ContentRendered += OnVerifyUiRendered;
            }
        }

        private void BuildLayout(bool defaultPurge)
        {
            Grid root = new Grid { Background = BgWindow };
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            // 1. Header Bar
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

            StackPanel titleStack = new StackPanel { Orientation = Orientation.Vertical };
            titleStack.Children.Add(new TextBlock
            {
                Text = "WinSecurePC Endpoint Firewall & Threat Defense",
                FontSize = 15,
                FontWeight = FontWeights.SemiBold,
                Foreground = TextPrimary,
                TextWrapping = TextWrapping.NoWrap,
                TextTrimming = TextTrimming.CharacterEllipsis
            });
            titleStack.Children.Add(new TextBlock
            {
                Text = "Administrator-Verified Product Uninstaller",
                FontSize = 12,
                Foreground = TextMuted,
                Margin = new Thickness(0, 2, 0, 0),
                TextWrapping = TextWrapping.NoWrap,
                TextTrimming = TextTrimming.CharacterEllipsis
            });
            Grid.SetColumn(titleStack, 0);
            headerGrid.Children.Add(titleStack);

            Border verBadge = new Border
            {
                Background = BgTabActive,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(10, 4, 10, 4),
                VerticalAlignment = VerticalAlignment.Center
            };
            verBadge.Child = new TextBlock
            {
                Text = "v" + AppConstants.Version,
                FontFamily = new FontFamily("Consolas"),
                FontSize = 12,
                FontWeight = FontWeights.SemiBold,
                Foreground = AccentCyan,
                TextWrapping = TextWrapping.NoWrap
            };
            Grid.SetColumn(verBadge, 1);
            headerGrid.Children.Add(verBadge);
            header.Child = headerGrid;
            Grid.SetRow(header, 0);
            root.Children.Add(header);

            // 2. Multi-Step Horizontal Tab Bar (2.5px bold active underline, transparent inactive border -> zero shift)
            Border tabBar = new Border
            {
                Background = BgHeader,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(18, 0, 18, 0)
            };
            StackPanel tabRow = new StackPanel { Orientation = Orientation.Horizontal };
            string[] tabTitles = new string[] { "1. Confirm Removal", "2. Uninstalling", "3. Complete" };
            _tabBorders = new Border[tabTitles.Length];
            _tabLabels = new TextBlock[tabTitles.Length];
            for (int i = 0; i < tabTitles.Length; i++)
            {
                TextBlock lbl = new TextBlock
                {
                    Text = tabTitles[i],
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
            _step1Panel = BuildStep1ConfirmPanel(defaultPurge);
            _step2Panel = BuildStep2ProgressPanel();
            _step3Panel = BuildStep3CompletePanel();
            bodyHost.Children.Add(_step1Panel);
            bodyHost.Children.Add(_step2Panel);
            bodyHost.Children.Add(_step3Panel);
            Grid.SetRow(bodyHost, 2);
            root.Children.Add(bodyHost);

            // 4. Footer Bar (Sleek 34px buttons)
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

            TextBlock guardCaption = new TextBlock
            {
                Text = "Protected by Windows Administrator Guard",
                FontSize = 11.5,
                Foreground = TextMuted,
                VerticalAlignment = VerticalAlignment.Center,
                TextWrapping = TextWrapping.NoWrap,
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            Grid.SetColumn(guardCaption, 0);
            footerGrid.Children.Add(guardCaption);

            StackPanel btnRow = new StackPanel { Orientation = Orientation.Horizontal };
            _cancelBtn = CreateSleekButton("Cancel", BgCard, TextSecondary, BorderSubtle);
            _cancelBtn.Margin = new Thickness(0, 0, 10, 0);
            _cancelBtn.Click += delegate { ExitCodeResult = 2; Close(); };

            _uninstallBtn = CreateSleekButton("Verify Admin & Uninstall", AccentRed, Brushes.White, AccentRedHover);
            _uninstallBtn.Click += OnUninstallClicked;

            _finishBtn = CreateSleekButton("Close", AccentCyan, FreezeBrush("#06131F"), AccentCyan);
            _finishBtn.Visibility = Visibility.Collapsed;
            _finishBtn.Click += delegate { Close(); };

            btnRow.Children.Add(_cancelBtn);
            btnRow.Children.Add(_uninstallBtn);
            btnRow.Children.Add(_finishBtn);
            Grid.SetColumn(btnRow, 1);
            footerGrid.Children.Add(btnRow);
            footer.Child = footerGrid;
            Grid.SetRow(footer, 3);
            root.Children.Add(footer);

            Content = root;
        }

        private Grid BuildStep1ConfirmPanel(bool defaultPurge)
        {
            Grid g = new Grid();
            g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            Border summaryCard = CreateCard();
            StackPanel sp = new StackPanel();
            sp.Children.Add(new TextBlock
            {
                Text = "Installed Location:  " + _installDir,
                FontSize = 12.5,
                FontWeight = FontWeights.SemiBold,
                Foreground = TextPrimary,
                TextWrapping = TextWrapping.NoWrap,
                TextTrimming = TextTrimming.CharacterEllipsis
            });
            sp.Children.Add(new TextBlock
            {
                Text = "Uninstalling will cleanly stop and remove:",
                FontSize = 12,
                Foreground = TextSecondary,
                Margin = new Thickness(0, 8, 0, 4)
            });

            string[] bullets = new string[]
            {
                "• WinSecurePCService background daemon & dynamic kernel WFP GeoIP/TLD filters",
                "• All WinSecurePC Windows Defender Firewall rules & Emergency Lockdown blocks",
                "• Deployed multi-profile Tripwire decoy files & inbound decoy sandbox traps",
                "• System Tray auto-start, Desktop/Start Menu shortcuts, and program binaries"
            };
            for (int i = 0; i < bullets.Length; i++)
            {
                sp.Children.Add(new TextBlock
                {
                    Text = bullets[i],
                    FontSize = 12,
                    Foreground = TextMuted,
                    Margin = new Thickness(4, 2, 0, 2),
                    TextWrapping = TextWrapping.NoWrap,
                    TextTrimming = TextTrimming.CharacterEllipsis
                });
            }
            summaryCard.Child = sp;
            Grid.SetRow(summaryCard, 0);
            g.Children.Add(summaryCard);

            Border optCard = CreateCard();
            optCard.Margin = new Thickness(0, 12, 0, 0);
            _purgeDataCheck = new CheckBox
            {
                IsChecked = defaultPurge,
                Foreground = TextPrimary,
                VerticalContentAlignment = VerticalAlignment.Center,
                Content = new TextBlock
                {
                    Text = "Also permanently delete saved security policies, logs & PQC telemetry database",
                    FontSize = 12.5,
                    Foreground = TextPrimary,
                    TextWrapping = TextWrapping.Wrap
                }
            };
            optCard.Child = _purgeDataCheck;
            Grid.SetRow(optCard, 1);
            g.Children.Add(optCard);

            _authWarningText = new TextBlock
            {
                Text = "",
                FontSize = 12,
                Foreground = AccentRed,
                Margin = new Thickness(2, 10, 2, 0),
                TextWrapping = TextWrapping.Wrap
            };
            Grid.SetRow(_authWarningText, 2);
            g.Children.Add(_authWarningText);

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
            Border card = CreateCard();
            card.VerticalAlignment = VerticalAlignment.Top;
            StackPanel sp = new StackPanel();

            _completeTitle = new TextBlock
            {
                Text = "WinSecurePC Has Been Uninstalled",
                FontSize = 15,
                FontWeight = FontWeights.SemiBold,
                Foreground = AccentGreen
            };
            _completeDetail = new TextBlock
            {
                Text = "All services, kernel WFP filters, Windows Firewall rules, tripwires, and shortcuts have been cleanly removed.",
                FontSize = 12.5,
                Foreground = TextSecondary,
                Margin = new Thickness(0, 8, 0, 0),
                TextWrapping = TextWrapping.Wrap
            };

            sp.Children.Add(_completeTitle);
            sp.Children.Add(_completeDetail);
            card.Child = sp;
            g.Children.Add(card);
            return g;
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

        private void OnUninstallClicked(object sender, RoutedEventArgs e)
        {
            _authWarningText.Text = "";

            IntPtr hwnd = new WindowInteropHelper(this).Handle;
            uint authPkg;
            string b64Buf;
            string unpUser;
            string unpDomain;
            string unpPass;
            string authErr;
            bool prompted = AdminPrivilegeGuard.PromptWindowsSecurityPinOrPassword(
                hwnd,
                "Uninstall WinSecurePC",
                out authPkg,
                out b64Buf,
                out unpUser,
                out unpDomain,
                out unpPass,
                out authErr);

            if (!prompted)
            {
                bool wasCancelled = !string.IsNullOrEmpty(authErr) &&
                    authErr.IndexOf("cancelled", StringComparison.OrdinalIgnoreCase) >= 0;
                _authWarningText.Text = wasCancelled
                    ? "Administrator verification was cancelled. WinSecurePC remains active."
                    : ("Administrator verification failed: " + (authErr ?? "Access denied."));
                return;
            }

            string verifiedAdmin = "";
            bool authed = AdminPrivilegeGuard.ValidatePackedCredUiBuffer(authPkg, b64Buf, out verifiedAdmin, out authErr);
            if (!authed && !string.IsNullOrEmpty(unpUser) && !string.IsNullOrEmpty(unpPass))
            {
                authed = AdminPrivilegeGuard.ValidateWindowsAdminCredentials(unpUser, unpDomain, unpPass, out verifiedAdmin, out authErr);
            }

            if (!authed)
            {
                _authWarningText.Text = "Administrator verification failed: " + (authErr ?? "Account is not a Windows Administrator.");
                return;
            }

            bool purgeData = _purgeDataCheck.IsChecked == true;
            _uninstallBtn.IsEnabled = false;
            _cancelBtn.IsEnabled = false;
            SetActiveStep(1);
            AppendLog("Administrator verified (" + verifiedAdmin + "). Starting clean uninstall...");

            Thread worker = new Thread(delegate()
            {
                CommercialUninstallOptions opts = new CommercialUninstallOptions
                {
                    InstallDirectory = _installDir,
                    PurgeSavedDataAndLogs = purgeData
                };
                DeploymentOperationResult res = DeploymentLifecycleManager.PerformCommercialUninstall(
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
                    _completeTitle.Text = res.Success
                        ? "WinSecurePC Has Been Uninstalled"
                        : "Uninstall Encountered an Issue";
                    _completeTitle.Foreground = res.Success ? AccentGreen : AccentRed;
                    _completeDetail.Text = res.SummaryMessage;
                    _cancelBtn.Visibility = Visibility.Collapsed;
                    _uninstallBtn.Visibility = Visibility.Collapsed;
                    _finishBtn.Visibility = Visibility.Visible;
                    SetActiveStep(2);
                }));
            });
            worker.IsBackground = true;
            worker.Start();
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
                SaveWindowPng(Path.Combine(_verifyUiDir, "uninstaller-step1-confirm.png"));

                SetActiveStep(2);
                _cancelBtn.Visibility = Visibility.Collapsed;
                _uninstallBtn.Visibility = Visibility.Collapsed;
                _finishBtn.Visibility = Visibility.Visible;
                UpdateLayout();
                Dispatcher.Invoke(new Action(delegate { }), DispatcherPriority.Render);
                SaveWindowPng(Path.Combine(_verifyUiDir, "uninstaller-step3-complete.png"));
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

        private static Border CreateCard()
        {
            return new Border
            {
                Background = BgCard,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(7),
                Padding = new Thickness(14, 12, 14, 12)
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

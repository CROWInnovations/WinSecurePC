using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using System.Web.Script.Serialization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using WinSecurePC.Core;

namespace WinSecurePC.Widget
{
    public sealed class PermissionMatrixRowVm
    {
        public string PermissionId { get; set; }
        public string ModuleGroup { get; set; }
        public string DisplayName { get; set; }
        public string RequiredTierBadge { get; set; }
        public string EffectiveDecision { get; set; }
        public string DecisionSource { get; set; }
        public string PlainExplanation { get; set; }
        public string DelegateStatus { get; set; }
        public bool IsAllowed { get; set; }
    }

    /// <summary>
    /// Multi-Account Subscription Administration Console (Tier 2 PRO &amp; Tier 3+ ENTERPRISE)
    /// and Account Sign-In / Personal Credential Manager Dialog.
    /// Follows the existing dark Royal-Purple/Cyan console theme, displays only sections authorized
    /// for the signed-in account, explains seat-limit &amp; locked-control rules in plain language,
    /// keeps Platform Owner controls strictly separated from customer accounts, and equips every table
    /// with persisted Edit Columns controls.
    /// </summary>
    public sealed class SubscriptionAdminWorkspaceControl : Grid
    {
        private readonly Func<IpcRequest, IpcResponse> _sendIpcSync;
        private readonly Action<ActiveAccountContextDto> _onActiveContextUpdated;
        private readonly Action<string> _setFooterNotice;

        private SubscriptionAdminOverviewDto _latestOverview;
        private int _activeSectionIndex;
        private Button[] _sectionTabBtns;
        private Grid[] _sectionPanels;

        // Top KPI & Seat Summary
        private TextBlock _planHeadlineText;
        private TextBlock _billingStatusBadgeText;
        private TextBlock _superSeatsValText;
        private TextBlock _adminSeatsValText;
        private TextBlock _stdSeatsValText;
        private TextBlock _totalSeatsValText;
        private TextBlock _plainRuleGuidanceText;

        // Section 0: Accounts & Invitations
        private DataGrid _accountsGrid;
        private DataGrid _invitesGrid;
        private TextBox _newUsernameBox;
        private TextBox _newDisplayNameBox;
        private TextBox _newEmailBox;
        private ComboBox _newRoleCombo;
        private PasswordBox _newPasswordBox;
        private CheckBox _newRequireMfaCheck;
        private ComboBox _changeRoleCombo;
        private PasswordBox _transferReauthBox;
        private PasswordBox _targetNewPasswordBox;
        private TextBox _targetDiscordChannelBox;
        private TextBox _targetPhoneBox;
        private CheckBox _targetRequireMfaCheck;

        // Section 1: Granular Permissions, LLM Controls & Groups
        private ComboBox _targetAccountCombo;
        private TextBlock _inspectedAccountBadge;
        private DataGrid _permissionsGrid;
        private CheckBox _grantWithDelegateCheck;
        private ComboBox _groupAssignCombo;
        private TextBox _newGroupNameBox;
        private bool _suppressTargetComboEvents;
        private readonly CoalescingStringRefreshGate _refreshOverviewGate = new CoalescingStringRefreshGate();

        public bool IsRefreshingOverview
        {
            get { return _refreshOverviewGate.IsRefreshing; }
        }

        // Section 2: Security, Active Sessions & Billing / Downgrade
        private AuthenticatorMfaQrEnrollmentCard _mfaEnrollmentCard;
        private Border _securityCard;
        private CheckBox _chkRequireMfaPrivileged;
        private CheckBox _chkRequireMfaAllUsers;
        private CheckBox _chkRequireExplicitLogin;
        private Border _sessionsCard;
        private DataGrid _sessionsGrid;
        private Border _billingCard;
        private DataGrid _billingGrid;
        private ComboBox _downgradeTierCombo;
        private PasswordBox _downgradeReauthBox;

        // Section 3: Redacted Audit History
        private DataGrid _auditGrid;
        private TextBlock _auditChainBadge;

        // Section 4: Logging Governance, Local/Remote Archiving & PQC+PFS Remote Logging Server
        private ComboBox _admLogMaxMbCombo;
        private ComboBox _admLogRetentionCombo;
        private ComboBox _admLogMaxRotCombo;
        private CheckBox _admChkGzip;
        private CheckBox _admChkRotatePqcCkpt;
        private CheckBox _admChkSuppressLoop;
        private CheckBox _admChkJsonlMirror;
        private CheckBox _admChkLocalArchive;
        private TextBox _admLocalArchiveDirBox;
        private TextBlock _admLocalPolicyBadgeText;
        private TextBlock _admLocalArchiveStatusText;

        private CheckBox _admChkRemoteLive;
        private CheckBox _admChkRemoteArchive;
        private ComboBox _admRemoteIntervalCombo;
        private TextBox _admRemoteUrlBox;
        private TextBox _admRemoteMlKemPubBox;
        private TextBox _admRemoteX25519PubBox;
        private TextBlock _admRemoteBadgeText;
        private TextBlock _admRemoteStatusText;

        private TextBlock _admLogFootprintSummaryText;
        private DataGrid _adminLogsGrid;
        private bool _suppressAdminLogUiSync;
        private Action<SoftwareLogsOverviewReport> _onLogsReportSynced;

        // Section 5: Platform Owner Only (Strictly Hidden from all Customer Roles)
        private TextBox _platformModulePrefixBox;

        private readonly ObservableCollection<SubscriptionAccountRecord> _accountRows = new ObservableCollection<SubscriptionAccountRecord>();
        private readonly ObservableCollection<PendingInvitationRecord> _inviteRows = new ObservableCollection<PendingInvitationRecord>();
        private readonly ObservableCollection<PermissionMatrixRowVm> _permRows = new ObservableCollection<PermissionMatrixRowVm>();
        private readonly ObservableCollection<AccountSessionRecord> _sessionRows = new ObservableCollection<AccountSessionRecord>();
        private readonly ObservableCollection<BillingEventLedgerRecord> _billingRows = new ObservableCollection<BillingEventLedgerRecord>();
        private readonly ObservableCollection<SubscriptionAuditRecord> _auditRows = new ObservableCollection<SubscriptionAuditRecord>();
        private readonly ObservableCollection<SoftwareLogStreamInfo> _adminLogStreamRows = new ObservableCollection<SoftwareLogStreamInfo>();

        public DataGrid PrimaryGrid
        {
            get
            {
                if (_activeSectionIndex == 1 && _permissionsGrid != null) return _permissionsGrid;
                if (_activeSectionIndex == 2 && _sessionsGrid != null) return _sessionsGrid;
                if (_activeSectionIndex == 3 && _auditGrid != null) return _auditGrid;
                if (_activeSectionIndex == 4 && _adminLogsGrid != null) return _adminLogsGrid;
                return _accountsGrid;
            }
        }

        public void SetLogsReportSyncHandler(Action<SoftwareLogsOverviewReport> onLogsReportSynced)
        {
            _onLogsReportSynced = onLogsReportSynced;
        }

        public SubscriptionAdminWorkspaceControl(
            Func<IpcRequest, IpcResponse> sendIpcSync,
            Action<ActiveAccountContextDto> onActiveContextUpdated,
            Action<string> setFooterNotice)
        {
            _sendIpcSync = sendIpcSync;
            _onActiveContextUpdated = onActiveContextUpdated;
            _setFooterNotice = setFooterNotice;

            RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            BuildTopPlanAndSeatSummaryStrip();
            BuildSectionSwitcherBar();
            BuildSectionPanelsStage();
        }

        private void BuildTopPlanAndSeatSummaryStrip()
        {
            Border card = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 8, 12, 8),
                Margin = new Thickness(0, 0, 0, 7)
            };

            StackPanel outer = new StackPanel();

            Grid topRow = new Grid { Margin = new Thickness(0, 0, 0, 6) };
            topRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            topRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            topRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _planHeadlineText = WidgetTheme.MakeSingleLineText(
                "SUBSCRIPTION ADMINISTRATION  ·  Tier 2+ Multi-Account & Granular Permission Control",
                12.2,
                FontWeights.Bold,
                WidgetTheme.BrushCyan,
                WidgetTheme.FontMono);
            SetColumn(_planHeadlineText, 0);
            topRow.Children.Add(_planHeadlineText);

            _billingStatusBadgeText = WidgetTheme.MakeSingleLineText(
                "STATUS: ACTIVE",
                10.8,
                FontWeights.Bold,
                WidgetTheme.BrushEmerald,
                WidgetTheme.FontMono);
            Border statusPill = new Border
            {
                Background = WidgetTheme.BrushEmeraldDim,
                BorderBrush = WidgetTheme.BrushEmerald,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(8, 2, 8, 2),
                Margin = new Thickness(8, 0, 8, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Child = _billingStatusBadgeText
            };
            SetColumn(statusPill, 1);
            topRow.Children.Add(statusPill);

            Button refreshBtn = WidgetTheme.MakeTacticalButton(
                "↻ Refresh Console",
                WidgetTheme.BrushTextPrimary,
                WidgetTheme.BrushCardAltBg,
                WidgetTheme.BrushBorderBright,
                new Thickness(9, 3, 9, 3));
            refreshBtn.Click += delegate { RequestRefreshOverview(null); };
            SetColumn(refreshBtn, 2);
            topRow.Children.Add(refreshBtn);
            outer.Children.Add(topRow);

            Grid seatsGrid = new Grid { Margin = new Thickness(0, 0, 0, 5) };
            for (int c = 0; c < 4; c++)
            {
                seatsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            }
            _superSeatsValText = AddSeatKpiTile(seatsGrid, 0, "SUPER ADMINS", "1 / 1", WidgetTheme.BrushRoyalPurpleOutline);
            _adminSeatsValText = AddSeatKpiTile(seatsGrid, 1, "DELEGATED ADMINS", "0 / 2", WidgetTheme.BrushCyan);
            _stdSeatsValText = AddSeatKpiTile(seatsGrid, 2, "STANDARD USERS", "0 / 5", WidgetTheme.BrushEmerald);
            _totalSeatsValText = AddSeatKpiTile(seatsGrid, 3, "TOTAL SEATS & SUSPENDED", "1 / 8 · 0 Suspended", WidgetTheme.BrushAmberBright);
            outer.Children.Add(seatsGrid);

            _plainRuleGuidanceText = WidgetTheme.MakeSingleLineText(
                "Each account occupies 1 role seat. Pending invitations reserve seats until accepted, expired, or canceled. Explicit DENY always overrides ALLOW.",
                10.4,
                FontWeights.SemiBold,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.FontUi);
            outer.Children.Add(_plainRuleGuidanceText);

            card.Child = outer;
            SetRow(card, 0);
            Children.Add(card);
        }

        private static TextBlock AddSeatKpiTile(Grid host, int col, string label, string initVal, Brush accent)
        {
            Border b = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(10, 5, 10, 5),
                Margin = new Thickness(col == 0 ? 0 : 6, 0, 0, 0)
            };
            StackPanel sp = new StackPanel();
            sp.Children.Add(WidgetTheme.MakeSingleLineText(label, 9.2, FontWeights.Bold, WidgetTheme.BrushTextMuted, WidgetTheme.FontMono));
            TextBlock val = WidgetTheme.MakeSingleLineText(initVal, 12.2, FontWeights.Bold, accent, WidgetTheme.FontMono);
            val.Margin = new Thickness(0, 2, 0, 0);
            sp.Children.Add(val);
            b.Child = sp;
            SetColumn(b, col);
            host.Children.Add(b);
            return val;
        }

        private void BuildSectionSwitcherBar()
        {
            Border bar = new Border
            {
                Background = Brushes.Transparent,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(2, 0, 2, 4),
                Margin = new Thickness(0, 0, 0, 7)
            };

            StackPanel row = new StackPanel { Orientation = Orientation.Horizontal };
            string[] labels = new string[]
            {
                "👥 Accounts & Invitations",
                "🛡 Permissions, LLM & Groups",
                "🔐 Security, Sessions & Billing",
                "📜 Redacted Audit History",
                "🗄 Logging & PQC Archiving",
                "⚙ Platform Owner (Global)"
            };
            _sectionTabBtns = new Button[labels.Length];
            for (int i = 0; i < labels.Length; i++)
            {
                int captured = i;
                Button b = WidgetTheme.MakeTacticalButton(
                    labels[i],
                    i == 0 ? WidgetTheme.BrushCyan : WidgetTheme.BrushTextSecondary,
                    Brushes.Transparent,
                    Brushes.Transparent,
                    new Thickness(11, 5, 11, 5));
                b.FontSize = 11.4;
                b.Margin = new Thickness(0, 0, 6, 0);
                if (i == 5) b.Visibility = Visibility.Collapsed;
                b.Click += delegate { SelectSection(captured); };
                _sectionTabBtns[i] = b;
                row.Children.Add(b);
            }
            bar.Child = row;
            SetRow(bar, 1);
            Children.Add(bar);
        }

        private void BuildSectionPanelsStage()
        {
            Grid stage = new Grid();
            _sectionPanels = new Grid[]
            {
                BuildAccountsAndInvitationsSection(),
                BuildPermissionsAndGroupsSection(),
                BuildSecuritySessionsBillingSection(),
                BuildAuditHistorySection(),
                BuildLoggingAndPqcArchivingSection(),
                BuildPlatformOwnerSection()
            };
            for (int i = 0; i < _sectionPanels.Length; i++)
            {
                _sectionPanels[i].Visibility = i == 0 ? Visibility.Visible : Visibility.Collapsed;
                stage.Children.Add(_sectionPanels[i]);
            }
            SetRow(stage, 2);
            Children.Add(stage);
            SelectSection(0);
        }

        public AuthenticatorMfaQrEnrollmentCard MfaEnrollmentCard
        {
            get { return _mfaEnrollmentCard; }
        }

        public void SelectSection(int idx)
        {
            if (_sectionPanels == null || idx < 0 || idx >= _sectionPanels.Length) idx = 0;
            if (_sectionTabBtns != null && idx < _sectionTabBtns.Length && _sectionTabBtns[idx].Visibility != Visibility.Visible)
            {
                for (int i = 0; i < _sectionTabBtns.Length; i++)
                {
                    if (_sectionTabBtns[i].Visibility == Visibility.Visible)
                    {
                        idx = i;
                        break;
                    }
                }
            }
            _activeSectionIndex = idx;
            for (int i = 0; i < _sectionPanels.Length; i++)
            {
                bool act = (i == idx);
                _sectionPanels[i].Visibility = act ? Visibility.Visible : Visibility.Collapsed;
                if (_sectionTabBtns[i] != null)
                {
                    _sectionTabBtns[i].Foreground = act ? WidgetTheme.BrushCyan : WidgetTheme.BrushTextSecondary;
                    _sectionTabBtns[i].Background = act ? WidgetTheme.BrushCardAltBg : Brushes.Transparent;
                    _sectionTabBtns[i].FontWeight = act ? FontWeights.Bold : FontWeights.SemiBold;
                    _sectionTabBtns[i].BorderBrush = act ? WidgetTheme.BrushCyan : Brushes.Transparent;
                    _sectionTabBtns[i].BorderThickness = new Thickness(0, 0, 0, 2.5);
                }
            }
            if (idx == 4 && _adminLogStreamRows.Count == 0)
            {
                RefreshLoggingGovernanceFromBackend(false);
            }
        }

        private Grid BuildAccountsAndInvitationsSection()
        {
            Grid root = new Grid();
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1.35, GridUnitType.Star), MinHeight = 165 });
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(0.85, GridUnitType.Star), MinHeight = 115 });

            // Row 0: Create Account or Send Seat-Reserving Invitation Bar
            Border createCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(10, 7, 10, 7),
                Margin = new Thickness(0, 0, 0, 7)
            };
            StackPanel createSp = new StackPanel();
            Grid row1 = new Grid { Margin = new Thickness(0, 0, 0, 5) };
            row1.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(130) });
            row1.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(150) });
            row1.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(175) });
            row1.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(132) });
            row1.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(145) });
            row1.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            row1.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            _newUsernameBox = MakeLabeledBox(row1, 0, "username");
            _newDisplayNameBox = MakeLabeledBox(row1, 1, "Display Name");
            _newEmailBox = MakeLabeledBox(row1, 2, "user@org.example");

            _newRoleCombo = WidgetTheme.MakeDarkComboBox(false, "Role seat to assign (counted in exactly one role)");
            _newRoleCombo.Items.Add(SubscriptionRoles.StandardUser);
            _newRoleCombo.Items.Add(SubscriptionRoles.Admin);
            _newRoleCombo.Items.Add(SubscriptionRoles.SuperAdmin);
            _newRoleCombo.SelectedIndex = 0;
            _newRoleCombo.Margin = new Thickness(0, 0, 6, 0);
            SetColumn(_newRoleCombo, 3);
            row1.Children.Add(_newRoleCombo);

            Grid pwWrap = MakeWatermarkedPasswordBox(double.NaN, "Initial Password", "Initial account password (minimum 10 characters; hashed with PBKDF2-HMAC-SHA-512 600k)", out _newPasswordBox);
            pwWrap.Margin = new Thickness(0, 0, 6, 0);
            SetColumn(pwWrap, 4);
            row1.Children.Add(pwWrap);

            _newRequireMfaCheck = WidgetTheme.MakeColoredCheckBox("Require MFA (1st Login)", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushTextPrimary);
            _newRequireMfaCheck.ToolTip = "When checked, MFA is mandatory for this user and MUST be set up at first login via Google/Microsoft Authenticator, Verified Email, or Verified Phone before console access is granted.";
            _newRequireMfaCheck.VerticalAlignment = VerticalAlignment.Center;
            _newRequireMfaCheck.Margin = new Thickness(0, 0, 8, 0);
            SetColumn(_newRequireMfaCheck, 5);
            row1.Children.Add(_newRequireMfaCheck);

            StackPanel createBtns = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
            Button btnCreate = WidgetTheme.MakeTacticalButton("+ Create Account", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(10, 3.5, 10, 3.5));
            btnCreate.Margin = new Thickness(0, 0, 6, 0);
            btnCreate.Click += delegate { OnCreateAccountClicked(); };
            createBtns.Children.Add(btnCreate);

            Button btnInvite = WidgetTheme.MakeTacticalButton("✉ Reserve Seat & Invite", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(10, 3.5, 10, 3.5));
            btnInvite.Margin = new Thickness(0, 0, 6, 0);
            btnInvite.Click += delegate { OnCreateInviteClicked(); };
            createBtns.Children.Add(btnInvite);

            Button editAccCols = WidgetTheme.MakeEditColumnsButton(delegate { return _accountsGrid; }, _setFooterNotice, new Thickness(8, 3.5, 8, 3.5));
            createBtns.Children.Add(editAccCols);
            SetColumn(createBtns, 6);
            row1.Children.Add(createBtns);
            createSp.Children.Add(row1);
            createCard.Child = createSp;
            SetRow(createCard, 0);
            root.Children.Add(createCard);

            // Row 1: Accounts DataGrid
            _accountsGrid = new DataGrid();
            WidgetTheme.StyleDarkDataGrid(_accountsGrid);
            _accountsGrid.Columns.Add(WidgetTheme.MakeAutoCol("Account ID", "AccountId", true, 96, 135));
            _accountsGrid.Columns.Add(WidgetTheme.MakeAutoCol("Username", "Username", true, 105, 165));
            _accountsGrid.Columns.Add(WidgetTheme.MakeAutoCol("Display Name", "DisplayName", false, 125, 210));
            _accountsGrid.Columns.Add(WidgetTheme.MakeAutoCol("Role Seat", "Role", true, 96, 135));
            _accountsGrid.Columns.Add(WidgetTheme.MakeAutoCol("Status", "Status", true, 84, 130));
            _accountsGrid.Columns.Add(WidgetTheme.MakeAutoCol("MFA Policy", "MfaPolicyBadge", true, 128, 175));
            _accountsGrid.Columns.Add(WidgetTheme.MakeAutoCol("Windows SSO", "LinkedWindowsUsername", true, 118, 185));
            _accountsGrid.Columns.Add(WidgetTheme.MakeAutoCol("Email", "Email", true, 140, 220));
            _accountsGrid.Columns.Add(WidgetTheme.MakeAutoCol("Email Ver.", "EmailVerified", true, 68, 90));
            _accountsGrid.Columns.Add(WidgetTheme.MakeAutoCol("Phone", "PhoneNumber", true, 108, 155));
            _accountsGrid.Columns.Add(WidgetTheme.MakeAutoCol("Phone Ver.", "PhoneVerified", true, 68, 90));
            _accountsGrid.Columns.Add(WidgetTheme.MakeAutoCol("Discord Rec.", "DiscordRecoveryEnabled", true, 76, 100));
            _accountsGrid.Columns.Add(WidgetTheme.MakeAutoCol("Fails", "FailedSignInCount", true, 54, 74));
            _accountsGrid.Columns.Add(WidgetTheme.MakeStarCol("Notes / Suspension Reason", "SuspendedReason", false, 160));
            WidgetTheme.RegisterTableColumnManager(_accountsGrid, "admin.accounts");
            _accountsGrid.ItemsSource = _accountRows;
            _accountsGrid.SelectionChanged += delegate
            {
                SubscriptionAccountRecord selAcc = _accountsGrid.SelectedItem as SubscriptionAccountRecord;
                if (selAcc != null)
                {
                    if (_targetRequireMfaCheck != null) _targetRequireMfaCheck.IsChecked = selAcc.MfaRequired;
                    if (_targetPhoneBox != null) _targetPhoneBox.Text = selAcc.PhoneNumber ?? "";
                }
            };
            SetRow(_accountsGrid, 1);
            root.Children.Add(_accountsGrid);

            // Row 2: Selected Account Lifecycle & Ownership Transfer Actions + Pending Invitations Header
            Grid midBar = new Grid { Margin = new Thickness(0, 7, 0, 5) };
            midBar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            midBar.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            StackPanel actBtns = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            Button btnSuspend = WidgetTheme.MakeTacticalButton("⏸ Suspend Selected", WidgetTheme.BrushAmberBright, WidgetTheme.BrushAmberDim, WidgetTheme.BrushAmber, new Thickness(9, 3, 9, 3));
            btnSuspend.Margin = new Thickness(0, 0, 5, 0);
            btnSuspend.Click += delegate { OnModifySelectedAccountStatus("SUSPENDED", null); };
            actBtns.Children.Add(btnSuspend);

            Button btnReactivate = WidgetTheme.MakeTacticalButton("▶ Reactivate", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(9, 3, 9, 3));
            btnReactivate.Margin = new Thickness(0, 0, 5, 0);
            btnReactivate.Click += delegate { OnModifySelectedAccountStatus("ACTIVE", null); };
            actBtns.Children.Add(btnReactivate);

            Button btnRemove = WidgetTheme.MakeTacticalButton("✕ Remove", WidgetTheme.BrushCrimsonBright, WidgetTheme.BrushCrimsonDim, WidgetTheme.BrushCrimson, new Thickness(9, 3, 9, 3));
            btnRemove.Margin = new Thickness(0, 0, 8, 0);
            btnRemove.Click += delegate { OnModifySelectedAccountStatus("REMOVED", null); };
            actBtns.Children.Add(btnRemove);

            _changeRoleCombo = WidgetTheme.MakeDarkComboBox(false, "Target role for role change");
            _changeRoleCombo.Items.Add(SubscriptionRoles.StandardUser);
            _changeRoleCombo.Items.Add(SubscriptionRoles.Admin);
            _changeRoleCombo.Items.Add(SubscriptionRoles.SuperAdmin);
            _changeRoleCombo.SelectedIndex = 0;
            _changeRoleCombo.Width = 118;
            _changeRoleCombo.Margin = new Thickness(0, 0, 5, 0);
            actBtns.Children.Add(_changeRoleCombo);

            Button btnApplyRole = WidgetTheme.MakeTacticalButton("⇄ Apply Role", WidgetTheme.BrushCyan, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushCyan, new Thickness(9, 3, 9, 3));
            btnApplyRole.Margin = new Thickness(0, 0, 10, 0);
            btnApplyRole.Click += delegate
            {
                string r = _changeRoleCombo.SelectedItem != null ? _changeRoleCombo.SelectedItem.ToString() : SubscriptionRoles.StandardUser;
                OnModifySelectedAccountStatus(null, r);
            };
            actBtns.Children.Add(btnApplyRole);

            Grid reauthWrap = MakeWatermarkedPasswordBox(132, "Reauth Password", "Enter current Super Admin password to reauthenticate atomic Sole Super Admin Ownership Transfer", out _transferReauthBox);
            reauthWrap.Margin = new Thickness(0, 0, 5, 0);
            actBtns.Children.Add(reauthWrap);

            Button btnTransfer = WidgetTheme.MakeTacticalButton("🔑 Transfer Super Admin", WidgetTheme.BrushRoyalPurpleOutline, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushRoyalPurpleOutline, new Thickness(9, 3, 9, 3));
            btnTransfer.Click += delegate { OnTransferOwnershipClicked(); };
            actBtns.Children.Add(btnTransfer);
            SetColumn(actBtns, 0);
            midBar.Children.Add(actBtns);

            StackPanel invRight = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            Button btnCancelInv = WidgetTheme.MakeTacticalButton("✕ Cancel Selected Invite", WidgetTheme.BrushAmberBright, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushAmber, new Thickness(8, 3, 8, 3));
            btnCancelInv.Margin = new Thickness(0, 0, 6, 0);
            btnCancelInv.Click += delegate { OnCancelSelectedInviteClicked(); };
            invRight.Children.Add(btnCancelInv);
            invRight.Children.Add(WidgetTheme.MakeEditColumnsButton(delegate { return _invitesGrid; }, _setFooterNotice, new Thickness(8, 3, 8, 3)));
            SetColumn(invRight, 1);
            midBar.Children.Add(invRight);
            SetRow(midBar, 2);
            root.Children.Add(midBar);

            // Row 3: Reauthenticated Password Reset, Brute-Force Re-Enable, Windows SSO & Recovery Channels Bar
            Border credBarCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(9, 5, 9, 5),
                Margin = new Thickness(0, 0, 0, 5)
            };
            StackPanel credRow = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            credRow.Children.Add(WidgetTheme.MakeSingleLineText("Selected Account Security (Enter Reauth Password above):", 10.2, FontWeights.Bold, WidgetTheme.BrushCyan, WidgetTheme.FontUi));

            Grid targetPwWrap = MakeWatermarkedPasswordBox(138, "New Target Password", "New password for selected account (SuperAdmin -> any; Admin -> self & StandardUser only)", out _targetNewPasswordBox);
            targetPwWrap.Margin = new Thickness(8, 0, 5, 0);
            credRow.Children.Add(targetPwWrap);

            Button btnResetPw = WidgetTheme.MakeTacticalButton("🔑 Set / Reset Password", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(9, 3, 9, 3));
            btnResetPw.Margin = new Thickness(0, 0, 6, 0);
            btnResetPw.Click += delegate { OnResetSelectedAccountPasswordClicked(); };
            credRow.Children.Add(btnResetPw);

            Button btnReEnable = WidgetTheme.MakeTacticalButton("🔓 Re-Enable Locked", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(9, 3, 9, 3));
            btnReEnable.Margin = new Thickness(0, 0, 6, 0);
            btnReEnable.ToolTip = "Re-enable an account disabled after 12 failed attempts (Users -> Admin/SuperAdmin; Admins -> SuperAdmin ONLY)";
            btnReEnable.Click += delegate { OnReEnableLockedAccountClicked(); };
            credRow.Children.Add(btnReEnable);

            Button btnLinkSso = WidgetTheme.MakeTacticalButton("⊞ Link Windows SSO", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorderBright, new Thickness(9, 3, 9, 3));
            btnLinkSso.Margin = new Thickness(0, 0, 5, 0);
            btnLinkSso.Click += delegate { OnLinkSelectedWindowsSsoClicked(false); };
            credRow.Children.Add(btnLinkSso);

            Button btnUnlinkSso = WidgetTheme.MakeTacticalButton("✕ Unlink SSO", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 3, 8, 3));
            btnUnlinkSso.Margin = new Thickness(0, 0, 8, 0);
            btnUnlinkSso.Click += delegate { OnLinkSelectedWindowsSsoClicked(true); };
            credRow.Children.Add(btnUnlinkSso);

            Grid discWrap = MakeWatermarkedTextBox(112, "Discord Channel ID", out _targetDiscordChannelBox);
            discWrap.Margin = new Thickness(0, 0, 5, 0);
            credRow.Children.Add(discWrap);

            Button btnVerifyRec = WidgetTheme.MakeTacticalButton("✉ Discord Rec.", WidgetTheme.BrushAmberBright, WidgetTheme.BrushAmberDim, WidgetTheme.BrushAmber, new Thickness(8, 3, 8, 3));
            btnVerifyRec.Margin = new Thickness(0, 0, 8, 0);
            btnVerifyRec.Click += delegate { OnEnableSelectedRecoveryChannelsClicked(); };
            credRow.Children.Add(btnVerifyRec);

            _targetRequireMfaCheck = WidgetTheme.MakeColoredCheckBox("Require MFA", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushTextPrimary);
            _targetRequireMfaCheck.VerticalAlignment = VerticalAlignment.Center;
            _targetRequireMfaCheck.Margin = new Thickness(0, 0, 6, 0);
            _targetRequireMfaCheck.ToolTip = "Require MFA for the selected account (enforces mandatory MFA setup at first login)";
            credRow.Children.Add(_targetRequireMfaCheck);

            Button btnApplyAccMfa = WidgetTheme.MakeTacticalButton("Apply MFA", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(8, 3, 8, 3));
            btnApplyAccMfa.Margin = new Thickness(0, 0, 6, 0);
            btnApplyAccMfa.Click += delegate { OnConfigureSelectedAccountMfaAndChannelsClicked("POLICY_ONLY"); };
            credRow.Children.Add(btnApplyAccMfa);

            Grid phoneWrap = MakeWatermarkedTextBox(116, "+15550192834", out _targetPhoneBox);
            phoneWrap.Margin = new Thickness(0, 0, 5, 0);
            credRow.Children.Add(phoneWrap);

            Button btnTestEmail = WidgetTheme.MakeTacticalButton("✉ Test Email", WidgetTheme.BrushEmerald, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushEmerald, new Thickness(8, 3, 8, 3));
            btnTestEmail.Margin = new Thickness(0, 0, 5, 0);
            btnTestEmail.ToolTip = "Send a live test email to the selected account's Email address and mark Email Verified for MFA & Recovery";
            btnTestEmail.Click += delegate { OnConfigureSelectedAccountMfaAndChannelsClicked("TEST_EMAIL"); };
            credRow.Children.Add(btnTestEmail);

            Button btnTestPhone = WidgetTheme.MakeTacticalButton("📱 Test Phone", WidgetTheme.BrushEmerald, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushEmerald, new Thickness(8, 3, 8, 3));
            btnTestPhone.ToolTip = "Send a live test SMS/Call to the phone number entered and mark Phone Verified for MFA";
            btnTestPhone.Click += delegate { OnConfigureSelectedAccountMfaAndChannelsClicked("TEST_PHONE"); };
            credRow.Children.Add(btnTestPhone);

            credBarCard.Child = new ScrollViewer
            {
                HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
                VerticalScrollBarVisibility = ScrollBarVisibility.Disabled,
                Content = credRow
            };
            SetRow(credBarCard, 3);
            root.Children.Add(credBarCard);

            // Row 4: Pending Seat-Reserving Invitations DataGrid
            _invitesGrid = new DataGrid();
            WidgetTheme.StyleDarkDataGrid(_invitesGrid);
            _invitesGrid.Columns.Add(WidgetTheme.MakeAutoCol("Invite ID", "InvitationId", true, 92, 130));
            _invitesGrid.Columns.Add(WidgetTheme.MakeAutoCol("Invited Username", "InvitedUsername", true, 120, 180));
            _invitesGrid.Columns.Add(WidgetTheme.MakeAutoCol("Email", "InvitedEmail", true, 145, 230));
            _invitesGrid.Columns.Add(WidgetTheme.MakeAutoCol("Reserved Role Seat", "AssignedRole", true, 118, 165));
            _invitesGrid.Columns.Add(WidgetTheme.MakeAutoCol("Status", "Status", true, 84, 120));
            _invitesGrid.Columns.Add(WidgetTheme.MakeStarCol("Expires (UTC)", "ExpiresUtcIso", true, 175));
            WidgetTheme.RegisterTableColumnManager(_invitesGrid, "admin.invitations");
            _invitesGrid.ItemsSource = _inviteRows;
            SetRow(_invitesGrid, 4);
            root.Children.Add(_invitesGrid);

            return root;
        }

        private Grid BuildPermissionsAndGroupsSection()
        {
            Grid root = new Grid();
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            Border topBar = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(10, 6, 10, 6),
                Margin = new Thickness(0, 0, 0, 7)
            };
            Grid tg = new Grid();
            tg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            tg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(220) });
            tg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            tg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock lbl = WidgetTheme.MakeSingleLineText("Inspect & Configure Account:", 11.0, FontWeights.Bold, WidgetTheme.BrushTextPrimary, WidgetTheme.FontUi);
            lbl.Margin = new Thickness(0, 0, 8, 0);
            SetColumn(lbl, 0);
            tg.Children.Add(lbl);

            _targetAccountCombo = WidgetTheme.MakeDarkComboBox(false, "Select an Admin or Standard User to inspect effective decisions and grant/restrict pages or individual settings");
            _targetAccountCombo.SelectionChanged += delegate
            {
                if (_suppressTargetComboEvents) return;
                ComboBoxItem cbi = _targetAccountCombo.SelectedItem as ComboBoxItem;
                string accId = cbi != null ? (cbi.Tag as string) : null;
                if (!string.IsNullOrEmpty(accId))
                {
                    RequestRefreshOverview(accId);
                }
            };
            SetColumn(_targetAccountCombo, 1);
            tg.Children.Add(_targetAccountCombo);

            _inspectedAccountBadge = WidgetTheme.MakeSingleLineText(
                "Select a subordinate account to grant or restrict individual pages, actions, and LLM settings.",
                10.4,
                FontWeights.SemiBold,
                WidgetTheme.BrushCyan,
                WidgetTheme.FontUi);
            _inspectedAccountBadge.Margin = new Thickness(10, 0, 8, 0);
            SetColumn(_inspectedAccountBadge, 2);
            tg.Children.Add(_inspectedAccountBadge);

            Button editPermCols = WidgetTheme.MakeEditColumnsButton(delegate { return _permissionsGrid; }, _setFooterNotice, new Thickness(8, 3, 8, 3));
            SetColumn(editPermCols, 3);
            tg.Children.Add(editPermCols);

            topBar.Child = tg;
            SetRow(topBar, 0);
            root.Children.Add(topBar);

            // Row 1: Effective Permission Decision + Source Matrix DataGrid
            _permissionsGrid = new DataGrid();
            WidgetTheme.StyleDarkDataGrid(_permissionsGrid);
            _permissionsGrid.Columns.Add(WidgetTheme.MakeAutoCol("Module", "ModuleGroup", false, 132, 195));
            _permissionsGrid.Columns.Add(WidgetTheme.MakeAutoCol("Permission ID", "PermissionId", true, 165, 245));
            _permissionsGrid.Columns.Add(WidgetTheme.MakeAutoCol("Page / Action / Individual Setting", "DisplayName", false, 210, 340));
            _permissionsGrid.Columns.Add(WidgetTheme.MakeAutoCol("Plan Tier", "RequiredTierBadge", true, 78, 110));
            _permissionsGrid.Columns.Add(WidgetTheme.MakeAutoCol("Effective", "EffectiveDecision", true, 74, 98));
            _permissionsGrid.Columns.Add(WidgetTheme.MakeAutoCol("Delegate", "DelegateStatus", true, 74, 105));
            _permissionsGrid.Columns.Add(WidgetTheme.MakeAutoCol("Decision Source", "DecisionSource", false, 185, 285));
            _permissionsGrid.Columns.Add(WidgetTheme.MakeStarCol("Plain-Language Explanation", "PlainExplanation", false, 200));
            WidgetTheme.RegisterTableColumnManager(_permissionsGrid, "admin.permissions_matrix");
            _permissionsGrid.ItemsSource = _permRows;
            SetRow(_permissionsGrid, 1);
            root.Children.Add(_permissionsGrid);

            // Row 2: Grant / Restrict / Inherit + Group Assignment Controls
            Border botBar = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(10, 6, 10, 6),
                Margin = new Thickness(0, 7, 0, 0)
            };
            Grid bg = new Grid();
            bg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            bg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            StackPanel permBtns = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _grantWithDelegateCheck = WidgetTheme.MakeColoredCheckBox("Allow Admin to Delegate", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushTextPrimary);
            _grantWithDelegateCheck.VerticalAlignment = VerticalAlignment.Center;
            _grantWithDelegateCheck.Margin = new Thickness(0, 0, 8, 0);
            permBtns.Children.Add(_grantWithDelegateCheck);

            Button btnAllow = WidgetTheme.MakeTacticalButton("✓ Grant ALLOW", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(10, 3.5, 10, 3.5));
            btnAllow.Margin = new Thickness(0, 0, 6, 0);
            btnAllow.Click += delegate { OnSetSelectedPermissionEffect(PermissionEffects.Allow); };
            permBtns.Children.Add(btnAllow);

            Button btnDeny = WidgetTheme.MakeTacticalButton("⛔ Explicit DENY", WidgetTheme.BrushCrimsonBright, WidgetTheme.BrushCrimsonDim, WidgetTheme.BrushCrimson, new Thickness(10, 3.5, 10, 3.5));
            btnDeny.Margin = new Thickness(0, 0, 6, 0);
            btnDeny.Click += delegate { OnSetSelectedPermissionEffect(PermissionEffects.Deny); };
            permBtns.Children.Add(btnDeny);

            Button btnInherit = WidgetTheme.MakeTacticalButton("↺ Reset INHERIT", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(10, 3.5, 10, 3.5));
            btnInherit.Click += delegate { OnSetSelectedPermissionEffect(PermissionEffects.Inherit); };
            permBtns.Children.Add(btnInherit);
            SetColumn(permBtns, 0);
            bg.Children.Add(permBtns);

            StackPanel grpControls = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            Grid grpNameWrap = MakeWatermarkedTextBox(128, "New Group Name", out _newGroupNameBox);
            grpControls.Children.Add(grpNameWrap);

            Button btnNewGrp = WidgetTheme.MakeTacticalButton("+ Group", WidgetTheme.BrushCyan, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushCyan, new Thickness(8, 3, 8, 3));
            btnNewGrp.Margin = new Thickness(0, 0, 8, 0);
            btnNewGrp.Click += delegate { OnCreateQuickGroupClicked(); };
            grpControls.Children.Add(btnNewGrp);

            _groupAssignCombo = WidgetTheme.MakeDarkComboBox(false, "Reusable Permission Groups");
            _groupAssignCombo.Width = 135;
            _groupAssignCombo.Margin = new Thickness(0, 0, 5, 0);
            grpControls.Children.Add(_groupAssignCombo);

            Button btnAssignGrp = WidgetTheme.MakeTacticalButton("+ Assign Group", WidgetTheme.BrushEmerald, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushEmerald, new Thickness(8, 3, 8, 3));
            btnAssignGrp.Click += delegate { OnAssignGroupClicked(true); };
            grpControls.Children.Add(btnAssignGrp);

            SetColumn(grpControls, 1);
            bg.Children.Add(grpControls);
            botBar.Child = bg;
            SetRow(botBar, 2);
            root.Children.Add(botBar);

            return root;
        }

        private Grid BuildSecuritySessionsBillingSection()
        {
            Grid root = new Grid();
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star), MinHeight = 125 });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star), MinHeight = 125 });

            // Row 0: Optional Microsoft / Google Authenticator QR Code MFA Enrollment Card
            _mfaEnrollmentCard = new AuthenticatorMfaQrEnrollmentCard(
                null,
                _sendIpcSync,
                delegate(ActiveAccountContextDto updatedCtx)
                {
                    if (_onActiveContextUpdated != null) _onActiveContextUpdated(updatedCtx);
                    RequestRefreshOverview(GetSelectedTargetAccountId());
                });
            _mfaEnrollmentCard.Margin = new Thickness(0, 0, 0, 7);
            SetRow(_mfaEnrollmentCard, 0);
            root.Children.Add(_mfaEnrollmentCard);

            // Row 1: Security Policy Card
            _securityCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 8, 12, 8),
                Margin = new Thickness(0, 0, 0, 7)
            };
            Grid secG = new Grid();
            secG.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            secG.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            StackPanel secChecks = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _chkRequireMfaPrivileged = WidgetTheme.MakeColoredCheckBox(
                "Require MFA for Super Admins & Admins",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushTextPrimary);
            _chkRequireMfaPrivileged.Margin = new Thickness(0, 0, 14, 0);
            secChecks.Children.Add(_chkRequireMfaPrivileged);

            _chkRequireMfaAllUsers = WidgetTheme.MakeColoredCheckBox(
                "Require MFA for All User Accounts (Forced Setup at 1st Login)",
                WidgetTheme.BrushAmberBright,
                WidgetTheme.BrushAmberDim,
                WidgetTheme.BrushTextPrimary);
            _chkRequireMfaAllUsers.Margin = new Thickness(0, 0, 14, 0);
            secChecks.Children.Add(_chkRequireMfaAllUsers);

            _chkRequireExplicitLogin = WidgetTheme.MakeColoredCheckBox(
                "Require Explicit Account Sign-In on Console Launch",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushTextPrimary);
            secChecks.Children.Add(_chkRequireExplicitLogin);
            SetColumn(secChecks, 0);
            secG.Children.Add(secChecks);

            Button btnSaveSec = WidgetTheme.MakeTacticalButton("Save Security Policy", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(10, 3.5, 10, 3.5));
            btnSaveSec.Click += delegate { OnSaveSecurityPolicyClicked(); };
            SetColumn(btnSaveSec, 1);
            secG.Children.Add(btnSaveSec);
            _securityCard.Child = secG;
            SetRow(_securityCard, 1);
            root.Children.Add(_securityCard);

            // Row 1: Active Sessions Card
            _sessionsCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(8, 6, 8, 6),
                Margin = new Thickness(0, 0, 0, 7)
            };
            Grid sessLayout = new Grid();
            sessLayout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            sessLayout.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            Grid sessHdr = new Grid { Margin = new Thickness(2, 0, 0, 5) };
            sessHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            sessHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            sessHdr.Children.Add(WidgetTheme.MakeSingleLineText("ACTIVE AUTHENTICATED SESSIONS (INSTANT REVOCATION)", 10.8, FontWeights.Bold, WidgetTheme.BrushCyan, WidgetTheme.FontMono));

            StackPanel sessBtns = new StackPanel { Orientation = Orientation.Horizontal };
            Button btnRevoke = WidgetTheme.MakeTacticalButton("⏹ Revoke Selected Session", WidgetTheme.BrushCrimsonBright, WidgetTheme.BrushCrimsonDim, WidgetTheme.BrushCrimson, new Thickness(9, 2.5, 9, 2.5));
            btnRevoke.Margin = new Thickness(0, 0, 6, 0);
            btnRevoke.Click += delegate { OnRevokeSelectedSessionClicked(); };
            sessBtns.Children.Add(btnRevoke);
            sessBtns.Children.Add(WidgetTheme.MakeEditColumnsButton(delegate { return _sessionsGrid; }, _setFooterNotice, new Thickness(8, 2.5, 8, 2.5)));
            SetColumn(sessBtns, 1);
            sessHdr.Children.Add(sessBtns);
            SetRow(sessHdr, 0);
            sessLayout.Children.Add(sessHdr);

            _sessionsGrid = new DataGrid();
            WidgetTheme.StyleDarkDataGrid(_sessionsGrid);
            _sessionsGrid.Columns.Add(WidgetTheme.MakeAutoCol("Session ID", "SessionId", true, 96, 140));
            _sessionsGrid.Columns.Add(WidgetTheme.MakeAutoCol("Username", "Username", true, 110, 175));
            _sessionsGrid.Columns.Add(WidgetTheme.MakeAutoCol("Role", "Role", true, 96, 135));
            _sessionsGrid.Columns.Add(WidgetTheme.MakeAutoCol("MFA Verified", "MfaVerified", true, 88, 120));
            _sessionsGrid.Columns.Add(WidgetTheme.MakeAutoCol("Created (UTC)", "CreatedUtcIso", true, 165, 220));
            _sessionsGrid.Columns.Add(WidgetTheme.MakeStarCol("Last Activity (UTC)", "LastActivityUtcIso", true, 165));
            WidgetTheme.RegisterTableColumnManager(_sessionsGrid, "admin.sessions");
            _sessionsGrid.ItemsSource = _sessionRows;
            SetRow(_sessionsGrid, 1);
            sessLayout.Children.Add(_sessionsGrid);
            _sessionsCard.Child = sessLayout;
            SetRow(_sessionsCard, 2);
            root.Children.Add(_sessionsCard);

            // Row 2: Billing History & Controlled Plan Downgrade Card
            _billingCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(8, 6, 8, 6)
            };
            Grid billLayout = new Grid();
            billLayout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            billLayout.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            Grid billHdr = new Grid { Margin = new Thickness(2, 0, 0, 5) };
            billHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            billHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            billHdr.Children.Add(WidgetTheme.MakeSingleLineText("BILLING LIFECYCLE & CONTROLLED PLAN DOWNGRADE CUTOVER", 10.8, FontWeights.Bold, WidgetTheme.BrushAmberBright, WidgetTheme.FontMono));

            StackPanel dgRow = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _downgradeTierCombo = WidgetTheme.MakeDarkComboBox(false, "Target downgrade tier (suspends excess seats cleanly without deleting data)");
            _downgradeTierCombo.Items.Add("Downgrade -> Tier 2 (PRO · max 8 seats)");
            _downgradeTierCombo.Items.Add("Downgrade -> Tier 1 (STANDARD · 1 seat)");
            _downgradeTierCombo.SelectedIndex = 0;
            _downgradeTierCombo.Width = 228;
            _downgradeTierCombo.Margin = new Thickness(0, 0, 6, 0);
            dgRow.Children.Add(_downgradeTierCombo);

            _downgradeReauthBox = new PasswordBox
            {
                Width = 125,
                MinHeight = 24,
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Margin = new Thickness(0, 0, 6, 0),
                ToolTip = "Super Admin password required for controlled downgrade cutover"
            };
            dgRow.Children.Add(_downgradeReauthBox);

            Button btnDowngrade = WidgetTheme.MakeTacticalButton("Execute Downgrade Cutover", WidgetTheme.BrushAmberBright, WidgetTheme.BrushAmberDim, WidgetTheme.BrushAmber, new Thickness(9, 2.5, 9, 2.5));
            btnDowngrade.Margin = new Thickness(0, 0, 6, 0);
            btnDowngrade.Click += delegate { OnExecuteDowngradeClicked(); };
            dgRow.Children.Add(btnDowngrade);
            dgRow.Children.Add(WidgetTheme.MakeEditColumnsButton(delegate { return _billingGrid; }, _setFooterNotice, new Thickness(8, 2.5, 8, 2.5)));
            SetColumn(dgRow, 1);
            billHdr.Children.Add(dgRow);
            SetRow(billHdr, 0);
            billLayout.Children.Add(billHdr);

            _billingGrid = new DataGrid();
            WidgetTheme.StyleDarkDataGrid(_billingGrid);
            _billingGrid.Columns.Add(WidgetTheme.MakeAutoCol("Event ID", "EventId", true, 125, 185));
            _billingGrid.Columns.Add(WidgetTheme.MakeAutoCol("Provider", "ProviderName", false, 105, 155));
            _billingGrid.Columns.Add(WidgetTheme.MakeAutoCol("Type", "EventType", true, 115, 165));
            _billingGrid.Columns.Add(WidgetTheme.MakeAutoCol("Cycle", "BillingCycle", true, 76, 105));
            _billingGrid.Columns.Add(WidgetTheme.MakeAutoCol("Status", "ResultingStatus", true, 92, 130));
            _billingGrid.Columns.Add(WidgetTheme.MakeAutoCol("Paid Through (UTC)", "PaidThroughUtcIso", true, 165, 220));
            _billingGrid.Columns.Add(WidgetTheme.MakeStarCol("Summary", "Summary", false, 180));
            WidgetTheme.RegisterTableColumnManager(_billingGrid, "admin.billing_history");
            _billingGrid.ItemsSource = _billingRows;
            SetRow(_billingGrid, 1);
            billLayout.Children.Add(_billingGrid);
            _billingCard.Child = billLayout;
            SetRow(_billingCard, 3);
            root.Children.Add(_billingCard);

            return root;
        }

        private Grid BuildAuditHistorySection()
        {
            Grid root = new Grid();
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            Grid hdr = new Grid { Margin = new Thickness(0, 0, 0, 6) };
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _auditChainBadge = WidgetTheme.MakeSingleLineText(
                "SUBSCRIPTION AUDIT LEDGER  ·  SHA-384 Tamper-Evident Chain  ·  Zero Secrets Logged",
                11.0,
                FontWeights.Bold,
                WidgetTheme.BrushEmerald,
                WidgetTheme.FontMono);
            SetColumn(_auditChainBadge, 0);
            hdr.Children.Add(_auditChainBadge);

            Button editAudCols = WidgetTheme.MakeEditColumnsButton(delegate { return _auditGrid; }, _setFooterNotice, new Thickness(8, 3, 8, 3));
            SetColumn(editAudCols, 1);
            hdr.Children.Add(editAudCols);
            SetRow(hdr, 0);
            root.Children.Add(hdr);

            _auditGrid = new DataGrid();
            WidgetTheme.StyleDarkDataGrid(_auditGrid);
            _auditGrid.Columns.Add(WidgetTheme.MakeRightAutoCol("#", "Sequence", "Sequence", 48, 72));
            _auditGrid.Columns.Add(WidgetTheme.MakeAutoCol("Timestamp (UTC)", "TimestampUtcIso", true, 168, 225));
            _auditGrid.Columns.Add(WidgetTheme.MakeAutoCol("Actor", "ActorUsername", true, 105, 160));
            _auditGrid.Columns.Add(WidgetTheme.MakeAutoCol("Role", "ActorRole", true, 92, 130));
            _auditGrid.Columns.Add(WidgetTheme.MakeAutoCol("Action", "Action", true, 140, 200));
            _auditGrid.Columns.Add(WidgetTheme.MakeAutoCol("Target", "TargetId", true, 125, 195));
            _auditGrid.Columns.Add(WidgetTheme.MakeAutoCol("Outcome", "Outcome", true, 72, 96));
            _auditGrid.Columns.Add(WidgetTheme.MakeAutoCol("Decision Source", "DecisionSource", false, 165, 250));
            _auditGrid.Columns.Add(WidgetTheme.MakeStarCol("Redacted Change Summary", "RedactedChanges", false, 220));
            WidgetTheme.RegisterTableColumnManager(_auditGrid, "admin.audit_history");
            _auditGrid.ItemsSource = _auditRows;
            SetRow(_auditGrid, 1);
            root.Children.Add(_auditGrid);

            return root;
        }

        private sealed class AdminNumOption
        {
            public string Label { get; set; }
            public int Value { get; set; }
            public override string ToString() { return Label ?? ""; }
        }

        private Grid BuildLoggingAndPqcArchivingSection()
        {
            Grid root = new Grid();
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star), MinHeight = 175 });

            // Row 0: Balanced 2-Column Governance Grid (Left = Local Rotation & Archive, Right = Remote PQC+PFS Server)
            Grid topCols = new Grid { Margin = new Thickness(0, 0, 0, 10) };
            topCols.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            topCols.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
            topCols.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.12, GridUnitType.Star) });

            // --- Left Card: Local Log Rotation, Retention & Hardened Local Archive ---
            Border localCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(13, 11, 13, 11)
            };
            StackPanel locSp = new StackPanel();

            Grid locHdr = new Grid { Margin = new Thickness(0, 0, 0, 8) };
            locHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            locHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            TextBlock locHdrTitle = WidgetTheme.MakeSingleLineText(
                "LOCAL LOG ROTATION, RETENTION & LOCAL ARCHIVE",
                10.8,
                FontWeights.Bold,
                WidgetTheme.BrushCyan,
                WidgetTheme.FontMono);
            locHdrTitle.Margin = new Thickness(0, 0, 10, 0);
            locHdr.Children.Add(locHdrTitle);

            _admLocalPolicyBadgeText = WidgetTheme.MakeSingleLineText(
                "MAX 50 MB · 90-DAY ROLLOVER · 14 ARCHIVES",
                9.8,
                FontWeights.Bold,
                WidgetTheme.BrushEmerald,
                WidgetTheme.FontMono);
            SetColumn(_admLocalPolicyBadgeText, 1);
            locHdr.Children.Add(_admLocalPolicyBadgeText);
            locSp.Children.Add(locHdr);

            // Threshold dropdowns row
            StackPanel threshRow = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 8) };
            threshRow.Children.Add(MakeFieldLabel("Max Size:"));
            _admLogMaxMbCombo = MakeNumericPresetCombo(
                "Maximum file size before automatic rollover & GZip compression",
                new int[] { 10, 25, 50, 100, 250, 500, 1000 },
                " MB",
                50,
                92);
            threshRow.Children.Add(_admLogMaxMbCombo);

            threshRow.Children.Add(MakeFieldLabel("Retention:"));
            _admLogRetentionCombo = MakeNumericPresetCombo(
                "Archive retention window before automatic pruning",
                new int[] { 14, 30, 60, 90, 180, 365 },
                " Days",
                90,
                96);
            threshRow.Children.Add(_admLogRetentionCombo);

            threshRow.Children.Add(MakeFieldLabel("Max Archives:"));
            _admLogMaxRotCombo = MakeNumericPresetCombo(
                "Maximum rotated generations retained per stream",
                new int[] { 5, 10, 14, 30, 60, 90 },
                "",
                14,
                74);
            threshRow.Children.Add(_admLogMaxRotCombo);
            locSp.Children.Add(threshRow);

            // Local behavior checkboxes row
            WrapPanel locChecks = new WrapPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 8) };
            _admChkGzip = WidgetTheme.MakeColoredCheckBox("GZip (.gz)", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushTextPrimary);
            _admChkGzip.IsChecked = true;
            _admChkGzip.Margin = new Thickness(0, 0, 14, 3);
            _admChkGzip.ToolTip = "Compress rotated log and PQC checkpoint archives with GZip (~90-95% disk savings)";
            locChecks.Children.Add(_admChkGzip);

            _admChkRotatePqcCkpt = WidgetTheme.MakeColoredCheckBox("Rotate PQC Checkpoints", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushTextPrimary);
            _admChkRotatePqcCkpt.IsChecked = true;
            _admChkRotatePqcCkpt.Margin = new Thickness(0, 0, 14, 3);
            _admChkRotatePqcCkpt.ToolTip = "Stream-rotate data\\pqc-checkpoints.jsonl using a dual-PQC-signed (ML-DSA-87 + SLH-DSA-256f) chain anchor";
            locChecks.Children.Add(_admChkRotatePqcCkpt);

            _admChkSuppressLoop = WidgetTheme.MakeColoredCheckBox("Filter 127.0.0.1 Noise", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushTextPrimary);
            _admChkSuppressLoop.IsChecked = true;
            _admChkSuppressLoop.Margin = new Thickness(0, 0, 14, 3);
            _admChkSuppressLoop.ToolTip = "Suppress allowed localhost chatter from disk streams (BLOCKED events are always logged)";
            locChecks.Children.Add(_admChkSuppressLoop);

            _admChkJsonlMirror = WidgetTheme.MakeColoredCheckBox("JSONL Mirrors", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushTextPrimary);
            _admChkJsonlMirror.IsChecked = false;
            _admChkJsonlMirror.Margin = new Thickness(0, 0, 0, 3);
            _admChkJsonlMirror.ToolTip = "Write structured .mirror.jsonl category files alongside human-readable logs";
            locChecks.Children.Add(_admChkJsonlMirror);
            locSp.Children.Add(locChecks);

            // Local Archive Directory row
            Grid locArchRow = new Grid { Margin = new Thickness(0, 0, 0, 6) };
            locArchRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            locArchRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            locArchRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _admChkLocalArchive = WidgetTheme.MakeColoredCheckBox("Local Archive:", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushTextPrimary);
            _admChkLocalArchive.VerticalAlignment = VerticalAlignment.Center;
            _admChkLocalArchive.Margin = new Thickness(0, 0, 8, 0);
            _admChkLocalArchive.ToolTip = "Mirror rotated .gz archives and SHA-512 integrity sidecars into a dedicated local or external drive folder";
            SetColumn(_admChkLocalArchive, 0);
            locArchRow.Children.Add(_admChkLocalArchive);

            Grid locDirWrap = MakeWatermarkedBoundedTextBox(double.NaN, @"D:\WinSecurePC-Archives (Dedicated local or external folder)", 512, out _admLocalArchiveDirBox);
            locDirWrap.Margin = new Thickness(0, 0, 6, 0);
            SetColumn(locDirWrap, 1);
            locArchRow.Children.Add(locDirWrap);

            Button btnBrowseLocalArch = WidgetTheme.MakeTacticalButton("Browse…", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorderBright, new Thickness(10, 4, 10, 4));
            btnBrowseLocalArch.Height = 30;
            btnBrowseLocalArch.ToolTip = "Select a local or external drive directory for rotated log & PQC checkpoint archives";
            btnBrowseLocalArch.Click += delegate { OnBrowseLocalArchiveDirClicked(); };
            SetColumn(btnBrowseLocalArch, 2);
            locArchRow.Children.Add(btnBrowseLocalArch);
            locSp.Children.Add(locArchRow);

            _admLocalArchiveStatusText = WidgetTheme.MakeSingleLineText(
                "Local Archive: Disabled  ·  PQC Checkpoints: Streaming O(1) Anchor Chain Active",
                10.0,
                FontWeights.Normal,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.FontMono);
            locSp.Children.Add(_admLocalArchiveStatusText);

            localCard.Child = locSp;
            SetColumn(localCard, 0);
            topCols.Children.Add(localCard);

            // --- Right Card: Remote Archive & PQC + Perfect Forward Secrecy (PFS) Logging Server ---
            Border remoteCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(13, 11, 13, 11)
            };
            StackPanel remSp = new StackPanel();

            Grid remHdr = new Grid { Margin = new Thickness(0, 0, 0, 8) };
            remHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            remHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            remHdr.Children.Add(WidgetTheme.MakeSingleLineText(
                "REMOTE ARCHIVE & PQC + PFS LOGGING SERVER",
                10.8,
                FontWeights.Bold,
                WidgetTheme.BrushCyan,
                WidgetTheme.FontMono));

            _admRemoteBadgeText = WidgetTheme.MakeSingleLineText(
                "DISABLED",
                9.8,
                FontWeights.Bold,
                WidgetTheme.BrushTextMuted,
                WidgetTheme.FontMono);
            SetColumn(_admRemoteBadgeText, 1);
            remHdr.Children.Add(_admRemoteBadgeText);
            remSp.Children.Add(remHdr);

            // Remote toggles + batch interval row
            StackPanel remToggles = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 8) };
            _admChkRemoteLive = WidgetTheme.MakeColoredCheckBox("Live Log Stream (PQC+PFS)", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushTextPrimary);
            _admChkRemoteLive.VerticalAlignment = VerticalAlignment.Center;
            _admChkRemoteLive.Margin = new Thickness(0, 0, 14, 0);
            _admChkRemoteLive.ToolTip = "Forward live log batches encrypted with per-batch ephemeral X25519 + ML-KEM-1024 + AES-256-GCM and signed with ML-DSA-87";
            remToggles.Children.Add(_admChkRemoteLive);

            _admChkRemoteArchive = WidgetTheme.MakeColoredCheckBox("Remote Archive on Rotate", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushTextPrimary);
            _admChkRemoteArchive.VerticalAlignment = VerticalAlignment.Center;
            _admChkRemoteArchive.Margin = new Thickness(0, 0, 14, 0);
            _admChkRemoteArchive.ToolTip = "Ship rotated .gz log and PQC checkpoint archives to the remote server under PQC + Perfect Forward Secrecy";
            remToggles.Children.Add(_admChkRemoteArchive);

            remToggles.Children.Add(MakeFieldLabel("Batch:"));
            _admRemoteIntervalCombo = MakeNumericPresetCombo(
                "Remote PQC+PFS batch flush interval in seconds",
                new int[] { 5, 15, 30, 60, 120 },
                "s",
                15,
                68);
            remToggles.Children.Add(_admRemoteIntervalCombo);
            remSp.Children.Add(remToggles);

            // HTTPS Endpoint row
            Grid urlRow = new Grid { Margin = new Thickness(0, 0, 0, 7) };
            urlRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            urlRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            urlRow.Children.Add(MakeFieldLabel("HTTPS Server:"));
            Grid urlWrap = MakeWatermarkedBoundedTextBox(double.NaN, "https://siem.org.example:8443/api/v1/pqc-logs (TLS 1.3 / ECDHE Strict)", 512, out _admRemoteUrlBox);
            urlWrap.Margin = new Thickness(0);
            SetColumn(urlWrap, 1);
            urlRow.Children.Add(urlWrap);
            remSp.Children.Add(urlRow);

            // Server Public Keys + Generate & Test buttons row
            Grid keysRow = new Grid { Margin = new Thickness(0, 0, 0, 6) };
            keysRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            keysRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(6) });
            keysRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(0.82, GridUnitType.Star) });
            keysRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(6) });
            keysRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            keysRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(6) });
            keysRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            Grid kemWrap = MakeWatermarkedBoundedTextBox(double.NaN, "Server ML-KEM-1024 PubKey (Base64)", 4096, out _admRemoteMlKemPubBox);
            kemWrap.Margin = new Thickness(0);
            SetColumn(kemWrap, 0);
            keysRow.Children.Add(kemWrap);

            Grid x25519Wrap = MakeWatermarkedBoundedTextBox(double.NaN, "Server X25519 PubKey (Base64)", 256, out _admRemoteX25519PubBox);
            x25519Wrap.Margin = new Thickness(0);
            SetColumn(x25519Wrap, 2);
            keysRow.Children.Add(x25519Wrap);

            Button btnGenKeys = WidgetTheme.MakeTacticalButton("🔑 Generate Keys…", WidgetTheme.BrushAmberBright, WidgetTheme.BrushAmberDim, WidgetTheme.BrushAmber, new Thickness(9, 4, 9, 4));
            btnGenKeys.Height = 30;
            btnGenKeys.ToolTip = "Generate and export a FIPS 203 ML-KEM-1024 + X25519 receiver key bundle (.json) for your remote logging server (zeroizes private keys locally)";
            btnGenKeys.Click += delegate { OnGenerateRemoteReceiverKeysClicked(); };
            SetColumn(btnGenKeys, 4);
            keysRow.Children.Add(btnGenKeys);

            Button btnTestRemote = WidgetTheme.MakeTacticalButton("⚡ Test PQC+PFS", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(9, 4, 9, 4));
            btnTestRemote.Height = 30;
            btnTestRemote.ToolTip = "Seal a signed ephemeral X25519 + ML-KEM-1024 + AES-256-GCM diagnostic batch and verify HTTPS TLS 1.3 delivery";
            btnTestRemote.Click += delegate { OnTestRemotePqcPfsClicked(); };
            SetColumn(btnTestRemote, 6);
            keysRow.Children.Add(btnTestRemote);
            remSp.Children.Add(keysRow);

            _admRemoteStatusText = WidgetTheme.MakeSingleLineText(
                "Suite: X25519 + ML-KEM-1024 + AES-256-GCM + ML-DSA-87 (Per-Batch PFS)  ·  Sent: 0 batches / 0 archives",
                10.0,
                FontWeights.Normal,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.FontMono);
            remSp.Children.Add(_admRemoteStatusText);

            remoteCard.Child = remSp;
            SetColumn(remoteCard, 2);
            topCols.Children.Add(remoteCard);

            SetRow(topCols, 0);
            root.Children.Add(topCols);

            // Row 1: Clean Centralized Action Bar Above Stream Inventory Table
            Border actionCard = new Border
            {
                Background = WidgetTheme.BrushCardAltBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 7, 12, 7),
                Margin = new Thickness(0, 0, 0, 8)
            };
            Grid actionBar = new Grid();
            actionBar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            actionBar.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            StackPanel leftSummary = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 12, 0)
            };
            leftSummary.Children.Add(WidgetTheme.MakeSingleLineText(
                "MANAGED LOG & PQC CHECKPOINT STREAMS",
                10.6,
                FontWeights.Bold,
                WidgetTheme.BrushCyan,
                WidgetTheme.FontMono));

            _admLogFootprintSummaryText = WidgetTheme.MakeSingleLineText(
                "  ·  Active: 0 B  ·  Compressed Archives (0): 0 B",
                10.3,
                FontWeights.SemiBold,
                WidgetTheme.BrushTextPrimary,
                WidgetTheme.FontMono);
            leftSummary.Children.Add(_admLogFootprintSummaryText);
            SetColumn(leftSummary, 0);
            actionBar.Children.Add(leftSummary);

            StackPanel actBtns = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            Button btnSavePol = WidgetTheme.MakeTacticalButton("💾 Save Logging Policy", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(12, 4.5, 12, 4.5));
            btnSavePol.Height = 32;
            btnSavePol.Margin = new Thickness(0, 0, 7, 0);
            btnSavePol.Click += delegate { OnSaveAdminLoggingPolicyClicked(); };
            actBtns.Children.Add(btnSavePol);

            Button btnRotateNow = WidgetTheme.MakeTacticalButton("↻ Rotate & Prune All Now", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(12, 4.5, 12, 4.5));
            btnRotateNow.Height = 32;
            btnRotateNow.Margin = new Thickness(0, 0, 7, 0);
            btnRotateNow.ToolTip = "Immediately rotate all non-empty logs and PQC checkpoints into .gz archives, mirror to Local/Remote Archive, and prune expired generations";
            btnRotateNow.Click += delegate { OnAdminRotateLogsNowClicked(); };
            actBtns.Children.Add(btnRotateNow);

            Button btnRefreshLogs = WidgetTheme.MakeTacticalButton("⟳ Refresh", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardBg, WidgetTheme.BrushBorderBright, new Thickness(10, 4.5, 10, 4.5));
            btnRefreshLogs.Height = 32;
            btnRefreshLogs.Margin = new Thickness(0, 0, 7, 0);
            btnRefreshLogs.Click += delegate { RefreshLoggingGovernanceFromBackend(true); };
            actBtns.Children.Add(btnRefreshLogs);

            Button btnEditLogCols = WidgetTheme.MakeEditColumnsButton(delegate { return _adminLogsGrid; }, _setFooterNotice, new Thickness(10, 4.5, 10, 4.5));
            btnEditLogCols.Height = 32;
            actBtns.Children.Add(btnEditLogCols);
            SetColumn(actBtns, 1);
            actionBar.Children.Add(actBtns);

            actionCard.Child = actionBar;
            SetRow(actionCard, 1);
            root.Children.Add(actionCard);

            // Row 2: Managed Log & PQC Checkpoint Stream Inventory DataGrid
            _adminLogsGrid = new DataGrid();
            WidgetTheme.StyleDarkDataGrid(_adminLogsGrid);
            _adminLogsGrid.Columns.Add(WidgetTheme.MakeAutoCol("Stream File", "FileName", true, 165, 225));
            _adminLogsGrid.Columns.Add(WidgetTheme.MakeAutoCol("Category", "Title", false, 175, 240));
            _adminLogsGrid.Columns.Add(MakeRightAlignedMonoCol("Active Size", "ActiveSizeText", 98, 130));
            _adminLogsGrid.Columns.Add(MakeRightAlignedMonoCol("Rotated Archives", "ArchiveSummaryText", 145, 205));
            _adminLogsGrid.Columns.Add(WidgetTheme.MakeAutoCol("Governance / PQC Chain", "GovernanceBadgeText", true, 175, 250));
            _adminLogsGrid.Columns.Add(WidgetTheme.MakeAutoCol("Last Updated", "DisplayUpdatedText", true, 150, 205));
            _adminLogsGrid.Columns.Add(WidgetTheme.MakeStarCol("Stream Scope & Purpose", "Description", false, 200));
            WidgetTheme.RegisterTableColumnManager(_adminLogsGrid, "admin.logging_streams");
            _adminLogsGrid.ItemsSource = _adminLogStreamRows;

            SetRow(_adminLogsGrid, 2);
            root.Children.Add(_adminLogsGrid);

            return root;
        }

        private static TextBlock MakeFieldLabel(string caption)
        {
            TextBlock tb = WidgetTheme.MakeSingleLineText(caption, 10.4, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
            tb.VerticalAlignment = VerticalAlignment.Center;
            tb.Margin = new Thickness(0, 0, 5, 0);
            return tb;
        }

        private static ComboBox MakeNumericPresetCombo(string tooltip, int[] values, string suffix, int defaultVal, double width)
        {
            ComboBox cb = WidgetTheme.MakeDarkComboBox(false, tooltip);
            cb.Width = width;
            cb.Height = 28;
            cb.Margin = new Thickness(0, 0, 10, 0);
            int selIdx = 0;
            for (int i = 0; i < values.Length; i++)
            {
                if (values[i] == defaultVal) selIdx = i;
                cb.Items.Add(new AdminNumOption { Value = values[i], Label = values[i].ToString(CultureInfo.InvariantCulture) + suffix });
            }
            cb.SelectedIndex = selIdx;
            return cb;
        }

        private static int GetNumericComboVal(ComboBox cb, int fallback)
        {
            if (cb == null) return fallback;
            AdminNumOption opt = cb.SelectedItem as AdminNumOption;
            return opt != null ? opt.Value : fallback;
        }

        private static void SelectNumericComboVal(ComboBox cb, int target)
        {
            if (cb == null || cb.Items.Count == 0) return;
            int bestIdx = 0;
            int bestDiff = int.MaxValue;
            for (int i = 0; i < cb.Items.Count; i++)
            {
                AdminNumOption opt = cb.Items[i] as AdminNumOption;
                if (opt == null) continue;
                int d = Math.Abs(opt.Value - target);
                if (d < bestDiff)
                {
                    bestDiff = d;
                    bestIdx = i;
                }
            }
            cb.SelectedIndex = bestIdx;
        }

        private static DataGridTextColumn MakeRightAlignedMonoCol(string header, string bindingPath, double minWidth, double maxWidth)
        {
            DataGridTextColumn col = WidgetTheme.MakeAutoCol(header, bindingPath, true, minWidth, maxWidth);
            Style baseStyle = col.ElementStyle;
            Style rightStyle = new Style(typeof(TextBlock), baseStyle);
            rightStyle.Setters.Add(new Setter(TextBlock.TextAlignmentProperty, TextAlignment.Right));
            rightStyle.Setters.Add(new Setter(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Right));
            rightStyle.Setters.Add(new Setter(TextBlock.MarginProperty, new Thickness(0, 0, 6, 0)));
            col.ElementStyle = rightStyle;
            return col;
        }

        private static Grid MakeWatermarkedBoundedTextBox(double width, string watermark, int maxChars, out TextBox tbOut)
        {
            TextBox tb = new TextBox
            {
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCyan,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(7, 4, 7, 4),
                MinHeight = 28,
                FontFamily = WidgetTheme.FontMono,
                FontSize = 10.6,
                VerticalContentAlignment = VerticalAlignment.Center,
                ToolTip = watermark
            };
            WidgetTheme.HardenTextInput(tb, maxChars);
            Grid g = new Grid();
            if (!double.IsNaN(width)) g.Width = width;
            TextBlock ph = new TextBlock
            {
                Text = watermark,
                FontFamily = WidgetTheme.FontUi,
                FontSize = 10.3,
                Foreground = WidgetTheme.BrushTextMuted,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(8, 0, 6, 0),
                IsHitTestVisible = false,
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            tb.TextChanged += delegate
            {
                ph.Visibility = string.IsNullOrEmpty(tb.Text) ? Visibility.Visible : Visibility.Collapsed;
            };
            g.Children.Add(tb);
            g.Children.Add(ph);
            tbOut = tb;
            return g;
        }

        private Grid BuildPlatformOwnerSection()
        {
            Grid root = new Grid();
            Border card = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushRoyalPurpleOutline,
                BorderThickness = new Thickness(1.4),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(14, 12, 14, 12),
                VerticalAlignment = VerticalAlignment.Top
            };
            StackPanel sp = new StackPanel();
            sp.Children.Add(WidgetTheme.MakeSingleLineText(
                "PLATFORM OWNER GLOBAL CONTROLS (SEPARATE FROM CUSTOMER SUBSCRIPTIONS & SEATS)",
                11.6,
                FontWeights.Bold,
                WidgetTheme.BrushRoyalPurpleOutline,
                WidgetTheme.FontMono));

            StackPanel row = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 10, 0, 0) };
            _platformModulePrefixBox = MakeStandaloneBox(180, "Module prefix (e.g. llm.)");
            row.Children.Add(_platformModulePrefixBox);

            Button btnRestrict = WidgetTheme.MakeTacticalButton("Restrict Module Globally", WidgetTheme.BrushCrimsonBright, WidgetTheme.BrushCrimsonDim, WidgetTheme.BrushCrimson, new Thickness(10, 4, 10, 4));
            btnRestrict.Margin = new Thickness(0, 0, 6, 0);
            btnRestrict.Click += delegate { OnPlatformRestrictModule(true); };
            row.Children.Add(btnRestrict);

            Button btnEnable = WidgetTheme.MakeTacticalButton("Re-Enable Module Globally", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(10, 4, 10, 4));
            btnEnable.Click += delegate { OnPlatformRestrictModule(false); };
            row.Children.Add(btnEnable);
            sp.Children.Add(row);

            card.Child = sp;
            root.Children.Add(card);
            return root;
        }

        private static TextBox MakeLabeledBox(Grid parent, int col, string tooltipAndWatermark)
        {
            TextBox tb;
            Grid wrap = MakeWatermarkedTextBox(double.NaN, tooltipAndWatermark, out tb);
            wrap.HorizontalAlignment = HorizontalAlignment.Stretch;
            SetColumn(wrap, col);
            parent.Children.Add(wrap);
            return tb;
        }

        private static Grid MakeWatermarkedTextBox(double width, string watermark, out TextBox tbOut)
        {
            TextBox tb = MakeStandaloneBox(width, watermark);
            Grid g = new Grid();
            if (!double.IsNaN(width))
            {
                g.Width = width;
                g.Margin = tb.Margin;
                tb.Margin = new Thickness(0);
                tb.Width = double.NaN;
            }
            else
            {
                g.Margin = tb.Margin;
                tb.Margin = new Thickness(0);
            }
            TextBlock ph = new TextBlock
            {
                Text = watermark,
                FontFamily = WidgetTheme.FontUi,
                FontSize = 10.6,
                Foreground = WidgetTheme.BrushTextMuted,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(7, 0, 4, 0),
                IsHitTestVisible = false
            };
            tb.TextChanged += delegate
            {
                ph.Visibility = string.IsNullOrEmpty(tb.Text) ? Visibility.Visible : Visibility.Collapsed;
            };
            g.Children.Add(tb);
            g.Children.Add(ph);
            tbOut = tb;
            return g;
        }

        private static Grid MakeWatermarkedPasswordBox(double width, string watermark, string tooltip, out PasswordBox pbOut)
        {
            PasswordBox pb = new PasswordBox
            {
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(6, 3, 6, 3),
                MinHeight = 25,
                ToolTip = tooltip
            };
            Grid g = new Grid();
            if (!double.IsNaN(width)) g.Width = width;
            TextBlock ph = new TextBlock
            {
                Text = watermark,
                FontFamily = WidgetTheme.FontUi,
                FontSize = 10.6,
                Foreground = WidgetTheme.BrushTextMuted,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(7, 0, 4, 0),
                IsHitTestVisible = false
            };
            pb.PasswordChanged += delegate
            {
                ph.Visibility = string.IsNullOrEmpty(pb.Password) ? Visibility.Visible : Visibility.Collapsed;
            };
            g.Children.Add(pb);
            g.Children.Add(ph);
            pbOut = pb;
            return g;
        }

        private static TextBox MakeStandaloneBox(double width, string tooltip)
        {
            TextBox tb = new TextBox
            {
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCyan,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(6, 3, 6, 3),
                Margin = new Thickness(0, 0, 6, 0),
                MinHeight = 25,
                FontFamily = WidgetTheme.FontUi,
                FontSize = 11.2,
                VerticalContentAlignment = VerticalAlignment.Center,
                ToolTip = tooltip
            };
            if (!double.IsNaN(width)) tb.Width = width;
            WidgetTheme.HardenTextInput(tb, 128);
            return tb;
        }

        // ============================================================================================
        // IPC ACTIONS & LIVE VIEW BINDING
        // ============================================================================================

        public void RequestRefreshOverview(string inspectTargetAccountId)
        {
            if (_sendIpcSync == null) return;

            _refreshOverviewGate.Execute(
                inspectTargetAccountId,
                delegate { return GetSelectedTargetAccountId(); },
                delegate(string effectiveTargetAccountId)
                {
                    UiReentrancyGuard.ScopeToken refreshScope;
                    if (!UiReentrancyGuard.TryEnter("ui.admin.refresh_overview", 1, out refreshScope))
                    {
                        return;
                    }
                    using (refreshScope)
                    {
                        IpcResponse resp = _sendIpcSync(new IpcRequest
                        {
                            Command = "ADMIN_GET_OVERVIEW",
                            Key = effectiveTargetAccountId
                        });
                        if (resp != null)
                        {
                            if (resp.Ok && resp.SubscriptionAdminOverview != null)
                            {
                                ApplyOverview(resp.SubscriptionAdminOverview);
                            }
                            else if (!string.IsNullOrEmpty(resp.Message) && _setFooterNotice != null)
                            {
                                _setFooterNotice(resp.Message);
                            }
                            if (resp.ActiveAccountContext != null && _onActiveContextUpdated != null)
                            {
                                _onActiveContextUpdated(resp.ActiveAccountContext);
                            }
                        }
                    }
                });
        }

        public void ApplyOverview(SubscriptionAdminOverviewDto ov)
        {
            if (ov == null) return;
            UiReentrancyGuard.ScopeToken applyScope;
            if (!UiReentrancyGuard.TryEnter("ui.admin.apply_overview", 1, out applyScope))
            {
                return;
            }
            using (applyScope)
            {
                ApplyOverviewCore(ov);
            }
        }

        private void ApplyOverviewCore(SubscriptionAdminOverviewDto ov)
        {
            _latestOverview = ov;

            SeatUsageSummaryDto s = ov.SeatUsage ?? new SeatUsageSummaryDto();
            ActiveAccountContextDto c = ov.ActiveCaller ?? new ActiveAccountContextDto();

            _planHeadlineText.Text = string.Format(CultureInfo.InvariantCulture,
                "SUBSCRIPTION: {0}  ·  PLAN: {1}  ·  SIGNED IN: {2} ({3})",
                c.SubscriptionId, s.PlanDisplayName, c.Username, c.Role);

            _billingStatusBadgeText.Text = string.Format(CultureInfo.InvariantCulture,
                "{0} · {1} · Paid Through: {2}",
                c.SubscriptionBillingState,
                c.BillingCycle,
                c.PaidThroughUtcIso != null && c.PaidThroughUtcIso.Length >= 10 ? c.PaidThroughUtcIso.Substring(0, 10) : "—");

            _superSeatsValText.Text = s.FormatRoleUsage(s.ActiveSuperAdmins, s.ReservedSuperAdminInvites, s.MaxSuperAdmins);
            _adminSeatsValText.Text = s.FormatRoleUsage(s.ActiveAdmins, s.ReservedAdminInvites, s.MaxAdmins);
            _stdSeatsValText.Text = s.FormatRoleUsage(s.ActiveStandardUsers, s.ReservedStandardUserInvites, s.MaxStandardUsers);
            string totCap = s.MaxTotalSeats < 0 ? "Unlimited" : s.MaxTotalSeats.ToString(CultureInfo.InvariantCulture);
            _totalSeatsValText.Text = string.Format(CultureInfo.InvariantCulture,
                "{0} / {1}  ·  {2} Suspended",
                s.TotalOccupiedAndReservedSeats, totCap, s.SuspendedAccountsCount);

            if (s.PlanTierLevel == 2)
            {
                _plainRuleGuidanceText.Text = "Tier 2 (Professional) Seat Policy: 1 Super Admin, up to 2 Admins, and up to 5 Standard Users (8 total). Only Enterprise allows multiple Super Admins or Tier 3 LLM/Threat Vault modules.";
            }
            else if (s.PlanTierLevel >= 3)
            {
                _plainRuleGuidanceText.Text = "Tier 3 (Enterprise) Seat Policy: Unlimited Admins & Standard Users, and multiple equal-authority Super Admins supported. Explicit DENY always overrides ALLOW.";
            }

            // Show ONLY sections authorized for this caller!
            if (_sectionTabBtns != null && _sectionTabBtns.Length >= 6)
            {
                _sectionTabBtns[0].Visibility = ov.AuthorizedAccountsSection ? Visibility.Visible : Visibility.Collapsed;
                _sectionTabBtns[1].Visibility = ov.AuthorizedPermissionsSection ? Visibility.Visible : Visibility.Collapsed;
                _sectionTabBtns[2].Visibility = (ov.AuthorizedSecuritySection || ov.AuthorizedSessionsSection || ov.AuthorizedBillingSection) ? Visibility.Visible : Visibility.Collapsed;
                _sectionTabBtns[3].Visibility = ov.AuthorizedAuditSection ? Visibility.Visible : Visibility.Collapsed;
                _sectionTabBtns[4].Visibility = ov.AuthorizedLoggingSection ? Visibility.Visible : Visibility.Collapsed;
                _sectionTabBtns[5].Visibility = ov.AuthorizedPlatformOwnerSection ? Visibility.Visible : Visibility.Collapsed;
            }
            if (ov.AuthorizedLoggingSection && _adminLogStreamRows.Count == 0)
            {
                RefreshLoggingGovernanceFromBackend(false);
            }
            if (_mfaEnrollmentCard != null) _mfaEnrollmentCard.SyncFromAccountContext(c);
            if (_securityCard != null) _securityCard.Visibility = ov.AuthorizedSecuritySection ? Visibility.Visible : Visibility.Collapsed;
            if (_sessionsCard != null) _sessionsCard.Visibility = ov.AuthorizedSessionsSection ? Visibility.Visible : Visibility.Collapsed;
            if (_billingCard != null) _billingCard.Visibility = ov.AuthorizedBillingSection ? Visibility.Visible : Visibility.Collapsed;

            _accountRows.Clear();
            if (ov.Accounts != null)
            {
                for (int i = 0; i < ov.Accounts.Count; i++) _accountRows.Add(ov.Accounts[i]);
            }

            _inviteRows.Clear();
            if (ov.PendingInvitations != null)
            {
                for (int i = 0; i < ov.PendingInvitations.Count; i++) _inviteRows.Add(ov.PendingInvitations[i]);
            }

            _suppressTargetComboEvents = true;
            try
            {
                _targetAccountCombo.Items.Clear();
                int selIdx = 0;
                if (ov.Accounts != null)
                {
                    for (int i = 0; i < ov.Accounts.Count; i++)
                    {
                        SubscriptionAccountRecord a = ov.Accounts[i];
                        ComboBoxItem item = new ComboBoxItem
                        {
                            Content = a.Username + " (" + a.Role + " · " + a.Status + ")",
                            Tag = a.AccountId
                        };
                        _targetAccountCombo.Items.Add(item);
                        if (string.Equals(a.AccountId, ov.InspectedTargetAccountId, StringComparison.OrdinalIgnoreCase))
                        {
                            selIdx = i;
                            _inspectedAccountBadge.Text = "Effective Decisions for '" + a.Username + "' (" + a.Role + ") — every row shows the exact decision and rule source.";
                        }
                    }
                }
                if (_targetAccountCombo.Items.Count > 0) _targetAccountCombo.SelectedIndex = selIdx;

                _groupAssignCombo.Items.Clear();
                if (ov.Groups != null)
                {
                    for (int g = 0; g < ov.Groups.Count; g++)
                    {
                        _groupAssignCombo.Items.Add(new ComboBoxItem
                        {
                            Content = ov.Groups[g].Name,
                            Tag = ov.Groups[g].GroupId
                        });
                    }
                    if (_groupAssignCombo.Items.Count > 0) _groupAssignCombo.SelectedIndex = 0;
                }
            }
            finally
            {
                _suppressTargetComboEvents = false;
            }

            _permRows.Clear();
            if (ov.InspectedTargetDecisions != null)
            {
                for (int i = 0; i < ov.InspectedTargetDecisions.Count; i++)
                {
                    PermissionDecisionResult d = ov.InspectedTargetDecisions[i];
                    PermissionDescriptor desc = PermissionCatalog.Get(d.PermissionId);
                    _permRows.Add(new PermissionMatrixRowVm
                    {
                        PermissionId = d.PermissionId,
                        ModuleGroup = desc != null ? desc.ModuleGroup : "General",
                        DisplayName = desc != null ? desc.DisplayName : d.PermissionId,
                        RequiredTierBadge = desc != null ? PqcLicenseManager.GetTierBadgeName(desc.RequiredPlanTier) : "STANDARD",
                        EffectiveDecision = d.EffectiveDecision,
                        DecisionSource = d.DecisionSource,
                        PlainExplanation = d.PlainExplanation,
                        DelegateStatus = d.CanDelegate ? "DELEGATABLE" : "No",
                        IsAllowed = d.Allowed
                    });
                }
            }

            if (_chkRequireMfaPrivileged != null) _chkRequireMfaPrivileged.IsChecked = c.RequireMfaForPrivileged;
            if (_chkRequireMfaAllUsers != null) _chkRequireMfaAllUsers.IsChecked = c.RequireMfaForAllUsers;
            if (_chkRequireExplicitLogin != null) _chkRequireExplicitLogin.IsChecked = c.RequireExplicitSignIn;

            _sessionRows.Clear();
            if (ov.ActiveSessions != null)
            {
                for (int i = 0; i < ov.ActiveSessions.Count; i++) _sessionRows.Add(ov.ActiveSessions[i]);
            }

            _billingRows.Clear();
            if (ov.BillingHistory != null)
            {
                for (int i = 0; i < ov.BillingHistory.Count; i++) _billingRows.Add(ov.BillingHistory[i]);
            }

            _auditRows.Clear();
            if (ov.AuditHistory != null)
            {
                for (int i = 0; i < ov.AuditHistory.Count; i++) _auditRows.Add(ov.AuditHistory[i]);
            }

            SelectSection(_activeSectionIndex);
        }

        private string GetSelectedTargetAccountId()
        {
            ComboBoxItem cbi = _targetAccountCombo != null ? (_targetAccountCombo.SelectedItem as ComboBoxItem) : null;
            return cbi != null ? (cbi.Tag as string) : (_latestOverview != null ? _latestOverview.InspectedTargetAccountId : null);
        }

        private void HandleAdminIpcResponse(IpcResponse resp)
        {
            if (resp == null) return;
            UiReentrancyGuard.ScopeToken respScope;
            if (!UiReentrancyGuard.TryEnter("ui.admin.handle_response", 1, out respScope))
            {
                return;
            }
            using (respScope)
            {
                if (resp.SubscriptionAdminOverview != null)
                {
                    ApplyOverview(resp.SubscriptionAdminOverview);
                }
                if (resp.SoftwareLogsReport != null)
                {
                    ApplyLoggingGovernanceReport(resp.SoftwareLogsReport);
                    if (_onLogsReportSynced != null)
                    {
                        try { _onLogsReportSynced(resp.SoftwareLogsReport); } catch { }
                    }
                }
                if (resp.ActiveAccountContext != null && _onActiveContextUpdated != null)
                {
                    _onActiveContextUpdated(resp.ActiveAccountContext);
                }
                if (!string.IsNullOrEmpty(resp.Message) && _setFooterNotice != null)
                {
                    _setFooterNotice(resp.Message);
                }
            }
        }

        public void RefreshLoggingGovernanceFromBackend(bool announceNotice)
        {
            if (_sendIpcSync == null) return;
            IpcResponse resp = _sendIpcSync(new IpcRequest
            {
                Command = "ADMIN_GET_LOGGING_GOVERNANCE",
                Key = "winsecurepc-app.log"
            });
            if (resp != null && resp.Ok && resp.SoftwareLogsReport != null)
            {
                ApplyLoggingGovernanceReport(resp.SoftwareLogsReport);
                if (announceNotice && _setFooterNotice != null && !string.IsNullOrEmpty(resp.Message))
                {
                    _setFooterNotice(resp.Message);
                }
            }
            else if (announceNotice && resp != null && !string.IsNullOrEmpty(resp.Message) && _setFooterNotice != null)
            {
                _setFooterNotice(resp.Message);
            }
        }

        public void ApplyLoggingGovernanceReport(SoftwareLogsOverviewReport rep)
        {
            if (rep == null) return;
            _suppressAdminLogUiSync = true;
            try
            {
                SoftwareLogPolicyConfig p = rep.Policy ?? new SoftwareLogPolicyConfig();
                if (_admLocalPolicyBadgeText != null)
                {
                    _admLocalPolicyBadgeText.Text = string.Format(
                        CultureInfo.InvariantCulture,
                        "MAX {0} MB · {1}-DAY ROLLOVER · {2} ARCHIVES",
                        p.MaxSizeMb,
                        p.RetentionDays,
                        p.MaxRotations);
                }

                SelectNumericComboVal(_admLogMaxMbCombo, p.MaxSizeMb);
                SelectNumericComboVal(_admLogRetentionCombo, p.RetentionDays);
                SelectNumericComboVal(_admLogMaxRotCombo, p.MaxRotations);
                if (_admChkGzip != null) _admChkGzip.IsChecked = p.CompressArchives;
                if (_admChkRotatePqcCkpt != null) _admChkRotatePqcCkpt.IsChecked = p.RotatePqcCheckpoints;
                if (_admChkSuppressLoop != null) _admChkSuppressLoop.IsChecked = p.SuppressLoopbackNoise;
                if (_admChkJsonlMirror != null) _admChkJsonlMirror.IsChecked = p.WriteJsonlMirror;
                if (_admChkLocalArchive != null) _admChkLocalArchive.IsChecked = p.LocalArchiveEnabled;
                if (_admLocalArchiveDirBox != null) _admLocalArchiveDirBox.Text = p.LocalArchiveDirectory ?? "";

                if (_admChkRemoteLive != null) _admChkRemoteLive.IsChecked = p.RemoteLoggingEnabled;
                if (_admChkRemoteArchive != null) _admChkRemoteArchive.IsChecked = p.RemoteArchiveEnabled;
                SelectNumericComboVal(_admRemoteIntervalCombo, p.RemoteBatchIntervalSeconds);
                if (_admRemoteUrlBox != null) _admRemoteUrlBox.Text = p.RemoteEndpointUrl ?? "";
                if (_admRemoteMlKemPubBox != null) _admRemoteMlKemPubBox.Text = p.RemoteRecipientMlKem1024PublicKeyBase64 ?? "";
                if (_admRemoteX25519PubBox != null) _admRemoteX25519PubBox.Text = p.RemoteRecipientX25519PublicKeyBase64 ?? "";

                string ckptNote = rep.PqcCheckpointStream != null
                    ? ("PQC Checkpoints: " + (rep.PqcCheckpointStream.GovernanceBadgeText ?? "Active"))
                    : "PQC Checkpoints: Streaming Anchor Active";
                if (_admLocalArchiveStatusText != null)
                {
                    _admLocalArchiveStatusText.Text = (rep.LocalArchiveFootprintSummary ?? "Local Archive: Disabled") + "  ·  " + ckptNote;
                }

                PqcRemoteLogStatusInfo rs = rep.RemoteStatus ?? new PqcRemoteLogStatusInfo();
                if (_admRemoteBadgeText != null)
                {
                    string sb = string.IsNullOrEmpty(rs.StateBadge) ? "DISABLED" : rs.StateBadge;
                    _admRemoteBadgeText.Text = sb;
                    if (sb.IndexOf("DEGRADED", StringComparison.OrdinalIgnoreCase) >= 0)
                        _admRemoteBadgeText.Foreground = WidgetTheme.BrushCrimsonBright;
                    else if (sb.IndexOf("ACTIVE", StringComparison.OrdinalIgnoreCase) >= 0)
                        _admRemoteBadgeText.Foreground = WidgetTheme.BrushEmerald;
                    else if (sb.IndexOf("ARMED", StringComparison.OrdinalIgnoreCase) >= 0)
                        _admRemoteBadgeText.Foreground = WidgetTheme.BrushCyan;
                    else
                        _admRemoteBadgeText.Foreground = WidgetTheme.BrushTextMuted;
                }

                if (_admRemoteStatusText != null)
                {
                    string errPart = !string.IsNullOrEmpty(rs.LastErrorSummary)
                        ? ("  ·  Last Error: " + rs.LastErrorSummary)
                        : "";
                    _admRemoteStatusText.Text = string.Format(
                        CultureInfo.InvariantCulture,
                        "Suite: X25519 + ML-KEM-1024 + AES-256-GCM + ML-DSA-87 (Per-Batch PFS)  ·  Sent: {0} batch(es) / {1} archive(s)  ·  Queue: {2}{3}",
                        rs.BatchesSent,
                        rs.ArchivesSent,
                        rs.QueuedEvents,
                        errPart);
                }

                long totAct = rep.TotalActiveBytes;
                long totArch = rep.TotalArchiveBytes;
                int totArchCnt = rep.TotalArchivesCount;
                if (rep.PqcCheckpointStream != null)
                {
                    totAct += rep.PqcCheckpointStream.ActiveBytes;
                    totArch += rep.PqcCheckpointStream.ArchiveBytes;
                    totArchCnt += rep.PqcCheckpointStream.ArchiveCount;
                }
                if (_admLogFootprintSummaryText != null)
                {
                    _admLogFootprintSummaryText.Text = string.Format(
                        CultureInfo.InvariantCulture,
                        "  ·  Active: {0}  ·  Compressed Archives ({1}): {2}",
                        EventLogStore.FormatBytesCompactStatic(totAct),
                        totArchCnt,
                        EventLogStore.FormatBytesCompactStatic(totArch));
                }

                _adminLogStreamRows.Clear();
                if (rep.Streams != null)
                {
                    for (int i = 0; i < rep.Streams.Count; i++)
                    {
                        _adminLogStreamRows.Add(rep.Streams[i]);
                    }
                }
                if (rep.PqcCheckpointStream != null)
                {
                    _adminLogStreamRows.Add(rep.PqcCheckpointStream);
                }
            }
            finally
            {
                _suppressAdminLogUiSync = false;
            }
        }

        private SoftwareLogPolicyConfig CollectAdminLoggingPolicyFromUi()
        {
            SoftwareLogPolicyConfig cfg = new SoftwareLogPolicyConfig
            {
                MaxSizeMb = GetNumericComboVal(_admLogMaxMbCombo, 50),
                RetentionDays = GetNumericComboVal(_admLogRetentionCombo, 90),
                MaxRotations = GetNumericComboVal(_admLogMaxRotCombo, 14),
                CompressArchives = _admChkGzip != null && _admChkGzip.IsChecked == true,
                RotatePqcCheckpoints = _admChkRotatePqcCkpt == null || _admChkRotatePqcCkpt.IsChecked == true,
                SuppressLoopbackNoise = _admChkSuppressLoop == null || _admChkSuppressLoop.IsChecked == true,
                WriteJsonlMirror = _admChkJsonlMirror != null && _admChkJsonlMirror.IsChecked == true,
                LocalArchiveEnabled = _admChkLocalArchive != null && _admChkLocalArchive.IsChecked == true,
                LocalArchiveDirectory = _admLocalArchiveDirBox != null ? (_admLocalArchiveDirBox.Text ?? "").Trim() : "",
                RemoteLoggingEnabled = _admChkRemoteLive != null && _admChkRemoteLive.IsChecked == true,
                RemoteArchiveEnabled = _admChkRemoteArchive != null && _admChkRemoteArchive.IsChecked == true,
                RemoteBatchIntervalSeconds = GetNumericComboVal(_admRemoteIntervalCombo, 15),
                RemoteMaxBatchEvents = 100,
                RemoteEndpointUrl = _admRemoteUrlBox != null ? (_admRemoteUrlBox.Text ?? "").Trim() : "",
                RemoteRecipientMlKem1024PublicKeyBase64 = _admRemoteMlKemPubBox != null ? (_admRemoteMlKemPubBox.Text ?? "").Trim() : "",
                RemoteRecipientX25519PublicKeyBase64 = _admRemoteX25519PubBox != null ? (_admRemoteX25519PubBox.Text ?? "").Trim() : ""
            };
            cfg.ClampValid();
            return cfg;
        }

        private void OnSaveAdminLoggingPolicyClicked()
        {
            if (_suppressAdminLogUiSync || _sendIpcSync == null) return;
            SoftwareLogPolicyConfig cfg = CollectAdminLoggingPolicyFromUi();
            JavaScriptSerializer ser = new JavaScriptSerializer();
            IpcResponse resp = _sendIpcSync(new IpcRequest
            {
                Command = "ADMIN_SAVE_LOGGING_GOVERNANCE",
                Key = "winsecurepc-app.log",
                Value = ser.Serialize(cfg)
            });
            HandleAdminIpcResponse(resp);
        }

        private void OnAdminRotateLogsNowClicked()
        {
            if (_sendIpcSync == null) return;
            IpcResponse resp = _sendIpcSync(new IpcRequest
            {
                Command = "ADMIN_ROTATE_LOGS_NOW",
                Key = "winsecurepc-app.log"
            });
            HandleAdminIpcResponse(resp);
        }

        private void OnBrowseLocalArchiveDirClicked()
        {
            try
            {
                using (System.Windows.Forms.FolderBrowserDialog dlg = new System.Windows.Forms.FolderBrowserDialog())
                {
                    dlg.Description = "Select dedicated Local or External Drive folder for WinSecurePC GZip Log & PQC Checkpoint Archives";
                    dlg.ShowNewFolderButton = true;
                    if (_admLocalArchiveDirBox != null && !string.IsNullOrWhiteSpace(_admLocalArchiveDirBox.Text) && Directory.Exists(_admLocalArchiveDirBox.Text.Trim()))
                    {
                        dlg.SelectedPath = _admLocalArchiveDirBox.Text.Trim();
                    }
                    if (dlg.ShowDialog() == System.Windows.Forms.DialogResult.OK && !string.IsNullOrWhiteSpace(dlg.SelectedPath))
                    {
                        string canonicalDir;
                        string valErr;
                        if (!InputSecurityGuard.TryValidateSafeLocalArchiveDirectory(dlg.SelectedPath, out canonicalDir, out valErr))
                        {
                            if (_setFooterNotice != null) _setFooterNotice(valErr);
                            return;
                        }
                        if (_admLocalArchiveDirBox != null) _admLocalArchiveDirBox.Text = canonicalDir;
                        if (_admChkLocalArchive != null) _admChkLocalArchive.IsChecked = true;
                    }
                }
            }
            catch (Exception ex)
            {
                if (_setFooterNotice != null) _setFooterNotice("Folder selection error: " + ex.Message);
            }
        }

        private void OnGenerateRemoteReceiverKeysClicked()
        {
            if (_sendIpcSync == null) return;
            try
            {
                Microsoft.Win32.SaveFileDialog dlg = new Microsoft.Win32.SaveFileDialog
                {
                    Title = "Export PQC + PFS Remote Logging Server Receiver Key Bundle (.json)",
                    Filter = "PQC Receiver Key Bundle (*.json)|*.json",
                    FileName = "winsecurepc-remote-log-receiver-pqc-keys.json",
                    OverwritePrompt = true
                };
                if (dlg.ShowDialog() != true || string.IsNullOrWhiteSpace(dlg.FileName))
                {
                    return;
                }

                IpcResponse resp = _sendIpcSync(new IpcRequest
                {
                    Command = "ADMIN_GENERATE_REMOTE_LOG_PQC_KEYS",
                    Key = "winsecurepc-app.log",
                    Value = dlg.FileName
                });
                if (resp != null && resp.Ok && !string.IsNullOrEmpty(resp.ExtraMeta))
                {
                    string[] parts = resp.ExtraMeta.Split(new char[] { '|' }, 2);
                    if (parts.Length == 2)
                    {
                        if (_admRemoteMlKemPubBox != null) _admRemoteMlKemPubBox.Text = parts[0];
                        if (_admRemoteX25519PubBox != null) _admRemoteX25519PubBox.Text = parts[1];
                    }
                }
                HandleAdminIpcResponse(resp);
            }
            catch (Exception ex)
            {
                if (_setFooterNotice != null) _setFooterNotice("PQC key export error: " + ex.Message);
            }
        }

        private void OnTestRemotePqcPfsClicked()
        {
            if (_sendIpcSync == null) return;
            SoftwareLogPolicyConfig cfg = CollectAdminLoggingPolicyFromUi();
            JavaScriptSerializer ser = new JavaScriptSerializer();
            IpcResponse resp = _sendIpcSync(new IpcRequest
            {
                Command = "ADMIN_TEST_REMOTE_LOG_PQC_PFS",
                Key = "winsecurepc-app.log",
                Value = ser.Serialize(cfg)
            });
            HandleAdminIpcResponse(resp);
        }

        private void OnCreateAccountClicked()
        {
            if (_sendIpcSync == null) return;
            string role = _newRoleCombo.SelectedItem != null ? _newRoleCombo.SelectedItem.ToString() : SubscriptionRoles.StandardUser;
            IpcResponse resp = _sendIpcSync(new IpcRequest
            {
                Command = "ADMIN_CREATE_ACCOUNT",
                Key = (_newUsernameBox.Text ?? "").Trim(),
                Extra = (_newDisplayNameBox.Text ?? "").Trim(),
                DomainFilter = (_newEmailBox.Text ?? "").Trim(),
                DirFilter = role,
                Value = _newPasswordBox.Password ?? "",
                BoolFlag = _newRequireMfaCheck.IsChecked == true
            });
            if (resp != null && resp.Ok)
            {
                _newUsernameBox.Text = "";
                _newDisplayNameBox.Text = "";
                _newEmailBox.Text = "";
                _newPasswordBox.Password = "";
            }
            HandleAdminIpcResponse(resp);
        }

        private void OnCreateInviteClicked()
        {
            if (_sendIpcSync == null) return;
            string role = _newRoleCombo.SelectedItem != null ? _newRoleCombo.SelectedItem.ToString() : SubscriptionRoles.StandardUser;
            IpcResponse resp = _sendIpcSync(new IpcRequest
            {
                Command = "ADMIN_CREATE_INVITE",
                Key = (_newUsernameBox.Text ?? "").Trim(),
                Value = (_newEmailBox.Text ?? "").Trim(),
                DirFilter = role,
                Minutes = 48
            });
            HandleAdminIpcResponse(resp);
        }

        private void OnCancelSelectedInviteClicked()
        {
            PendingInvitationRecord sel = _invitesGrid.SelectedItem as PendingInvitationRecord;
            if (sel == null)
            {
                if (_setFooterNotice != null) _setFooterNotice("Select a pending invitation row first to cancel and release its seat.");
                return;
            }
            HandleAdminIpcResponse(_sendIpcSync(new IpcRequest
            {
                Command = "ADMIN_CANCEL_INVITE",
                Key = sel.InvitationId
            }));
        }

        private void OnModifySelectedAccountStatus(string nextStatus, string nextRole)
        {
            SubscriptionAccountRecord sel = _accountsGrid.SelectedItem as SubscriptionAccountRecord;
            if (sel == null)
            {
                if (_setFooterNotice != null) _setFooterNotice("Select an account row in the Accounts table first.");
                return;
            }
            HandleAdminIpcResponse(_sendIpcSync(new IpcRequest
            {
                Command = "ADMIN_MODIFY_ACCOUNT",
                Key = sel.AccountId,
                Extra = nextStatus,
                DirFilter = nextRole
            }));
        }

        private void OnTransferOwnershipClicked()
        {
            SubscriptionAccountRecord sel = _accountsGrid.SelectedItem as SubscriptionAccountRecord;
            if (sel == null)
            {
                if (_setFooterNotice != null) _setFooterNotice("Select the active target account that will receive Super Admin ownership.");
                return;
            }
            string pw = _transferReauthBox.Password ?? "";
            _transferReauthBox.Password = "";
            HandleAdminIpcResponse(_sendIpcSync(new IpcRequest
            {
                Command = "ADMIN_TRANSFER_OWNERSHIP",
                Key = sel.AccountId,
                Value = pw,
                DirFilter = SubscriptionRoles.Admin
            }));
        }

        private void OnResetSelectedAccountPasswordClicked()
        {
            SubscriptionAccountRecord sel = _accountsGrid.SelectedItem as SubscriptionAccountRecord;
            if (sel == null)
            {
                if (_setFooterNotice != null) _setFooterNotice("Select an account row in the Accounts table first.");
                return;
            }
            string reauthPw = _transferReauthBox.Password ?? "";
            string newPw = _targetNewPasswordBox != null ? (_targetNewPasswordBox.Password ?? "") : "";
            _transferReauthBox.Password = "";
            if (_targetNewPasswordBox != null) _targetNewPasswordBox.Password = "";
            HandleAdminIpcResponse(_sendIpcSync(new IpcRequest
            {
                Command = "ACCOUNT_SET_OR_RESET_PASSWORD",
                Key = sel.AccountId,
                Value = newPw,
                Extra = reauthPw
            }));
        }

        private void OnReEnableLockedAccountClicked()
        {
            SubscriptionAccountRecord sel = _accountsGrid.SelectedItem as SubscriptionAccountRecord;
            if (sel == null)
            {
                if (_setFooterNotice != null) _setFooterNotice("Select a locked account row in the Accounts table first.");
                return;
            }
            string reauthPw = _transferReauthBox.Password ?? "";
            _transferReauthBox.Password = "";
            HandleAdminIpcResponse(_sendIpcSync(new IpcRequest
            {
                Command = "ADMIN_REENABLE_LOCKED_ACCOUNT",
                Key = sel.AccountId,
                Value = reauthPw
            }));
        }

        private void OnLinkSelectedWindowsSsoClicked(bool unlink)
        {
            SubscriptionAccountRecord sel = _accountsGrid.SelectedItem as SubscriptionAccountRecord;
            if (sel == null)
            {
                if (_setFooterNotice != null) _setFooterNotice("Select an account row in the Accounts table first.");
                return;
            }
            string reauthPw = _transferReauthBox.Password ?? "";
            _transferReauthBox.Password = "";

            uint pkg = 0;
            string b64 = null, unpU = "", unpD = "", unpP = "";
            if (!unlink)
            {
                string promptErr;
                Window hostWin = Window.GetWindow(this);
                IntPtr hwnd = hostWin != null ? new System.Windows.Interop.WindowInteropHelper(hostWin).Handle : IntPtr.Zero;
                if (!AdminPrivilegeGuard.PromptWindowsSecurityForOsSso(
                    hwnd,
                    "Verify the Windows OS user to link for Single Sign-On to '" + sel.Username + "'",
                    out pkg, out b64, out unpU, out unpD, out unpP, out promptErr))
                {
                    if (_setFooterNotice != null) _setFooterNotice(promptErr ?? "Windows SSO prompt cancelled.");
                    return;
                }
            }

            HandleAdminIpcResponse(_sendIpcSync(new IpcRequest
            {
                Command = "ACCOUNT_LINK_WINDOWS_SSO",
                Key = sel.AccountId,
                Value = reauthPw,
                BoolFlag = unlink,
                CredUiPackage = pkg,
                CredUiBufferBase64 = b64,
                AdminUser = unpU,
                AdminDomain = unpD,
                AdminPassword = unpP
            }));
        }

        private void OnEnableSelectedRecoveryChannelsClicked()
        {
            SubscriptionAccountRecord sel = _accountsGrid.SelectedItem as SubscriptionAccountRecord;
            if (sel == null)
            {
                if (_setFooterNotice != null) _setFooterNotice("Select an account row in the Accounts table first.");
                return;
            }
            string reauthPw = _transferReauthBox.Password ?? "";
            _transferReauthBox.Password = "";
            string discCh = _targetDiscordChannelBox != null ? (_targetDiscordChannelBox.Text ?? "").Trim() : "";
            string typedEmail = (_newEmailBox.Text ?? "").Trim();
            string effEmail = !string.IsNullOrEmpty(typedEmail) ? typedEmail : sel.Email;

            HandleAdminIpcResponse(_sendIpcSync(new IpcRequest
            {
                Command = "ACCOUNT_CONFIGURE_RECOVERY_CHANNELS",
                Key = sel.AccountId,
                Value = reauthPw,
                DomainFilter = effEmail,
                BoolFlag = !string.IsNullOrEmpty(effEmail),
                ServiceFilter = !string.IsNullOrEmpty(discCh) ? discCh : sel.LinkedDiscordChannelId,
                Minutes = 1
            }));
        }

        private void OnSetSelectedPermissionEffect(string effect)
        {
            PermissionMatrixRowVm sel = _permissionsGrid.SelectedItem as PermissionMatrixRowVm;
            string targetId = GetSelectedTargetAccountId();
            if (sel == null || string.IsNullOrEmpty(targetId))
            {
                if (_setFooterNotice != null) _setFooterNotice("Select both a target account above and a permission row in the table.");
                return;
            }
            HandleAdminIpcResponse(_sendIpcSync(new IpcRequest
            {
                Command = "ADMIN_SET_PERMISSION",
                Key = targetId,
                Value = sel.PermissionId,
                DirFilter = "*",
                Extra = effect,
                BoolFlag = _grantWithDelegateCheck.IsChecked == true
            }));
        }

        private void OnCreateQuickGroupClicked()
        {
            string gName = (_newGroupNameBox.Text ?? "").Trim();
            if (string.IsNullOrEmpty(gName))
            {
                if (_setFooterNotice != null) _setFooterNotice("Enter a group name first (e.g. SOC Analysts).");
                return;
            }
            _newGroupNameBox.Text = "";
            HandleAdminIpcResponse(_sendIpcSync(new IpcRequest
            {
                Command = "ADMIN_SAVE_GROUP",
                Extra = gName,
                DomainFilter = "Reusable permission group"
            }));
        }

        private void OnAssignGroupClicked(bool add)
        {
            string targetId = GetSelectedTargetAccountId();
            ComboBoxItem gItem = _groupAssignCombo.SelectedItem as ComboBoxItem;
            string grpId = gItem != null ? (gItem.Tag as string) : null;
            if (string.IsNullOrEmpty(targetId) || string.IsNullOrEmpty(grpId))
            {
                if (_setFooterNotice != null) _setFooterNotice("Select a target account and a permission group first.");
                return;
            }
            HandleAdminIpcResponse(_sendIpcSync(new IpcRequest
            {
                Command = "ADMIN_ASSIGN_GROUP",
                Key = targetId,
                Value = grpId,
                BoolFlag = add
            }));
        }

        private void OnConfigureSelectedAccountMfaAndChannelsClicked(string testAction)
        {
            SubscriptionAccountRecord sel = _accountsGrid.SelectedItem as SubscriptionAccountRecord;
            if (sel == null)
            {
                if (_setFooterNotice != null) _setFooterNotice("Select an account row in the Accounts table first.");
                return;
            }
            string reauthPw = _transferReauthBox.Password ?? "";
            _transferReauthBox.Password = "";
            string typedEmail = (_newEmailBox.Text ?? "").Trim();
            string effEmail = !string.IsNullOrEmpty(typedEmail) ? typedEmail : sel.Email;
            string typedPhone = _targetPhoneBox != null ? (_targetPhoneBox.Text ?? "").Trim() : "";
            string effPhone = !string.IsNullOrEmpty(typedPhone) ? typedPhone : sel.PhoneNumber;
            int reqMfaMode = (_targetRequireMfaCheck != null && _targetRequireMfaCheck.IsChecked == true) ? 1 : 2;

            HandleAdminIpcResponse(_sendIpcSync(new IpcRequest
            {
                Command = "ADMIN_CONFIGURE_ACCOUNT_MFA_CHANNELS",
                Key = sel.AccountId,
                Value = reauthPw,
                Minutes = reqMfaMode,
                DomainFilter = effEmail,
                Extra = effPhone,
                DirFilter = testAction
            }));
        }

        private void OnSaveSecurityPolicyClicked()
        {
            HandleAdminIpcResponse(_sendIpcSync(new IpcRequest
            {
                Command = "ADMIN_CONFIGURE_SECURITY",
                BoolFlag = _chkRequireMfaPrivileged.IsChecked == true,
                Extra = (_chkRequireMfaAllUsers != null && _chkRequireMfaAllUsers.IsChecked == true) ? "ALL_USERS_MFA" : "",
                Minutes = (_chkRequireExplicitLogin.IsChecked == true) ? 1 : 0
            }));
        }

        private void OnRevokeSelectedSessionClicked()
        {
            AccountSessionRecord sel = _sessionsGrid.SelectedItem as AccountSessionRecord;
            if (sel == null)
            {
                if (_setFooterNotice != null) _setFooterNotice("Select an active session row to revoke.");
                return;
            }
            HandleAdminIpcResponse(_sendIpcSync(new IpcRequest
            {
                Command = "ACCOUNT_REVOKE_SESSION",
                Key = sel.SessionId
            }));
        }

        private void OnExecuteDowngradeClicked()
        {
            int targetTier = _downgradeTierCombo.SelectedIndex == 1 ? 1 : 2;
            string pw = _downgradeReauthBox.Password ?? "";
            _downgradeReauthBox.Password = "";

            string retainSuperId = _latestOverview != null && _latestOverview.ActiveCaller != null
                ? _latestOverview.ActiveCaller.AccountId
                : "";
            List<string> retainOthers = new List<string>();
            if (_latestOverview != null && _latestOverview.Accounts != null && targetTier == 2)
            {
                int adm = 0, std = 0;
                for (int i = 0; i < _latestOverview.Accounts.Count; i++)
                {
                    SubscriptionAccountRecord a = _latestOverview.Accounts[i];
                    if (a.Status != AccountLifecycleStates.Active) continue;
                    if (a.Role == SubscriptionRoles.Admin && adm < 2) { retainOthers.Add(a.AccountId); adm++; }
                    else if (a.Role == SubscriptionRoles.StandardUser && std < 5) { retainOthers.Add(a.AccountId); std++; }
                }
            }

            HandleAdminIpcResponse(_sendIpcSync(new IpcRequest
            {
                Command = "ADMIN_EXECUTE_DOWNGRADE",
                Minutes = targetTier,
                Key = retainSuperId,
                Extra = string.Join(",", retainOthers.ToArray()),
                Value = pw
            }));
        }

        private void OnPlatformRestrictModule(bool disable)
        {
            string mod = (_platformModulePrefixBox.Text ?? "").Trim();
            if (string.IsNullOrEmpty(mod)) return;
            IpcResponse r = _sendIpcSync(new IpcRequest
            {
                Command = "PLATFORM_RESTRICT_MODULE",
                Key = mod,
                BoolFlag = disable
            });
            if (r != null && !string.IsNullOrEmpty(r.Message) && _setFooterNotice != null)
            {
                _setFooterNotice(r.Message);
            }
        }
    }

    /// <summary>
    /// Compact Account Sign-In, Invitation Acceptance &amp; Personal Credential Dialog.
    /// </summary>
    public sealed class AccountSignInWindow : Window
    {
        private readonly Func<IpcRequest, IpcResponse> _sendIpc;
        private readonly Action<string, ActiveAccountContextDto> _onSignedIn;
        private readonly Action<FirstLoginMfaEnrollmentChallengeDto, string> _onFirstLoginMfaRequired;
        private StackPanel _step1PrimaryPanel;
        private Border _step2MfaCard;
        private SecondStepMfaChallengeDto _activeStep2Challenge;
        private TextBlock _step2HeadlineText;
        private TextBlock _step2HintText;
        private StackPanel _step2OtpButtonsRow;
        private Button _btnStep2EmailCode;
        private Button _btnStep2PhoneCode;
        private TextBox _step2SixDigitBox;
        private TextBox _userBox;
        private PasswordBox _passBox;
        private PasswordBox _ownNewPassBox;
        private TextBlock _statusText;

        public AccountSignInWindow(
            Window owner,
            ActiveAccountContextDto currentCtx,
            Func<IpcRequest, IpcResponse> sendIpc,
            Action<string, ActiveAccountContextDto> onSignedIn,
            Action<FirstLoginMfaEnrollmentChallengeDto, string> onFirstLoginMfaRequired = null)
        {
            _sendIpc = sendIpc;
            _onSignedIn = onSignedIn;
            _onFirstLoginMfaRequired = onFirstLoginMfaRequired;

            Title = "WinSecurePC — Subscription Account Sign-In & Personal Security";
            Width = 480;
            SizeToContent = SizeToContent.Height;
            WindowStartupLocation = owner != null ? WindowStartupLocation.CenterOwner : WindowStartupLocation.CenterScreen;
            if (owner != null && owner.IsVisible) Owner = owner;
            WindowStyle = WindowStyle.None;
            AllowsTransparency = true;
            Background = Brushes.Transparent;
            ResizeMode = ResizeMode.NoResize;

            BuildDialogUi(currentCtx);
        }

        private void HandleDialogPrimarySignInResponse(IpcResponse r, string fallbackErr)
        {
            if (r != null && r.Ok)
            {
                if (_onSignedIn != null) _onSignedIn(r.ExtraMeta, r.ActiveAccountContext);
                Close();
            }
            else if (r != null && r.SecondStepMfaChallenge != null && r.SecondStepMfaChallenge.RequiresSecondStepMfa)
            {
                EnterStep2MfaView(r.SecondStepMfaChallenge, r.Message);
            }
            else if (r != null && r.FirstLoginMfaChallenge != null && r.FirstLoginMfaChallenge.RequiresFirstLoginSetup)
            {
                if (_sendIpc != null)
                {
                    _sendIpc(new IpcRequest { Command = "ACCOUNT_LOCK_SESSION", BoolFlag = true });
                }
                if (_onSignedIn != null)
                {
                    _onSignedIn("", new ActiveAccountContextDto { IsAuthenticated = false, RequireExplicitSignIn = true });
                }
                if (_onFirstLoginMfaRequired != null)
                {
                    _onFirstLoginMfaRequired(r.FirstLoginMfaChallenge, r.Message);
                }
                Close();
            }
            else
            {
                _statusText.Text = r != null ? r.Message : fallbackErr;
                _statusText.Foreground = WidgetTheme.BrushCrimsonBright;
            }
        }

        private void EnterStep2MfaView(SecondStepMfaChallengeDto challenge, string notice)
        {
            if (challenge == null) return;
            _activeStep2Challenge = challenge;
            _step1PrimaryPanel.Visibility = Visibility.Collapsed;
            _step2MfaCard.Visibility = Visibility.Visible;
            _step2SixDigitBox.Text = "";

            _step2HeadlineText.Text = "Primary credentials verified for '" + challenge.Username + "' (" + challenge.Role + "). Enter your 6-digit MFA code to finish signing in.";

            System.Text.StringBuilder sb = new System.Text.StringBuilder();
            if (challenge.AuthenticatorAvailable)
            {
                sb.Append("• Google / Microsoft Authenticator: enter your current 6-digit app code.");
            }
            if (challenge.EmailChannelAvailable)
            {
                if (sb.Length > 0) sb.Append('\n');
                sb.Append("• Verified Email (" + challenge.MaskedEmail + "): click below to send a 6-digit code.");
            }
            if (challenge.PhoneChannelAvailable)
            {
                if (sb.Length > 0) sb.Append('\n');
                sb.Append("• Verified Phone (" + challenge.MaskedPhone + "): click below to send a 6-digit SMS code.");
            }
            if (sb.Length == 0)
            {
                sb.Append("Enter the 6-digit code from your configured MFA method.");
            }
            _step2HintText.Text = sb.ToString();

            _btnStep2EmailCode.Visibility = challenge.EmailChannelAvailable ? Visibility.Visible : Visibility.Collapsed;
            _btnStep2PhoneCode.Visibility = challenge.PhoneChannelAvailable ? Visibility.Visible : Visibility.Collapsed;
            _step2OtpButtonsRow.Visibility = (challenge.EmailChannelAvailable || challenge.PhoneChannelAvailable)
                ? Visibility.Visible
                : Visibility.Collapsed;

            _statusText.Text = notice ?? "Step 2 of 2: MFA verification required (5-minute challenge).";
            _statusText.Foreground = WidgetTheme.BrushCyan;
            _step2SixDigitBox.Focus();
        }

        private void SubmitStep2MfaVerification()
        {
            if (_sendIpc == null || _activeStep2Challenge == null) return;
            IpcResponse r = _sendIpc(new IpcRequest
            {
                Command = "ACCOUNT_VERIFY_SECOND_STEP_MFA",
                Key = _activeStep2Challenge.ChallengeTicket,
                Extra = (_step2SixDigitBox.Text ?? "").Trim(),
                BoolFlag = true
            });
            _step2SixDigitBox.Text = "";
            if (r != null && r.Ok)
            {
                _activeStep2Challenge = null;
                if (_onSignedIn != null) _onSignedIn(r.ExtraMeta, r.ActiveAccountContext);
                Close();
            }
            else
            {
                _statusText.Text = r != null ? r.Message : "MFA verification failed.";
                _statusText.Foreground = WidgetTheme.BrushCrimsonBright;
            }
        }

        private void BuildDialogUi(ActiveAccountContextDto cur)
        {
            Border frame = new Border
            {
                Background = new SolidColorBrush(Color.FromRgb(10, 16, 30)),
                BorderBrush = WidgetTheme.BrushRoyalPurpleOutline,
                BorderThickness = new Thickness(1.6),
                CornerRadius = new CornerRadius(8),
                Padding = new Thickness(16, 14, 16, 14)
            };

            StackPanel root = new StackPanel();

            Grid hdr = new Grid { Margin = new Thickness(0, 0, 0, 10) };
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            hdr.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                if (e.ButtonState == MouseButtonState.Pressed) DragMove();
            };

            string activeLabel = (cur != null && cur.IsAuthenticated)
                ? ("ACTIVE: " + cur.Username + " (" + cur.Role + " · " + cur.PlanDisplayName + ")")
                : "ACCOUNT SIGN-IN REQUIRED";
            hdr.Children.Add(WidgetTheme.MakeSingleLineText(activeLabel, 11.4, FontWeights.Bold, WidgetTheme.BrushCyan, WidgetTheme.FontMono));

            Button closeBtn = WidgetTheme.MakeTacticalButton("✕", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            closeBtn.Click += delegate { Close(); };
            Grid.SetColumn(closeBtn, 1);
            hdr.Children.Add(closeBtn);
            root.Children.Add(hdr);

            _step1PrimaryPanel = new StackPanel();

            // Step 1: Switch / Sign In Card (Zero MFA Field — MFA Prompts on Separate Step-2 Page Only When Enabled)
            Border signCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 10, 12, 10),
                Margin = new Thickness(0, 0, 0, 10)
            };
            StackPanel sp = new StackPanel();
            sp.Children.Add(WidgetTheme.MakeSingleLineText("SWITCH / SIGN IN TO SUBSCRIPTION ACCOUNT", 10.4, FontWeights.Bold, WidgetTheme.BrushEmerald, WidgetTheme.FontMono));

            TextBlock userLbl = WidgetTheme.MakeSingleLineText("Username or Email:", 10.4, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
            userLbl.Margin = new Thickness(0, 8, 0, 3);
            sp.Children.Add(userLbl);

            _userBox = new TextBox
            {
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(7, 5, 7, 5),
                Margin = new Thickness(0, 0, 0, 7),
                ToolTip = "Account username or email"
            };
            WidgetTheme.HardenTextInput(_userBox, 96);
            sp.Children.Add(_userBox);

            TextBlock passLbl = WidgetTheme.MakeSingleLineText("Account Password:", 10.4, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
            passLbl.Margin = new Thickness(0, 0, 0, 3);
            sp.Children.Add(passLbl);

            _passBox = new PasswordBox
            {
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(7, 5, 7, 5),
                Margin = new Thickness(0, 0, 0, 9),
                ToolTip = "Account password"
            };
            sp.Children.Add(_passBox);

            Action submitPasswordSignIn = delegate
            {
                if (_sendIpc == null) return;
                IpcResponse r = _sendIpc(new IpcRequest
                {
                    Command = "ACCOUNT_SIGN_IN",
                    Key = (_userBox.Text ?? "").Trim(),
                    Value = _passBox.Password ?? "",
                    Extra = "",
                    BoolFlag = true
                });
                _passBox.Password = "";
                HandleDialogPrimarySignInResponse(r, "Sign-in failed.");
            };
            _passBox.KeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.Key == Key.Enter) submitPasswordSignIn();
            };

            StackPanel signBtnRow = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
            Button btnSsoSign = WidgetTheme.MakeTacticalButton("⊞ Windows OS SSO", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(11, 4.5, 11, 4.5));
            btnSsoSign.Height = 33;
            btnSsoSign.Margin = new Thickness(0, 0, 6, 0);
            btnSsoSign.Click += delegate
            {
                if (_sendIpc == null) return;
                IpcResponse r = _sendIpc(new IpcRequest
                {
                    Command = "ACCOUNT_SIGN_IN_WINDOWS_SSO",
                    Key = (_userBox.Text ?? "").Trim(),
                    Extra = "",
                    BoolFlag = true
                });
                HandleDialogPrimarySignInResponse(r, "Windows OS SSO failed.");
            };
            signBtnRow.Children.Add(btnSsoSign);

            Button btnSign = WidgetTheme.MakeTacticalButton("Sign In Account", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(12, 4.5, 12, 4.5));
            btnSign.Height = 33;
            btnSign.Click += delegate { submitPasswordSignIn(); };
            signBtnRow.Children.Add(btnSign);

            if (cur != null && cur.IsAuthenticated && !string.IsNullOrEmpty(cur.SessionId))
            {
                Button btnSignOut = WidgetTheme.MakeTacticalButton("🚪 Sign Out", WidgetTheme.BrushAmberBright, WidgetTheme.BrushAmberDim, WidgetTheme.BrushAmber, new Thickness(10, 4.5, 10, 4.5));
                btnSignOut.Height = 33;
                btnSignOut.Margin = new Thickness(6, 0, 0, 0);
                btnSignOut.Click += delegate
                {
                    if (_sendIpc == null) return;
                    IpcResponse r = _sendIpc(new IpcRequest
                    {
                        Command = "ACCOUNT_REVOKE_SESSION",
                        Key = cur.SessionId
                    });
                    if (_onSignedIn != null)
                    {
                        _onSignedIn("", r != null ? r.ActiveAccountContext : new ActiveAccountContextDto { IsAuthenticated = false, RequireExplicitSignIn = true });
                    }
                    Close();
                };
                signBtnRow.Children.Add(btnSignOut);
            }
            sp.Children.Add(signBtnRow);
            signCard.Child = sp;
            _step1PrimaryPanel.Children.Add(signCard);

            // Personal Password & MFA Card (shown only while an authenticated session is active)
            Border ownCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 10, 12, 10),
                Visibility = (cur != null && cur.IsAuthenticated) ? Visibility.Visible : Visibility.Collapsed
            };
            StackPanel osp = new StackPanel();
            osp.Children.Add(WidgetTheme.MakeSingleLineText("PERSONAL CREDENTIALS & MFA ENROLLMENT", 10.4, FontWeights.Bold, WidgetTheme.BrushCyan, WidgetTheme.FontMono));
            PasswordBox ownCurReauthBox = new PasswordBox
            {
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(7, 4, 7, 4),
                Margin = new Thickness(0, 7, 0, 6),
                ToolTip = "Enter your current password to reauthenticate personal credential or Windows SSO changes"
            };
            osp.Children.Add(ownCurReauthBox);

            _ownNewPassBox = new PasswordBox
            {
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(7, 4, 7, 4),
                Margin = new Thickness(0, 0, 0, 6),
                ToolTip = "New password (minimum 10 characters; invalidates prior sessions)"
            };
            osp.Children.Add(_ownNewPassBox);

            Button btnOpenMfaQr = WidgetTheme.MakeTacticalButton(
                cur != null && cur.MfaEnabled
                    ? "📱 Manage Authenticator MFA (Enabled — QR Code)..."
                    : "📱 Setup Microsoft / Google Authenticator MFA (Optional QR Code)...",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushCyan,
                new Thickness(10, 4, 10, 4));
            btnOpenMfaQr.Height = 32;
            btnOpenMfaQr.HorizontalAlignment = HorizontalAlignment.Left;
            btnOpenMfaQr.Margin = new Thickness(0, 0, 0, 8);
            btnOpenMfaQr.Click += delegate
            {
                AuthenticatorMfaQrWindow qrWin = new AuthenticatorMfaQrWindow(
                    this,
                    cur,
                    _sendIpc,
                    delegate(ActiveAccountContextDto updated)
                    {
                        cur = updated;
                        btnOpenMfaQr.Content = (cur != null && cur.MfaEnabled)
                            ? "📱 Manage Authenticator MFA (Enabled — QR Code)..."
                            : "📱 Setup Microsoft / Google Authenticator MFA (Optional QR Code)...";
                        if (_onSignedIn != null) _onSignedIn(null, updated);
                    });
                qrWin.ShowDialog();
            };
            osp.Children.Add(btnOpenMfaQr);

            StackPanel ownBtnRow = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
            Button btnLinkMySso = WidgetTheme.MakeTacticalButton("⊞ Link My Windows SSO", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorderBright, new Thickness(9, 4, 9, 4));
            btnLinkMySso.Margin = new Thickness(0, 0, 6, 0);
            btnLinkMySso.Click += delegate
            {
                if (_sendIpc == null) return;
                IpcResponse r = _sendIpc(new IpcRequest
                {
                    Command = "ACCOUNT_LINK_WINDOWS_SSO",
                    Value = ownCurReauthBox.Password ?? "",
                    BoolFlag = false
                });
                ownCurReauthBox.Password = "";
                if (r != null)
                {
                    _statusText.Text = r.Message;
                    _statusText.Foreground = r.Ok ? WidgetTheme.BrushEmerald : WidgetTheme.BrushCrimsonBright;
                }
            };
            ownBtnRow.Children.Add(btnLinkMySso);

            Button btnSaveOwn = WidgetTheme.MakeTacticalButton("Update My Password", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(10, 4, 10, 4));
            btnSaveOwn.Click += delegate
            {
                if (_sendIpc == null) return;
                IpcResponse r = _sendIpc(new IpcRequest
                {
                    Command = "ACCOUNT_SET_OR_RESET_PASSWORD",
                    Extra = ownCurReauthBox.Password ?? "",
                    Value = _ownNewPassBox.Password ?? ""
                });
                ownCurReauthBox.Password = "";
                _ownNewPassBox.Password = "";
                if (r != null)
                {
                    if (r.Ok && !string.IsNullOrEmpty(r.ExtraMeta) && _onSignedIn != null)
                    {
                        _onSignedIn(r.ExtraMeta, r.ActiveAccountContext);
                    }
                    _statusText.Text = r.Message;
                    _statusText.Foreground = r.Ok ? WidgetTheme.BrushEmerald : WidgetTheme.BrushCrimsonBright;
                }
            };
            ownBtnRow.Children.Add(btnSaveOwn);
            osp.Children.Add(ownBtnRow);
            ownCard.Child = osp;
            _step1PrimaryPanel.Children.Add(ownCard);

            // Compact Invitation Redemption Card
            Expander invExp = new Expander
            {
                Header = WidgetTheme.MakeSingleLineText("REDEEM TEAM INVITATION TOKEN (WSPCI-...)", 10.0, FontWeights.Bold, WidgetTheme.BrushAmberBright, WidgetTheme.FontMono),
                IsExpanded = false,
                Margin = new Thickness(0, 8, 0, 0)
            };
            Border invCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 8, 12, 8),
                Margin = new Thickness(0, 4, 0, 0)
            };
            StackPanel isp = new StackPanel();
            TextBox invTokBox = new TextBox
            {
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(7, 4, 7, 4),
                Margin = new Thickness(0, 2, 0, 5),
                FontFamily = WidgetTheme.FontMono,
                FontSize = 10.6,
                ToolTip = "Paste one-time WSPCI-... invitation token"
            };
            WidgetTheme.HardenTextInput(invTokBox, 96);
            isp.Children.Add(invTokBox);

            PasswordBox invPassBox = new PasswordBox
            {
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(7, 4, 7, 4),
                Margin = new Thickness(0, 0, 0, 6),
                ToolTip = "Choose password for your invited account (minimum 10 characters)"
            };
            isp.Children.Add(invPassBox);

            Button btnRedeem = WidgetTheme.MakeTacticalButton("Redeem Invitation", WidgetTheme.BrushAmberBright, WidgetTheme.BrushAmberDim, WidgetTheme.BrushAmber, new Thickness(10, 4, 10, 4));
            btnRedeem.HorizontalAlignment = HorizontalAlignment.Right;
            btnRedeem.Click += delegate
            {
                if (_sendIpc == null) return;
                IpcResponse r = _sendIpc(new IpcRequest
                {
                    Command = "ACCOUNT_ACCEPT_INVITE",
                    Key = (invTokBox.Text ?? "").Trim(),
                    Value = invPassBox.Password ?? "",
                    Extra = ""
                });
                invPassBox.Password = "";
                if (r != null)
                {
                    string extraNote = "";
                    if (r.Ok && !string.IsNullOrEmpty(r.ExtraMeta) && r.ExtraMeta.IndexOf('|') > 0)
                    {
                        string[] parts = r.ExtraMeta.Split(new char[] { '|' }, 2);
                        if (parts.Length == 2 && !string.IsNullOrEmpty(parts[1]))
                        {
                            extraNote = " · Mandatory TOTP Key: " + parts[1];
                        }
                    }
                    _statusText.Text = r.Message + extraNote;
                    _statusText.Foreground = r.Ok ? WidgetTheme.BrushEmerald : WidgetTheme.BrushCrimsonBright;
                }
            };
            isp.Children.Add(btnRedeem);
            invCard.Child = isp;
            invExp.Content = invCard;
            _step1PrimaryPanel.Children.Add(invExp);
            root.Children.Add(_step1PrimaryPanel);

            // Separate Step 2 of 2: Dedicated MFA Verification Card (shown ONLY after Step 1 succeeds on an MFA-enabled account)
            _step2MfaCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushCyan,
                BorderThickness = new Thickness(1.2),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(14, 12, 14, 12),
                Visibility = Visibility.Collapsed
            };
            StackPanel s2 = new StackPanel();
            s2.Children.Add(WidgetTheme.MakeSingleLineText(
                "STEP 2 OF 2  ·  MULTIFACTOR AUTHENTICATION VERIFICATION",
                10.8,
                FontWeights.Bold,
                WidgetTheme.BrushCyan,
                WidgetTheme.FontMono));

            _step2HeadlineText = new TextBlock
            {
                Text = "Primary credentials verified. Enter your 6-digit MFA code to continue.",
                FontFamily = WidgetTheme.FontUi,
                FontSize = 10.8,
                Foreground = WidgetTheme.BrushTextPrimary,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 6, 0, 8)
            };
            s2.Children.Add(_step2HeadlineText);

            _step2HintText = new TextBlock
            {
                Text = "",
                FontFamily = WidgetTheme.FontUi,
                FontSize = 10.3,
                Foreground = WidgetTheme.BrushTextSecondary,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 8)
            };
            s2.Children.Add(_step2HintText);

            _step2OtpButtonsRow = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                Margin = new Thickness(0, 0, 0, 9),
                Visibility = Visibility.Collapsed
            };
            _btnStep2EmailCode = WidgetTheme.MakeTacticalButton("✉ Send Email Code", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(10, 4, 10, 4));
            _btnStep2EmailCode.Height = 31;
            _btnStep2EmailCode.Margin = new Thickness(0, 0, 6, 0);
            _btnStep2EmailCode.Click += delegate
            {
                if (_sendIpc == null || _activeStep2Challenge == null) return;
                IpcResponse r = _sendIpc(new IpcRequest
                {
                    Command = "ACCOUNT_SEND_MFA_CHANNEL_CODE",
                    Key = _activeStep2Challenge.ChallengeTicket,
                    BoolFlag = false,
                    Extra = "EMAIL"
                });
                if (r != null)
                {
                    _statusText.Text = r.Message;
                    _statusText.Foreground = r.Ok ? WidgetTheme.BrushEmerald : WidgetTheme.BrushCrimsonBright;
                }
            };
            _step2OtpButtonsRow.Children.Add(_btnStep2EmailCode);

            _btnStep2PhoneCode = WidgetTheme.MakeTacticalButton("📱 Send SMS Code", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(10, 4, 10, 4));
            _btnStep2PhoneCode.Height = 31;
            _btnStep2PhoneCode.Click += delegate
            {
                if (_sendIpc == null || _activeStep2Challenge == null) return;
                IpcResponse r = _sendIpc(new IpcRequest
                {
                    Command = "ACCOUNT_SEND_MFA_CHANNEL_CODE",
                    Key = _activeStep2Challenge.ChallengeTicket,
                    BoolFlag = false,
                    Extra = "PHONE"
                });
                if (r != null)
                {
                    _statusText.Text = r.Message;
                    _statusText.Foreground = r.Ok ? WidgetTheme.BrushEmerald : WidgetTheme.BrushCrimsonBright;
                }
            };
            _step2OtpButtonsRow.Children.Add(_btnStep2PhoneCode);
            s2.Children.Add(_step2OtpButtonsRow);

            TextBlock codeCaption = WidgetTheme.MakeSingleLineText("6-Digit MFA Verification Code:", 10.4, FontWeights.SemiBold, WidgetTheme.BrushTextPrimary, WidgetTheme.FontUi);
            codeCaption.Margin = new Thickness(0, 0, 0, 4);
            s2.Children.Add(codeCaption);

            _step2SixDigitBox = new TextBox
            {
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(8, 5, 8, 5),
                Margin = new Thickness(0, 0, 0, 10),
                FontFamily = WidgetTheme.FontMono,
                FontSize = 12.6,
                FontWeight = FontWeights.Bold
            };
            WidgetTheme.HardenTextInput(_step2SixDigitBox, 10);
            _step2SixDigitBox.KeyDown += delegate(object sender, KeyEventArgs e)
            {
                if (e.Key == Key.Enter) SubmitStep2MfaVerification();
            };
            s2.Children.Add(_step2SixDigitBox);

            StackPanel s2Btns = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
            Button btnStep2Back = WidgetTheme.MakeTacticalButton("← Back", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(10, 4.5, 10, 4.5));
            btnStep2Back.Height = 33;
            btnStep2Back.Margin = new Thickness(0, 0, 8, 0);
            btnStep2Back.Click += delegate
            {
                _activeStep2Challenge = null;
                _step2SixDigitBox.Text = "";
                _step2MfaCard.Visibility = Visibility.Collapsed;
                _step1PrimaryPanel.Visibility = Visibility.Visible;
                _statusText.Text = "Returned to primary sign-in.";
                _statusText.Foreground = WidgetTheme.BrushTextSecondary;
            };
            s2Btns.Children.Add(btnStep2Back);

            Button btnStep2Verify = WidgetTheme.MakeTacticalButton("✓ Verify MFA & Sign In", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(12, 4.5, 12, 4.5));
            btnStep2Verify.Height = 33;
            btnStep2Verify.Click += delegate { SubmitStep2MfaVerification(); };
            s2Btns.Children.Add(btnStep2Verify);
            s2.Children.Add(s2Btns);

            _step2MfaCard.Child = s2;
            root.Children.Add(_step2MfaCard);

            _statusText = new TextBlock
            {
                Text = "All passwords use 600,000-iteration PBKDF2-HMAC-SHA-512 inside the CNSA 2.0 PQC Vault.",
                FontFamily = WidgetTheme.FontUi,
                FontSize = 10.2,
                Foreground = WidgetTheme.BrushTextSecondary,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 8, 0, 0)
            };
            root.Children.Add(_statusText);

            frame.Child = root;
            Content = frame;
        }
    }
}

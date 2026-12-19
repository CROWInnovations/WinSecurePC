using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Web.Script.Serialization;

namespace WinSecurePC.Core
{
    public static class SubscriptionRoles
    {
        public const string PlatformOwner = "PlatformOwner";
        public const string SuperAdmin = "SuperAdmin";
        public const string Admin = "Admin";
        public const string StandardUser = "StandardUser";

        public static bool IsValidCustomerRole(string role)
        {
            return string.Equals(role, SuperAdmin, StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(role, Admin, StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(role, StandardUser, StringComparison.OrdinalIgnoreCase);
        }

        public static string NormalizeCustomerRole(string role)
        {
            if (string.Equals(role, SuperAdmin, StringComparison.OrdinalIgnoreCase)) return SuperAdmin;
            if (string.Equals(role, Admin, StringComparison.OrdinalIgnoreCase)) return Admin;
            return StandardUser;
        }
    }

    public static class AccountLifecycleStates
    {
        public const string Active = "ACTIVE";
        public const string Suspended = "SUSPENDED";
        public const string DisabledLockout = "DISABLED_LOCKOUT";
        public const string Removed = "REMOVED";
    }

    public static class SubscriptionBillingStates
    {
        public const string Trial = "TRIAL";
        public const string Active = "ACTIVE";
        public const string PastDue = "PAST_DUE";
        public const string GracePeriod = "GRACE_PERIOD";
        public const string Suspended = "SUSPENDED";
        public const string Canceled = "CANCELED";
        public const string Expired = "EXPIRED";

        public static bool AllowsProductAccess(string state, DateTime nowUtc, DateTime? paidThroughUtc, DateTime? graceUntilUtc)
        {
            string s = (state ?? "").Trim().ToUpperInvariant();
            if (s == Suspended || s == Expired) return false;
            if (s == GracePeriod || s == PastDue)
            {
                return graceUntilUtc.HasValue && nowUtc <= graceUntilUtc.Value;
            }
            if (s == Canceled)
            {
                return paidThroughUtc.HasValue && nowUtc <= paidThroughUtc.Value;
            }
            if (s == Trial || s == Active)
            {
                if (paidThroughUtc.HasValue && nowUtc > paidThroughUtc.Value)
                {
                    return graceUntilUtc.HasValue && nowUtc <= graceUntilUtc.Value;
                }
                return true;
            }
            return false;
        }
    }

    public static class PermissionVerbs
    {
        public const string View = "VIEW";
        public const string Create = "CREATE";
        public const string Edit = "EDIT";
        public const string Delete = "DELETE";
        public const string Execute = "EXECUTE";
        public const string Import = "IMPORT";
        public const string Export = "EXPORT";
        public const string Configure = "CONFIGURE";
        public const string Manage = "MANAGE";
        public const string Delegate = "DELEGATE";

        public static readonly string[] AllVerbs = new string[]
        {
            View, Create, Edit, Delete, Execute, Import, Export, Configure, Manage, Delegate
        };

        public static string Normalize(string verb)
        {
            string v = (verb ?? View).Trim().ToUpperInvariant();
            for (int i = 0; i < AllVerbs.Length; i++)
            {
                if (string.Equals(AllVerbs[i], v, StringComparison.Ordinal)) return AllVerbs[i];
            }
            return View;
        }
    }

    public static class PermissionEffects
    {
        public const string Inherit = "INHERIT";
        public const string Allow = "ALLOW";
        public const string Deny = "DENY";

        public static string Normalize(string effect)
        {
            if (string.Equals(effect, Allow, StringComparison.OrdinalIgnoreCase)) return Allow;
            if (string.Equals(effect, Deny, StringComparison.OrdinalIgnoreCase)) return Deny;
            return Inherit;
        }
    }

    /// <summary>
    /// Configurable Plan Catalog defining seat limits and tier entitlements in one canonical registry
    /// (zero scattered tier checks across UI or background engines).
    /// </summary>
    public sealed class SubscriptionPlanDefinition
    {
        public int TierLevel { get; set; }                  // 1 = Individual/STANDARD, 2 = Professional/PRO, 3 = Enterprise
        public string PlanCode { get; set; }                // "STANDARD", "PRO", "ENTERPRISE"
        public string DisplayName { get; set; }             // "Tier 1 — Individual (Standard)", "Tier 2 — Professional (Pro)", "Tier 3 — Enterprise"
        public int MaxSuperAdmins { get; set; }             // 1 for Tier 1 & 2; -1 (unlimited, min 1) for Enterprise
        public int MaxAdmins { get; set; }                  // 0 for Tier 1; 2 for Tier 2; -1 (unlimited) for Enterprise
        public int MaxStandardUsers { get; set; }           // 0 for Tier 1; 5 for Tier 2; -1 (unlimited) for Enterprise
        public int MaxTotalSeats { get; set; }              // 1 for Tier 1; 8 for Tier 2; -1 (unlimited) for Enterprise
        public bool AllowsMultiAccountAdminPanel { get; set; }
        public bool AllowsInvitations { get; set; }
        public bool AllowsMultipleSuperAdmins { get; set; }
        public decimal MonthlyPriceUsd { get; set; }
        public decimal AnnualPriceUsd { get; set; }
        public int DefaultGraceDays { get; set; }

        public SubscriptionPlanDefinition Clone()
        {
            return new SubscriptionPlanDefinition
            {
                TierLevel = TierLevel,
                PlanCode = PlanCode,
                DisplayName = DisplayName,
                MaxSuperAdmins = MaxSuperAdmins,
                MaxAdmins = MaxAdmins,
                MaxStandardUsers = MaxStandardUsers,
                MaxTotalSeats = MaxTotalSeats,
                AllowsMultiAccountAdminPanel = AllowsMultiAccountAdminPanel,
                AllowsInvitations = AllowsInvitations,
                AllowsMultipleSuperAdmins = AllowsMultipleSuperAdmins,
                MonthlyPriceUsd = MonthlyPriceUsd,
                AnnualPriceUsd = AnnualPriceUsd,
                DefaultGraceDays = DefaultGraceDays
            };
        }
    }

    public sealed class PermissionDescriptor
    {
        public string PermissionId { get; set; }
        public string ModuleGroup { get; set; }
        public string DisplayName { get; set; }
        public int RequiredPlanTier { get; set; }
        public string DefaultVerb { get; set; }
        public bool IsAdminOnlyCapability { get; set; }

        public PermissionDescriptor() { }

        public PermissionDescriptor(string id, string group, string name, int requiredTier, string defaultVerb, bool adminOnly)
        {
            PermissionId = id;
            ModuleGroup = group;
            DisplayName = name;
            RequiredPlanTier = requiredTier;
            DefaultVerb = defaultVerb;
            IsAdminOnlyCapability = adminOnly;
        }
    }

    /// <summary>
    /// Canonical permission catalog registering every page, module, action, and individual setting
    /// with a stable permission identifier and required subscription tier.
    /// </summary>
    public static class PermissionCatalog
    {
        // Pages (Tier 1)
        public const string PageDashboard = "page.dashboard";
        public const string PageLiveConnections = "page.live";
        public const string PageLocalLan = "page.lan";
        public const string PageBlocked = "page.blocked";
        public const string PageAllowlist = "page.allowlist";
        public const string PageIgnored = "page.ignored";
        public const string PageLogging = "page.logging";
        public const string PagePolicies = "page.policies";
        public const string PageSettingsDisplay = "page.settings.display";
        public const string PageSettingsColors = "page.settings.colors";
        public const string PageSettingsLicense = "page.settings.license";
        public const string PageAbout = "page.about";

        // Firewall & Core Settings (Tier 1)
        public const string FirewallQuickBlock = "firewall.quick_block";
        public const string FirewallAllowlistEdit = "firewall.allowlist.edit";
        public const string FirewallIgnoreRulesEdit = "firewall.ignore.edit";
        public const string FirewallRegionPolicyEdit = "firewall.region_policy.edit";
        public const string FirewallAdPolicyToggle = "firewall.ad_policy.toggle";
        public const string FirewallEmergencyLockdown = "firewall.emergency_lockdown";
        public const string LogsExportCsv = "logs.export_csv";
        public const string AlertsAcknowledge = "alerts.acknowledge";
        public const string CertVerifyOpenSsl = "cert.verify_openssl";

        // Forensics & Reports (Tier 2 — PRO)
        public const string PageForensicsNetwork = "page.forensics.network";
        public const string PageForensicsLocal = "page.forensics.local";
        public const string PageForensicsTracker = "page.forensics.tracker";
        public const string PageForensicsHeatmaps = "page.forensics.heatmaps";
        public const string ForensicsInvestigateProcess = "forensics.investigate_process";
        public const string ForensicsExportReports = "forensics.export_reports";
        public const string ForensicsEnableEvent4688 = "forensics.enable_event_4688";
        public const string ForensicsVerifyBinaryTrust = "forensics.verify_binary_trust";

        // Administration Console & Delegated Tasks (Tier 2+ Multi-Account)
        public const string AdminConsoleView = "admin.console.view";
        public const string AdminAccountsManage = "admin.accounts.manage";
        public const string AdminManageOtherAdmins = "admin.manage_other_admins";
        public const string AdminPermissionsAssign = "admin.permissions.assign";
        public const string AdminSessionsManage = "admin.sessions.manage";
        public const string AdminSecurityPolicyConfigure = "admin.security.configure";
        public const string AdminAuditReview = "admin.audit.review";
        public const string BillingRecoveryAccess = "billing.recovery.access";

        // LLM Module — Exact 7 Granular Capabilities (Tier 3 — ENTERPRISE)
        public const string LlmViewAndUse = "llm.page.view_use";
        public const string LlmActivateDeactivate = "llm.activate_toggle";
        public const string LlmSelectApprovedModel = "llm.select_approved_model";
        public const string LlmChangeProviderEndpoint = "llm.change_provider_endpoint";
        public const string LlmEditConfigPromptsLimits = "llm.edit_config_prompts_limits";
        public const string LlmManageApiCredentials = "llm.manage_api_credentials";
        public const string LlmDelegatePermissions = "llm.delegate_permissions";
        public const string LlmOverrideDecisions = "llm.override_decisions";
        public const string LlmAvatarToggle = "llm.avatar.toggle";

        // Threat Vault, Honeypot Sandbox & Comms/Discord (Tier 3 — ENTERPRISE)
        public const string PageThreatVaultBaseline = "page.vault.baseline";
        public const string PageThreatVaultTripwires = "page.vault.tripwires";
        public const string PageThreatVaultMalware = "page.vault.malware";
        public const string PageThreatVaultWhitepapers = "page.vault.whitepaper";
        public const string PageThreatVaultSandbox = "page.vault.sandbox";
        public const string VaultRebuildBaseline = "vault.baseline.rebuild";
        public const string VaultRegenerateTripwires = "vault.tripwires.regenerate";
        public const string VaultManageFrozenProcesses = "vault.frozen_processes.manage";
        public const string VaultQuarantineAndDelete = "vault.malware.manage";
        public const string VaultRevealSpecimenPassword = "vault.malware.reveal_password";
        public const string VaultArchiveAndRestore = "vault.archive.manage";
        public const string VaultSettingsConfigure = "vault.settings.configure";
        public const string CommsAlertsView = "comms.alerts.view";
        public const string CommsAlertsConfigure = "comms.alerts.configure";
        public const string CommsWebcamWatchControl = "comms.webcam.control";

        private static readonly PermissionDescriptor[] AllDescriptors = new PermissionDescriptor[]
        {
            // Tier 1 — Core Pages & Firewall
            new PermissionDescriptor(PageDashboard, "Pages (Tier 1)", "View Executive Dashboard", 1, PermissionVerbs.View, false),
            new PermissionDescriptor(PageLiveConnections, "Pages (Tier 1)", "View Live Connections Table", 1, PermissionVerbs.View, false),
            new PermissionDescriptor(PageLocalLan, "Pages (Tier 1)", "View Local Network (LAN) Table", 1, PermissionVerbs.View, false),
            new PermissionDescriptor(PageBlocked, "Pages (Tier 1)", "View Blocked Firewall Events", 1, PermissionVerbs.View, false),
            new PermissionDescriptor(PageAllowlist, "Pages (Tier 1)", "View Allowlist & System Rules", 1, PermissionVerbs.View, false),
            new PermissionDescriptor(PageIgnored, "Pages (Tier 1)", "View Ignored UI Noise Rules", 1, PermissionVerbs.View, false),
            new PermissionDescriptor(PageLogging, "Pages (Tier 1)", "View & Search Connection Logs", 1, PermissionVerbs.View, false),
            new PermissionDescriptor(PagePolicies, "Pages (Tier 1)", "View GeoIP & Regional Policies", 1, PermissionVerbs.View, false),
            new PermissionDescriptor(PageSettingsDisplay, "Settings (Tier 1)", "View Display Preferences & Software Logs", 1, PermissionVerbs.View, false),
            new PermissionDescriptor(PageSettingsColors, "Settings (Tier 1)", "Customize Personal Surface & Banner Colors", 1, PermissionVerbs.Configure, false),
            new PermissionDescriptor(PageSettingsLicense, "Settings (Tier 1)", "View Subscription Plan & License Status", 1, PermissionVerbs.View, false),
            new PermissionDescriptor(PageAbout, "Pages (Tier 1)", "View About & Network Interfaces", 1, PermissionVerbs.View, false),

            new PermissionDescriptor(FirewallQuickBlock, "Firewall Controls (Tier 1)", "Add / Remove Quick Block & Pause Rules", 1, PermissionVerbs.Configure, false),
            new PermissionDescriptor(FirewallAllowlistEdit, "Firewall Controls (Tier 1)", "Add / Remove Allowlist Exemptions", 1, PermissionVerbs.Configure, false),
            new PermissionDescriptor(FirewallIgnoreRulesEdit, "Firewall Controls (Tier 1)", "Create / Restore Ignored Noise Rules", 1, PermissionVerbs.Edit, false),
            new PermissionDescriptor(FirewallRegionPolicyEdit, "Firewall Controls (Tier 1)", "Modify Country / Regional Block Policies", 1, PermissionVerbs.Configure, false),
            new PermissionDescriptor(FirewallAdPolicyToggle, "Firewall Controls (Tier 1)", "Toggle Built-In Ad & Tracker Domain Policy", 1, PermissionVerbs.Configure, false),
            new PermissionDescriptor(FirewallEmergencyLockdown, "Firewall Controls (Tier 1)", "Engage / Resume Emergency BLOCK TRAFFIC Lockdown", 1, PermissionVerbs.Execute, false),
            new PermissionDescriptor(LogsExportCsv, "Firewall Controls (Tier 1)", "Export CSV Audit Logs", 1, PermissionVerbs.Export, false),
            new PermissionDescriptor(AlertsAcknowledge, "Firewall Controls (Tier 1)", "Acknowledge Unread Block Alerts", 1, PermissionVerbs.Execute, false),
            new PermissionDescriptor(CertVerifyOpenSsl, "Firewall Controls (Tier 1)", "Run OpenSSL TLS X.509 Certificate Verification", 1, PermissionVerbs.Execute, false),

            // Tier 2 — Forensics & Multi-Account Administration
            new PermissionDescriptor(PageForensicsNetwork, "Forensics (Tier 2 PRO)", "View Network Traffic Analysis Map & Dossier", 2, PermissionVerbs.View, false),
            new PermissionDescriptor(PageForensicsLocal, "Forensics (Tier 2 PRO)", "View Local System Access Topology Map", 2, PermissionVerbs.View, false),
            new PermissionDescriptor(PageForensicsTracker, "Forensics (Tier 2 PRO)", "View Forensic Data Transfer & Speed Tracker", 2, PermissionVerbs.View, false),
            new PermissionDescriptor(PageForensicsHeatmaps, "Forensics (Tier 2 PRO)", "View Sub-National World, Calendar & Exposure Heatmaps", 2, PermissionVerbs.View, false),
            new PermissionDescriptor(ForensicsInvestigateProcess, "Forensics (Tier 2 PRO)", "Execute Process, Service & Browser Forensic Triage", 2, PermissionVerbs.Execute, false),
            new PermissionDescriptor(ForensicsExportReports, "Forensics (Tier 2 PRO)", "Generate PQC-Signed .docx / .html Forensic Reports", 2, PermissionVerbs.Export, false),
            new PermissionDescriptor(ForensicsEnableEvent4688, "Forensics (Tier 2 PRO)", "Enable Windows Event 4688 Process-Creation Auditing", 2, PermissionVerbs.Configure, true),
            new PermissionDescriptor(ForensicsVerifyBinaryTrust, "Forensics (Tier 2 PRO)", "Verify Microsoft Catalog (.cat) & Root Signature Trust", 2, PermissionVerbs.Execute, false),

            new PermissionDescriptor(AdminConsoleView, "Administration (Tier 2+)", "Access Subscription Administration Console", 2, PermissionVerbs.View, true),
            new PermissionDescriptor(AdminAccountsManage, "Administration (Tier 2+)", "Create, Invite, Suspend & Reactivate Standard Users", 2, PermissionVerbs.Manage, true),
            new PermissionDescriptor(AdminManageOtherAdmins, "Administration (Tier 2+)", "Manage Other Admin Accounts (Explicit Delegation Only)", 2, PermissionVerbs.Manage, true),
            new PermissionDescriptor(AdminPermissionsAssign, "Administration (Tier 2+)", "Assign & Delegate Possessed Page/Setting Permissions", 2, PermissionVerbs.Delegate, true),
            new PermissionDescriptor(AdminSessionsManage, "Administration (Tier 2+)", "Inspect & Revoke Active User Sessions", 2, PermissionVerbs.Manage, true),
            new PermissionDescriptor(AdminSecurityPolicyConfigure, "Administration (Tier 2+)", "Configure MFA & Session Security Requirements", 2, PermissionVerbs.Configure, true),
            new PermissionDescriptor(AdminAuditReview, "Administration (Tier 2+)", "Review Subscription-Wide Redacted Audit History", 2, PermissionVerbs.View, true),
            new PermissionDescriptor(BillingRecoveryAccess, "Administration (Tier 1+)", "Billing Recovery & License Renewal Access", 1, PermissionVerbs.Manage, true),

            // Tier 3 — LLM Module (Exact 7 Capabilities + Decisions/Avatar)
            new PermissionDescriptor(LlmViewAndUse, "LLM Controls (Tier 3 ENT)", "View LLM Page and Use LLM Forensic Analysis", 3, PermissionVerbs.View, false),
            new PermissionDescriptor(LlmActivateDeactivate, "LLM Controls (Tier 3 ENT)", "Activate or Deactivate LLM Engine", 3, PermissionVerbs.Execute, false),
            new PermissionDescriptor(LlmSelectApprovedModel, "LLM Controls (Tier 3 ENT)", "Select an Approved Local/Cloud Model", 3, PermissionVerbs.Configure, false),
            new PermissionDescriptor(LlmChangeProviderEndpoint, "LLM Controls (Tier 3 ENT)", "Change LLM Provider, SSH Tunnel, or Remote Endpoint", 3, PermissionVerbs.Configure, true),
            new PermissionDescriptor(LlmEditConfigPromptsLimits, "LLM Controls (Tier 3 ENT)", "Edit General LLM Config, Usage Limits, GGUF or System Prompts", 3, PermissionVerbs.Configure, true),
            new PermissionDescriptor(LlmManageApiCredentials, "LLM Controls (Tier 3 ENT)", "Manage LLM Cloud API Credentials & Secrets", 3, PermissionVerbs.Manage, true),
            new PermissionDescriptor(LlmDelegatePermissions, "LLM Controls (Tier 3 ENT)", "Delegate LLM Permissions to Subordinate Accounts", 3, PermissionVerbs.Delegate, true),
            new PermissionDescriptor(LlmOverrideDecisions, "LLM Controls (Tier 3 ENT)", "Approve / Ignore / Override LLM Threat Decisions", 3, PermissionVerbs.Edit, false),
            new PermissionDescriptor(LlmAvatarToggle, "LLM Controls (Tier 3 ENT)", "Enable / Change Matrix AI Analyst Avatar Dock", 3, PermissionVerbs.Configure, false),

            // Tier 3 — Threat Vault, Honeypot Sandbox & Emergency Alerts / Discord
            new PermissionDescriptor(PageThreatVaultBaseline, "Threat Vault (Tier 3 ENT)", "View System, Bootsector & UEFI ESP Baseline", 3, PermissionVerbs.View, false),
            new PermissionDescriptor(PageThreatVaultTripwires, "Threat Vault (Tier 3 ENT)", "View Stealth Trip Wires & Decoy Port Traps", 3, PermissionVerbs.View, false),
            new PermissionDescriptor(PageThreatVaultMalware, "Threat Vault (Tier 3 ENT)", "View Encrypted Malware Quarantine Vault", 3, PermissionVerbs.View, false),
            new PermissionDescriptor(PageThreatVaultWhitepapers, "Threat Vault (Tier 3 ENT)", "View & Export 5W1H Threat WhitePapers", 3, PermissionVerbs.Export, false),
            new PermissionDescriptor(PageThreatVaultSandbox, "Threat Vault (Tier 3 ENT)", "View Simulated Virtual Honeypot Sandbox Monitor", 3, PermissionVerbs.View, false),
            new PermissionDescriptor(VaultRebuildBaseline, "Threat Vault (Tier 3 ENT)", "Rebuild System & Bootsector PQC Baseline", 3, PermissionVerbs.Execute, true),
            new PermissionDescriptor(VaultRegenerateTripwires, "Threat Vault (Tier 3 ENT)", "Regenerate Planted Trip Wire Canary Decoys", 3, PermissionVerbs.Execute, false),
            new PermissionDescriptor(VaultManageFrozenProcesses, "Threat Vault (Tier 3 ENT)", "Resume or Terminate Frozen Culprit Processes", 3, PermissionVerbs.Execute, true),
            new PermissionDescriptor(VaultQuarantineAndDelete, "Threat Vault (Tier 3 ENT)", "Quarantine, Export, or Zero-Wipe Malware Specimens", 3, PermissionVerbs.Delete, true),
            new PermissionDescriptor(VaultRevealSpecimenPassword, "Threat Vault (Tier 3 ENT)", "Reveal Unique 24-Char Specimen Vault Password", 3, PermissionVerbs.Manage, true),
            new PermissionDescriptor(VaultArchiveAndRestore, "Threat Vault (Tier 3 ENT)", "Export or Restore .wspc-pqc Cold-Storage Vault Archives", 3, PermissionVerbs.Import, true),
            new PermissionDescriptor(VaultSettingsConfigure, "Threat Vault (Tier 3 ENT)", "Configure Threat Vault, Decoy Ports & Report Approvals", 3, PermissionVerbs.Configure, true),
            new PermissionDescriptor(CommsAlertsView, "Alerts & Discord (Tier 3 ENT)", "View Emergency Alerts & Private Discord Bot Status", 3, PermissionVerbs.View, false),
            new PermissionDescriptor(CommsAlertsConfigure, "Alerts & Discord (Tier 3 ENT)", "Configure Encrypted SMTP, SMS/Voice & Discord Bot Tokens", 3, PermissionVerbs.Manage, true),
            new PermissionDescriptor(CommsWebcamWatchControl, "Alerts & Discord (Tier 3 ENT)", "Start / Stop Timed 5-Minute Webcam Contact-Sheet Watch", 3, PermissionVerbs.Execute, true)
        };

        private static readonly Dictionary<string, PermissionDescriptor> ById = BuildMap();

        private static Dictionary<string, PermissionDescriptor> BuildMap()
        {
            Dictionary<string, PermissionDescriptor> map = new Dictionary<string, PermissionDescriptor>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < AllDescriptors.Length; i++)
            {
                map[AllDescriptors[i].PermissionId] = AllDescriptors[i];
            }
            return map;
        }

        public static IList<PermissionDescriptor> GetAll()
        {
            return Array.AsReadOnly(AllDescriptors);
        }

        public static PermissionDescriptor Get(string permissionId)
        {
            if (string.IsNullOrWhiteSpace(permissionId)) return null;
            PermissionDescriptor d;
            return ById.TryGetValue(permissionId.Trim(), out d) ? d : null;
        }

        public static bool IsKnown(string permissionId)
        {
            return Get(permissionId) != null;
        }

        public static string GetPermissionForMainTab(int tabIndex)
        {
            switch (tabIndex)
            {
                case 0: return PageLiveConnections;
                case 1: return PageBlocked;
                case 2: return PageLogging;
                case 3: return PagePolicies;
                case 4: return PageAllowlist;
                case 5: return PageForensicsNetwork;
                case 6: return PageAbout;
                case 7: return PageLocalLan;
                case 8: return PageIgnored;
                case 9: return PageForensicsLocal;
                case 10: return PageSettingsDisplay;
                case 11: return LlmViewAndUse;
                case 12: return PageThreatVaultBaseline;
                case 13: return PageDashboard;
                case 14: return AdminConsoleView;
                default: return PageLiveConnections;
            }
        }

        public static string GetPermissionForForensicsSubTab(int subIndex)
        {
            switch (subIndex)
            {
                case 0: return PageForensicsNetwork;
                case 1: return PageForensicsLocal;
                case 2: return PageForensicsTracker;
                case 3: return PageForensicsHeatmaps;
                default: return PageForensicsNetwork;
            }
        }

        public static string GetPermissionForThreatVaultSubTab(int subIndex)
        {
            switch (subIndex)
            {
                case 0: return PageThreatVaultBaseline;
                case 1: return PageThreatVaultTripwires;
                case 2: return PageThreatVaultMalware;
                case 3: return PageThreatVaultWhitepapers;
                case 4: return PageThreatVaultSandbox;
                default: return PageThreatVaultBaseline;
            }
        }

        public static string GetPermissionForSettingsSubTab(int subIndex)
        {
            switch (subIndex)
            {
                case 0: return PageSettingsDisplay;
                case 1: return LlmViewAndUse;
                case 2: return CommsAlertsView;
                case 3: return VaultSettingsConfigure;
                case 4: return PageSettingsColors;
                case 5: return PageSettingsLicense;
                case 6: return AdminConsoleView;
                default: return PageSettingsDisplay;
            }
        }
    }

    public sealed class PermissionRuleEntry
    {
        public string PermissionId { get; set; }
        public string Verb { get; set; }                    // VIEW, CONFIGURE, EXECUTE, MANAGE, DELEGATE, etc., or "*"
        public string Effect { get; set; }                  // ALLOW, DENY, INHERIT
        public bool CanDelegate { get; set; }               // True when Super Admin explicitly authorized Admin to delegate this permission
        public bool IsSuperAdminRestriction { get; set; }   // True when set by Super Admin (subordinate Admins can NEVER override!)
        public string GrantedByAccountId { get; set; }
        public string GrantedByRole { get; set; }
        public string UpdatedUtcIso { get; set; }

        public PermissionRuleEntry()
        {
            PermissionId = "";
            Verb = "*";
            Effect = PermissionEffects.Inherit;
            CanDelegate = false;
            IsSuperAdminRestriction = false;
            GrantedByAccountId = "";
            GrantedByRole = "";
            UpdatedUtcIso = "";
        }

        public PermissionRuleEntry Clone()
        {
            return new PermissionRuleEntry
            {
                PermissionId = PermissionId ?? "",
                Verb = Verb ?? "*",
                Effect = Effect ?? PermissionEffects.Inherit,
                CanDelegate = CanDelegate,
                IsSuperAdminRestriction = IsSuperAdminRestriction,
                GrantedByAccountId = GrantedByAccountId ?? "",
                GrantedByRole = GrantedByRole ?? "",
                UpdatedUtcIso = UpdatedUtcIso ?? ""
            };
        }
    }

    public sealed class PermissionGroupRecord
    {
        public string GroupId { get; set; }
        public string SubscriptionId { get; set; }
        public string Name { get; set; }
        public string Description { get; set; }
        public List<PermissionRuleEntry> Rules { get; set; }

        public PermissionGroupRecord()
        {
            GroupId = "";
            SubscriptionId = "";
            Name = "";
            Description = "";
            Rules = new List<PermissionRuleEntry>();
        }

        public PermissionGroupRecord Clone()
        {
            List<PermissionRuleEntry> r = new List<PermissionRuleEntry>();
            if (Rules != null)
            {
                for (int i = 0; i < Rules.Count; i++)
                {
                    if (Rules[i] != null) r.Add(Rules[i].Clone());
                }
            }
            return new PermissionGroupRecord
            {
                GroupId = GroupId ?? "",
                SubscriptionId = SubscriptionId ?? "",
                Name = Name ?? "",
                Description = Description ?? "",
                Rules = r
            };
        }
    }

    public sealed class SubscriptionAccountRecord
    {
        public string AccountId { get; set; }
        public string SubscriptionId { get; set; }
        public string Username { get; set; }
        public string DisplayName { get; set; }
        public string Email { get; set; }
        public string PhoneNumber { get; set; }
        public string Role { get; set; }                    // SuperAdmin, Admin, StandardUser
        public string Status { get; set; }                  // ACTIVE, SUSPENDED, DISABLED_LOCKOUT, REMOVED
        public bool IsInitialPurchaser { get; set; }
        public bool IsOwnerLicenseAccount { get; set; }
        public bool InitialSetupCompleted { get; set; }
        public bool RecoveryKeyAcknowledged { get; set; }
        public bool EmailVerified { get; set; }
        public bool PhoneVerified { get; set; }
        public string LinkedWindowsSid { get; set; }
        public string LinkedWindowsUsername { get; set; }
        public string LinkedDiscordUserId { get; set; }
        public string LinkedDiscordChannelId { get; set; }
        public bool DiscordRecoveryEnabled { get; set; }
        public int FailedSignInCount { get; set; }
        public bool PermanentlyDisabledByBruteForce { get; set; }
        public string LockoutUntilUtcIso { get; set; }
        public string PasswordSaltBase64 { get; set; }
        public string PasswordHashSha512Base64 { get; set; }
        public int Pbkdf2Iterations { get; set; }
        public bool MfaRequired { get; set; }
        public bool MfaEnabled { get; set; }
        public string ActiveMfaMethod { get; set; }         // "", "TOTP", "EMAIL", "PHONE"
        public string MfaPolicyBadge { get; set; }
        public string MfaSecretBase64 { get; set; }
        public List<string> GroupIds { get; set; }
        public List<PermissionRuleEntry> IndividualPermissions { get; set; }
        public List<string> ApprovedLlmModels { get; set; } // Optional Super Admin approved model allowlist
        public string CreatedUtcIso { get; set; }
        public string LastLoginUtcIso { get; set; }
        public string SuspendedReason { get; set; }

        public SubscriptionAccountRecord()
        {
            AccountId = "";
            SubscriptionId = "";
            Username = "";
            DisplayName = "";
            Email = "";
            PhoneNumber = "";
            Role = SubscriptionRoles.StandardUser;
            Status = AccountLifecycleStates.Active;
            IsOwnerLicenseAccount = false;
            InitialSetupCompleted = false;
            RecoveryKeyAcknowledged = false;
            EmailVerified = false;
            PhoneVerified = false;
            LinkedWindowsSid = "";
            LinkedWindowsUsername = "";
            LinkedDiscordUserId = "";
            LinkedDiscordChannelId = "";
            DiscordRecoveryEnabled = false;
            FailedSignInCount = 0;
            PermanentlyDisabledByBruteForce = false;
            LockoutUntilUtcIso = "";
            PasswordSaltBase64 = "";
            PasswordHashSha512Base64 = "";
            Pbkdf2Iterations = 600000;
            MfaRequired = false;
            MfaEnabled = false;
            ActiveMfaMethod = "";
            MfaPolicyBadge = "OPTIONAL · OFF";
            MfaSecretBase64 = "";
            GroupIds = new List<string>();
            IndividualPermissions = new List<PermissionRuleEntry>();
            ApprovedLlmModels = new List<string>();
            CreatedUtcIso = "";
            LastLoginUtcIso = "";
            SuspendedReason = "";
        }

        public SubscriptionAccountRecord ToRedactedDto()
        {
            List<string> g = new List<string>();
            if (GroupIds != null) g.AddRange(GroupIds);
            List<PermissionRuleEntry> p = new List<PermissionRuleEntry>();
            if (IndividualPermissions != null)
            {
                for (int i = 0; i < IndividualPermissions.Count; i++)
                {
                    if (IndividualPermissions[i] != null) p.Add(IndividualPermissions[i].Clone());
                }
            }
            List<string> m = new List<string>();
            if (ApprovedLlmModels != null) m.AddRange(ApprovedLlmModels);

            return new SubscriptionAccountRecord
            {
                AccountId = AccountId ?? "",
                SubscriptionId = SubscriptionId ?? "",
                Username = Username ?? "",
                DisplayName = DisplayName ?? "",
                Email = Email ?? "",
                PhoneNumber = PhoneNumber ?? "",
                Role = Role ?? SubscriptionRoles.StandardUser,
                Status = Status ?? AccountLifecycleStates.Active,
                IsInitialPurchaser = IsInitialPurchaser,
                IsOwnerLicenseAccount = IsOwnerLicenseAccount,
                InitialSetupCompleted = InitialSetupCompleted,
                RecoveryKeyAcknowledged = RecoveryKeyAcknowledged,
                EmailVerified = EmailVerified,
                PhoneVerified = PhoneVerified,
                LinkedWindowsSid = LinkedWindowsSid ?? "",
                LinkedWindowsUsername = LinkedWindowsUsername ?? "",
                LinkedDiscordUserId = LinkedDiscordUserId ?? "",
                LinkedDiscordChannelId = LinkedDiscordChannelId ?? "",
                DiscordRecoveryEnabled = DiscordRecoveryEnabled,
                FailedSignInCount = FailedSignInCount,
                PermanentlyDisabledByBruteForce = PermanentlyDisabledByBruteForce,
                LockoutUntilUtcIso = LockoutUntilUtcIso ?? "",
                PasswordSaltBase64 = "",
                PasswordHashSha512Base64 = "",
                Pbkdf2Iterations = Pbkdf2Iterations,
                MfaRequired = MfaRequired,
                MfaEnabled = MfaEnabled,
                ActiveMfaMethod = ActiveMfaMethod ?? "",
                MfaPolicyBadge = MfaPolicyBadge ?? (MfaRequired ? (MfaEnabled ? ("REQUIRED · " + (string.IsNullOrEmpty(ActiveMfaMethod) ? "TOTP" : ActiveMfaMethod)) : "REQUIRED · 1ST LOGIN") : (MfaEnabled ? ("ENABLED · " + (string.IsNullOrEmpty(ActiveMfaMethod) ? "TOTP" : ActiveMfaMethod)) : "OPTIONAL · OFF")),
                MfaSecretBase64 = "",
                GroupIds = g,
                IndividualPermissions = p,
                ApprovedLlmModels = m,
                CreatedUtcIso = CreatedUtcIso ?? "",
                LastLoginUtcIso = LastLoginUtcIso ?? "",
                SuspendedReason = SuspendedReason ?? ""
            };
        }
    }

    public sealed class PendingInvitationRecord
    {
        public string InvitationId { get; set; }
        public string SubscriptionId { get; set; }
        public string InvitedUsername { get; set; }
        public string InvitedEmail { get; set; }
        public string AssignedRole { get; set; }
        public List<string> GroupIds { get; set; }
        public List<PermissionRuleEntry> PreAssignedPermissions { get; set; }
        public string TokenSha384Hex { get; set; }
        public string Status { get; set; }                  // PENDING, ACCEPTED, CANCELED, EXPIRED
        public string CreatedByAccountId { get; set; }
        public string CreatedUtcIso { get; set; }
        public string ExpiresUtcIso { get; set; }

        public PendingInvitationRecord()
        {
            InvitationId = "";
            SubscriptionId = "";
            InvitedUsername = "";
            InvitedEmail = "";
            AssignedRole = SubscriptionRoles.StandardUser;
            GroupIds = new List<string>();
            PreAssignedPermissions = new List<PermissionRuleEntry>();
            TokenSha384Hex = "";
            Status = "PENDING";
            CreatedByAccountId = "";
            CreatedUtcIso = "";
            ExpiresUtcIso = "";
        }

        public PendingInvitationRecord ToRedactedDto()
        {
            List<string> g = new List<string>();
            if (GroupIds != null) g.AddRange(GroupIds);
            List<PermissionRuleEntry> p = new List<PermissionRuleEntry>();
            if (PreAssignedPermissions != null)
            {
                for (int i = 0; i < PreAssignedPermissions.Count; i++)
                {
                    if (PreAssignedPermissions[i] != null) p.Add(PreAssignedPermissions[i].Clone());
                }
            }
            return new PendingInvitationRecord
            {
                InvitationId = InvitationId,
                SubscriptionId = SubscriptionId,
                InvitedUsername = InvitedUsername,
                InvitedEmail = InvitedEmail,
                AssignedRole = AssignedRole,
                GroupIds = g,
                PreAssignedPermissions = p,
                TokenSha384Hex = "",
                Status = Status,
                CreatedByAccountId = CreatedByAccountId,
                CreatedUtcIso = CreatedUtcIso,
                ExpiresUtcIso = ExpiresUtcIso
            };
        }
    }

    public sealed class AccountSessionRecord
    {
        public string SessionId { get; set; }
        public string TokenSha384Hex { get; set; }
        public string SubscriptionId { get; set; }
        public string AccountId { get; set; }
        public string Username { get; set; }
        public string Role { get; set; }
        public bool IsPlatformOwnerSession { get; set; }
        public bool MfaVerified { get; set; }
        public string CreatedUtcIso { get; set; }
        public string ExpiresUtcIso { get; set; }
        public string LastActivityUtcIso { get; set; }
        public bool Revoked { get; set; }
        public string RevokedReason { get; set; }

        public AccountSessionRecord ToRedactedDto()
        {
            return new AccountSessionRecord
            {
                SessionId = SessionId ?? "",
                TokenSha384Hex = "",
                SubscriptionId = SubscriptionId ?? "",
                AccountId = AccountId ?? "",
                Username = Username ?? "",
                Role = Role ?? "",
                IsPlatformOwnerSession = IsPlatformOwnerSession,
                MfaVerified = MfaVerified,
                CreatedUtcIso = CreatedUtcIso ?? "",
                ExpiresUtcIso = ExpiresUtcIso ?? "",
                LastActivityUtcIso = LastActivityUtcIso ?? "",
                Revoked = Revoked,
                RevokedReason = RevokedReason ?? ""
            };
        }
    }

    public sealed class BillingEventLedgerRecord
    {
        public string EventId { get; set; }
        public string ProviderName { get; set; }
        public string EventType { get; set; }               // PAYMENT_VERIFIED, RENEWED, TRIAL_STARTED, PAST_DUE, DOWNGRADED, UPGRADED, CANCELED, EXPIRED
        public string BillingCycle { get; set; }            // MONTHLY, ANNUAL
        public int PlanTierLevel { get; set; }
        public string ResultingStatus { get; set; }
        public string PaidThroughUtcIso { get; set; }
        public string ProcessedUtcIso { get; set; }
        public string Summary { get; set; }
    }

    public sealed class SubscriptionAuditRecord
    {
        public long Sequence { get; set; }
        public string TimestampUtcIso { get; set; }
        public string SubscriptionId { get; set; }
        public string ActorAccountId { get; set; }
        public string ActorUsername { get; set; }
        public string ActorRole { get; set; }
        public string Action { get; set; }
        public string TargetId { get; set; }
        public string Outcome { get; set; }                 // ALLOW, DENY
        public string DecisionSource { get; set; }
        public string RedactedChanges { get; set; }
        public string PrevHashSha384 { get; set; }
        public string EntryHashSha384 { get; set; }
    }

    public sealed class PermissionDecisionResult
    {
        public bool Allowed { get; set; }
        public string PermissionId { get; set; }
        public string Verb { get; set; }
        public string EffectiveDecision { get; set; }       // ALLOW or DENY
        public string DecisionSource { get; set; }          // Plain-language explanation of exact rule/tier/restriction source
        public string PlainExplanation { get; set; }
        public bool CanDelegate { get; set; }
    }

    public sealed class SeatUsageSummaryDto
    {
        public int PlanTierLevel { get; set; }
        public string PlanDisplayName { get; set; }
        public int ActiveSuperAdmins { get; set; }
        public int ReservedSuperAdminInvites { get; set; }
        public int MaxSuperAdmins { get; set; }             // -1 = Unlimited
        public int ActiveAdmins { get; set; }
        public int ReservedAdminInvites { get; set; }
        public int MaxAdmins { get; set; }                  // -1 = Unlimited
        public int ActiveStandardUsers { get; set; }
        public int ReservedStandardUserInvites { get; set; }
        public int MaxStandardUsers { get; set; }           // -1 = Unlimited
        public int TotalOccupiedAndReservedSeats { get; set; }
        public int MaxTotalSeats { get; set; }              // -1 = Unlimited
        public int SuspendedAccountsCount { get; set; }
        public bool AllowsMultiAccountAdminPanel { get; set; }
        public bool AllowsInvitations { get; set; }

        public string FormatRoleUsage(int active, int reserved, int max)
        {
            int used = active + reserved;
            string cap = max < 0 ? "Unlimited" : max.ToString(CultureInfo.InvariantCulture);
            if (reserved > 0)
            {
                return string.Format(CultureInfo.InvariantCulture, "{0} / {1} ({2} active + {3} pending)", used, cap, active, reserved);
            }
            return string.Format(CultureInfo.InvariantCulture, "{0} / {1}", used, cap);
        }
    }

    public sealed class ActiveAccountContextDto
    {
        public bool IsAuthenticated { get; set; }
        public bool RequireExplicitSignIn { get; set; }
        public bool RequiresInitialSuperAdminSetup { get; set; }
        public string InitialSuperAdminUsername { get; set; }
        public bool IsOwnerLicenseAccount { get; set; }
        public bool HasWindowsSsoLinked { get; set; }
        public string LinkedWindowsUsername { get; set; }
        public string UserDbSeedFingerprintShort { get; set; }
        public string PasswordDbSeedFingerprintShort { get; set; }
        public string SessionId { get; set; }
        public string SubscriptionId { get; set; }
        public string AccountId { get; set; }
        public string Username { get; set; }
        public string DisplayName { get; set; }
        public string Role { get; set; }
        public bool IsPlatformOwner { get; set; }
        public bool MfaRequired { get; set; }
        public bool MfaEnabled { get; set; }
        public string ActiveMfaMethod { get; set; }
        public bool RequireMfaForPrivileged { get; set; }
        public bool RequireMfaForAllUsers { get; set; }
        public string Email { get; set; }
        public bool EmailVerified { get; set; }
        public string PhoneNumber { get; set; }
        public bool PhoneVerified { get; set; }
        public int PlanTierLevel { get; set; }
        public string PlanDisplayName { get; set; }
        public string SubscriptionBillingState { get; set; }
        public string BillingCycle { get; set; }
        public string PaidThroughUtcIso { get; set; }
        public string GraceUntilUtcIso { get; set; }
        public long PermissionEpoch { get; set; }
        public bool CanOpenAdminConsole { get; set; }
        public SeatUsageSummaryDto SeatUsage { get; set; }
        public List<string> AllowedPermissionIds { get; set; }
        public List<string> ApprovedLlmModels { get; set; }

        public ActiveAccountContextDto()
        {
            SessionId = "";
            SubscriptionId = "";
            AccountId = "";
            Username = "";
            DisplayName = "";
            Role = "";
            PlanDisplayName = "";
            SubscriptionBillingState = SubscriptionBillingStates.Active;
            BillingCycle = "ANNUAL";
            PaidThroughUtcIso = "—";
            GraceUntilUtcIso = "—";
            SeatUsage = new SeatUsageSummaryDto();
            AllowedPermissionIds = new List<string>();
            ApprovedLlmModels = new List<string>();
        }
    }

    public sealed class SubscriptionAdminOverviewDto
    {
        public ActiveAccountContextDto ActiveCaller { get; set; }
        public SeatUsageSummaryDto SeatUsage { get; set; }
        public List<SubscriptionPlanDefinition> PlanCatalog { get; set; }
        public List<SubscriptionAccountRecord> Accounts { get; set; }
        public List<PendingInvitationRecord> PendingInvitations { get; set; }
        public List<PermissionGroupRecord> Groups { get; set; }
        public List<AccountSessionRecord> ActiveSessions { get; set; }
        public List<BillingEventLedgerRecord> BillingHistory { get; set; }
        public List<SubscriptionAuditRecord> AuditHistory { get; set; }
        public List<PermissionDecisionResult> InspectedTargetDecisions { get; set; }
        public string InspectedTargetAccountId { get; set; }
        public List<string> GloballyDisabledModules { get; set; }
        public bool AuthorizedAccountsSection { get; set; }
        public bool AuthorizedPermissionsSection { get; set; }
        public bool AuthorizedSessionsSection { get; set; }
        public bool AuthorizedSecuritySection { get; set; }
        public bool AuthorizedBillingSection { get; set; }
        public bool AuthorizedAuditSection { get; set; }
        public bool AuthorizedLoggingSection { get; set; }
        public bool AuthorizedPlatformOwnerSection { get; set; }
    }

    public sealed class FirstLoginMfaEnrollmentChallengeDto
    {
        public bool RequiresFirstLoginSetup { get; set; }
        public string EnrollmentTicket { get; set; }
        public string AccountId { get; set; }
        public string Username { get; set; }
        public string Role { get; set; }
        public string AuthenticatorOtpAuthUri { get; set; }
        public string AuthenticatorBase32Secret { get; set; }
        public bool EmailChannelAvailable { get; set; }
        public string MaskedEmail { get; set; }
        public bool PhoneChannelAvailable { get; set; }
        public string MaskedPhone { get; set; }

        public FirstLoginMfaEnrollmentChallengeDto()
        {
            EnrollmentTicket = "";
            AccountId = "";
            Username = "";
            Role = "";
            AuthenticatorOtpAuthUri = "";
            AuthenticatorBase32Secret = "";
            MaskedEmail = "";
            MaskedPhone = "";
        }
    }

    public sealed class SecondStepMfaChallengeDto
    {
        public bool RequiresSecondStepMfa { get; set; }
        public string ChallengeTicket { get; set; }
        public string AccountId { get; set; }
        public string Username { get; set; }
        public string Role { get; set; }
        public string ActiveMfaMethod { get; set; }
        public bool AuthenticatorAvailable { get; set; }
        public bool EmailChannelAvailable { get; set; }
        public string MaskedEmail { get; set; }
        public bool PhoneChannelAvailable { get; set; }
        public string MaskedPhone { get; set; }

        public SecondStepMfaChallengeDto()
        {
            ChallengeTicket = "";
            AccountId = "";
            Username = "";
            Role = "";
            ActiveMfaMethod = "";
            MaskedEmail = "";
            MaskedPhone = "";
        }
    }

    internal sealed class PersistedSubscriptionStoreDto
    {
        public int SchemaVersion { get; set; }
        public string SubscriptionId { get; set; }
        public int PlanTierLevel { get; set; }
        public string BillingState { get; set; }
        public string BillingCycle { get; set; }
        public string PaidThroughUtcIso { get; set; }
        public string GraceUntilUtcIso { get; set; }
        public int ConfiguredGraceDays { get; set; }
        public bool RequireMfaForPrivilegedAccounts { get; set; }
        public bool RequireMfaForAllAccounts { get; set; }
        public bool RequireExplicitDesktopSignIn { get; set; }
        public long PermissionEpoch { get; set; }
        public long NextAuditSeq { get; set; }
        public string LastAuditHashSha384 { get; set; }
        public List<SubscriptionPlanDefinition> PlanCatalog { get; set; }
        public List<string> GloballyDisabledModules { get; set; }
        public List<SubscriptionAccountRecord> Accounts { get; set; }
        public List<PendingInvitationRecord> Invitations { get; set; }
        public List<PermissionGroupRecord> Groups { get; set; }
        public List<BillingEventLedgerRecord> BillingHistory { get; set; }
        public List<string> ProcessedProviderEventIds { get; set; }
        public List<SubscriptionAuditRecord> AuditHistory { get; set; }

        public PersistedSubscriptionStoreDto()
        {
            SchemaVersion = 1;
            SubscriptionId = "SUB-LOCAL-DEFAULT";
            PlanTierLevel = 1;
            BillingState = SubscriptionBillingStates.Active;
            BillingCycle = "ANNUAL";
            PaidThroughUtcIso = "";
            GraceUntilUtcIso = "";
            ConfiguredGraceDays = 14;
            RequireMfaForPrivilegedAccounts = false;
            RequireExplicitDesktopSignIn = false;
            PermissionEpoch = 1;
            NextAuditSeq = 1;
            LastAuditHashSha384 = "GENESIS-WSPC-SUBSCRIPTION-AUDIT-SHA384";
            PlanCatalog = new List<SubscriptionPlanDefinition>();
            GloballyDisabledModules = new List<string>();
            Accounts = new List<SubscriptionAccountRecord>();
            Invitations = new List<PendingInvitationRecord>();
            Groups = new List<PermissionGroupRecord>();
            BillingHistory = new List<BillingEventLedgerRecord>();
            ProcessedProviderEventIds = new List<string>();
            AuditHistory = new List<SubscriptionAuditRecord>();
        }
    }

    internal sealed class PasswordAccountVerifierRecord
    {
        public string AccountId { get; set; }
        public string PasswordSaltBase64 { get; set; }
        public string PasswordHashSha512Base64 { get; set; }
        public int Pbkdf2Iterations { get; set; }
        public string MfaSecretBase64 { get; set; }
        public string PendingMfaSecretBase64 { get; set; }
        public bool MfaConfirmedByAuthenticatorCode { get; set; }
        public bool EmailMfaEnrolled { get; set; }
        public bool PhoneMfaEnrolled { get; set; }
        public string PendingOtpSha384Hex { get; set; }
        public string PendingOtpChannel { get; set; }
        public string PendingOtpExpiresUtcIso { get; set; }
        public int PendingOtpFailedAttempts { get; set; }
        public string PendingFirstLoginTicketSha384Hex { get; set; }
        public string PendingFirstLoginExpiresUtcIso { get; set; }
        public string PendingStep2TicketSha384Hex { get; set; }
        public string PendingStep2ExpiresUtcIso { get; set; }
        public int PendingStep2FailedAttempts { get; set; }
        public string ActiveRecoveryKeySaltBase64 { get; set; }
        public string ActiveRecoveryKeyHashSha512Base64 { get; set; }
        public int ActiveRecoveryKeyLetterCount { get; set; }
        public int RecoveryKeyPbkdf2Iterations { get; set; }
        public string PendingRecoveryKeySaltBase64 { get; set; }
        public string PendingRecoveryKeyHashSha512Base64 { get; set; }
        public int PendingRecoveryKeyLetterCount { get; set; }
        public string RecoveryKeyAcknowledgedUtcIso { get; set; }
        public int ConsecutiveFailedAttempts { get; set; }
        public string NextAllowedAttemptUtcIso { get; set; }
        public bool PermanentlyDisabledByBruteForce { get; set; }
        public string LastFailedAttemptUtcIso { get; set; }
        public string LastPasswordChangedUtcIso { get; set; }

        public PasswordAccountVerifierRecord()
        {
            AccountId = "";
            PasswordSaltBase64 = "";
            PasswordHashSha512Base64 = "";
            Pbkdf2Iterations = 600000;
            MfaSecretBase64 = "";
            PendingMfaSecretBase64 = "";
            MfaConfirmedByAuthenticatorCode = false;
            ActiveRecoveryKeySaltBase64 = "";
            ActiveRecoveryKeyHashSha512Base64 = "";
            ActiveRecoveryKeyLetterCount = 0;
            RecoveryKeyPbkdf2Iterations = 600000;
            PendingRecoveryKeySaltBase64 = "";
            PendingRecoveryKeyHashSha512Base64 = "";
            PendingRecoveryKeyLetterCount = 0;
            RecoveryKeyAcknowledgedUtcIso = "";
            ConsecutiveFailedAttempts = 0;
            NextAllowedAttemptUtcIso = "";
            PermanentlyDisabledByBruteForce = false;
            LastFailedAttemptUtcIso = "";
            LastPasswordChangedUtcIso = "";
        }
    }

    internal sealed class PasswordRecoveryTokenRecord
    {
        public string TokenId { get; set; }
        public string TargetAccountId { get; set; }
        public string Channel { get; set; }                 // EMAIL, DISCORD, LICENSE_FAILSAFE
        public string TokenSha384Hex { get; set; }
        public string IssuedUtcIso { get; set; }
        public string ExpiresUtcIso { get; set; }
        public bool Used { get; set; }
        public string UsedUtcIso { get; set; }

        public PasswordRecoveryTokenRecord()
        {
            TokenId = "";
            TargetAccountId = "";
            Channel = "";
            TokenSha384Hex = "";
            IssuedUtcIso = "";
            ExpiresUtcIso = "";
            Used = false;
            UsedUtcIso = "";
        }
    }

    internal sealed class PersistedPasswordVaultDbDto
    {
        public int SchemaVersion { get; set; }
        public List<PasswordAccountVerifierRecord> AccountVerifiers { get; set; }
        public List<PasswordRecoveryTokenRecord> RecoveryTokens { get; set; }

        public PersistedPasswordVaultDbDto()
        {
            SchemaVersion = 1;
            AccountVerifiers = new List<PasswordAccountVerifierRecord>();
            RecoveryTokens = new List<PasswordRecoveryTokenRecord>();
        }
    }

    /// <summary>
    /// Single centralized backend Authorization, Dual-PQC User/Password Database Separation, Mandatory Authentication,
    /// Native Windows OS Single Sign-On, Role-Tiered Brute-Force Protection, Elliptic-Curve 120-Letter Super Admin Recovery Key,
    /// Multi-Channel Account-Scoped Recovery, Granular Setting Permissions, and SHA-384 Redacted Audit Service for WinSecurePC.
    /// </summary>
    public sealed class SubscriptionAuthorizationEngine
    {
        public const string LegacyCombinedVaultArtifactName = "subscription-accounts-rbac-v1";
        public const string UserDatabaseFileStem = "pqc-users-db-v1";
        public const string PasswordDatabaseFileStem = "pqc-passwords-db-v1";
        private const int DefaultPbkdf2Iterations = 600000;
        private const int MaxAuditEntries = 600;
        private const int MaxBillingEntries = 250;
        private const int RecoveryTokenValidityMinutes = 15;
        private const long MaxSuperAdminBackoffSeconds = 18000L; // 5 hours max
        private const int SubordinateTempLockoutMinutes = 15;
        private const int SubordinateTempLockoutStride = 3;
        private const int SubordinatePermanentDisableThreshold = 12;

        private readonly string _dataDir;
        private readonly bool _isTempTestSandbox;
        private readonly PqcVaultEngine _pqcVault;
        private readonly PqcLicenseManager _licenseManager;
        private readonly PqcIsolatedDatabaseVault _userDbVault;
        private readonly PqcIsolatedDatabaseVault _passwordDbVault;
        private EmergencyAlertDispatcher _emergencyAlerts;
        private DiscordBotBridge _discordBot;
        private readonly object _syncLock = new object();

        private PersistedSubscriptionStoreDto _store;
        private PersistedPasswordVaultDbDto _passwordStore;
        private readonly Dictionary<string, AccountSessionRecord> _sessionsByTokenHash =
            new Dictionary<string, AccountSessionRecord>(StringComparer.OrdinalIgnoreCase);
        private string _activeLocalDesktopSessionToken = "";

        public static DateTime? TestNowUtcOverride { get; set; }
        public static bool EnforceMandatoryAuthenticationInTestSandbox { get; set; }

        public PqcIsolatedDatabaseVault UserDatabaseVault { get { return _userDbVault; } }
        public PqcIsolatedDatabaseVault PasswordDatabaseVault { get { return _passwordDbVault; } }

        public SubscriptionAuthorizationEngine(PqcVaultEngine pqcVault, PqcLicenseManager licenseManager)
            : this(null, pqcVault, licenseManager, true, null, null)
        {
        }

        public SubscriptionAuthorizationEngine(
            string dataDir,
            PqcVaultEngine pqcVault,
            PqcLicenseManager licenseManager,
            bool isTempTestSandbox,
            EmergencyAlertDispatcher emergencyAlerts,
            DiscordBotBridge discordBot)
        {
            _pqcVault = pqcVault;
            _licenseManager = licenseManager;
            _isTempTestSandbox = isTempTestSandbox;
            _emergencyAlerts = emergencyAlerts;
            _discordBot = discordBot;
            _dataDir = !string.IsNullOrWhiteSpace(dataDir)
                ? dataDir
                : Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "data");

            _userDbVault = new PqcIsolatedDatabaseVault(_dataDir, "users", UserDatabaseFileStem);
            _passwordDbVault = new PqcIsolatedDatabaseVault(_dataDir, "passwords", PasswordDatabaseFileStem);

            LoadOrInitializeSplitDatabases();
            if (_licenseManager != null)
            {
                SyncWithActiveLicense(_licenseManager.GetStatusSnapshot());
            }
        }

        public void AttachRecoveryDispatchers(EmergencyAlertDispatcher emergencyAlerts, DiscordBotBridge discordBot)
        {
            lock (_syncLock)
            {
                _emergencyAlerts = emergencyAlerts;
                _discordBot = discordBot;
            }
        }

        private bool IsStrictMandatoryAuthModeUnlocked()
        {
            return !_isTempTestSandbox || EnforceMandatoryAuthenticationInTestSandbox || (_store != null && _store.RequireExplicitDesktopSignIn);
        }

        public bool ShouldRedactPreAuthSnapshot(string sessionToken)
        {
            lock (_syncLock)
            {
                if (!IsStrictMandatoryAuthModeUnlocked()) return false;
                if (RequiresInitialSuperAdminSetupUnlocked()) return true;
                string effTok = ResolveEffectiveTokenUnlocked(sessionToken);
                SubscriptionAccountRecord caller;
                AccountSessionRecord sess;
                string err;
                return !TryResolveAuthenticatedCallerUnlocked(effTok, out caller, out sess, out err);
            }
        }

        private static DateTime NowUtc()
        {
            if (TestNowUtcOverride.HasValue) return TestNowUtcOverride.Value;
            return DateTime.UtcNow;
        }

        public static List<SubscriptionPlanDefinition> BuildDefaultPlanCatalog()
        {
            return new List<SubscriptionPlanDefinition>
            {
                new SubscriptionPlanDefinition
                {
                    TierLevel = 1,
                    PlanCode = "STANDARD",
                    DisplayName = "Tier 1 — Individual (Standard)",
                    MaxSuperAdmins = 1,
                    MaxAdmins = 0,
                    MaxStandardUsers = 0,
                    MaxTotalSeats = 1,
                    AllowsMultiAccountAdminPanel = false,
                    AllowsInvitations = false,
                    AllowsMultipleSuperAdmins = false,
                    MonthlyPriceUsd = 9.99m,
                    AnnualPriceUsd = 99.00m,
                    DefaultGraceDays = 7
                },
                new SubscriptionPlanDefinition
                {
                    TierLevel = 2,
                    PlanCode = "PRO",
                    DisplayName = "Tier 2 — Professional (Pro)",
                    MaxSuperAdmins = 1,
                    MaxAdmins = 2,
                    MaxStandardUsers = 5,
                    MaxTotalSeats = 8,
                    AllowsMultiAccountAdminPanel = true,
                    AllowsInvitations = true,
                    AllowsMultipleSuperAdmins = false,
                    MonthlyPriceUsd = 39.00m,
                    AnnualPriceUsd = 399.00m,
                    DefaultGraceDays = 14
                },
                new SubscriptionPlanDefinition
                {
                    TierLevel = 3,
                    PlanCode = "ENTERPRISE",
                    DisplayName = "Tier 3+ — Enterprise",
                    MaxSuperAdmins = -1,
                    MaxAdmins = -1,
                    MaxStandardUsers = -1,
                    MaxTotalSeats = -1,
                    AllowsMultiAccountAdminPanel = true,
                    AllowsInvitations = true,
                    AllowsMultipleSuperAdmins = true,
                    MonthlyPriceUsd = 149.00m,
                    AnnualPriceUsd = 1499.00m,
                    DefaultGraceDays = 30
                }
            };
        }

        private void LoadOrInitializeSplitDatabases()
        {
            lock (_syncLock)
            {
                JavaScriptSerializer ser = new JavaScriptSerializer { MaxJsonLength = 16 * 1024 * 1024 };
                bool loadedUserDb = false;
                bool loadedPassDb = false;

                if (_userDbVault != null && _userDbVault.DatabaseFileExists())
                {
                    string userJson;
                    string uErr;
                    if (_userDbVault.TryLoadDatabaseJson(out userJson, out uErr) && !string.IsNullOrWhiteSpace(userJson))
                    {
                        try
                        {
                            PersistedSubscriptionStoreDto uDto = ser.Deserialize<PersistedSubscriptionStoreDto>(userJson);
                            if (uDto != null)
                            {
                                _store = uDto;
                                loadedUserDb = true;
                            }
                        }
                        catch { }
                    }
                }

                if (_passwordDbVault != null && _passwordDbVault.DatabaseFileExists())
                {
                    string passJson;
                    string pErr;
                    if (_passwordDbVault.TryLoadDatabaseJson(out passJson, out pErr) && !string.IsNullOrWhiteSpace(passJson))
                    {
                        try
                        {
                            PersistedPasswordVaultDbDto pDto = ser.Deserialize<PersistedPasswordVaultDbDto>(passJson);
                            if (pDto != null)
                            {
                                _passwordStore = pDto;
                                loadedPassDb = true;
                            }
                        }
                        catch { }
                    }
                }

                // Lossless migration from legacy v6.3.x combined PQC vault artifact if split DBs don't exist yet
                if (!loadedUserDb && _pqcVault != null)
                {
                    string legacyRaw;
                    if (_pqcVault.TryUnsealArtifact(LegacyCombinedVaultArtifactName, out legacyRaw) && !string.IsNullOrWhiteSpace(legacyRaw))
                    {
                        try
                        {
                            PersistedSubscriptionStoreDto legacyDto = ser.Deserialize<PersistedSubscriptionStoreDto>(legacyRaw);
                            if (legacyDto != null)
                            {
                                _store = legacyDto;
                                if (!loadedPassDb)
                                {
                                    _passwordStore = new PersistedPasswordVaultDbDto();
                                }
                                EnsureStoreDefaultsUnlocked();
                                MigrateEmbeddedSecretsToPasswordDbUnlocked();
                                PersistSplitDatabasesUnlocked("rbac:migrate-split-pqc-dbs", true, true);
                                return;
                            }
                        }
                        catch { }
                    }
                }

                if (_store == null)
                {
                    _store = new PersistedSubscriptionStoreDto();
                    if (IsStrictMandatoryAuthModeUnlocked())
                    {
                        _store.RequireExplicitDesktopSignIn = true;
                        _store.RequireMfaForPrivilegedAccounts = false;
                    }
                }
                if (_passwordStore == null)
                {
                    _passwordStore = new PersistedPasswordVaultDbDto();
                }

                EnsureStoreDefaultsUnlocked();
                bool cleanedLegacyAutoMfa = MigrateEmbeddedSecretsToPasswordDbUnlocked();
                SyncRedactedBruteForceBadgesToAccountsUnlocked();
                if (cleanedLegacyAutoMfa)
                {
                    PersistSplitDatabasesUnlocked("rbac:migrate-optional-mfa-v643", true, true);
                }
            }
        }

        private void EnsureStoreDefaultsUnlocked()
        {
            if (_store.PlanCatalog == null || _store.PlanCatalog.Count < 3)
            {
                _store.PlanCatalog = BuildDefaultPlanCatalog();
            }
            if (_store.GloballyDisabledModules == null) _store.GloballyDisabledModules = new List<string>();
            if (_store.Accounts == null) _store.Accounts = new List<SubscriptionAccountRecord>();
            if (_store.Invitations == null) _store.Invitations = new List<PendingInvitationRecord>();
            if (_store.Groups == null) _store.Groups = new List<PermissionGroupRecord>();
            if (_store.BillingHistory == null) _store.BillingHistory = new List<BillingEventLedgerRecord>();
            if (_store.ProcessedProviderEventIds == null) _store.ProcessedProviderEventIds = new List<string>();
            if (_store.AuditHistory == null) _store.AuditHistory = new List<SubscriptionAuditRecord>();
            if (string.IsNullOrWhiteSpace(_store.SubscriptionId)) _store.SubscriptionId = "SUB-LOCAL-DEFAULT";
            if (_store.PlanTierLevel < 1) _store.PlanTierLevel = 1;
            if (string.IsNullOrWhiteSpace(_store.BillingState)) _store.BillingState = SubscriptionBillingStates.Active;
            if (string.IsNullOrWhiteSpace(_store.BillingCycle)) _store.BillingCycle = "ANNUAL";
            if (_store.PermissionEpoch < 1) _store.PermissionEpoch = 1;
            if (_store.NextAuditSeq < 1) _store.NextAuditSeq = 1;
            if (string.IsNullOrEmpty(_store.LastAuditHashSha384))
            {
                _store.LastAuditHashSha384 = "GENESIS-WSPC-SUBSCRIPTION-AUDIT-SHA384";
            }
            if (! (!_isTempTestSandbox || EnforceMandatoryAuthenticationInTestSandbox) )
            {
                // Preserve sandbox setting
            }
            else
            {
                _store.RequireExplicitDesktopSignIn = true;
            }
            if (_passwordStore == null) _passwordStore = new PersistedPasswordVaultDbDto();
            if (_passwordStore.AccountVerifiers == null) _passwordStore.AccountVerifiers = new List<PasswordAccountVerifierRecord>();
            if (_passwordStore.RecoveryTokens == null) _passwordStore.RecoveryTokens = new List<PasswordRecoveryTokenRecord>();
        }

        private PasswordAccountVerifierRecord FindPasswordVerifierUnlocked(string accountId)
        {
            if (string.IsNullOrWhiteSpace(accountId) || _passwordStore == null || _passwordStore.AccountVerifiers == null) return null;
            for (int i = 0; i < _passwordStore.AccountVerifiers.Count; i++)
            {
                PasswordAccountVerifierRecord v = _passwordStore.AccountVerifiers[i];
                if (v != null && string.Equals(v.AccountId, accountId.Trim(), StringComparison.OrdinalIgnoreCase))
                {
                    return v;
                }
            }
            return null;
        }

        private PasswordAccountVerifierRecord GetOrCreatePasswordVerifierUnlocked(string accountId)
        {
            PasswordAccountVerifierRecord existing = FindPasswordVerifierUnlocked(accountId);
            if (existing != null) return existing;
            PasswordAccountVerifierRecord created = new PasswordAccountVerifierRecord
            {
                AccountId = accountId ?? "",
                Pbkdf2Iterations = DefaultPbkdf2Iterations
            };
            _passwordStore.AccountVerifiers.Add(created);
            return created;
        }

        private bool MigrateEmbeddedSecretsToPasswordDbUnlocked()
        {
            if (_store == null || _store.Accounts == null) return false;
            bool cleanedUnconfirmedMfa = false;
            for (int i = 0; i < _store.Accounts.Count; i++)
            {
                SubscriptionAccountRecord a = _store.Accounts[i];
                if (a == null || string.IsNullOrEmpty(a.AccountId)) continue;
                PasswordAccountVerifierRecord v = GetOrCreatePasswordVerifierUnlocked(a.AccountId);
                if (!string.IsNullOrEmpty(a.PasswordSaltBase64) && string.IsNullOrEmpty(v.PasswordSaltBase64))
                {
                    v.PasswordSaltBase64 = a.PasswordSaltBase64;
                    v.PasswordHashSha512Base64 = a.PasswordHashSha512Base64;
                    v.Pbkdf2Iterations = a.Pbkdf2Iterations >= 100000 ? a.Pbkdf2Iterations : DefaultPbkdf2Iterations;
                }
                if (!string.IsNullOrEmpty(a.MfaSecretBase64) && string.IsNullOrEmpty(v.MfaSecretBase64))
                {
                    v.MfaSecretBase64 = a.MfaSecretBase64;
                }

                // v6.4.3 migration: any pre-v6.4.3 auto-generated MFA secret that was NEVER enrolled/confirmed AND not mandated by Admin
                // is cleared to optional-off default, while Admin-required MFA accounts preserve MfaRequired + PendingMfaSecretBase64 for 1st-login setup!
                bool hasAnyVerifiedMfa = (v.MfaConfirmedByAuthenticatorCode && !string.IsNullOrEmpty(v.MfaSecretBase64)) ||
                                         (v.EmailMfaEnrolled && a.EmailVerified && !string.IsNullOrEmpty(a.Email)) ||
                                         (v.PhoneMfaEnrolled && a.PhoneVerified && !string.IsNullOrEmpty(a.PhoneNumber));
                if (!hasAnyVerifiedMfa)
                {
                    if (a.MfaRequired || _store.RequireMfaForAllAccounts ||
                        (_store.RequireMfaForPrivilegedAccounts && (a.Role == SubscriptionRoles.SuperAdmin || a.Role == SubscriptionRoles.Admin)))
                    {
                        if (string.IsNullOrEmpty(v.PendingMfaSecretBase64) && !string.IsNullOrEmpty(v.MfaSecretBase64))
                        {
                            v.PendingMfaSecretBase64 = v.MfaSecretBase64;
                        }
                        v.MfaSecretBase64 = "";
                        a.MfaEnabled = false;
                    }
                    else if (!string.IsNullOrEmpty(v.MfaSecretBase64) || a.MfaEnabled)
                    {
                        v.MfaSecretBase64 = "";
                        v.PendingMfaSecretBase64 = "";
                        v.ConsecutiveFailedAttempts = 0;
                        v.NextAllowedAttemptUtcIso = "";
                        a.MfaEnabled = false;
                        cleanedUnconfirmedMfa = true;
                    }
                }

                // Strip ALL secret hashes/salts/MFA keys out of the User Directory DB record immediately!
                a.PasswordSaltBase64 = "";
                a.PasswordHashSha512Base64 = "";
                a.MfaSecretBase64 = "";
            }
            return cleanedUnconfirmedMfa;
        }

        private void SyncRedactedBruteForceBadgesToAccountsUnlocked()
        {
            if (_store == null || _store.Accounts == null) return;
            for (int i = 0; i < _store.Accounts.Count; i++)
            {
                SubscriptionAccountRecord a = _store.Accounts[i];
                if (a == null) continue;
                a.PasswordSaltBase64 = "";
                a.PasswordHashSha512Base64 = "";
                a.MfaSecretBase64 = "";
                PasswordAccountVerifierRecord v = FindPasswordVerifierUnlocked(a.AccountId);
                if (v != null)
                {
                    a.FailedSignInCount = v.ConsecutiveFailedAttempts;
                    a.PermanentlyDisabledByBruteForce = v.PermanentlyDisabledByBruteForce;
                    a.LockoutUntilUtcIso = v.NextAllowedAttemptUtcIso ?? "";
                    bool totpOk = v.MfaConfirmedByAuthenticatorCode && !string.IsNullOrEmpty(v.MfaSecretBase64);
                    bool emailOk = v.EmailMfaEnrolled && a.EmailVerified && !string.IsNullOrEmpty(a.Email);
                    bool phoneOk = v.PhoneMfaEnrolled && a.PhoneVerified && !string.IsNullOrEmpty(a.PhoneNumber);
                    a.MfaEnabled = totpOk || emailOk || phoneOk;
                    if (totpOk) a.ActiveMfaMethod = "TOTP";
                    else if (emailOk) a.ActiveMfaMethod = "EMAIL";
                    else if (phoneOk) a.ActiveMfaMethod = "PHONE";
                    else a.ActiveMfaMethod = "";

                    bool reqNow = IsMfaRequiredForAccountUnlocked(a);
                    a.MfaPolicyBadge = reqNow
                        ? (a.MfaEnabled ? ("REQUIRED · " + a.ActiveMfaMethod) : "REQUIRED · 1ST LOGIN")
                        : (a.MfaEnabled ? ("ENABLED · " + a.ActiveMfaMethod) : "OPTIONAL · OFF");
                    if (v.PermanentlyDisabledByBruteForce &&
                        !string.Equals(a.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase) &&
                        a.Status != AccountLifecycleStates.Removed)
                    {
                        a.Status = AccountLifecycleStates.DisabledLockout;
                    }
                }
            }
        }

        private void PersistStoreUnlocked(string actionTag)
        {
            PersistSplitDatabasesUnlocked(actionTag, true, true);
        }

        private void PersistSplitDatabasesUnlocked(string actionTag, bool saveUsersDb, bool savePasswordsDb)
        {
            _store.PermissionEpoch++;
            SyncRedactedBruteForceBadgesToAccountsUnlocked();
            JavaScriptSerializer ser = new JavaScriptSerializer { MaxJsonLength = 16 * 1024 * 1024 };
            try
            {
                if (saveUsersDb && _userDbVault != null)
                {
                    string userJson = ser.Serialize(_store);
                    _userDbVault.SaveDatabaseJson(userJson);
                }
                if (savePasswordsDb && _passwordDbVault != null)
                {
                    string passJson = ser.Serialize(_passwordStore);
                    _passwordDbVault.SaveDatabaseJson(passJson);
                }
                if (_pqcVault != null && !string.IsNullOrEmpty(actionTag))
                {
                    _pqcVault.RecordAuditCheckpoint(actionTag, "Sealed split PQC User & Password DBs (Epoch " + _store.PermissionEpoch + ")", false);
                }
            }
            catch { }
        }

        /// <summary>
        /// Verifies cryptographic integrity, ML-DSA-87 signatures, AES-256-GCM tags, independent SHA-256 random seeds,
        /// and secret isolation across BOTH physically separate PQC databases on disk.
        /// </summary>
        public bool VerifySplitPqcDatabasesIntegrity(out string detail)
        {
            lock (_syncLock)
            {
                if (_userDbVault == null || _passwordDbVault == null)
                {
                    detail = "Split PQC database vaults are not initialized.";
                    return false;
                }
                if (string.Equals(_userDbVault.DatabaseFilePath, _passwordDbVault.DatabaseFilePath, StringComparison.OrdinalIgnoreCase))
                {
                    detail = "User DB and Password DB file paths must be physically separate.";
                    return false;
                }
                string uSeed = _userDbVault.SeedFingerprintSha256Hex;
                string pSeed = _passwordDbVault.SeedFingerprintSha256Hex;
                if (string.IsNullOrEmpty(uSeed) || string.IsNullOrEmpty(pSeed) ||
                    string.Equals(uSeed, pSeed, StringComparison.OrdinalIgnoreCase))
                {
                    detail = "User DB and Password DB SHA-256 seeds are missing or not independent.";
                    return false;
                }

                if (!_userDbVault.DatabaseFileExists() || !_passwordDbVault.DatabaseFileExists())
                {
                    PersistSplitDatabasesUnlocked("rbac:verify-init", true, true);
                }

                string uPlain, uErr;
                if (!_userDbVault.TryVerifyAndLoadPrimaryOnly(out uPlain, out uErr))
                {
                    detail = "PQC User Database verification failed: " + uErr;
                    return false;
                }
                string pPlain, pErr;
                if (!_passwordDbVault.TryVerifyAndLoadPrimaryOnly(out pPlain, out pErr))
                {
                    detail = "PQC Password Database verification failed: " + pErr;
                    return false;
                }

                detail = string.Format(CultureInfo.InvariantCulture,
                    "Verified separate PQC User DB (seed {0}…) & PQC Password DB (seed {1}…) via ML-KEM-1024 + ECDH-P384 + AES-256-GCM + ML-DSA-87.",
                    uSeed.Substring(0, 12),
                    pSeed.Substring(0, 12));
                return true;
            }
        }

        public SubscriptionPlanDefinition GetPlanDefinition(int tierLevel)
        {
            lock (_syncLock)
            {
                return GetPlanDefinitionUnlocked(tierLevel).Clone();
            }
        }

        private SubscriptionPlanDefinition GetPlanDefinitionUnlocked(int tierLevel)
        {
            int normalized = tierLevel <= 1 ? 1 : (tierLevel == 2 ? 2 : 3);
            for (int i = 0; i < _store.PlanCatalog.Count; i++)
            {
                if (_store.PlanCatalog[i] != null && _store.PlanCatalog[i].TierLevel == normalized)
                {
                    return _store.PlanCatalog[i];
                }
            }
            List<SubscriptionPlanDefinition> defaults = BuildDefaultPlanCatalog();
            return defaults[normalized - 1];
        }

        /// <summary>
        /// Synchronizes subscription plan tier, expiration, and automatically provisions the purchaser
        /// as the first Super Admin when payment / commercial license verification succeeds.
        /// </summary>
        public void SyncWithActiveLicense(LicenseStatusSnapshotDto lic)
        {
            if (lic == null) return;
            lock (_syncLock)
            {
                ExpireStaleInvitationsUnlocked();
                bool changed = false;

                if (lic.IsLicensed)
                {
                    int effectivePlanTier = lic.TierLevel >= 3 ? 3 : (lic.TierLevel == 2 ? 2 : 1);
                    string rawCust = string.IsNullOrWhiteSpace(lic.CustomerId) ? "PURCHASER" : lic.CustomerId.Trim();
                    string desiredSubId = "SUB-" + SanitizeIdentifier(rawCust, 40).ToUpperInvariant();
                    if (!string.Equals(_store.SubscriptionId, desiredSubId, StringComparison.OrdinalIgnoreCase))
                    {
                        _store.SubscriptionId = desiredSubId;
                        for (int i = 0; i < _store.Accounts.Count; i++)
                        {
                            _store.Accounts[i].SubscriptionId = desiredSubId;
                        }
                        for (int i = 0; i < _store.Groups.Count; i++)
                        {
                            _store.Groups[i].SubscriptionId = desiredSubId;
                        }
                        for (int i = 0; i < _store.Invitations.Count; i++)
                        {
                            _store.Invitations[i].SubscriptionId = desiredSubId;
                        }
                        changed = true;
                    }

                    if (_store.PlanTierLevel != effectivePlanTier)
                    {
                        // If license dropped to a lower tier, enforce automatic safe excess-account suspension preserving 1 Super Admin!
                        if (effectivePlanTier < _store.PlanTierLevel)
                        {
                            EnforceAutomaticDowngradeSeatTrimUnlocked(effectivePlanTier, null, null);
                        }
                        _store.PlanTierLevel = effectivePlanTier;
                        changed = true;
                    }

                    if (_store.BillingState == SubscriptionBillingStates.Expired)
                    {
                        _store.BillingState = SubscriptionBillingStates.Active;
                        changed = true;
                    }

                    DateTime expDt;
                    if (!string.IsNullOrWhiteSpace(lic.ExpirationUtcDate) &&
                        DateTime.TryParseExact(lic.ExpirationUtcDate.Trim(), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out expDt))
                    {
                        string paidIso = expDt.Date.AddDays(1).AddSeconds(-1).ToString("o", CultureInfo.InvariantCulture);
                        if (_store.PaidThroughUtcIso != paidIso)
                        {
                            _store.PaidThroughUtcIso = paidIso;
                            int graceDays = GetPlanDefinitionUnlocked(effectivePlanTier).DefaultGraceDays;
                            _store.GraceUntilUtcIso = expDt.Date.AddDays(1 + graceDays).AddSeconds(-1).ToString("o", CultureInfo.InvariantCulture);
                            changed = true;
                        }
                    }

                    // Ensure at least 1 active Super Admin exists (provision purchaser / Owner License Super Admin automatically on license verification)
                    bool isOwnerLic = (lic.TierLevel >= 4 || string.Equals(rawCust, "OWNER", StringComparison.OrdinalIgnoreCase));
                    SubscriptionAccountRecord firstSuper = FindFirstActiveSuperAdminUnlocked();
                    if (firstSuper == null)
                    {
                        string cleanUser = SanitizeUsername(rawCust);
                        if (string.IsNullOrEmpty(cleanUser)) cleanUser = isOwnerLic ? "owner" : "superadmin";
                        bool strictMode = IsStrictMandatoryAuthModeUnlocked();
                        byte[] salt;
                        byte[] hash;
                        HashPasswordPbkdf2Sha512("WinSecurePC-Bootstrap-" + Guid.NewGuid().ToString("N"), DefaultPbkdf2Iterations, out salt, out hash);
                        firstSuper = new SubscriptionAccountRecord
                        {
                            AccountId = "ACC-" + GenerateRandomHex(8),
                            SubscriptionId = _store.SubscriptionId,
                            Username = cleanUser,
                            DisplayName = isOwnerLic ? "Owner (Super Admin)" : (rawCust + " (Purchaser)"),
                            Email = "",
                            EmailVerified = false,
                            Role = SubscriptionRoles.SuperAdmin,
                            Status = AccountLifecycleStates.Active,
                            IsInitialPurchaser = true,
                            IsOwnerLicenseAccount = isOwnerLic,
                            InitialSetupCompleted = !strictMode,
                            RecoveryKeyAcknowledged = !strictMode,
                            Pbkdf2Iterations = DefaultPbkdf2Iterations,
                            CreatedUtcIso = NowUtc().ToString("o", CultureInfo.InvariantCulture),
                            LastLoginUtcIso = strictMode ? "" : NowUtc().ToString("o", CultureInfo.InvariantCulture)
                        };
                        _store.Accounts.Add(firstSuper);

                        PasswordAccountVerifierRecord ver = GetOrCreatePasswordVerifierUnlocked(firstSuper.AccountId);
                        ver.PasswordSaltBase64 = Convert.ToBase64String(salt);
                        ver.PasswordHashSha512Base64 = Convert.ToBase64String(hash);
                        ver.Pbkdf2Iterations = DefaultPbkdf2Iterations;

                        AppendAuditUnlocked("SYSTEM", "LicenseProvisioner", "SYSTEM", "PROVISION_SUPER_ADMIN", firstSuper.AccountId, "ALLOW",
                            isOwnerLic ? "Owner License Verified" : "Payment/License Verified",
                            "Provisioned initial Super Admin '" + firstSuper.Username + "' (OwnerLicense=" + isOwnerLic + ", Tier=" + effectivePlanTier + ", SetupRequired=" + strictMode + ")");
                        changed = true;
                    }
                    else if (isOwnerLic && !firstSuper.IsOwnerLicenseAccount)
                    {
                        firstSuper.Role = SubscriptionRoles.SuperAdmin;
                        firstSuper.IsOwnerLicenseAccount = true;
                        changed = true;
                    }

                    // Only issue an implicit desktop session in non-strict %TEMP% test sandboxes; production ALWAYS requires explicit sign-in & first-run setup!
                    if (!IsStrictMandatoryAuthModeUnlocked())
                    {
                        AccountSessionRecord curLocal = ResolveSessionByRawTokenUnlocked(_activeLocalDesktopSessionToken);
                        if (curLocal == null || curLocal.Revoked)
                        {
                            bool isPlatformOwner = (lic.TierLevel >= 4);
                            _activeLocalDesktopSessionToken = IssueSessionUnlocked(firstSuper, true, isPlatformOwner);
                        }
                    }
                    else
                    {
                        _store.RequireExplicitDesktopSignIn = true;
                    }
                }
                else if (lic.IsExpired)
                {
                    if (_store.BillingState != SubscriptionBillingStates.Expired)
                    {
                        _store.BillingState = SubscriptionBillingStates.Expired;
                        changed = true;
                    }
                }

                if (changed)
                {
                    PersistStoreUnlocked("rbac:license-sync");
                }
            }
        }

        private SubscriptionAccountRecord FindFirstActiveSuperAdminUnlocked()
        {
            for (int i = 0; i < _store.Accounts.Count; i++)
            {
                SubscriptionAccountRecord a = _store.Accounts[i];
                if (a != null &&
                    a.Status == AccountLifecycleStates.Active &&
                    string.Equals(a.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase))
                {
                    return a;
                }
            }
            return null;
        }

        private SubscriptionAccountRecord FindAccountByIdUnlocked(string accountId)
        {
            if (string.IsNullOrWhiteSpace(accountId)) return null;
            for (int i = 0; i < _store.Accounts.Count; i++)
            {
                if (_store.Accounts[i] != null &&
                    string.Equals(_store.Accounts[i].AccountId, accountId.Trim(), StringComparison.OrdinalIgnoreCase))
                {
                    return _store.Accounts[i];
                }
            }
            return null;
        }

        private SubscriptionAccountRecord FindAccountByUsernameUnlocked(string username)
        {
            if (string.IsNullOrWhiteSpace(username)) return null;
            string u = username.Trim();
            for (int i = 0; i < _store.Accounts.Count; i++)
            {
                SubscriptionAccountRecord a = _store.Accounts[i];
                if (a != null &&
                    a.Status != AccountLifecycleStates.Removed &&
                    (string.Equals(a.Username, u, StringComparison.OrdinalIgnoreCase) ||
                     (!string.IsNullOrEmpty(a.Email) && string.Equals(a.Email, u, StringComparison.OrdinalIgnoreCase))))
                {
                    return a;
                }
            }
            return null;
        }

        private PermissionGroupRecord FindGroupByIdUnlocked(string groupId)
        {
            if (string.IsNullOrWhiteSpace(groupId)) return null;
            for (int i = 0; i < _store.Groups.Count; i++)
            {
                if (_store.Groups[i] != null &&
                    string.Equals(_store.Groups[i].GroupId, groupId.Trim(), StringComparison.OrdinalIgnoreCase))
                {
                    return _store.Groups[i];
                }
            }
            return null;
        }

        private void ExpireStaleInvitationsUnlocked()
        {
            DateTime now = NowUtc();
            for (int i = 0; i < _store.Invitations.Count; i++)
            {
                PendingInvitationRecord inv = _store.Invitations[i];
                if (inv == null || !string.Equals(inv.Status, "PENDING", StringComparison.OrdinalIgnoreCase)) continue;
                DateTime exp;
                if (DateTime.TryParse(inv.ExpiresUtcIso, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out exp))
                {
                    if (now > exp.ToUniversalTime())
                    {
                        inv.Status = "EXPIRED";
                    }
                }
            }
        }

        public SeatUsageSummaryDto GetSeatUsageSummary()
        {
            lock (_syncLock)
            {
                ExpireStaleInvitationsUnlocked();
                return ComputeSeatUsageUnlocked(_store.PlanTierLevel);
            }
        }

        private SeatUsageSummaryDto ComputeSeatUsageUnlocked(int tierLevel)
        {
            SubscriptionPlanDefinition plan = GetPlanDefinitionUnlocked(tierLevel);
            int actSuper = 0, actAdmin = 0, actStd = 0, suspended = 0;
            for (int i = 0; i < _store.Accounts.Count; i++)
            {
                SubscriptionAccountRecord a = _store.Accounts[i];
                if (a == null || a.Status == AccountLifecycleStates.Removed) continue;
                if (a.Status == AccountLifecycleStates.Suspended || a.Status == AccountLifecycleStates.DisabledLockout)
                {
                    suspended++;
                    continue;
                }
                if (string.Equals(a.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase)) actSuper++;
                else if (string.Equals(a.Role, SubscriptionRoles.Admin, StringComparison.OrdinalIgnoreCase)) actAdmin++;
                else actStd++;
            }

            int invSuper = 0, invAdmin = 0, invStd = 0;
            for (int i = 0; i < _store.Invitations.Count; i++)
            {
                PendingInvitationRecord inv = _store.Invitations[i];
                if (inv == null || !string.Equals(inv.Status, "PENDING", StringComparison.OrdinalIgnoreCase)) continue;
                if (string.Equals(inv.AssignedRole, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase)) invSuper++;
                else if (string.Equals(inv.AssignedRole, SubscriptionRoles.Admin, StringComparison.OrdinalIgnoreCase)) invAdmin++;
                else invStd++;
            }

            return new SeatUsageSummaryDto
            {
                PlanTierLevel = plan.TierLevel,
                PlanDisplayName = plan.DisplayName,
                ActiveSuperAdmins = actSuper,
                ReservedSuperAdminInvites = invSuper,
                MaxSuperAdmins = plan.MaxSuperAdmins,
                ActiveAdmins = actAdmin,
                ReservedAdminInvites = invAdmin,
                MaxAdmins = plan.MaxAdmins,
                ActiveStandardUsers = actStd,
                ReservedStandardUserInvites = invStd,
                MaxStandardUsers = plan.MaxStandardUsers,
                TotalOccupiedAndReservedSeats = actSuper + invSuper + actAdmin + invAdmin + actStd + invStd,
                MaxTotalSeats = plan.MaxTotalSeats,
                SuspendedAccountsCount = suspended,
                AllowsMultiAccountAdminPanel = plan.AllowsMultiAccountAdminPanel,
                AllowsInvitations = plan.AllowsInvitations
            };
        }

        private bool CheckSeatCapacityForAdditionUnlocked(string targetRole, string excludeExistingAccountId, out string seatError)
        {
            seatError = "";
            SubscriptionPlanDefinition plan = GetPlanDefinitionUnlocked(_store.PlanTierLevel);
            string role = SubscriptionRoles.NormalizeCustomerRole(targetRole);

            if (!plan.AllowsMultiAccountAdminPanel && string.IsNullOrEmpty(excludeExistingAccountId))
            {
                seatError = "Tier 1 (Individual) includes 1 Super Admin seat only. Additional account creation and invitations are disabled — upgrade to PRO or ENTERPRISE.";
                return false;
            }

            int actSuper = 0, actAdmin = 0, actStd = 0;
            for (int i = 0; i < _store.Accounts.Count; i++)
            {
                SubscriptionAccountRecord a = _store.Accounts[i];
                if (a == null || a.Status != AccountLifecycleStates.Active) continue;
                if (!string.IsNullOrEmpty(excludeExistingAccountId) &&
                    string.Equals(a.AccountId, excludeExistingAccountId, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
                if (string.Equals(a.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase)) actSuper++;
                else if (string.Equals(a.Role, SubscriptionRoles.Admin, StringComparison.OrdinalIgnoreCase)) actAdmin++;
                else actStd++;
            }

            int invSuper = 0, invAdmin = 0, invStd = 0;
            for (int i = 0; i < _store.Invitations.Count; i++)
            {
                PendingInvitationRecord inv = _store.Invitations[i];
                if (inv == null || !string.Equals(inv.Status, "PENDING", StringComparison.OrdinalIgnoreCase)) continue;
                if (string.Equals(inv.AssignedRole, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase)) invSuper++;
                else if (string.Equals(inv.AssignedRole, SubscriptionRoles.Admin, StringComparison.OrdinalIgnoreCase)) invAdmin++;
                else invStd++;
            }

            int totalAfter = actSuper + invSuper + actAdmin + invAdmin + actStd + invStd + 1;
            if (plan.MaxTotalSeats >= 0 && totalAfter > plan.MaxTotalSeats)
            {
                seatError = string.Format(CultureInfo.InvariantCulture,
                    "Seat limit reached for {0} (maximum {1} total seats including pending invitations).",
                    plan.DisplayName, plan.MaxTotalSeats);
                return false;
            }

            if (role == SubscriptionRoles.SuperAdmin)
            {
                if (!plan.AllowsMultipleSuperAdmins && (actSuper + invSuper) >= 1)
                {
                    seatError = plan.DisplayName + " allows exactly 1 Super Admin. Only Enterprise subscriptions may add additional Super Admins.";
                    return false;
                }
                if (plan.MaxSuperAdmins >= 0 && (actSuper + invSuper + 1) > plan.MaxSuperAdmins)
                {
                    seatError = string.Format(CultureInfo.InvariantCulture,
                        "Super Admin seat limit reached for {0} ({1} / {1}).", plan.DisplayName, plan.MaxSuperAdmins);
                    return false;
                }
            }
            else if (role == SubscriptionRoles.Admin)
            {
                if (plan.MaxAdmins >= 0 && (actAdmin + invAdmin + 1) > plan.MaxAdmins)
                {
                    seatError = string.Format(CultureInfo.InvariantCulture,
                        "Admin seat limit reached for {0} (up to {1} Admins allowed; {2} active + {3} pending).",
                        plan.DisplayName, plan.MaxAdmins, actAdmin, invAdmin);
                    return false;
                }
            }
            else
            {
                if (plan.MaxStandardUsers >= 0 && (actStd + invStd + 1) > plan.MaxStandardUsers)
                {
                    seatError = string.Format(CultureInfo.InvariantCulture,
                        "Standard User seat limit reached for {0} (up to {1} Standard Users allowed; {2} active + {3} pending).",
                        plan.DisplayName, plan.MaxStandardUsers, actStd, invStd);
                    return false;
                }
            }

            return true;
        }

        // ============================================================================================
        // AUTHENTICATION, SESSIONS, TOTP MFA & PASSWORD MANAGEMENT
        // ============================================================================================

        public string GetActiveLocalDesktopSessionToken()
        {
            lock (_syncLock)
            {
                return _activeLocalDesktopSessionToken ?? "";
            }
        }

        private bool RequiresInitialSuperAdminSetupUnlocked()
        {
            if (!IsStrictMandatoryAuthModeUnlocked()) return false;
            SubscriptionAccountRecord firstSuper = FindFirstActiveSuperAdminUnlocked();
            if (firstSuper == null) return false;
            PasswordAccountVerifierRecord ver = FindPasswordVerifierUnlocked(firstSuper.AccountId);
            if (!firstSuper.InitialSetupCompleted || !firstSuper.RecoveryKeyAcknowledged) return true;
            if (ver == null || string.IsNullOrEmpty(ver.ActiveRecoveryKeyHashSha512Base64)) return true;
            return false;
        }

        /// <summary>
        /// Generates the First-Installation 120-Letter Elliptic-Curve (NIST P-384 + P-521) Super Admin Recovery Key
        /// and mandatory privileged TOTP MFA enrollment secret. Only salted 600k PBKDF2-HMAC-SHA-512 verifiers
        /// are staged in the separate PQC Password Database; the raw 120-letter key is NEVER stored on disk.
        /// </summary>
        public bool GeneratePendingInitialSuperAdminSetupSecrets(
            out string superAdminUsername,
            out string formatted120LetterEcRecoveryKey,
            out string mfaSecretHex,
            out string sampleCurrentTotpCode,
            out string message)
        {
            superAdminUsername = "";
            formatted120LetterEcRecoveryKey = "";
            mfaSecretHex = "";
            sampleCurrentTotpCode = "";
            lock (_syncLock)
            {
                SubscriptionAccountRecord superAcc = FindFirstActiveSuperAdminUnlocked();
                if (superAcc == null)
                {
                    message = "Activate your commercial or Owner license first to provision the initial Super Admin seat.";
                    return false;
                }
                if (superAcc.InitialSetupCompleted && superAcc.RecoveryKeyAcknowledged)
                {
                    PasswordAccountVerifierRecord existingVer = FindPasswordVerifierUnlocked(superAcc.AccountId);
                    if (existingVer != null && !string.IsNullOrEmpty(existingVer.ActiveRecoveryKeyHashSha512Base64))
                    {
                        message = "Initial Super Admin password and 120-letter recovery key setup has already been finalized.";
                        return false;
                    }
                }

                string raw120Letters;
                formatted120LetterEcRecoveryKey = PqcIsolatedDatabaseVault.GenerateEllipticCurve120LetterRecoveryKey(out raw120Letters);

                byte[] rkSalt;
                byte[] rkHash;
                HashPasswordPbkdf2Sha512(raw120Letters, DefaultPbkdf2Iterations, out rkSalt, out rkHash);

                mfaSecretHex = "";
                sampleCurrentTotpCode = "";

                PasswordAccountVerifierRecord ver = GetOrCreatePasswordVerifierUnlocked(superAcc.AccountId);
                ver.PendingRecoveryKeySaltBase64 = Convert.ToBase64String(rkSalt);
                ver.PendingRecoveryKeyHashSha512Base64 = Convert.ToBase64String(rkHash);
                ver.PendingRecoveryKeyLetterCount = PqcIsolatedDatabaseVault.SuperAdminRecoveryKeyLetterCount;
                ver.RecoveryKeyPbkdf2Iterations = DefaultPbkdf2Iterations;
                ver.PendingMfaSecretBase64 = "";

                superAdminUsername = superAcc.Username;
                AppendAuditUnlocked(superAcc.AccountId, superAcc.Username, superAcc.Role, "GENERATE_EC_RECOVERY_KEY", superAcc.AccountId, "ALLOW",
                    "First-Install Super Admin Setup", "Generated P-384/P-521 Elliptic-Curve 120-letter Super Admin recovery key [secrets REDACTED]");
                PersistSplitDatabasesUnlocked("rbac:stage-ec-recovery-key", true, true);
                message = "Generated 120-letter Elliptic-Curve Super Admin recovery key. Print or save it to a text file and check the acknowledgement box to continue.";
                return true;
            }
        }

        /// <summary>
        /// Completes mandatory First-Installation Super Admin password setup, privileged MFA activation,
        /// optional Windows OS Single Sign-On binding, and mandatory 120-letter EC Recovery Key save/print acknowledgement.
        /// </summary>
        public bool CompleteInitialSuperAdminSetup(
            string chosenUsernameOptional,
            string newPassword,
            bool acknowledgedRecoveryKeySaved,
            string mfaCodeOptional,
            bool linkCallerWindowsOsSso,
            string verifiedCallerWindowsSid,
            string verifiedCallerWindowsName,
            bool setAsLocalDesktopActiveSession,
            out string issuedSessionToken,
            out ActiveAccountContextDto context,
            out string message)
        {
            issuedSessionToken = "";
            context = null;
            lock (_syncLock)
            {
                SubscriptionAccountRecord superAcc = FindFirstActiveSuperAdminUnlocked();
                if (superAcc == null)
                {
                    message = "No provisioned Super Admin account found. Activate a valid license first.";
                    return false;
                }

                PasswordAccountVerifierRecord ver = GetOrCreatePasswordVerifierUnlocked(superAcc.AccountId);
                if (superAcc.InitialSetupCompleted && superAcc.RecoveryKeyAcknowledged &&
                    !string.IsNullOrEmpty(ver.ActiveRecoveryKeyHashSha512Base64))
                {
                    message = "Initial Super Admin setup is already complete. Sign in with your Super Admin credentials.";
                    return false;
                }

                if (!acknowledgedRecoveryKeySaved)
                {
                    AppendAuditUnlocked(superAcc.AccountId, superAcc.Username, superAcc.Role, "COMPLETE_INITIAL_SETUP", superAcc.AccountId, "DENY",
                        "Recovery Key Acknowledgement Required", "Super Admin attempted to continue without checking 120-letter recovery key save/print acknowledgement");
                    message = "You must print or save your 120-letter Super Admin recovery key and check the acknowledgement box before continuing.";
                    return false;
                }

                if (string.IsNullOrEmpty(ver.PendingRecoveryKeyHashSha512Base64) || string.IsNullOrEmpty(ver.PendingRecoveryKeySaltBase64))
                {
                    message = "Generate your 120-letter Elliptic-Curve recovery key first, print or save it, and check the acknowledgement box.";
                    return false;
                }

                string pwErr;
                if (!ValidatePasswordPolicy(newPassword, out pwErr))
                {
                    message = pwErr;
                    return false;
                }

                bool enrollOptionalMfa = false;
                string mfaSecretToUse = "";
                if (!string.IsNullOrWhiteSpace(mfaCodeOptional) && !string.IsNullOrEmpty(ver.PendingMfaSecretBase64))
                {
                    if (!VerifyTotpCodeUnlocked(ver.PendingMfaSecretBase64, mfaCodeOptional, NowUtc()))
                    {
                        message = "Entered 6-digit Authenticator verification code does not match the QR code.";
                        return false;
                    }
                    mfaSecretToUse = ver.PendingMfaSecretBase64;
                    enrollOptionalMfa = true;
                }

                if (!string.IsNullOrWhiteSpace(chosenUsernameOptional))
                {
                    string cleanChosen = SanitizeUsername(chosenUsernameOptional);
                    if (cleanChosen.Length >= 3)
                    {
                        SubscriptionAccountRecord collision = FindAccountByUsernameUnlocked(cleanChosen);
                        if (collision == null || string.Equals(collision.AccountId, superAcc.AccountId, StringComparison.OrdinalIgnoreCase))
                        {
                            superAcc.Username = cleanChosen;
                        }
                    }
                }

                byte[] pwSalt;
                byte[] pwHash;
                HashPasswordPbkdf2Sha512(newPassword, DefaultPbkdf2Iterations, out pwSalt, out pwHash);

                ver.PasswordSaltBase64 = Convert.ToBase64String(pwSalt);
                ver.PasswordHashSha512Base64 = Convert.ToBase64String(pwHash);
                ver.Pbkdf2Iterations = DefaultPbkdf2Iterations;
                ver.ActiveRecoveryKeySaltBase64 = ver.PendingRecoveryKeySaltBase64;
                ver.ActiveRecoveryKeyHashSha512Base64 = ver.PendingRecoveryKeyHashSha512Base64;
                ver.ActiveRecoveryKeyLetterCount = ver.PendingRecoveryKeyLetterCount > 0
                    ? ver.PendingRecoveryKeyLetterCount
                    : PqcIsolatedDatabaseVault.SuperAdminRecoveryKeyLetterCount;
                ver.PendingRecoveryKeySaltBase64 = "";
                ver.PendingRecoveryKeyHashSha512Base64 = "";
                ver.PendingRecoveryKeyLetterCount = 0;
                ver.MfaSecretBase64 = enrollOptionalMfa ? mfaSecretToUse : "";
                ver.PendingMfaSecretBase64 = "";
                ver.MfaConfirmedByAuthenticatorCode = enrollOptionalMfa;
                ver.RecoveryKeyAcknowledgedUtcIso = NowUtc().ToString("o", CultureInfo.InvariantCulture);
                ver.LastPasswordChangedUtcIso = ver.RecoveryKeyAcknowledgedUtcIso;
                ver.ConsecutiveFailedAttempts = 0;
                ver.NextAllowedAttemptUtcIso = "";
                ver.PermanentlyDisabledByBruteForce = false;

                superAcc.MfaEnabled = enrollOptionalMfa;
                superAcc.InitialSetupCompleted = true;
                superAcc.RecoveryKeyAcknowledged = true;
                superAcc.LastLoginUtcIso = NowUtc().ToString("o", CultureInfo.InvariantCulture);

                if (linkCallerWindowsOsSso && !string.IsNullOrWhiteSpace(verifiedCallerWindowsSid))
                {
                    superAcc.LinkedWindowsSid = verifiedCallerWindowsSid.Trim();
                    superAcc.LinkedWindowsUsername = InputSecurityGuard.SanitizeBoundedText((verifiedCallerWindowsName ?? "").Trim(), 120, false);
                }

                _store.RequireExplicitDesktopSignIn = true;
                _store.RequireMfaForPrivilegedAccounts = false;

                RevokeAllSessionsForAccountUnlocked(superAcc.AccountId, "Initial Super Admin credentials finalized");
                issuedSessionToken = IssueSessionUnlocked(superAcc, true, false);
                if (setAsLocalDesktopActiveSession)
                {
                    _activeLocalDesktopSessionToken = issuedSessionToken;
                }

                AppendAuditUnlocked(superAcc.AccountId, superAcc.Username, superAcc.Role, "COMPLETE_INITIAL_SETUP", superAcc.AccountId, "ALLOW",
                    "First-Install Super Admin Setup Verified",
                    "Completed Super Admin password setup, privileged TOTP MFA, and 120-letter EC recovery key acknowledgement (WindowsSSO=" + (!string.IsNullOrEmpty(superAcc.LinkedWindowsSid)) + ") [secrets REDACTED]");
                PersistSplitDatabasesUnlocked("rbac:complete-initial-setup", true, true);
                context = BuildActiveAccountContextUnlocked(issuedSessionToken);
                message = "Initial Super Admin setup completed for '" + superAcc.Username + "'.";
                return true;
            }
        }

        public bool SetInitialSuperAdminCredentials(string sessionToken, string newPassword, bool enableMfa, out string mfaSecretBase32OrHex, out string message)
        {
            mfaSecretBase32OrHex = "";
            lock (_syncLock)
            {
                string effTok = ResolveEffectiveTokenUnlocked(sessionToken);
                SubscriptionAccountRecord caller;
                AccountSessionRecord sess;
                if (!TryResolveAuthenticatedCallerUnlocked(effTok, out caller, out sess, out message))
                {
                    return false;
                }
                string pwErr;
                if (!ValidatePasswordPolicy(newPassword, out pwErr))
                {
                    message = pwErr;
                    return false;
                }

                PasswordAccountVerifierRecord ver = GetOrCreatePasswordVerifierUnlocked(caller.AccountId);
                byte[] salt;
                byte[] hash;
                HashPasswordPbkdf2Sha512(newPassword, DefaultPbkdf2Iterations, out salt, out hash);
                ver.PasswordSaltBase64 = Convert.ToBase64String(salt);
                ver.PasswordHashSha512Base64 = Convert.ToBase64String(hash);
                ver.Pbkdf2Iterations = DefaultPbkdf2Iterations;
                ver.LastPasswordChangedUtcIso = NowUtc().ToString("o", CultureInfo.InvariantCulture);

                if (enableMfa)
                {
                    byte[] mfaBytes = new byte[20];
                    using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider()) rng.GetBytes(mfaBytes);
                    caller.MfaEnabled = true;
                    ver.MfaSecretBase64 = Convert.ToBase64String(mfaBytes);
                    ver.MfaConfirmedByAuthenticatorCode = true;
                    mfaSecretBase32OrHex = TotpQrCodeGenerator.ToBase32Unpadded(mfaBytes);
                    if (sess != null) sess.MfaVerified = true;
                }
                else if (_store.RequireMfaForPrivilegedAccounts &&
                         (caller.Role == SubscriptionRoles.SuperAdmin || caller.Role == SubscriptionRoles.Admin))
                {
                    message = "Multifactor authentication is mandatory for privileged accounts under active subscription security policy.";
                    return false;
                }
                else
                {
                    caller.MfaEnabled = false;
                    ver.MfaSecretBase64 = "";
                    ver.MfaConfirmedByAuthenticatorCode = false;
                }

                AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "UPDATE_OWN_CREDENTIALS", caller.AccountId, "ALLOW",
                    "Self Credential Management", "Updated password hash (PBKDF2-SHA512 600k in PQC Password DB) and MFA=" + caller.MfaEnabled + " [secrets REDACTED]");
                PersistSplitDatabasesUnlocked("rbac:self-credentials", true, true);
                message = "Updated credentials for '" + caller.Username + "'.";
                return true;
            }
        }

        /// <summary>
        /// Begins optional RFC 6238 TOTP enrollment for Microsoft Authenticator / Google Authenticator by generating
        /// a fresh 160-bit CSPRNG secret in PendingMfaSecretBase64 and returning the Base32 key + otpauth:// QR URI.
        /// Does NOT turn MfaEnabled ON until ConfirmOrDisableAuthenticatorMfa verifies a live 6-digit code from the app!
        /// </summary>
        public bool BeginAuthenticatorMfaEnrollment(
            string sessionToken,
            out string accountUsername,
            out string base32Secret,
            out string formattedManualKey,
            out string otpAuthUri,
            out bool currentlyEnabled,
            out string message)
        {
            accountUsername = "";
            base32Secret = "";
            formattedManualKey = "";
            otpAuthUri = "";
            currentlyEnabled = false;
            lock (_syncLock)
            {
                string effTok = ResolveEffectiveTokenUnlocked(sessionToken);
                SubscriptionAccountRecord caller;
                AccountSessionRecord sess;
                if (!TryResolveAuthenticatedCallerUnlocked(effTok, out caller, out sess, out message))
                {
                    return false;
                }

                PasswordAccountVerifierRecord ver = GetOrCreatePasswordVerifierUnlocked(caller.AccountId);
                currentlyEnabled = caller.MfaEnabled && ver.MfaConfirmedByAuthenticatorCode && !string.IsNullOrEmpty(ver.MfaSecretBase64);
                accountUsername = caller.Username ?? "account";

                byte[] secretBytes = new byte[20];
                using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
                {
                    rng.GetBytes(secretBytes);
                }

                ver.PendingMfaSecretBase64 = Convert.ToBase64String(secretBytes);
                base32Secret = TotpQrCodeGenerator.ToBase32Unpadded(secretBytes);
                formattedManualKey = TotpQrCodeGenerator.FormatBase32ForManualEntry(base32Secret);
                otpAuthUri = TotpQrCodeGenerator.BuildOtpAuthUri("WinSecurePC", accountUsername, secretBytes);
                Array.Clear(secretBytes, 0, secretBytes.Length);

                AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "STAGE_MFA_QR_ENROLLMENT", caller.AccountId, "ALLOW",
                    "Settings Authenticator Enrollment", "Generated pending RFC 6238 TOTP QR secret for Microsoft/Google Authenticator [secrets REDACTED]");
                PersistSplitDatabasesUnlocked("rbac:stage-mfa-qr", false, true);
                message = "Scan the QR code in Microsoft Authenticator or Google Authenticator, then enter the 6-digit code to activate MFA.";
                return true;
            }
        }

        /// <summary>
        /// Confirms &amp; activates optional 6-digit Authenticator MFA (requiring a matching 6-digit code from Microsoft/Google
        /// Authenticator + caller reauthentication via password or linked Windows OS identity), OR disables MFA on the caller's account.
        /// </summary>
        public bool ConfirmOrDisableAuthenticatorMfa(
            string sessionToken,
            string callerReauthPassword,
            string callerVerifiedWindowsSid,
            bool enableMfa,
            string sixDigitAuthenticatorCode,
            out ActiveAccountContextDto updatedContext,
            out string message)
        {
            updatedContext = null;
            lock (_syncLock)
            {
                string effTok = ResolveEffectiveTokenUnlocked(sessionToken);
                SubscriptionAccountRecord caller;
                AccountSessionRecord sess;
                if (!TryResolveAuthenticatedCallerUnlocked(effTok, out caller, out sess, out message))
                {
                    return false;
                }

                if (!VerifyCallerReauthenticationUnlocked(caller, callerReauthPassword, callerVerifiedWindowsSid))
                {
                    AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, enableMfa ? "ENABLE_MFA" : "DISABLE_MFA", caller.AccountId, "DENY",
                        "Reauthentication Required", "Caller failed reauthentication before changing Authenticator MFA setting [REDACTED]");
                    message = "Reauthentication required: enter your account password (or sign in via linked Windows OS account) before changing MFA.";
                    return false;
                }

                PasswordAccountVerifierRecord ver = GetOrCreatePasswordVerifierUnlocked(caller.AccountId);

                if (enableMfa)
                {
                    if (string.IsNullOrEmpty(ver.PendingMfaSecretBase64))
                    {
                        message = "Click 'Generate QR Code' first and scan it in Microsoft Authenticator or Google Authenticator.";
                        return false;
                    }
                    if (!VerifyTotpCodeUnlocked(ver.PendingMfaSecretBase64, sixDigitAuthenticatorCode, NowUtc()))
                    {
                        AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "ENABLE_MFA", caller.AccountId, "DENY",
                            "Authenticator Code Verification", "6-digit code did not match staged Authenticator QR secret [REDACTED]");
                        message = "Invalid 6-digit code. Make sure your phone clock is set to automatic time and enter the current 6-digit code from Microsoft or Google Authenticator.";
                        return false;
                    }

                    ver.MfaSecretBase64 = ver.PendingMfaSecretBase64;
                    ver.PendingMfaSecretBase64 = "";
                    ver.MfaConfirmedByAuthenticatorCode = true;
                    caller.MfaEnabled = true;
                    if (sess != null) sess.MfaVerified = true;

                    AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "ENABLE_MFA", caller.AccountId, "ALLOW",
                        "Authenticator App Verified", "Verified 6-digit code and enabled optional Authenticator MFA for '" + caller.Username + "' [secrets REDACTED]");
                    PersistSplitDatabasesUnlocked("rbac:enable-mfa", true, true);
                    updatedContext = BuildActiveAccountContextUnlocked(effTok);
                    message = "6-digit Authenticator MFA verified and enabled for '" + caller.Username + "'.";
                    return true;
                }

                if ((_store.RequireMfaForPrivilegedAccounts &&
                     (caller.Role == SubscriptionRoles.SuperAdmin || caller.Role == SubscriptionRoles.Admin)) ||
                    _store.RequireMfaForAllAccounts ||
                    caller.MfaRequired)
                {
                    if (string.Equals(caller.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase) &&
                        !caller.MfaRequired &&
                        !_store.RequireMfaForAllAccounts)
                    {
                        // Super Admin disabling their own MFA automatically clears subscription-wide mandatory privileged MFA so they cannot lock themselves out!
                        _store.RequireMfaForPrivilegedAccounts = false;
                    }
                    else if (!(ver.EmailMfaEnrolled && caller.EmailVerified && !string.IsNullOrEmpty(caller.Email)) &&
                             !(ver.PhoneMfaEnrolled && caller.PhoneVerified && !string.IsNullOrEmpty(caller.PhoneNumber)))
                    {
                        message = "MFA is required for this account by Admin Settings and cannot be turned off without another verified MFA method active.";
                        return false;
                    }
                }

                ver.MfaSecretBase64 = "";
                ver.PendingMfaSecretBase64 = "";
                ver.MfaConfirmedByAuthenticatorCode = false;
                bool stillHasOtherMfa = (ver.EmailMfaEnrolled && caller.EmailVerified && !string.IsNullOrEmpty(caller.Email)) ||
                                        (ver.PhoneMfaEnrolled && caller.PhoneVerified && !string.IsNullOrEmpty(caller.PhoneNumber));
                caller.MfaEnabled = stillHasOtherMfa;
                caller.ActiveMfaMethod = (ver.EmailMfaEnrolled && caller.EmailVerified) ? "EMAIL" : ((ver.PhoneMfaEnrolled && caller.PhoneVerified) ? "PHONE" : "");

                AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "DISABLE_MFA", caller.AccountId, "ALLOW",
                    "Self Security Settings", "Disabled optional 6-digit Authenticator MFA for '" + caller.Username + "'");
                PersistSplitDatabasesUnlocked("rbac:disable-mfa", true, true);
                updatedContext = BuildActiveAccountContextUnlocked(effTok);
                message = "6-digit Authenticator MFA disabled for '" + caller.Username + "'.";
                return true;
            }
        }

        private bool IsMfaRequiredForAccountUnlocked(SubscriptionAccountRecord acc)
        {
            if (acc == null) return false;
            if (acc.MfaRequired) return true;
            if (_store != null && _store.RequireMfaForAllAccounts) return true;
            bool privileged = string.Equals(acc.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase) ||
                              string.Equals(acc.Role, SubscriptionRoles.Admin, StringComparison.OrdinalIgnoreCase);
            return _store != null && _store.RequireMfaForPrivilegedAccounts && privileged;
        }

        private static bool HasVerifiedMfaEnrolledUnlocked(SubscriptionAccountRecord acc, PasswordAccountVerifierRecord ver)
        {
            if (acc == null || ver == null) return false;
            bool totpOk = ver.MfaConfirmedByAuthenticatorCode && !string.IsNullOrEmpty(ver.MfaSecretBase64);
            bool emailOk = ver.EmailMfaEnrolled && acc.EmailVerified && !string.IsNullOrEmpty(acc.Email);
            bool phoneOk = ver.PhoneMfaEnrolled && acc.PhoneVerified && !string.IsNullOrEmpty(acc.PhoneNumber);
            return totpOk || emailOk || phoneOk;
        }

        private bool VerifyAnyEnrolledMfaCodeUnlocked(SubscriptionAccountRecord acc, PasswordAccountVerifierRecord ver, string mfaCodeOptional, DateTime nowUtc)
        {
            string cleanCode = (mfaCodeOptional ?? "").Trim();
            if (string.IsNullOrEmpty(cleanCode) || acc == null || ver == null) return false;

            if (ver.MfaConfirmedByAuthenticatorCode && !string.IsNullOrEmpty(ver.MfaSecretBase64))
            {
                if (VerifyTotpCodeUnlocked(ver.MfaSecretBase64, cleanCode, nowUtc))
                {
                    return true;
                }
            }

            if (!string.IsNullOrEmpty(ver.PendingOtpSha384Hex) && !string.IsNullOrEmpty(ver.PendingOtpExpiresUtcIso))
            {
                DateTime expUtc;
                if (DateTime.TryParse(ver.PendingOtpExpiresUtcIso, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out expUtc) &&
                    nowUtc <= expUtc.ToUniversalTime() &&
                    ver.PendingOtpFailedAttempts < 5)
                {
                    bool chEligible =
                        (string.Equals(ver.PendingOtpChannel, "EMAIL", StringComparison.OrdinalIgnoreCase) && acc.EmailVerified && !string.IsNullOrEmpty(acc.Email)) ||
                        (string.Equals(ver.PendingOtpChannel, "PHONE", StringComparison.OrdinalIgnoreCase) && acc.PhoneVerified && !string.IsNullOrEmpty(acc.PhoneNumber));
                    if (chEligible)
                    {
                        string codeHash = ComputeSha384Hex(Encoding.UTF8.GetBytes(cleanCode));
                        if (ConstantTimeHexEquals(ver.PendingOtpSha384Hex, codeHash))
                        {
                            // Single-use OTP: consume immediately upon verification
                            ver.PendingOtpSha384Hex = "";
                            ver.PendingOtpChannel = "";
                            ver.PendingOtpExpiresUtcIso = "";
                            ver.PendingOtpFailedAttempts = 0;
                            return true;
                        }
                        ver.PendingOtpFailedAttempts++;
                    }
                }
            }
            return false;
        }

        private static string MaskEmailForDisplay(string email)
        {
            if (string.IsNullOrWhiteSpace(email)) return "Not Configured";
            int at = email.IndexOf('@');
            if (at <= 1) return email;
            return email.Substring(0, Math.Min(2, at)) + "***" + email.Substring(at);
        }

        private static string MaskPhoneForDisplay(string phone)
        {
            if (string.IsNullOrWhiteSpace(phone)) return "Not Configured";
            if (phone.Length <= 4) return phone;
            return "***-" + phone.Substring(phone.Length - 4);
        }

        private FirstLoginMfaEnrollmentChallengeDto IssueFirstLoginMfaChallengeUnlocked(SubscriptionAccountRecord acc, PasswordAccountVerifierRecord ver)
        {
            byte[] secretBytes = null;
            if (!string.IsNullOrEmpty(ver.PendingMfaSecretBase64))
            {
                try { secretBytes = Convert.FromBase64String(ver.PendingMfaSecretBase64); } catch { secretBytes = null; }
            }
            if (secretBytes == null || secretBytes.Length < 10)
            {
                secretBytes = new byte[20];
                using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider()) rng.GetBytes(secretBytes);
                ver.PendingMfaSecretBase64 = Convert.ToBase64String(secretBytes);
            }

            string base32 = TotpQrCodeGenerator.ToBase32Unpadded(secretBytes);
            string otpUri = TotpQrCodeGenerator.BuildOtpAuthUri("WinSecurePC", acc.Username ?? "user", secretBytes);

            string rawTicket = "WSPCMFA1ST-" + GenerateRandomHex(24);
            ver.PendingFirstLoginTicketSha384Hex = ComputeSha384Hex(Encoding.UTF8.GetBytes(rawTicket));
            ver.PendingFirstLoginExpiresUtcIso = NowUtc().AddMinutes(10).ToString("o", CultureInfo.InvariantCulture);

            bool emailTransportOk = (_emergencyAlerts != null && _emergencyAlerts.IsEmailTransportConfigured());
            bool phoneTransportOk = (_emergencyAlerts != null && _emergencyAlerts.IsPhoneTransportConfigured());
            bool emailAvail = acc.EmailVerified && !string.IsNullOrEmpty(acc.Email) && emailTransportOk;
            bool phoneAvail = acc.PhoneVerified && !string.IsNullOrEmpty(acc.PhoneNumber) && phoneTransportOk;

            PersistSplitDatabasesUnlocked("rbac:stage-first-login-mfa", false, true);

            return new FirstLoginMfaEnrollmentChallengeDto
            {
                RequiresFirstLoginSetup = true,
                EnrollmentTicket = rawTicket,
                AccountId = acc.AccountId,
                Username = acc.Username,
                Role = acc.Role,
                AuthenticatorBase32Secret = TotpQrCodeGenerator.FormatBase32ForManualEntry(base32),
                AuthenticatorOtpAuthUri = otpUri,
                EmailChannelAvailable = emailAvail,
                MaskedEmail = !string.IsNullOrEmpty(acc.Email)
                    ? (MaskEmailForDisplay(acc.Email) + (acc.EmailVerified ? (emailTransportOk ? " (Verified ✓)" : " (SMTP unconfigured)") : " (Unverified)"))
                    : "Not configured on account",
                PhoneChannelAvailable = phoneAvail,
                MaskedPhone = !string.IsNullOrEmpty(acc.PhoneNumber)
                    ? (MaskPhoneForDisplay(acc.PhoneNumber) + (acc.PhoneVerified ? (phoneTransportOk ? " (Verified ✓)" : " (SMS transport unconfigured)") : " (Unverified)"))
                    : "Not configured on account"
            };
        }

        private SecondStepMfaChallengeDto IssueSecondStepMfaChallengeUnlocked(SubscriptionAccountRecord acc, PasswordAccountVerifierRecord ver)
        {
            string rawTicket = "WSPCMFA2ND-" + GenerateRandomHex(24);
            ver.PendingStep2TicketSha384Hex = ComputeSha384Hex(Encoding.UTF8.GetBytes(rawTicket));
            ver.PendingStep2ExpiresUtcIso = NowUtc().AddMinutes(5).ToString("o", CultureInfo.InvariantCulture);
            ver.PendingStep2FailedAttempts = 0;

            bool totpAvail = ver.MfaConfirmedByAuthenticatorCode && !string.IsNullOrEmpty(ver.MfaSecretBase64);
            bool emailTransportOk = (_emergencyAlerts != null && _emergencyAlerts.IsEmailTransportConfigured());
            bool phoneTransportOk = (_emergencyAlerts != null && _emergencyAlerts.IsPhoneTransportConfigured());
            bool emailAvail = ver.EmailMfaEnrolled && acc.EmailVerified && !string.IsNullOrEmpty(acc.Email) && emailTransportOk;
            bool phoneAvail = ver.PhoneMfaEnrolled && acc.PhoneVerified && !string.IsNullOrEmpty(acc.PhoneNumber) && phoneTransportOk;

            // Also permit already-verified Email/Phone recovery channels on an MFA-enabled account when transport is active
            if (!emailAvail && acc.MfaEnabled && acc.EmailVerified && !string.IsNullOrEmpty(acc.Email) && emailTransportOk)
            {
                emailAvail = true;
            }
            if (!phoneAvail && acc.MfaEnabled && acc.PhoneVerified && !string.IsNullOrEmpty(acc.PhoneNumber) && phoneTransportOk)
            {
                phoneAvail = true;
            }

            string preferredMethod = !string.IsNullOrEmpty(acc.ActiveMfaMethod)
                ? acc.ActiveMfaMethod
                : (totpAvail ? "TOTP" : (emailAvail ? "EMAIL" : (phoneAvail ? "PHONE" : "TOTP")));

            PersistSplitDatabasesUnlocked("rbac:stage-step2-mfa", false, true);

            return new SecondStepMfaChallengeDto
            {
                RequiresSecondStepMfa = true,
                ChallengeTicket = rawTicket,
                AccountId = acc.AccountId,
                Username = acc.Username,
                Role = acc.Role,
                ActiveMfaMethod = preferredMethod,
                AuthenticatorAvailable = totpAvail,
                EmailChannelAvailable = emailAvail,
                MaskedEmail = !string.IsNullOrEmpty(acc.Email) ? MaskEmailForDisplay(acc.Email) : "",
                PhoneChannelAvailable = phoneAvail,
                MaskedPhone = !string.IsNullOrEmpty(acc.PhoneNumber) ? MaskPhoneForDisplay(acc.PhoneNumber) : ""
            };
        }

        public bool LockOrSignOutActiveSession(
            string sessionTokenOptional,
            bool clearLocalDesktopActiveSession,
            out ActiveAccountContextDto lockedContext)
        {
            lock (_syncLock)
            {
                string tok = !string.IsNullOrWhiteSpace(sessionTokenOptional)
                    ? sessionTokenOptional.Trim()
                    : _activeLocalDesktopSessionToken;
                if (!string.IsNullOrEmpty(tok))
                {
                    AccountSessionRecord sess = ResolveSessionByRawTokenUnlocked(tok);
                    if (sess != null && !sess.Revoked)
                    {
                        sess.Revoked = true;
                        sess.RevokedReason = "Locked on console minimization / explicit sign-out";
                        AppendAuditUnlocked(sess.AccountId, sess.Username, sess.Role, "LOCK_CONSOLE_SESSION", sess.SessionId, "ALLOW",
                            "Console Minimize Lock", "Session locked on minimize — reauthentication required on restore");
                    }
                }
                if (clearLocalDesktopActiveSession)
                {
                    _activeLocalDesktopSessionToken = "";
                }
                lockedContext = BuildActiveAccountContextUnlocked("");
                return true;
            }
        }

        public bool SignInAccount(
            string username,
            string password,
            string mfaCodeOptional,
            bool setAsLocalDesktopActiveSession,
            out string issuedSessionToken,
            out ActiveAccountContextDto context,
            out string errorMessage)
        {
            FirstLoginMfaEnrollmentChallengeDto unusedFirstLogin;
            return SignInAccount(
                username,
                password,
                mfaCodeOptional,
                setAsLocalDesktopActiveSession,
                out issuedSessionToken,
                out context,
                out unusedFirstLogin,
                out errorMessage);
        }

        public bool SignInAccount(
            string username,
            string password,
            string mfaCodeOptional,
            bool setAsLocalDesktopActiveSession,
            out string issuedSessionToken,
            out ActiveAccountContextDto context,
            out FirstLoginMfaEnrollmentChallengeDto firstLoginMfaChallenge,
            out string errorMessage)
        {
            SecondStepMfaChallengeDto unusedSecondStep;
            return SignInAccount(
                username,
                password,
                mfaCodeOptional,
                setAsLocalDesktopActiveSession,
                out issuedSessionToken,
                out context,
                out firstLoginMfaChallenge,
                out unusedSecondStep,
                out errorMessage);
        }

        public bool SignInAccount(
            string username,
            string password,
            string mfaCodeOptional,
            bool setAsLocalDesktopActiveSession,
            out string issuedSessionToken,
            out ActiveAccountContextDto context,
            out FirstLoginMfaEnrollmentChallengeDto firstLoginMfaChallenge,
            out SecondStepMfaChallengeDto secondStepMfaChallenge,
            out string errorMessage)
        {
            issuedSessionToken = "";
            context = null;
            firstLoginMfaChallenge = null;
            secondStepMfaChallenge = null;
            lock (_syncLock)
            {
                if (RequiresInitialSuperAdminSetupUnlocked())
                {
                    AppendAuditUnlocked("ANONYMOUS", username ?? "?", "NONE", "SIGN_IN", username ?? "?", "DENY",
                        "First-Install Setup Gate", "Sign-in blocked until initial Super Admin password & 120-letter EC recovery key setup is completed");
                    errorMessage = "First-installation Super Admin password and 120-letter recovery key setup must be completed before signing in.";
                    return false;
                }

                SubscriptionAccountRecord acc = FindAccountByUsernameUnlocked(username);
                if (acc == null || string.IsNullOrEmpty(password))
                {
                    AppendAuditUnlocked("ANONYMOUS", username ?? "?", "NONE", "SIGN_IN", username ?? "?", "DENY",
                        "Authentication Check", "Invalid username or password [REDACTED]");
                    errorMessage = "Invalid username or password.";
                    return false;
                }

                PasswordAccountVerifierRecord ver = GetOrCreatePasswordVerifierUnlocked(acc.AccountId);
                string lockDenyMsg;
                if (!CheckBruteForcePreGateUnlocked(acc, ver, "SIGN_IN", out lockDenyMsg))
                {
                    errorMessage = lockDenyMsg;
                    return false;
                }

                if (acc.Status != AccountLifecycleStates.Active)
                {
                    AppendAuditUnlocked(acc.AccountId, acc.Username, acc.Role, "SIGN_IN", acc.AccountId, "DENY",
                        "Account Status Check", "Account status is " + acc.Status);
                    errorMessage = "Account '" + acc.Username + "' is currently " + acc.Status + ".";
                    return false;
                }

                if (!VerifyAccountPasswordUnlocked(acc, password))
                {
                    RecordFailedAuthenticationAttemptUnlocked(acc, ver, "Password verification failed [REDACTED]", out errorMessage);
                    return false;
                }

                bool mfaRequiredForAcc = IsMfaRequiredForAccountUnlocked(acc);
                bool hasEnrolledMfa = HasVerifiedMfaEnrolledUnlocked(acc, ver);
                if (hasEnrolledMfa || mfaRequiredForAcc)
                {
                    if (!hasEnrolledMfa)
                    {
                        // If caller already scanned Admin-provided TOTP secret and submitted a valid 6-digit code right away, complete TOTP enrollment!
                        if (!string.IsNullOrWhiteSpace(mfaCodeOptional) &&
                            !string.IsNullOrEmpty(ver.PendingMfaSecretBase64) &&
                            VerifyTotpCodeUnlocked(ver.PendingMfaSecretBase64, mfaCodeOptional, NowUtc()))
                        {
                            ver.MfaSecretBase64 = ver.PendingMfaSecretBase64;
                            ver.PendingMfaSecretBase64 = "";
                            ver.MfaConfirmedByAuthenticatorCode = true;
                            acc.MfaEnabled = true;
                            acc.ActiveMfaMethod = "TOTP";
                        }
                        else
                        {
                            firstLoginMfaChallenge = IssueFirstLoginMfaChallengeUnlocked(acc, ver);
                            AppendAuditUnlocked(acc.AccountId, acc.Username, acc.Role, "SIGN_IN_MFA_SETUP_REQUIRED", acc.AccountId, "DENY",
                                "Mandatory First-Login MFA Gate", "Account requires MFA enrollment at first login before console access is granted");
                            errorMessage = "Multifactor authentication is required for '" + acc.Username + "'. Complete first-login MFA setup (Google/Microsoft Authenticator, Verified Email, or Verified Phone) to sign in.";
                            return false;
                        }
                    }
                    else if (string.IsNullOrWhiteSpace(mfaCodeOptional))
                    {
                        // Step 1 primary password verified -> transition cleanly onto Separate Step-2 MFA Verification Page!
                        secondStepMfaChallenge = IssueSecondStepMfaChallengeUnlocked(acc, ver);
                        AppendAuditUnlocked(acc.AccountId, acc.Username, acc.Role, "SIGN_IN_STEP2_MFA_CHALLENGE", acc.AccountId, "CHALLENGE",
                            "Second-Step MFA Challenge", "Primary password verified; issued 5-minute single-use Step-2 MFA challenge [ticket REDACTED]");
                        errorMessage = "Enter your 6-digit MFA verification code to complete sign-in for '" + acc.Username + "'.";
                        return false;
                    }
                    else if (!VerifyAnyEnrolledMfaCodeUnlocked(acc, ver, mfaCodeOptional, NowUtc()))
                    {
                        RecordFailedAuthenticationAttemptUnlocked(acc, ver, "Invalid 6-digit MFA code [REDACTED]", out errorMessage);
                        if (string.IsNullOrEmpty(errorMessage) || errorMessage.StartsWith("Invalid username", StringComparison.Ordinal))
                        {
                            errorMessage = "Invalid 6-digit MFA verification code for '" + acc.Username + "'. " + BuildActiveCooldownSuffixUnlocked(ver);
                        }
                        return false;
                    }
                }

                ver.PendingStep2TicketSha384Hex = "";
                ver.PendingStep2ExpiresUtcIso = "";
                ver.PendingStep2FailedAttempts = 0;
                ver.ConsecutiveFailedAttempts = 0;
                ver.NextAllowedAttemptUtcIso = "";
                acc.LastLoginUtcIso = NowUtc().ToString("o", CultureInfo.InvariantCulture);
                issuedSessionToken = IssueSessionUnlocked(acc, true, false);
                if (setAsLocalDesktopActiveSession)
                {
                    _activeLocalDesktopSessionToken = issuedSessionToken;
                }
                AppendAuditUnlocked(acc.AccountId, acc.Username, acc.Role, "SIGN_IN", acc.AccountId, "ALLOW",
                    "Authenticated", "Signed in successfully as " + acc.Role + (acc.IsOwnerLicenseAccount ? " (Owner License)" : ""));
                PersistSplitDatabasesUnlocked("rbac:signin", true, true);
                context = BuildActiveAccountContextUnlocked(issuedSessionToken);
                errorMessage = "";
                return true;
            }
        }

        /// <summary>
        /// Authenticates an account via native Windows Operating System Single Sign-On (SSO) using a kernel-verified
        /// Windows Security Identifier (SID) from the Named Pipe client token or Windows Security / Hello PIN handshake.
        /// Strictly read-only against the OS: never writes or modifies Windows OS credentials.
        /// </summary>
        /// <summary>
        /// Records a failed Windows Login Password or Windows Hello PIN credential attempt against the linked
        /// WinSecurePC account (if one is bound to the caller's Windows SID or requested username), enforcing
        /// the exact same brute-force timeout & attempt-limit notifications without leaking policy prematurely.
        /// </summary>
        public void RecordWindowsOsSsoVerificationFailure(
            string usernameOptional,
            string callerPipeWindowsSid,
            string callerPipeWindowsName,
            string rawOsError,
            out string userErrorMessage)
        {
            userErrorMessage = string.IsNullOrEmpty(rawOsError)
                ? "Windows OS Single Sign-On verification failed."
                : rawOsError;

            lock (_syncLock)
            {
                if (RequiresInitialSuperAdminSetupUnlocked())
                {
                    return;
                }

                SubscriptionAccountRecord matched = null;
                string reqUser = (usernameOptional ?? "").Trim();
                string cleanSid = (callerPipeWindowsSid ?? "").Trim();

                if (!string.IsNullOrEmpty(reqUser))
                {
                    for (int i = 0; i < _store.Accounts.Count; i++)
                    {
                        SubscriptionAccountRecord cand = _store.Accounts[i];
                        if (cand == null || cand.Status == AccountLifecycleStates.Removed) continue;
                        if (string.Equals(cand.Username, reqUser, StringComparison.OrdinalIgnoreCase) ||
                            (!string.IsNullOrEmpty(cand.Email) && string.Equals(cand.Email, reqUser, StringComparison.OrdinalIgnoreCase)))
                        {
                            matched = cand;
                            break;
                        }
                    }
                }
                if (matched == null && !string.IsNullOrEmpty(cleanSid) && cleanSid.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase))
                {
                    for (int i = 0; i < _store.Accounts.Count; i++)
                    {
                        SubscriptionAccountRecord cand = _store.Accounts[i];
                        if (cand == null || cand.Status == AccountLifecycleStates.Removed) continue;
                        if (!string.IsNullOrEmpty(cand.LinkedWindowsSid) &&
                            string.Equals(cand.LinkedWindowsSid, cleanSid, StringComparison.OrdinalIgnoreCase))
                        {
                            matched = cand;
                            break;
                        }
                    }
                }

                if (matched == null)
                {
                    AppendAuditUnlocked("ANONYMOUS", callerPipeWindowsName ?? cleanSid, "NONE", "SIGN_IN_WINDOWS_SSO_FAILED", reqUser, "DENY",
                        "Windows OS Credential Check", "Failed Windows OS credential check [REDACTED]");
                    return;
                }

                PasswordAccountVerifierRecord ver = GetOrCreatePasswordVerifierUnlocked(matched.AccountId);
                string preGateDeny;
                if (!CheckBruteForcePreGateUnlocked(matched, ver, "SIGN_IN_WINDOWS_SSO", out preGateDeny))
                {
                    userErrorMessage = preGateDeny;
                    return;
                }

                string bfMsg;
                RecordFailedAuthenticationAttemptUnlocked(matched, ver, "Windows OS SSO credential verification failed [REDACTED]", out bfMsg);
                if (!string.IsNullOrEmpty(bfMsg))
                {
                    userErrorMessage = bfMsg;
                }
            }
        }

        public bool SignInWithWindowsOsSso(
            string usernameOptional,
            string verifiedCallerWindowsSid,
            string verifiedCallerWindowsName,
            string mfaCodeOptional,
            bool setAsLocalDesktopActiveSession,
            out string issuedSessionToken,
            out ActiveAccountContextDto context,
            out string errorMessage)
        {
            FirstLoginMfaEnrollmentChallengeDto unusedChallenge;
            return SignInWithWindowsOsSso(
                usernameOptional,
                verifiedCallerWindowsSid,
                verifiedCallerWindowsName,
                mfaCodeOptional,
                setAsLocalDesktopActiveSession,
                out issuedSessionToken,
                out context,
                out unusedChallenge,
                out errorMessage);
        }

        public bool SignInWithWindowsOsSso(
            string usernameOptional,
            string verifiedCallerWindowsSid,
            string verifiedCallerWindowsName,
            string mfaCodeOptional,
            bool setAsLocalDesktopActiveSession,
            out string issuedSessionToken,
            out ActiveAccountContextDto context,
            out FirstLoginMfaEnrollmentChallengeDto firstLoginMfaChallenge,
            out string errorMessage)
        {
            SecondStepMfaChallengeDto unusedSecondStep;
            return SignInWithWindowsOsSso(
                usernameOptional,
                verifiedCallerWindowsSid,
                verifiedCallerWindowsName,
                mfaCodeOptional,
                setAsLocalDesktopActiveSession,
                out issuedSessionToken,
                out context,
                out firstLoginMfaChallenge,
                out unusedSecondStep,
                out errorMessage);
        }

        public bool SignInWithWindowsOsSso(
            string usernameOptional,
            string verifiedCallerWindowsSid,
            string verifiedCallerWindowsName,
            string mfaCodeOptional,
            bool setAsLocalDesktopActiveSession,
            out string issuedSessionToken,
            out ActiveAccountContextDto context,
            out FirstLoginMfaEnrollmentChallengeDto firstLoginMfaChallenge,
            out SecondStepMfaChallengeDto secondStepMfaChallenge,
            out string errorMessage)
        {
            issuedSessionToken = "";
            context = null;
            firstLoginMfaChallenge = null;
            secondStepMfaChallenge = null;
            lock (_syncLock)
            {
                if (RequiresInitialSuperAdminSetupUnlocked())
                {
                    errorMessage = "Complete first-installation Super Admin password and 120-letter recovery key setup before using Windows OS Single Sign-On.";
                    return false;
                }

                string cleanSid = (verifiedCallerWindowsSid ?? "").Trim();
                if (string.IsNullOrEmpty(cleanSid) || !cleanSid.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase))
                {
                    AppendAuditUnlocked("ANONYMOUS", verifiedCallerWindowsName ?? "?", "NONE", "SIGN_IN_WINDOWS_SSO", cleanSid, "DENY",
                        "OS SSO Token Gate", "Missing or unverified Windows OS Security Identifier (SID)");
                    errorMessage = "Unable to verify local Windows OS identity for Single Sign-On.";
                    return false;
                }

                SubscriptionAccountRecord matched = null;
                string reqUser = (usernameOptional ?? "").Trim();
                for (int i = 0; i < _store.Accounts.Count; i++)
                {
                    SubscriptionAccountRecord cand = _store.Accounts[i];
                    if (cand == null || cand.Status == AccountLifecycleStates.Removed) continue;
                    if (string.IsNullOrEmpty(cand.LinkedWindowsSid)) continue;
                    if (!string.Equals(cand.LinkedWindowsSid, cleanSid, StringComparison.OrdinalIgnoreCase)) continue;
                    if (!string.IsNullOrEmpty(reqUser) &&
                        !string.Equals(cand.Username, reqUser, StringComparison.OrdinalIgnoreCase) &&
                        !string.Equals(cand.Email, reqUser, StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }
                    matched = cand;
                    break;
                }

                if (matched == null)
                {
                    AppendAuditUnlocked("ANONYMOUS", verifiedCallerWindowsName ?? cleanSid, "NONE", "SIGN_IN_WINDOWS_SSO", reqUser, "DENY",
                        "OS SSO Binding Check", "No WinSecurePC account is linked to Windows SID " + cleanSid);
                    errorMessage = !string.IsNullOrEmpty(reqUser)
                        ? ("Account '" + reqUser + "' is not linked to the current Windows OS user (" + (string.IsNullOrEmpty(verifiedCallerWindowsName) ? cleanSid : verifiedCallerWindowsName) + ").")
                        : ("No WinSecurePC account is linked to Windows OS user '" + (string.IsNullOrEmpty(verifiedCallerWindowsName) ? cleanSid : verifiedCallerWindowsName) + "'. Sign in with your password first to link Windows SSO.");
                    return false;
                }

                PasswordAccountVerifierRecord ver = GetOrCreatePasswordVerifierUnlocked(matched.AccountId);
                string lockDenyMsg;
                if (!CheckBruteForcePreGateUnlocked(matched, ver, "SIGN_IN_WINDOWS_SSO", out lockDenyMsg))
                {
                    errorMessage = lockDenyMsg;
                    return false;
                }

                if (matched.Status != AccountLifecycleStates.Active)
                {
                    AppendAuditUnlocked(matched.AccountId, matched.Username, matched.Role, "SIGN_IN_WINDOWS_SSO", matched.AccountId, "DENY",
                        "Account Status Check", "Account status is " + matched.Status);
                    errorMessage = "Account '" + matched.Username + "' is currently " + matched.Status + ".";
                    return false;
                }

                bool mfaRequiredForSso = IsMfaRequiredForAccountUnlocked(matched);
                bool hasEnrolledMfa = HasVerifiedMfaEnrolledUnlocked(matched, ver);
                if (hasEnrolledMfa || mfaRequiredForSso)
                {
                    if (!hasEnrolledMfa)
                    {
                        if (!string.IsNullOrWhiteSpace(mfaCodeOptional) &&
                            !string.IsNullOrEmpty(ver.PendingMfaSecretBase64) &&
                            VerifyTotpCodeUnlocked(ver.PendingMfaSecretBase64, mfaCodeOptional, NowUtc()))
                        {
                            ver.MfaSecretBase64 = ver.PendingMfaSecretBase64;
                            ver.PendingMfaSecretBase64 = "";
                            ver.MfaConfirmedByAuthenticatorCode = true;
                            matched.MfaEnabled = true;
                            matched.ActiveMfaMethod = "TOTP";
                        }
                        else
                        {
                            firstLoginMfaChallenge = IssueFirstLoginMfaChallengeUnlocked(matched, ver);
                            AppendAuditUnlocked(matched.AccountId, matched.Username, matched.Role, "SIGN_IN_WINDOWS_SSO_MFA_SETUP_REQUIRED", matched.AccountId, "DENY",
                                "Mandatory First-Login MFA Gate", "Account requires MFA enrollment at first login before Windows SSO completes");
                            errorMessage = "Multifactor authentication is required for '" + matched.Username + "'. Complete first-login MFA setup to continue.";
                            return false;
                        }
                    }
                    else if (string.IsNullOrWhiteSpace(mfaCodeOptional))
                    {
                        secondStepMfaChallenge = IssueSecondStepMfaChallengeUnlocked(matched, ver);
                        AppendAuditUnlocked(matched.AccountId, matched.Username, matched.Role, "SIGN_IN_WINDOWS_SSO_STEP2_MFA_CHALLENGE", matched.AccountId, "CHALLENGE",
                            "Second-Step MFA Challenge", "Windows OS SSO verified; issued 5-minute single-use Step-2 MFA challenge [ticket REDACTED]");
                        errorMessage = "Enter your 6-digit MFA verification code to complete Windows OS Single Sign-On for '" + matched.Username + "'.";
                        return false;
                    }
                    else if (!VerifyAnyEnrolledMfaCodeUnlocked(matched, ver, mfaCodeOptional, NowUtc()))
                    {
                        RecordFailedAuthenticationAttemptUnlocked(matched, ver, "Invalid 6-digit MFA code during Windows SSO [REDACTED]", out errorMessage);
                        errorMessage = "Invalid 6-digit MFA verification code for Windows OS Single Sign-On. " + BuildActiveCooldownSuffixUnlocked(ver);
                        return false;
                    }
                }

                ver.PendingStep2TicketSha384Hex = "";
                ver.PendingStep2ExpiresUtcIso = "";
                ver.PendingStep2FailedAttempts = 0;
                ver.ConsecutiveFailedAttempts = 0;
                ver.NextAllowedAttemptUtcIso = "";
                matched.LastLoginUtcIso = NowUtc().ToString("o", CultureInfo.InvariantCulture);
                issuedSessionToken = IssueSessionUnlocked(matched, true, false);
                if (setAsLocalDesktopActiveSession)
                {
                    _activeLocalDesktopSessionToken = issuedSessionToken;
                }

                AppendAuditUnlocked(matched.AccountId, matched.Username, matched.Role, "SIGN_IN_WINDOWS_SSO", matched.AccountId, "ALLOW",
                    "Native Windows OS SSO Verified", "Signed in via kernel-verified Windows SID (" + (verifiedCallerWindowsName ?? cleanSid) + ")");
                PersistSplitDatabasesUnlocked("rbac:signin-sso", true, true);
                context = BuildActiveAccountContextUnlocked(issuedSessionToken);
                errorMessage = "";
                return true;
            }
        }

        public bool LinkOrUnlinkWindowsOsSso(
            string callerToken,
            string callerReauthPassword,
            string callerVerifiedWindowsSid,
            string targetAccountIdOptional,
            string targetWindowsSidToLink,
            string targetWindowsAccountName,
            bool unlink,
            out string message)
        {
            lock (_syncLock)
            {
                string effTok = ResolveEffectiveTokenUnlocked(callerToken);
                SubscriptionAccountRecord caller;
                AccountSessionRecord sess;
                if (!TryResolveAuthenticatedCallerUnlocked(effTok, out caller, out sess, out message)) return false;

                SubscriptionAccountRecord target = string.IsNullOrWhiteSpace(targetAccountIdOptional)
                    ? caller
                    : FindAccountByIdUnlocked(targetAccountIdOptional);
                if (target == null || target.Status == AccountLifecycleStates.Removed)
                {
                    message = "Target account not found.";
                    return false;
                }

                string authHierarchyErr;
                if (!AuthorizeCredentialModificationHierarchyUnlocked(effTok, caller, target, "LINK_WINDOWS_SSO", out authHierarchyErr))
                {
                    message = authHierarchyErr;
                    return false;
                }
                if (!VerifyCallerReauthenticationUnlocked(caller, callerReauthPassword, callerVerifiedWindowsSid))
                {
                    AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "LINK_WINDOWS_SSO", target.AccountId, "DENY",
                        "Reauthentication Required", "Caller failed reauthentication before Windows SSO binding change [REDACTED]");
                    message = "Reauthentication required: enter your current password before changing Windows OS Single Sign-On bindings.";
                    return false;
                }

                if (unlink)
                {
                    target.LinkedWindowsSid = "";
                    target.LinkedWindowsUsername = "";
                    AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "UNLINK_WINDOWS_SSO", target.AccountId, "ALLOW",
                        "Reauthenticated SSO Update", "Unlinked Windows OS SSO from '" + target.Username + "'");
                    PersistSplitDatabasesUnlocked("rbac:unlink-sso", true, false);
                    message = "Unlinked Windows OS Single Sign-On from '" + target.Username + "'.";
                    return true;
                }

                string cleanSid = (targetWindowsSidToLink ?? "").Trim();
                if (string.IsNullOrEmpty(cleanSid) || !cleanSid.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase))
                {
                    message = "A kernel-verified Windows Security Identifier (S-1-...) is required to link OS Single Sign-On.";
                    return false;
                }

                for (int i = 0; i < _store.Accounts.Count; i++)
                {
                    SubscriptionAccountRecord other = _store.Accounts[i];
                    if (other != null && other.Status != AccountLifecycleStates.Removed &&
                        !string.Equals(other.AccountId, target.AccountId, StringComparison.OrdinalIgnoreCase) &&
                        string.Equals(other.LinkedWindowsSid, cleanSid, StringComparison.OrdinalIgnoreCase))
                    {
                        message = "Windows OS identity '" + (targetWindowsAccountName ?? cleanSid) + "' is already linked to account '" + other.Username + "'.";
                        return false;
                    }
                }

                target.LinkedWindowsSid = cleanSid;
                target.LinkedWindowsUsername = InputSecurityGuard.SanitizeBoundedText((targetWindowsAccountName ?? cleanSid).Trim(), 120, false);
                AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "LINK_WINDOWS_SSO", target.AccountId, "ALLOW",
                    "Reauthenticated SSO Update", "Linked Windows OS identity '" + target.LinkedWindowsUsername + "' to '" + target.Username + "' (zero OS credential modification)");
                PersistSplitDatabasesUnlocked("rbac:link-sso", true, false);
                message = "Linked Windows OS Single Sign-On ('" + target.LinkedWindowsUsername + "') to '" + target.Username + "'.";
                return true;
            }
        }

        // ============================================================================================
        // BRUTE-FORCE RESISTANCE, RE-ENABLE HIERARCHY, PASSWORD PERMISSIONS & MULTI-CHANNEL RECOVERY
        // ============================================================================================

        private bool CheckBruteForcePreGateUnlocked(
            SubscriptionAccountRecord acc,
            PasswordAccountVerifierRecord ver,
            string auditAction,
            out string denyMessage)
        {
            denyMessage = "";
            bool isSuper = string.Equals(acc.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase);

            // Super Admin accounts are NEVER permanently disabled (exponential delay up to 5h max);
            // Admin & StandardUser accounts permanently lock after 12 failed attempts until elevated re-enable.
            if (!isSuper && (ver.PermanentlyDisabledByBruteForce || acc.Status == AccountLifecycleStates.DisabledLockout))
            {
                string whoCanReEnable = string.Equals(acc.Role, SubscriptionRoles.Admin, StringComparison.OrdinalIgnoreCase)
                    ? "Only the Super Admin account can re-enable a disabled Admin account."
                    : "An Admin or Super Admin must re-enable this user account.";
                AppendAuditUnlocked(acc.AccountId, acc.Username, acc.Role, auditAction, acc.AccountId, "DENY",
                    "Permanent Brute-Force Lockout (12 Attempts)", "Blocked sign-in on permanently disabled " + acc.Role + " account");
                denyMessage = "Account '" + acc.Username + "' is permanently disabled after 12 failed authentication attempts. " + whoCanReEnable;
                return false;
            }

            DateTime? nextAllowed = ParseNullableIsoUtc(ver.NextAllowedAttemptUtcIso);
            DateTime now = NowUtc();
            if (nextAllowed.HasValue && now < nextAllowed.Value)
            {
                long waitSec = Math.Max(1L, (long)Math.Ceiling((nextAllowed.Value - now).TotalSeconds));
                string waitHuman = FormatWaitDuration(waitSec);
                AppendAuditUnlocked(acc.AccountId, acc.Username, acc.Role, auditAction + "_DELAYED", acc.AccountId, "DENY",
                    isSuper ? "Super Admin Exponential Brute-Force Delay" : "15-Minute Brute-Force Suspension",
                    "Rejected attempt during active cooldown (" + waitSec + "s remaining)");
                denyMessage = isSuper
                    ? ("Super Admin brute-force protection active: please wait " + waitHuman + " before trying again.")
                    : ("Account temporarily suspended after failed attempts: please wait " + waitHuman + " before retrying.");
                return false;
            }

            return true;
        }

        private void RecordFailedAuthenticationAttemptUnlocked(
            SubscriptionAccountRecord acc,
            PasswordAccountVerifierRecord ver,
            string auditDetail,
            out string userErrorMessage)
        {
            ver.ConsecutiveFailedAttempts = ver.ConsecutiveFailedAttempts >= 100000 ? 100000 : (ver.ConsecutiveFailedAttempts + 1);
            int k = ver.ConsecutiveFailedAttempts;
            DateTime now = NowUtc();
            ver.LastFailedAttemptUtcIso = now.ToString("o", CultureInfo.InvariantCulture);

            bool isSuper = string.Equals(acc.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase);
            if (isSuper)
            {
                ver.PermanentlyDisabledByBruteForce = false;

                // Super Admin incremental delay engages ONLY AFTER 3 failed login attempts:
                // Attempts 1, 2, 3 -> 0s delay; Attempt 4 = 10s, Attempt 5 = 20s, Attempt 6 = 40s, Attempt 7 = 80s ... capped at 5 hours (18,000s) max!
                if (k <= 3)
                {
                    ver.NextAllowedAttemptUtcIso = "";
                    AppendAuditUnlocked(acc.AccountId, acc.Username, acc.Role, "SIGN_IN_FAILED", acc.AccountId, "DENY",
                        "Authentication Check (Pre-Backoff)",
                        auditDetail + " -> failed attempt #" + k + " (incremental delay engages after 3 failed attempts)");
                    PersistSplitDatabasesUnlocked("rbac:super-auth-fail", true, true);
                    userErrorMessage = "Invalid username or password.";
                    return;
                }

                int shift = Math.Min(12, Math.Max(0, k - 4));
                long delaySec = Math.Min(MaxSuperAdminBackoffSeconds, 10L * (1L << shift));
                ver.NextAllowedAttemptUtcIso = now.AddSeconds(delaySec).ToString("o", CultureInfo.InvariantCulture);

                AppendAuditUnlocked(acc.AccountId, acc.Username, acc.Role, "SIGN_IN_FAILED_BACKOFF", acc.AccountId, "DENY",
                    "Super Admin Exponential Delay",
                    auditDetail + " -> failed attempt #" + k + ", wait delay=" + delaySec + "s");
                PersistSplitDatabasesUnlocked("rbac:super-backoff", true, true);
                userErrorMessage = "Invalid credentials. Super Admin brute-force delay engaged: wait " + FormatWaitDuration(delaySec) + " before next attempt.";
                return;
            }

            if (k >= SubordinatePermanentDisableThreshold)
            {
                ver.PermanentlyDisabledByBruteForce = true;
                ver.NextAllowedAttemptUtcIso = "";
                acc.Status = AccountLifecycleStates.DisabledLockout;
                acc.SuspendedReason = "Permanently disabled after 12 failed authentication attempts";
                RevokeAllSessionsForAccountUnlocked(acc.AccountId, "Permanently disabled after 12 failed authentication attempts");

                string whoCanReEnable = string.Equals(acc.Role, SubscriptionRoles.Admin, StringComparison.OrdinalIgnoreCase)
                    ? "Only a Super Admin can re-enable this Admin account."
                    : "An Admin or Super Admin is required to re-enable this user account.";
                AppendAuditUnlocked(acc.AccountId, acc.Username, acc.Role, "ACCOUNT_DISABLED_BRUTE_FORCE", acc.AccountId, "DENY",
                    "12-Attempt Permanent Lockout",
                    auditDetail + " -> account permanently disabled at attempt #12");
                PersistSplitDatabasesUnlocked("rbac:permanent-lockout", true, true);
                userErrorMessage = "Account '" + acc.Username + "' has been permanently disabled after 12 failed attempts. " + whoCanReEnable;
                return;
            }

            if ((k % SubordinateTempLockoutStride) == 0)
            {
                ver.NextAllowedAttemptUtcIso = now.AddMinutes(SubordinateTempLockoutMinutes).ToString("o", CultureInfo.InvariantCulture);
                AppendAuditUnlocked(acc.AccountId, acc.Username, acc.Role, "ACCOUNT_SUSPENDED_15M", acc.AccountId, "DENY",
                    "3-Strike 15-Minute Suspension",
                    auditDetail + " -> failed attempt #" + k + " of 12; suspended for 15 minutes");
                PersistSplitDatabasesUnlocked("rbac:temp-suspend-15m", true, true);
                userErrorMessage = "Invalid credentials. Account suspended for 15 minutes after " + k + " failed attempts (" + (SubordinatePermanentDisableThreshold - k) + " attempts remaining before permanent disablement).";
                return;
            }

            AppendAuditUnlocked(acc.AccountId, acc.Username, acc.Role, "SIGN_IN_FAILED", acc.AccountId, "DENY",
                "Authentication Check",
                auditDetail + " -> failed attempt #" + k + " of 12");
            PersistSplitDatabasesUnlocked("rbac:auth-fail", true, true);
            userErrorMessage = "Invalid username or password.";
        }

        private string BuildActiveCooldownSuffixUnlocked(PasswordAccountVerifierRecord ver)
        {
            DateTime? next = ParseNullableIsoUtc(ver.NextAllowedAttemptUtcIso);
            if (!next.HasValue) return "";
            long sec = Math.Max(1L, (long)Math.Ceiling((next.Value - NowUtc()).TotalSeconds));
            return "(Retry delayed by " + FormatWaitDuration(sec) + ".)";
        }

        private static string FormatWaitDuration(long totalSeconds)
        {
            if (totalSeconds >= 3600)
            {
                long hrs = totalSeconds / 3600;
                long mins = (totalSeconds % 3600) / 60;
                return mins > 0
                    ? string.Format(CultureInfo.InvariantCulture, "{0}h {1}m ({2}s)", hrs, mins, totalSeconds)
                    : string.Format(CultureInfo.InvariantCulture, "{0} hour(s) ({1}s)", hrs, totalSeconds);
            }
            if (totalSeconds >= 60)
            {
                long mins = totalSeconds / 60;
                long secs = totalSeconds % 60;
                return secs > 0
                    ? string.Format(CultureInfo.InvariantCulture, "{0}m {1}s", mins, secs)
                    : string.Format(CultureInfo.InvariantCulture, "{0} minute(s)", mins);
            }
            return totalSeconds.ToString(CultureInfo.InvariantCulture) + " second(s)";
        }

        /// <summary>
        /// Re-enables an account permanently disabled after 12 failed brute-force attempts:
        /// - Disabled StandardUser: can be re-enabled by an Admin (with account management permission) OR a SuperAdmin.
        /// - Disabled Admin: can ONLY be re-enabled by a SuperAdmin (never by another Admin!).
        /// Always requires caller reauthentication.
        /// </summary>
        public bool ReEnableBruteForceDisabledAccount(
            string callerToken,
            string callerReauthPassword,
            string callerVerifiedWindowsSid,
            string targetAccountId,
            out string message)
        {
            lock (_syncLock)
            {
                string effTok = ResolveEffectiveTokenUnlocked(callerToken);
                SubscriptionAccountRecord caller;
                AccountSessionRecord sess;
                if (!TryResolveAuthenticatedCallerUnlocked(effTok, out caller, out sess, out message)) return false;

                SubscriptionAccountRecord target = FindAccountByIdUnlocked(targetAccountId);
                if (target == null || target.Status == AccountLifecycleStates.Removed)
                {
                    message = "Target account not found.";
                    return false;
                }

                bool callerIsSuper = string.Equals(caller.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase);
                bool callerIsAdmin = string.Equals(caller.Role, SubscriptionRoles.Admin, StringComparison.OrdinalIgnoreCase);

                if (string.Equals(target.Role, SubscriptionRoles.Admin, StringComparison.OrdinalIgnoreCase))
                {
                    if (!callerIsSuper)
                    {
                        AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "REENABLE_LOCKED_ACCOUNT", target.AccountId, "DENY",
                            "Super Admin Exclusive Re-Enable Rule", "Non-SuperAdmin attempted to re-enable a permanently disabled Admin account");
                        message = "Only a Super Admin account can re-enable a permanently disabled Admin account.";
                        return false;
                    }
                }
                else if (string.Equals(target.Role, SubscriptionRoles.StandardUser, StringComparison.OrdinalIgnoreCase))
                {
                    if (!callerIsSuper)
                    {
                        if (!callerIsAdmin)
                        {
                            AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "REENABLE_LOCKED_ACCOUNT", target.AccountId, "DENY",
                                "Role Boundary", "Standard User attempted to re-enable a disabled account");
                            message = "Standard Users cannot re-enable disabled accounts.";
                            return false;
                        }
                        PermissionDecisionResult dec = EvaluateAccessUnlocked(effTok, _store.SubscriptionId, PermissionCatalog.AdminAccountsManage, PermissionVerbs.Manage);
                        if (!dec.Allowed)
                        {
                            AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "REENABLE_LOCKED_ACCOUNT", target.AccountId, "DENY",
                                dec.DecisionSource, dec.PlainExplanation);
                            message = dec.PlainExplanation;
                            return false;
                        }
                    }
                }
                else if (!callerIsSuper)
                {
                    message = "Only a Super Admin can modify Super Admin lock states.";
                    return false;
                }

                if (!VerifyCallerReauthenticationUnlocked(caller, callerReauthPassword, callerVerifiedWindowsSid))
                {
                    AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "REENABLE_LOCKED_ACCOUNT", target.AccountId, "DENY",
                        "Reauthentication Required", "Failed caller reauthentication before re-enabling disabled account [REDACTED]");
                    message = "Reauthentication required: enter your current password to re-enable a locked account.";
                    return false;
                }

                if (target.Status != AccountLifecycleStates.Active)
                {
                    string seatErr;
                    if (!CheckSeatCapacityForAdditionUnlocked(target.Role, null, out seatErr))
                    {
                        AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "REENABLE_LOCKED_ACCOUNT", target.AccountId, "DENY",
                            "Transactional Seat Check", seatErr);
                        message = seatErr;
                        return false;
                    }
                }

                PasswordAccountVerifierRecord ver = GetOrCreatePasswordVerifierUnlocked(target.AccountId);
                ver.PermanentlyDisabledByBruteForce = false;
                ver.ConsecutiveFailedAttempts = 0;
                ver.NextAllowedAttemptUtcIso = "";
                target.Status = AccountLifecycleStates.Active;
                target.SuspendedReason = "";

                AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "REENABLE_LOCKED_ACCOUNT", target.AccountId, "ALLOW",
                    callerIsSuper ? "Super Admin Reauthenticated Unlock" : "Delegated Admin Reauthenticated Unlock",
                    "Re-enabled locked " + target.Role + " account '" + target.Username + "' and reset brute-force counters");
                PersistSplitDatabasesUnlocked("rbac:reenable-locked", true, true);
                message = "Re-enabled " + target.Role + " account '" + target.Username + "'.";
                return true;
            }
        }

        /// <summary>
        /// Enforces the exact Password Management Permission Hierarchy on the backend:
        /// - Owner (Super Admin under Owner License) &amp; Super Admin: set, change, or reset passwords for ANY account in the subscription.
        /// - Admin: change/reset THEIR OWN password and passwords belonging to STANDARD USERS ONLY (cannot modify other Admin or Super Admin credentials!).
        /// - Standard User: change THEIR OWN password ONLY.
        /// Always requires caller reauthentication and immediately invalidates all existing sessions for the target account.
        /// </summary>
        public bool AdminOrSelfSetAccountPassword(
            string callerToken,
            string callerReauthPassword,
            string callerVerifiedWindowsSid,
            string targetAccountIdOptional,
            string newPassword,
            out string refreshedSelfSessionToken,
            out string message)
        {
            refreshedSelfSessionToken = "";
            lock (_syncLock)
            {
                string effTok = ResolveEffectiveTokenUnlocked(callerToken);
                SubscriptionAccountRecord caller;
                AccountSessionRecord sess;
                if (!TryResolveAuthenticatedCallerUnlocked(effTok, out caller, out sess, out message)) return false;

                SubscriptionAccountRecord target = string.IsNullOrWhiteSpace(targetAccountIdOptional)
                    ? caller
                    : FindAccountByIdUnlocked(targetAccountIdOptional);
                if (target == null || target.Status == AccountLifecycleStates.Removed)
                {
                    message = "Target account not found.";
                    return false;
                }

                string hierarchyErr;
                if (!AuthorizeCredentialModificationHierarchyUnlocked(effTok, caller, target, "SET_OR_RESET_PASSWORD", out hierarchyErr))
                {
                    message = hierarchyErr;
                    return false;
                }

                if (!VerifyCallerReauthenticationUnlocked(caller, callerReauthPassword, callerVerifiedWindowsSid))
                {
                    AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "SET_OR_RESET_PASSWORD", target.AccountId, "DENY",
                        "Reauthentication Required", "Caller failed reauthentication before credential change [REDACTED]");
                    message = "Reauthentication required: enter your current password to confirm this credential change.";
                    return false;
                }

                string pwErr;
                if (!ValidatePasswordPolicy(newPassword, out pwErr))
                {
                    message = pwErr;
                    return false;
                }

                PasswordAccountVerifierRecord targetVer = GetOrCreatePasswordVerifierUnlocked(target.AccountId);
                byte[] salt;
                byte[] hash;
                HashPasswordPbkdf2Sha512(newPassword, DefaultPbkdf2Iterations, out salt, out hash);
                targetVer.PasswordSaltBase64 = Convert.ToBase64String(salt);
                targetVer.PasswordHashSha512Base64 = Convert.ToBase64String(hash);
                targetVer.Pbkdf2Iterations = DefaultPbkdf2Iterations;
                targetVer.LastPasswordChangedUtcIso = NowUtc().ToString("o", CultureInfo.InvariantCulture);
                if (!targetVer.PermanentlyDisabledByBruteForce)
                {
                    targetVer.ConsecutiveFailedAttempts = 0;
                    targetVer.NextAllowedAttemptUtcIso = "";
                }

                // Invalidate ALL existing sessions for the target account immediately upon password change/reset!
                bool isSelf = string.Equals(caller.AccountId, target.AccountId, StringComparison.OrdinalIgnoreCase);
                RevokeAllSessionsForAccountUnlocked(target.AccountId, isSelf ? "Own password changed" : ("Password reset by " + caller.Username));

                if (isSelf)
                {
                    refreshedSelfSessionToken = IssueSessionUnlocked(caller, sess.MfaVerified, sess.IsPlatformOwnerSession);
                    if (string.Equals(_activeLocalDesktopSessionToken, effTok, StringComparison.Ordinal))
                    {
                        _activeLocalDesktopSessionToken = refreshedSelfSessionToken;
                    }
                }

                AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role,
                    isSelf ? "CHANGE_OWN_PASSWORD" : "ADMIN_RESET_PASSWORD",
                    target.AccountId, "ALLOW",
                    isSelf ? "Reauthenticated Self Password Change" : ("Reauthenticated " + caller.Role + " Reset"),
                    "Updated PBKDF2-HMAC-SHA-512 (600k) password verifier in PQC Password DB and invalidated existing sessions for '" + target.Username + "' [secrets REDACTED]");
                PersistSplitDatabasesUnlocked("rbac:password-reset", true, true);
                message = isSelf
                    ? "Updated your password and rotated active session token (all prior sessions invalidated)."
                    : ("Reset password for '" + target.Username + "' and invalidated all existing sessions.");
                return true;
            }
        }

        private bool AuthorizeCredentialModificationHierarchyUnlocked(
            string effTok,
            SubscriptionAccountRecord caller,
            SubscriptionAccountRecord target,
            string auditAction,
            out string denyMessage)
        {
            denyMessage = "";
            bool isSelf = string.Equals(caller.AccountId, target.AccountId, StringComparison.OrdinalIgnoreCase);
            if (isSelf) return true;

            if (string.Equals(caller.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (string.Equals(caller.Role, SubscriptionRoles.Admin, StringComparison.OrdinalIgnoreCase))
            {
                // Strict Rule: Admins can reset their own password and Standard Users ONLY — NEVER another Admin or Super Admin!
                if (!string.Equals(target.Role, SubscriptionRoles.StandardUser, StringComparison.OrdinalIgnoreCase))
                {
                    denyMessage = "Admins may only reset their own password or passwords belonging to Standard Users (cannot modify other Admin or Super Admin credentials).";
                    AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, auditAction, target.AccountId, "DENY",
                        "Password Management Hierarchy", denyMessage);
                    return false;
                }
                PermissionDecisionResult dec = EvaluateAccessUnlocked(effTok, _store.SubscriptionId, PermissionCatalog.AdminAccountsManage, PermissionVerbs.Manage);
                if (!dec.Allowed)
                {
                    denyMessage = dec.PlainExplanation;
                    AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, auditAction, target.AccountId, "DENY",
                        dec.DecisionSource, denyMessage);
                    return false;
                }
                return true;
            }

            denyMessage = "Standard Users can only change or recover their own password.";
            AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, auditAction, target.AccountId, "DENY",
                "Standard User Role Boundary", denyMessage);
            return false;
        }

        private bool VerifyCallerReauthenticationUnlocked(
            SubscriptionAccountRecord caller,
            string candidatePassword,
            string verifiedWindowsSid)
        {
            if (caller == null) return false;
            if (!string.IsNullOrEmpty(candidatePassword) && VerifyAccountPasswordUnlocked(caller, candidatePassword))
            {
                return true;
            }
            if (!string.IsNullOrWhiteSpace(verifiedWindowsSid) &&
                !string.IsNullOrWhiteSpace(caller.LinkedWindowsSid) &&
                string.Equals(caller.LinkedWindowsSid, verifiedWindowsSid.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
            return false;
        }

        public bool ConfigureAccountRecoveryChannels(
            string callerToken,
            string callerReauthPassword,
            string callerVerifiedWindowsSid,
            string targetAccountIdOptional,
            string emailAddressOptional,
            bool markEmailVerified,
            string linkedDiscordUserIdOptional,
            string linkedDiscordChannelIdOptional,
            bool enableDiscordRecovery,
            out string message)
        {
            lock (_syncLock)
            {
                string effTok = ResolveEffectiveTokenUnlocked(callerToken);
                SubscriptionAccountRecord caller;
                AccountSessionRecord sess;
                if (!TryResolveAuthenticatedCallerUnlocked(effTok, out caller, out sess, out message)) return false;

                SubscriptionAccountRecord target = string.IsNullOrWhiteSpace(targetAccountIdOptional)
                    ? caller
                    : FindAccountByIdUnlocked(targetAccountIdOptional);
                if (target == null || target.Status == AccountLifecycleStates.Removed)
                {
                    message = "Target account not found.";
                    return false;
                }

                string hierarchyErr;
                if (!AuthorizeCredentialModificationHierarchyUnlocked(effTok, caller, target, "CONFIGURE_RECOVERY_CHANNELS", out hierarchyErr))
                {
                    message = hierarchyErr;
                    return false;
                }
                if (!VerifyCallerReauthenticationUnlocked(caller, callerReauthPassword, callerVerifiedWindowsSid))
                {
                    AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "CONFIGURE_RECOVERY_CHANNELS", target.AccountId, "DENY",
                        "Reauthentication Required", "Caller failed reauthentication before recovery channel update [REDACTED]");
                    message = "Reauthentication required: enter your current password before updating recovery channels.";
                    return false;
                }

                if (emailAddressOptional != null)
                {
                    string cleanEmail = InputSecurityGuard.SanitizeBoundedText(emailAddressOptional.Trim(), 120, false);
                    target.Email = cleanEmail;
                    target.EmailVerified = !string.IsNullOrEmpty(cleanEmail) &&
                                           cleanEmail.IndexOf('@') > 0 &&
                                           !cleanEmail.EndsWith("@subscription.local", StringComparison.OrdinalIgnoreCase) &&
                                           markEmailVerified;
                }

                if (linkedDiscordUserIdOptional != null)
                {
                    target.LinkedDiscordUserId = SanitizeDigitsOnly(linkedDiscordUserIdOptional, 32);
                }
                if (linkedDiscordChannelIdOptional != null)
                {
                    target.LinkedDiscordChannelId = SanitizeDigitsOnly(linkedDiscordChannelIdOptional, 32);
                }
                target.DiscordRecoveryEnabled = enableDiscordRecovery;

                AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "CONFIGURE_RECOVERY_CHANNELS", target.AccountId, "ALLOW",
                    "Reauthenticated Channel Update",
                    string.Format(CultureInfo.InvariantCulture, "Updated recovery channels for '{0}' (EmailVerified={1}, DiscordRecovery={2})",
                        target.Username, target.EmailVerified, target.DiscordRecoveryEnabled));
                PersistSplitDatabasesUnlocked("rbac:recovery-channels", true, false);
                message = "Updated verified recovery channels for '" + target.Username + "'.";
                return true;
            }
        }

        /// <summary>
        /// Issues a cryptographically random, single-use, 15-minute recovery token scoped strictly to the target account
        /// and delivers it over that account's verified Email or linked Discord channel.
        /// </summary>
        public bool RequestAccountPasswordRecoveryToken(
            string usernameOrEmail,
            string channel,
            out string deliverySummary,
            out string errorMessage)
        {
            deliverySummary = "";
            errorMessage = "";
            string normChannel = (channel ?? "").Trim().ToUpperInvariant();
            if (normChannel != "EMAIL" && normChannel != "DISCORD")
            {
                errorMessage = "Select a valid secure recovery channel (EMAIL or DISCORD).";
                return false;
            }

            SubscriptionAccountRecord target;
            string rawToken;
            string targetEmail;
            string targetDiscordUser;
            string targetDiscordChannel;
            string targetUsername;

            lock (_syncLock)
            {
                ExpireStaleRecoveryTokensUnlocked();
                target = FindAccountByUsernameUnlocked(usernameOrEmail);
                if (target == null || target.Status == AccountLifecycleStates.Removed)
                {
                    AppendAuditUnlocked("ANONYMOUS", usernameOrEmail ?? "?", "NONE", "REQUEST_PASSWORD_RECOVERY", usernameOrEmail ?? "?", "DENY",
                        "Account Lookup", "Recovery requested for unknown account");
                    errorMessage = "Account recovery channel is unavailable or not verified for the specified account.";
                    return false;
                }

                PasswordAccountVerifierRecord ver = GetOrCreatePasswordVerifierUnlocked(target.AccountId);
                if (!string.Equals(target.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase) &&
                    (ver.PermanentlyDisabledByBruteForce || target.Status == AccountLifecycleStates.DisabledLockout))
                {
                    AppendAuditUnlocked(target.AccountId, target.Username, target.Role, "REQUEST_PASSWORD_RECOVERY", target.AccountId, "DENY",
                        "Permanent Brute-Force Lockout", "Blocked self-recovery on permanently disabled account (elevated re-enable required)");
                    errorMessage = "This account is permanently disabled after 12 failed attempts and must be re-enabled by an elevated administrator.";
                    return false;
                }

                if (normChannel == "EMAIL")
                {
                    if (!target.EmailVerified || string.IsNullOrWhiteSpace(target.Email) ||
                        target.Email.EndsWith("@subscription.local", StringComparison.OrdinalIgnoreCase))
                    {
                        AppendAuditUnlocked(target.AccountId, target.Username, target.Role, "REQUEST_PASSWORD_RECOVERY", target.AccountId, "DENY",
                            "Verified Email Gate", "Account does not have a verified recovery email configured");
                        errorMessage = "Account '" + target.Username + "' does not have a verified email address configured for recovery.";
                        return false;
                    }
                    if (_emergencyAlerts == null)
                    {
                        errorMessage = "Encrypted SMTP dispatcher is not available.";
                        return false;
                    }
                }
                else
                {
                    if (!target.DiscordRecoveryEnabled)
                    {
                        AppendAuditUnlocked(target.AccountId, target.Username, target.Role, "REQUEST_PASSWORD_RECOVERY", target.AccountId, "DENY",
                            "Linked Discord Gate", "Account does not have Discord recovery linked/enabled");
                        errorMessage = "Account '" + target.Username + "' does not have a linked Discord recovery channel enabled.";
                        return false;
                    }
                    if (_discordBot == null)
                    {
                        errorMessage = "Encrypted Discord Bot bridge is not available.";
                        return false;
                    }
                }

                // Invalidate any prior unused tokens for this account & channel before issuing a single fresh 15-minute token
                for (int i = 0; i < _passwordStore.RecoveryTokens.Count; i++)
                {
                    PasswordRecoveryTokenRecord old = _passwordStore.RecoveryTokens[i];
                    if (old != null && !old.Used &&
                        string.Equals(old.TargetAccountId, target.AccountId, StringComparison.OrdinalIgnoreCase) &&
                        string.Equals(old.Channel, normChannel, StringComparison.OrdinalIgnoreCase))
                    {
                        old.Used = true;
                        old.UsedUtcIso = NowUtc().ToString("o", CultureInfo.InvariantCulture);
                    }
                }

                rawToken = "WSPCREC-" + GenerateRandomHex(16);
                DateTime now = NowUtc();
                _passwordStore.RecoveryTokens.Add(new PasswordRecoveryTokenRecord
                {
                    TokenId = "RTK-" + GenerateRandomHex(6),
                    TargetAccountId = target.AccountId,
                    Channel = normChannel,
                    TokenSha384Hex = ComputeSha384Hex(Encoding.UTF8.GetBytes(rawToken)),
                    IssuedUtcIso = now.ToString("o", CultureInfo.InvariantCulture),
                    ExpiresUtcIso = now.AddMinutes(RecoveryTokenValidityMinutes).ToString("o", CultureInfo.InvariantCulture),
                    Used = false
                });

                targetEmail = target.Email;
                targetDiscordUser = target.LinkedDiscordUserId;
                targetDiscordChannel = target.LinkedDiscordChannelId;
                targetUsername = target.Username;

                PersistSplitDatabasesUnlocked("rbac:issue-recovery-token", false, true);
            }

            string subject = "[WinSecurePC Security] Single-Use Password Recovery Token for '" + targetUsername + "'";
            string body = string.Format(CultureInfo.InvariantCulture,
                "WINSECUREPC ACCOUNT-SCOPED PASSWORD RECOVERY\r\n" +
                "Account:     {0}\r\n" +
                "Recovery Token (Single-Use · Expires in {1} Minutes):\r\n" +
                "{2}\r\n\r\n" +
                "This token can ONLY reset account '{0}' and expires automatically after 15 minutes or 1 use.",
                targetUsername,
                RecoveryTokenValidityMinutes,
                rawToken);

            string dispatchDetail;
            bool sent = normChannel == "EMAIL"
                ? _emergencyAlerts.SendAccountSpecificEmail(targetEmail, subject, body, out dispatchDetail)
                : _discordBot.SendAccountSpecificRecoveryMessage(targetDiscordChannel, targetDiscordUser, subject, body, out dispatchDetail);

            lock (_syncLock)
            {
                if (!sent)
                {
                    // Revoke undelivered token immediately so no dangling active token remains
                    string tokHash = ComputeSha384Hex(Encoding.UTF8.GetBytes(rawToken));
                    for (int i = 0; i < _passwordStore.RecoveryTokens.Count; i++)
                    {
                        if (ConstantTimeHexEquals(_passwordStore.RecoveryTokens[i].TokenSha384Hex, tokHash))
                        {
                            _passwordStore.RecoveryTokens[i].Used = true;
                        }
                    }
                    AppendAuditUnlocked(target.AccountId, target.Username, target.Role, "REQUEST_PASSWORD_RECOVERY", target.AccountId, "DENY",
                        normChannel + " Dispatch Failed", dispatchDetail ?? "Transport error");
                    PersistSplitDatabasesUnlocked("rbac:revoke-undelivered-token", false, true);
                    errorMessage = dispatchDetail;
                    return false;
                }

                AppendAuditUnlocked(target.AccountId, target.Username, target.Role, "REQUEST_PASSWORD_RECOVERY", target.AccountId, "ALLOW",
                    normChannel + " Verified Channel", "Dispatched single-use 15-minute recovery token for '" + target.Username + "' [token REDACTED]");
                PersistSplitDatabasesUnlocked("rbac:audit-recovery-sent", true, false);
                deliverySummary = "Sent single-use 15-minute recovery token via " + normChannel + " for account '" + target.Username + "'.";
                return true;
            }
        }

        /// <summary>
        /// Redeems an account-scoped, single-use, 15-minute recovery token to reset ONLY that associated account's password
        /// and invalidate all existing sessions.
        /// </summary>
        public bool RedeemAccountPasswordRecoveryToken(
            string usernameOrEmail,
            string rawRecoveryToken,
            string newPassword,
            out string message)
        {
            lock (_syncLock)
            {
                ExpireStaleRecoveryTokensUnlocked();
                SubscriptionAccountRecord target = FindAccountByUsernameUnlocked(usernameOrEmail);
                if (target == null || target.Status == AccountLifecycleStates.Removed || string.IsNullOrWhiteSpace(rawRecoveryToken))
                {
                    AppendAuditUnlocked("ANONYMOUS", usernameOrEmail ?? "?", "NONE", "REDEEM_PASSWORD_RECOVERY", usernameOrEmail ?? "?", "DENY",
                        "Recovery Token Validation", "Invalid account or empty recovery token [REDACTED]");
                    message = "Invalid, expired, or already-used recovery token.";
                    return false;
                }

                PasswordAccountVerifierRecord ver = GetOrCreatePasswordVerifierUnlocked(target.AccountId);
                if (!string.Equals(target.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase) &&
                    (ver.PermanentlyDisabledByBruteForce || target.Status == AccountLifecycleStates.DisabledLockout))
                {
                    AppendAuditUnlocked(target.AccountId, target.Username, target.Role, "REDEEM_PASSWORD_RECOVERY", target.AccountId, "DENY",
                        "Permanent Brute-Force Lockout", "Blocked token recovery on permanently disabled account");
                    message = "Account is permanently disabled after 12 failed attempts; an elevated administrator must re-enable it.";
                    return false;
                }

                string candidateHash = ComputeSha384Hex(Encoding.UTF8.GetBytes(rawRecoveryToken.Trim()));
                PasswordRecoveryTokenRecord matched = null;
                for (int i = 0; i < _passwordStore.RecoveryTokens.Count; i++)
                {
                    PasswordRecoveryTokenRecord rec = _passwordStore.RecoveryTokens[i];
                    if (rec != null && ConstantTimeHexEquals(rec.TokenSha384Hex, candidateHash))
                    {
                        matched = rec;
                        break;
                    }
                }

                if (matched == null || matched.Used)
                {
                    AppendAuditUnlocked(target.AccountId, target.Username, target.Role, "REDEEM_PASSWORD_RECOVERY", target.AccountId, "DENY",
                        "Single-Use Token Check", "Unknown or already-used recovery token [REDACTED]");
                    message = "Invalid, expired, or already-used recovery token.";
                    return false;
                }

                if (!string.Equals(matched.TargetAccountId, target.AccountId, StringComparison.OrdinalIgnoreCase))
                {
                    AppendAuditUnlocked(target.AccountId, target.Username, target.Role, "REDEEM_PASSWORD_RECOVERY", target.AccountId, "DENY",
                        "Account-Scoped Recovery Boundary", "Attempted cross-account redemption of recovery token [REDACTED]");
                    message = "Recovery token is strictly bound to another account and cannot be used here.";
                    return false;
                }

                DateTime? expUtc = ParseNullableIsoUtc(matched.ExpiresUtcIso);
                if (!expUtc.HasValue || NowUtc() > expUtc.Value)
                {
                    matched.Used = true;
                    AppendAuditUnlocked(target.AccountId, target.Username, target.Role, "REDEEM_PASSWORD_RECOVERY", target.AccountId, "DENY",
                        "Token Expiration Gate", "Expired recovery token rejected [REDACTED]");
                    PersistSplitDatabasesUnlocked("rbac:expire-recovery-token", true, true);
                    message = "Recovery token has expired (15-minute limit). Request a new token.";
                    return false;
                }

                string pwErr;
                if (!ValidatePasswordPolicy(newPassword, out pwErr))
                {
                    message = pwErr;
                    return false;
                }

                matched.Used = true;
                matched.UsedUtcIso = NowUtc().ToString("o", CultureInfo.InvariantCulture);

                byte[] salt;
                byte[] hash;
                HashPasswordPbkdf2Sha512(newPassword, DefaultPbkdf2Iterations, out salt, out hash);
                ver.PasswordSaltBase64 = Convert.ToBase64String(salt);
                ver.PasswordHashSha512Base64 = Convert.ToBase64String(hash);
                ver.Pbkdf2Iterations = DefaultPbkdf2Iterations;
                ver.LastPasswordChangedUtcIso = matched.UsedUtcIso;
                ver.ConsecutiveFailedAttempts = 0;
                ver.NextAllowedAttemptUtcIso = "";

                RevokeAllSessionsForAccountUnlocked(target.AccountId, "Password reset via " + matched.Channel + " recovery token");

                AppendAuditUnlocked(target.AccountId, target.Username, target.Role, "REDEEM_PASSWORD_RECOVERY", target.AccountId, "ALLOW",
                    matched.Channel + " Single-Use Token Verified",
                    "Reset password for '" + target.Username + "' and invalidated all existing sessions [secrets REDACTED]");
                PersistSplitDatabasesUnlocked("rbac:redeem-recovery-token", true, true);
                message = "Password reset completed for '" + target.Username + "'. All prior sessions have been invalidated.";
                return true;
            }
        }

        /// <summary>
        /// Emergency Fail-Safe Account Recovery requiring BOTH:
        /// 1. Validated active licensing credentials (Customer ID + Post-Quantum License Key on this machine), AND
        /// 2. Independent Ownership Proof via the 120-letter Elliptic-Curve Super Admin Recovery Key.
        /// Restricted strictly to resetting the specified target account and invalidating its existing sessions.
        /// </summary>
        public bool EmergencyLicenseAndOwnershipPasswordRecovery(
            string targetUsername,
            string customerId,
            string activeLicenseKeyOrBundle,
            string superAdmin120LetterEcRecoveryKey,
            string newPassword,
            out string message)
        {
            lock (_syncLock)
            {
                SubscriptionAccountRecord target = FindAccountByUsernameUnlocked(targetUsername);
                if (target == null || target.Status == AccountLifecycleStates.Removed)
                {
                    AppendAuditUnlocked("ANONYMOUS", targetUsername ?? "?", "NONE", "EMERGENCY_LICENSE_RECOVERY", targetUsername ?? "?", "DENY",
                        "Account Check", "Unknown target account for emergency license recovery");
                    message = "Emergency recovery failed: verify target account, active license credentials, and 120-letter Super Admin recovery key.";
                    return false;
                }

                if (_licenseManager == null || !_licenseManager.VerifyActiveLicenseOwnershipProof(customerId, activeLicenseKeyOrBundle))
                {
                    AppendAuditUnlocked(target.AccountId, target.Username, target.Role, "EMERGENCY_LICENSE_RECOVERY", target.AccountId, "DENY",
                        "License Ownership Gate", "Active license Customer ID or ML-DSA-87 license key proof did not match [REDACTED]");
                    message = "Emergency recovery denied: Customer ID or License Key does not match the active validated license on this host.";
                    return false;
                }

                SubscriptionAccountRecord ownerSuper = FindPrimaryRecoveryKeySuperAdminUnlocked();
                if (ownerSuper == null)
                {
                    message = "Emergency recovery denied: no Super Admin recovery key is enrolled on this installation.";
                    return false;
                }
                PasswordAccountVerifierRecord superVer = GetOrCreatePasswordVerifierUnlocked(ownerSuper.AccountId);
                string recCooldownMsg;
                if (!CheckBruteForcePreGateUnlocked(ownerSuper, superVer, "EMERGENCY_LICENSE_RECOVERY", out recCooldownMsg))
                {
                    message = recCooldownMsg;
                    return false;
                }
                int requiredLetters = (superVer != null && superVer.ActiveRecoveryKeyLetterCount > 0)
                    ? superVer.ActiveRecoveryKeyLetterCount
                    : ((superVer != null && !string.IsNullOrEmpty(superVer.ActiveRecoveryKeyHashSha512Base64)) ? 30 : PqcIsolatedDatabaseVault.SuperAdminRecoveryKeyLetterCount);

                string normalizedRecoveryLetters = "";
                string extractedFormatted;
                bool formatOk = false;
                if (requiredLetters == PqcIsolatedDatabaseVault.SuperAdminRecoveryKeyLetterCount)
                {
                    formatOk = PqcIsolatedDatabaseVault.TryExtract120LetterRecoveryKeyFromCertificateOrInput(
                        superAdmin120LetterEcRecoveryKey,
                        out extractedFormatted,
                        out normalizedRecoveryLetters);
                }
                else
                {
                    formatOk = PqcIsolatedDatabaseVault.TryNormalizeExactLetterRecoveryKey(
                        superAdmin120LetterEcRecoveryKey,
                        requiredLetters,
                        out normalizedRecoveryLetters);
                }

                if (!formatOk)
                {
                    AppendAuditUnlocked(target.AccountId, target.Username, target.Role, "EMERGENCY_LICENSE_RECOVERY", target.AccountId, "DENY",
                        "120-Letter EC Recovery Key Format", "Recovery key was not " + requiredLetters + " letters A-Z [REDACTED]");
                    message = "Emergency recovery denied: Super Admin recovery key must be " + requiredLetters + " letters (A–Z).";
                    return false;
                }

                if (!VerifyRecoveryKeyVerifierUnlocked(superVer, normalizedRecoveryLetters))
                {
                    // Apply Super Admin exponential delay against brute-forcing the emergency recovery endpoint too!
                    string unusedDelayMsg;
                    RecordFailedAuthenticationAttemptUnlocked(ownerSuper, GetOrCreatePasswordVerifierUnlocked(ownerSuper.AccountId),
                        "Invalid 120-letter EC recovery key during emergency license recovery [REDACTED]", out unusedDelayMsg);
                    message = "Emergency recovery denied: invalid Super Admin recovery key.";
                    return false;
                }

                string pwErr;
                if (!ValidatePasswordPolicy(newPassword, out pwErr))
                {
                    message = pwErr;
                    return false;
                }

                // Issue & immediately consume a single-use audit-tracked LICENSE_FAILSAFE token scoped strictly to target.AccountId
                DateTime now = NowUtc();
                string oneTimeTok = "WSPCREC-LIC-" + GenerateRandomHex(16);
                _passwordStore.RecoveryTokens.Add(new PasswordRecoveryTokenRecord
                {
                    TokenId = "RTK-LIC-" + GenerateRandomHex(6),
                    TargetAccountId = target.AccountId,
                    Channel = "LICENSE_FAILSAFE",
                    TokenSha384Hex = ComputeSha384Hex(Encoding.UTF8.GetBytes(oneTimeTok)),
                    IssuedUtcIso = now.ToString("o", CultureInfo.InvariantCulture),
                    ExpiresUtcIso = now.AddMinutes(5).ToString("o", CultureInfo.InvariantCulture),
                    Used = true,
                    UsedUtcIso = now.ToString("o", CultureInfo.InvariantCulture)
                });

                PasswordAccountVerifierRecord targetVer = GetOrCreatePasswordVerifierUnlocked(target.AccountId);
                byte[] salt;
                byte[] hash;
                HashPasswordPbkdf2Sha512(newPassword, DefaultPbkdf2Iterations, out salt, out hash);
                targetVer.PasswordSaltBase64 = Convert.ToBase64String(salt);
                targetVer.PasswordHashSha512Base64 = Convert.ToBase64String(hash);
                targetVer.Pbkdf2Iterations = DefaultPbkdf2Iterations;
                targetVer.LastPasswordChangedUtcIso = now.ToString("o", CultureInfo.InvariantCulture);
                targetVer.ConsecutiveFailedAttempts = 0;
                targetVer.NextAllowedAttemptUtcIso = "";
                superVer.ConsecutiveFailedAttempts = 0;
                superVer.NextAllowedAttemptUtcIso = "";
                if (targetVer.PermanentlyDisabledByBruteForce)
                {
                    targetVer.PermanentlyDisabledByBruteForce = false;
                    target.Status = AccountLifecycleStates.Active;
                    target.SuspendedReason = "";
                }

                RevokeAllSessionsForAccountUnlocked(target.AccountId, "Emergency license + 120-letter EC recovery key reset");

                AppendAuditUnlocked(ownerSuper.AccountId, ownerSuper.Username, ownerSuper.Role, "EMERGENCY_LICENSE_RECOVERY", target.AccountId, "ALLOW",
                    "Validated License + 120-Letter EC Recovery Key",
                    "Emergency password recovery completed solely for '" + target.Username + "' and invalidated existing sessions [secrets REDACTED]");
                PersistSplitDatabasesUnlocked("rbac:emergency-license-recovery", true, true);
                message = "Emergency license + 120-letter recovery key reset completed for '" + target.Username + "'. Existing sessions invalidated.";
                return true;
            }
        }

        private SubscriptionAccountRecord FindPrimaryRecoveryKeySuperAdminUnlocked()
        {
            for (int i = 0; i < _store.Accounts.Count; i++)
            {
                SubscriptionAccountRecord a = _store.Accounts[i];
                if (a != null && a.Status == AccountLifecycleStates.Active &&
                    string.Equals(a.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase))
                {
                    PasswordAccountVerifierRecord v = FindPasswordVerifierUnlocked(a.AccountId);
                    if (v != null && !string.IsNullOrEmpty(v.ActiveRecoveryKeyHashSha512Base64)) return a;
                }
            }
            return FindFirstActiveSuperAdminUnlocked();
        }

        private static bool VerifyRecoveryKeyVerifierUnlocked(PasswordAccountVerifierRecord ver, string normalizedLetters)
        {
            if (ver == null || string.IsNullOrEmpty(normalizedLetters) ||
                string.IsNullOrEmpty(ver.ActiveRecoveryKeySaltBase64) ||
                string.IsNullOrEmpty(ver.ActiveRecoveryKeyHashSha512Base64))
            {
                return false;
            }
            try
            {
                byte[] salt = Convert.FromBase64String(ver.ActiveRecoveryKeySaltBase64);
                byte[] expected = Convert.FromBase64String(ver.ActiveRecoveryKeyHashSha512Base64);
                int iters = ver.RecoveryKeyPbkdf2Iterations >= 100000 ? ver.RecoveryKeyPbkdf2Iterations : DefaultPbkdf2Iterations;
                byte[] actual = DerivePbkdf2HmacSha512(Encoding.UTF8.GetBytes(normalizedLetters), salt, iters, expected.Length);
                return ConstantTimeBytesEquals(expected, actual);
            }
            catch
            {
                return false;
            }
        }

        private void ExpireStaleRecoveryTokensUnlocked()
        {
            if (_passwordStore == null || _passwordStore.RecoveryTokens == null) return;
            DateTime now = NowUtc();
            for (int i = _passwordStore.RecoveryTokens.Count - 1; i >= 0; i--)
            {
                PasswordRecoveryTokenRecord r = _passwordStore.RecoveryTokens[i];
                if (r == null)
                {
                    _passwordStore.RecoveryTokens.RemoveAt(i);
                    continue;
                }
                DateTime? exp = ParseNullableIsoUtc(r.ExpiresUtcIso);
                if (exp.HasValue && (now - exp.Value).TotalHours > 24.0)
                {
                    _passwordStore.RecoveryTokens.RemoveAt(i);
                }
            }
        }

        private static bool ValidatePasswordPolicy(string candidate, out string error)
        {
            error = "";
            if (string.IsNullOrWhiteSpace(candidate) || candidate.Length < 10)
            {
                error = "Password must be at least 10 characters long.";
                return false;
            }
            if (candidate.Length > InputSecurityGuard.MaxPasswordFieldLength)
            {
                error = "Password exceeds maximum permitted length.";
                return false;
            }
            string ctrlErr;
            if (InputSecurityGuard.ContainsDangerousControlOrBidi(candidate, false, out ctrlErr))
            {
                error = "Password contains illegal control characters.";
                return false;
            }
            return true;
        }

        private static string SanitizeDigitsOnly(string raw, int maxLen)
        {
            if (string.IsNullOrWhiteSpace(raw)) return "";
            StringBuilder sb = new StringBuilder(maxLen);
            for (int i = 0; i < raw.Length && sb.Length < maxLen; i++)
            {
                if (char.IsDigit(raw[i])) sb.Append(raw[i]);
            }
            return sb.ToString();
        }

        /// <summary>
        /// Separate Platform Owner session elevation (strictly outside customer accounts and seat counts).
        /// In strict mandatory authentication mode, requires an authenticated Owner License Super Admin caller session!
        /// </summary>
        public bool EstablishPlatformOwnerSession(out string platformOwnerToken, out string message)
        {
            return EstablishPlatformOwnerSession("", out platformOwnerToken, out message);
        }

        public bool EstablishPlatformOwnerSession(string callerSessionToken, out string platformOwnerToken, out string message)
        {
            platformOwnerToken = "";
            lock (_syncLock)
            {
                if (_licenseManager == null || _licenseManager.GetStatusSnapshot().TierLevel < 4)
                {
                    AppendAuditUnlocked("CUSTOMER", "unauthorized", "NONE", "PLATFORM_OWNER_AUTH", "PLATFORM", "DENY",
                        "Platform Boundary", "Customer account attempted Platform Owner elevation");
                    message = "Platform Owner authority denied: customer accounts have no platform-wide authority.";
                    return false;
                }

                if (IsStrictMandatoryAuthModeUnlocked())
                {
                    string effTok = ResolveEffectiveTokenUnlocked(callerSessionToken);
                    SubscriptionAccountRecord caller;
                    AccountSessionRecord sess;
                    string authErr;
                    if (!TryResolveAuthenticatedCallerUnlocked(effTok, out caller, out sess, out authErr) ||
                        !string.Equals(caller.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase))
                    {
                        AppendAuditUnlocked("ANONYMOUS", "unauthenticated", "NONE", "PLATFORM_OWNER_AUTH", "PLATFORM", "DENY",
                            "Mandatory Authentication Gate", "Unauthenticated caller attempted Platform Owner elevation");
                        message = "Sign in to your Owner Super Admin account first before elevating a Platform Owner management session.";
                        return false;
                    }
                }

                string rawTok = "WSPCSESS-" + GenerateRandomHex(32);
                string tokHash = ComputeSha384Hex(Encoding.UTF8.GetBytes(rawTok));
                DateTime now = NowUtc();
                AccountSessionRecord rec = new AccountSessionRecord
                {
                    SessionId = "SESS-PO-" + GenerateRandomHex(6),
                    TokenSha384Hex = tokHash,
                    SubscriptionId = "PLATFORM-GLOBAL",
                    AccountId = "PLATFORM-OWNER",
                    Username = "platform.owner",
                    Role = SubscriptionRoles.PlatformOwner,
                    IsPlatformOwnerSession = true,
                    MfaVerified = true,
                    CreatedUtcIso = now.ToString("o", CultureInfo.InvariantCulture),
                    ExpiresUtcIso = now.AddHours(8).ToString("o", CultureInfo.InvariantCulture),
                    LastActivityUtcIso = now.ToString("o", CultureInfo.InvariantCulture),
                    Revoked = false
                };
                _sessionsByTokenHash[tokHash] = rec;
                platformOwnerToken = rawTok;
                message = "Platform Owner session established.";
                return true;
            }
        }

        private string IssueSessionUnlocked(SubscriptionAccountRecord acc, bool mfaVerified, bool isPlatformOwner)
        {
            string rawTok = "WSPCSESS-" + GenerateRandomHex(32);
            string tokHash = ComputeSha384Hex(Encoding.UTF8.GetBytes(rawTok));
            DateTime now = NowUtc();
            AccountSessionRecord rec = new AccountSessionRecord
            {
                SessionId = "SESS-" + GenerateRandomHex(6),
                TokenSha384Hex = tokHash,
                SubscriptionId = acc.SubscriptionId,
                AccountId = acc.AccountId,
                Username = acc.Username,
                Role = acc.Role,
                IsPlatformOwnerSession = isPlatformOwner,
                MfaVerified = mfaVerified,
                CreatedUtcIso = now.ToString("o", CultureInfo.InvariantCulture),
                ExpiresUtcIso = now.AddHours(12).ToString("o", CultureInfo.InvariantCulture),
                LastActivityUtcIso = now.ToString("o", CultureInfo.InvariantCulture),
                Revoked = false
            };
            _sessionsByTokenHash[tokHash] = rec;
            return rawTok;
        }

        private AccountSessionRecord ResolveSessionByRawTokenUnlocked(string rawToken)
        {
            if (string.IsNullOrWhiteSpace(rawToken)) return null;
            string hash = ComputeSha384Hex(Encoding.UTF8.GetBytes(rawToken.Trim()));
            AccountSessionRecord s;
            if (!_sessionsByTokenHash.TryGetValue(hash, out s) || s == null || s.Revoked) return null;
            DateTime exp;
            if (DateTime.TryParse(s.ExpiresUtcIso, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out exp))
            {
                if (NowUtc() > exp.ToUniversalTime())
                {
                    s.Revoked = true;
                    s.RevokedReason = "Session expired";
                    return null;
                }
            }
            s.LastActivityUtcIso = NowUtc().ToString("o", CultureInfo.InvariantCulture);
            return s;
        }

        private void RevokeAllSessionsForAccountUnlocked(string accountId, string reason)
        {
            foreach (KeyValuePair<string, AccountSessionRecord> kv in _sessionsByTokenHash)
            {
                if (kv.Value != null && !kv.Value.Revoked &&
                    string.Equals(kv.Value.AccountId, accountId, StringComparison.OrdinalIgnoreCase))
                {
                    kv.Value.Revoked = true;
                    kv.Value.RevokedReason = reason ?? "Revoked";
                }
            }
        }

        public bool RevokeSession(string callerToken, string targetSessionId, out string message)
        {
            lock (_syncLock)
            {
                string effToken = ResolveEffectiveTokenUnlocked(callerToken);
                PermissionDecisionResult dec = EvaluateAccessUnlocked(effToken, _store.SubscriptionId, PermissionCatalog.AdminSessionsManage, PermissionVerbs.Manage);
                SubscriptionAccountRecord caller;
                AccountSessionRecord callerSess;
                string authErr;
                if (!TryResolveAuthenticatedCallerUnlocked(effToken, out caller, out callerSess, out authErr))
                {
                    message = authErr;
                    return false;
                }

                AccountSessionRecord found = null;
                foreach (KeyValuePair<string, AccountSessionRecord> kv in _sessionsByTokenHash)
                {
                    if (kv.Value != null && string.Equals(kv.Value.SessionId, targetSessionId, StringComparison.OrdinalIgnoreCase))
                    {
                        found = kv.Value;
                        break;
                    }
                }
                if (found == null)
                {
                    message = "Session not found.";
                    return false;
                }

                bool isSelfSession = string.Equals(found.AccountId, caller.AccountId, StringComparison.OrdinalIgnoreCase);
                if (!isSelfSession && !dec.Allowed)
                {
                    AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "REVOKE_SESSION", targetSessionId, "DENY",
                        dec.DecisionSource, dec.PlainExplanation);
                    message = dec.PlainExplanation;
                    return false;
                }
                if (!isSelfSession &&
                    string.Equals(caller.Role, SubscriptionRoles.Admin, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(found.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase))
                {
                    AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "REVOKE_SESSION", targetSessionId, "DENY",
                        "Authority Hierarchy", "Admins cannot revoke Super Admin sessions");
                    message = "Admins cannot revoke or modify Super Admin sessions.";
                    return false;
                }

                found.Revoked = true;
                found.RevokedReason = "Revoked by " + caller.Username;
                _store.PermissionEpoch++;
                AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "REVOKE_SESSION", targetSessionId, "ALLOW",
                    isSelfSession ? "Self Sign-Out" : dec.DecisionSource, "Revoked session for '" + found.Username + "'");
                PersistStoreUnlocked("rbac:revoke-session");
                message = "Session revoked immediately.";
                return true;
            }
        }

        // ============================================================================================
        // 5-STEP DETERMINISTIC PERMISSION EVALUATION ENGINE (SECTION 3)
        // ============================================================================================

        private string ResolveEffectiveTokenUnlocked(string explicitToken)
        {
            if (!string.IsNullOrWhiteSpace(explicitToken)) return explicitToken.Trim();
            if (!IsStrictMandatoryAuthModeUnlocked() && !string.IsNullOrEmpty(_activeLocalDesktopSessionToken))
            {
                return _activeLocalDesktopSessionToken;
            }
            return "";
        }

        private bool TryResolveAuthenticatedCallerUnlocked(
            string token,
            out SubscriptionAccountRecord account,
            out AccountSessionRecord session,
            out string error)
        {
            account = null;
            session = null;
            if (RequiresInitialSuperAdminSetupUnlocked())
            {
                error = "First-installation Super Admin password and 120-letter Elliptic-Curve recovery key setup is required before accessing WinSecurePC.";
                return false;
            }
            session = ResolveSessionByRawTokenUnlocked(token);
            if (session == null)
            {
                error = "Authentication required: active session is missing, expired, or revoked.";
                return false;
            }
            if (session.IsPlatformOwnerSession)
            {
                account = new SubscriptionAccountRecord
                {
                    AccountId = "PLATFORM-OWNER",
                    SubscriptionId = "PLATFORM-GLOBAL",
                    Username = "platform.owner",
                    DisplayName = "Platform Owner",
                    Role = SubscriptionRoles.PlatformOwner,
                    Status = AccountLifecycleStates.Active
                };
                error = "";
                return true;
            }
            account = FindAccountByIdUnlocked(session.AccountId);
            if (account == null || account.Status != AccountLifecycleStates.Active)
            {
                session.Revoked = true;
                session.RevokedReason = "Account suspended, locked, or removed";
                error = "Account is no longer active.";
                return false;
            }
            PasswordAccountVerifierRecord ver = FindPasswordVerifierUnlocked(account.AccountId);
            if (ver != null && ver.PermanentlyDisabledByBruteForce &&
                !string.Equals(account.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase))
            {
                session.Revoked = true;
                session.RevokedReason = "Account permanently disabled after 12 failed attempts";
                error = "Account is permanently disabled due to brute-force lockout.";
                return false;
            }
            bool hasMfa = account.MfaEnabled && ver != null && !string.IsNullOrEmpty(ver.MfaSecretBase64);
            if (_store.RequireMfaForPrivilegedAccounts &&
                (account.Role == SubscriptionRoles.SuperAdmin || account.Role == SubscriptionRoles.Admin) &&
                (!hasMfa || !session.MfaVerified))
            {
                error = "Multifactor authentication is required for privileged accounts.";
                return false;
            }
            error = "";
            return true;
        }

        public PermissionDecisionResult EvaluateAccess(string sessionToken, string permissionId, string verb)
        {
            lock (_syncLock)
            {
                string eff = ResolveEffectiveTokenUnlocked(sessionToken);
                return EvaluateAccessUnlocked(eff, _store.SubscriptionId, permissionId, verb);
            }
        }

        public PermissionDecisionResult EvaluateAccessForSubscription(string sessionToken, string targetSubscriptionId, string permissionId, string verb)
        {
            lock (_syncLock)
            {
                string eff = ResolveEffectiveTokenUnlocked(sessionToken);
                return EvaluateAccessUnlocked(eff, targetSubscriptionId, permissionId, verb);
            }
        }

        private PermissionDecisionResult EvaluateAccessUnlocked(
            string resolvedToken,
            string requestedSubscriptionId,
            string permissionId,
            string verb)
        {
            string normPerm = (permissionId ?? "").Trim();
            string normVerb = PermissionVerbs.Normalize(verb);

            // STEP 1: Verify authentication, account status, subscription membership, and resource ownership
            SubscriptionAccountRecord caller;
            AccountSessionRecord sess;
            string authErr;
            if (!TryResolveAuthenticatedCallerUnlocked(resolvedToken, out caller, out sess, out authErr))
            {
                return DenyResult(normPerm, normVerb, "Step 1 · Authentication & Account Status", authErr);
            }

            if (sess.IsPlatformOwnerSession)
            {
                // Platform Owner manages platform-level rules/plans/licenses separately; does not act as a customer seat
                return new PermissionDecisionResult
                {
                    Allowed = true,
                    PermissionId = normPerm,
                    Verb = normVerb,
                    EffectiveDecision = PermissionEffects.Allow,
                    DecisionSource = "Platform Owner Authority",
                    PlainExplanation = "Authorized under separate Platform Owner management scope.",
                    CanDelegate = true
                };
            }

            string targetSub = string.IsNullOrWhiteSpace(requestedSubscriptionId) ? _store.SubscriptionId : requestedSubscriptionId.Trim();
            if (!string.Equals(caller.SubscriptionId, _store.SubscriptionId, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(targetSub, _store.SubscriptionId, StringComparison.OrdinalIgnoreCase))
            {
                return DenyResult(normPerm, normVerb, "Step 1 · Subscription Ownership Boundary",
                    "Cross-subscription access denied: account belongs to a different subscription.");
            }

            // STEP 2: Apply platform restrictions, subscription billing status, and purchased tier entitlements
            for (int m = 0; m < _store.GloballyDisabledModules.Count; m++)
            {
                string modPrefix = _store.GloballyDisabledModules[m];
                if (!string.IsNullOrEmpty(modPrefix) && normPerm.StartsWith(modPrefix, StringComparison.OrdinalIgnoreCase))
                {
                    return DenyResult(normPerm, normVerb, "Step 2 · Platform Owner Restriction",
                        "This module ('" + modPrefix + "') is currently restricted across the platform.");
                }
            }

            DateTime? paidThrough = ParseNullableIsoUtc(_store.PaidThroughUtcIso);
            DateTime? graceUntil = ParseNullableIsoUtc(_store.GraceUntilUtcIso);
            bool productActive = SubscriptionBillingStates.AllowsProductAccess(_store.BillingState, NowUtc(), paidThrough, graceUntil);
            if (!productActive)
            {
                // Retain billing/license recovery access for Super Admins when product access ends!
                bool isRecoveryPerm = string.Equals(normPerm, PermissionCatalog.BillingRecoveryAccess, StringComparison.OrdinalIgnoreCase) ||
                                      string.Equals(normPerm, PermissionCatalog.PageSettingsLicense, StringComparison.OrdinalIgnoreCase);
                if (!(isRecoveryPerm && string.Equals(caller.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase)))
                {
                    return DenyResult(normPerm, normVerb, "Step 2 · Subscription Billing Status (" + _store.BillingState + ")",
                        "Product access has ended (" + _store.BillingState + "). Only Super Admin billing & license recovery remains available.");
                }
            }

            PermissionDescriptor desc = PermissionCatalog.Get(normPerm);
            if (desc == null)
            {
                return DenyResult(normPerm, normVerb, "Step 2 · Unregistered Permission",
                    "Permission '" + normPerm + "' is not registered in the authorization catalog.");
            }

            int activeTier = _store.PlanTierLevel;
            if (_licenseManager != null && _licenseManager.IsLicensed)
            {
                int licTier = _licenseManager.GetStatusSnapshot().TierLevel;
                if (licTier >= 1 && licTier <= 3) activeTier = Math.Min(activeTier, licTier);
            }

            SubscriptionPlanDefinition plan = GetPlanDefinitionUnlocked(activeTier);
            if (desc.RequiredPlanTier > activeTier)
            {
                return DenyResult(normPerm, normVerb,
                    "Step 2 · Plan Tier Entitlement (" + plan.DisplayName + ")",
                    string.Format(CultureInfo.InvariantCulture,
                        "'{0}' requires Tier {1} ({2}), which is not included in your current {3} plan.",
                        desc.DisplayName, desc.RequiredPlanTier, PqcLicenseManager.GetTierBadgeName(desc.RequiredPlanTier), plan.PlanCode));
            }

            if (normPerm.StartsWith("admin.", StringComparison.OrdinalIgnoreCase) && !plan.AllowsMultiAccountAdminPanel)
            {
                return DenyResult(normPerm, normVerb,
                    "Step 2 · Tier 1 Single-Seat Boundary",
                    "Multi-account administration is only available on Tier 2 (Professional) and Tier 3 (Enterprise) plans.");
            }

            if (string.Equals(caller.Role, SubscriptionRoles.StandardUser, StringComparison.OrdinalIgnoreCase) &&
                (desc.IsAdminOnlyCapability || normPerm.StartsWith("admin.", StringComparison.OrdinalIgnoreCase) || normVerb == PermissionVerbs.Delegate))
            {
                return DenyResult(normPerm, normVerb,
                    "Step 2 · Standard User Role Boundary",
                    "Standard Users cannot enter administrative interfaces, modify permissions, or manage accounts.");
            }

            // STEP 3: Grant Super Admins access within Step 2 plan/tier boundaries; apply Super Admin restrictions to all subordinates
            if (string.Equals(caller.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase))
            {
                return new PermissionDecisionResult
                {
                    Allowed = true,
                    PermissionId = normPerm,
                    Verb = normVerb,
                    EffectiveDecision = PermissionEffects.Allow,
                    DecisionSource = "Step 3 · Super Admin (Within " + plan.PlanCode + " Tier Entitlement)",
                    PlainExplanation = "Granted to Super Admin within purchased " + plan.DisplayName + " boundaries.",
                    CanDelegate = plan.AllowsMultiAccountAdminPanel
                };
            }

            // Evaluate Super Admin explicit DENY restrictions on subordinate (neither group nor delegated Admin can override!)
            for (int i = 0; i < caller.IndividualPermissions.Count; i++)
            {
                PermissionRuleEntry r = caller.IndividualPermissions[i];
                if (r == null || !RuleMatches(r, normPerm, normVerb)) continue;
                if (r.IsSuperAdminRestriction && string.Equals(r.Effect, PermissionEffects.Deny, StringComparison.OrdinalIgnoreCase))
                {
                    return DenyResult(normPerm, normVerb,
                        "Step 3 · Super Admin Restriction",
                        "Restricted by a Super Admin DENY rule on this account (cannot be overridden by groups or Admins).");
                }
            }
            if (caller.GroupIds != null)
            {
                for (int g = 0; g < caller.GroupIds.Count; g++)
                {
                    PermissionGroupRecord grp = FindGroupByIdUnlocked(caller.GroupIds[g]);
                    if (grp == null || grp.Rules == null) continue;
                    for (int ri = 0; ri < grp.Rules.Count; ri++)
                    {
                        PermissionRuleEntry r = grp.Rules[ri];
                        if (r == null || !RuleMatches(r, normPerm, normVerb)) continue;
                        if (r.IsSuperAdminRestriction && string.Equals(r.Effect, PermissionEffects.Deny, StringComparison.OrdinalIgnoreCase))
                        {
                            return DenyResult(normPerm, normVerb,
                                "Step 3 · Super Admin Group Restriction (" + grp.Name + ")",
                                "Restricted by a Super Admin DENY rule on group '" + grp.Name + "'.");
                        }
                    }
                }
            }

            // STEP 4 & STEP 5: Evaluate delegated authority, group, and individual permissions.
            // Explicit DENY overrides ALLOW; INHERIT adds no grant; default is DENY unless authorized!
            bool anyAllow = false;
            bool anyCanDelegate = false;
            string allowSource = "";

            for (int i = 0; i < caller.IndividualPermissions.Count; i++)
            {
                PermissionRuleEntry r = caller.IndividualPermissions[i];
                if (r == null || !RuleMatches(r, normPerm, normVerb)) continue;
                if (string.Equals(r.Effect, PermissionEffects.Deny, StringComparison.OrdinalIgnoreCase))
                {
                    return DenyResult(normPerm, normVerb,
                        "Step 5 · Explicit Individual DENY",
                        "Explicitly denied on account '" + caller.Username + "' (explicit DENY overrides ALLOW).");
                }
                if (string.Equals(r.Effect, PermissionEffects.Allow, StringComparison.OrdinalIgnoreCase))
                {
                    if (normVerb == PermissionVerbs.Delegate && !r.CanDelegate)
                    {
                        continue;
                    }
                    anyAllow = true;
                    if (r.CanDelegate) anyCanDelegate = true;
                    allowSource = "Step 4 · Individual Grant (by " + (string.IsNullOrEmpty(r.GrantedByRole) ? "Admin" : r.GrantedByRole) + ")";
                }
            }

            if (caller.GroupIds != null)
            {
                for (int g = 0; g < caller.GroupIds.Count; g++)
                {
                    PermissionGroupRecord grp = FindGroupByIdUnlocked(caller.GroupIds[g]);
                    if (grp == null || grp.Rules == null) continue;
                    for (int ri = 0; ri < grp.Rules.Count; ri++)
                    {
                        PermissionRuleEntry r = grp.Rules[ri];
                        if (r == null || !RuleMatches(r, normPerm, normVerb)) continue;
                        if (string.Equals(r.Effect, PermissionEffects.Deny, StringComparison.OrdinalIgnoreCase))
                        {
                            return DenyResult(normPerm, normVerb,
                                "Step 5 · Explicit Group DENY (" + grp.Name + ")",
                                "Explicitly denied by assigned group '" + grp.Name + "' (explicit DENY overrides ALLOW).");
                        }
                        if (string.Equals(r.Effect, PermissionEffects.Allow, StringComparison.OrdinalIgnoreCase))
                        {
                            if (normVerb == PermissionVerbs.Delegate && !r.CanDelegate)
                            {
                                continue;
                            }
                            if (!anyAllow)
                            {
                                allowSource = "Step 4 · Group Grant (" + grp.Name + ")";
                            }
                            anyAllow = true;
                            if (r.CanDelegate) anyCanDelegate = true;
                        }
                    }
                }
            }

            if (anyAllow)
            {
                return new PermissionDecisionResult
                {
                    Allowed = true,
                    PermissionId = normPerm,
                    Verb = normVerb,
                    EffectiveDecision = PermissionEffects.Allow,
                    DecisionSource = allowSource,
                    PlainExplanation = "Authorized via " + allowSource + ".",
                    CanDelegate = string.Equals(caller.Role, SubscriptionRoles.Admin, StringComparison.OrdinalIgnoreCase) && anyCanDelegate
                };
            }

            return DenyResult(normPerm, normVerb,
                "Step 5 · Default Deny (No Grant)",
                "Not granted to " + caller.Role + " '" + caller.Username + "' (new permissions default to denied until explicitly granted).");
        }

        private static bool RuleMatches(PermissionRuleEntry rule, string permId, string verb)
        {
            if (rule == null || string.IsNullOrEmpty(rule.PermissionId)) return false;
            bool idMatch = string.Equals(rule.PermissionId, "*", StringComparison.Ordinal) ||
                           string.Equals(rule.PermissionId, permId, StringComparison.OrdinalIgnoreCase);
            if (!idMatch) return false;
            if (string.IsNullOrEmpty(rule.Verb) || rule.Verb == "*") return true;
            return string.Equals(rule.Verb, verb, StringComparison.OrdinalIgnoreCase);
        }

        private static PermissionDecisionResult DenyResult(string permId, string verb, string source, string explanation)
        {
            return new PermissionDecisionResult
            {
                Allowed = false,
                PermissionId = permId,
                Verb = verb,
                EffectiveDecision = PermissionEffects.Deny,
                DecisionSource = source,
                PlainExplanation = explanation,
                CanDelegate = false
            };
        }

        // ============================================================================================
        // ACCOUNT CREATION, INVITATIONS, ROLE CHANGES, SUSPENSION & SOLE SUPER-ADMIN PROTECTION
        // ============================================================================================

        public bool CreateAccount(
            string callerToken,
            string username,
            string displayName,
            string email,
            string role,
            string initialPassword,
            bool enableMfa,
            out SubscriptionAccountRecord createdDto,
            out string mfaSecretHex,
            out string message)
        {
            createdDto = null;
            mfaSecretHex = "";
            lock (_syncLock)
            {
                ExpireStaleInvitationsUnlocked();
                string effTok = ResolveEffectiveTokenUnlocked(callerToken);
                SubscriptionAccountRecord caller;
                AccountSessionRecord sess;
                if (!TryResolveAuthenticatedCallerUnlocked(effTok, out caller, out sess, out message))
                {
                    return false;
                }

                string normRole = SubscriptionRoles.NormalizeCustomerRole(role);
                if (!AuthorizeAccountManagementActionUnlocked(effTok, caller, normRole, "CREATE_ACCOUNT", username, out message))
                {
                    return false;
                }

                string cleanUser = SanitizeUsername(username);
                if (string.IsNullOrEmpty(cleanUser) || cleanUser.Length < 3)
                {
                    message = "Username must contain at least 3 letters, digits, dots, underscores, or hyphens.";
                    return false;
                }
                if (FindAccountByUsernameUnlocked(cleanUser) != null)
                {
                    message = "An account with username '" + cleanUser + "' already exists on this subscription.";
                    return false;
                }
                if (string.IsNullOrWhiteSpace(initialPassword) || initialPassword.Length < 10)
                {
                    message = "Initial password must be at least 10 characters long.";
                    return false;
                }

                string seatErr;
                if (!CheckSeatCapacityForAdditionUnlocked(normRole, null, out seatErr))
                {
                    AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "CREATE_ACCOUNT", cleanUser, "DENY",
                        "Plan Seat Limit", seatErr);
                    message = seatErr;
                    return false;
                }

                byte[] salt;
                byte[] hash;
                HashPasswordPbkdf2Sha512(initialPassword, DefaultPbkdf2Iterations, out salt, out hash);

                bool forceMfa = enableMfa ||
                                _store.RequireMfaForAllAccounts ||
                                (_store.RequireMfaForPrivilegedAccounts && (normRole == SubscriptionRoles.SuperAdmin || normRole == SubscriptionRoles.Admin));
                string mfaB64 = "";
                if (forceMfa)
                {
                    byte[] mfaBytes = new byte[20];
                    using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider()) rng.GetBytes(mfaBytes);
                    mfaB64 = Convert.ToBase64String(mfaBytes);
                    mfaSecretHex = BytesToHexUpper(mfaBytes);
                }

                string cleanEmail = InputSecurityGuard.SanitizeBoundedText((email ?? "").Trim(), 120, false);
                SubscriptionAccountRecord rec = new SubscriptionAccountRecord
                {
                    AccountId = "ACC-" + GenerateRandomHex(8),
                    SubscriptionId = _store.SubscriptionId,
                    Username = cleanUser,
                    DisplayName = InputSecurityGuard.SanitizeBoundedText(string.IsNullOrWhiteSpace(displayName) ? cleanUser : displayName.Trim(), 80, false),
                    Email = cleanEmail,
                    EmailVerified = !string.IsNullOrEmpty(cleanEmail) && cleanEmail.IndexOf('@') > 0 && !cleanEmail.EndsWith("@subscription.local", StringComparison.OrdinalIgnoreCase),
                    Role = normRole,
                    Status = AccountLifecycleStates.Active,
                    IsInitialPurchaser = false,
                    InitialSetupCompleted = true,
                    Pbkdf2Iterations = DefaultPbkdf2Iterations,
                    MfaRequired = forceMfa,
                    MfaEnabled = false,
                    ActiveMfaMethod = "",
                    CreatedUtcIso = NowUtc().ToString("o", CultureInfo.InvariantCulture)
                };

                PasswordAccountVerifierRecord recVer = GetOrCreatePasswordVerifierUnlocked(rec.AccountId);
                recVer.PasswordSaltBase64 = Convert.ToBase64String(salt);
                recVer.PasswordHashSha512Base64 = Convert.ToBase64String(hash);
                recVer.Pbkdf2Iterations = DefaultPbkdf2Iterations;
                recVer.MfaSecretBase64 = "";
                recVer.PendingMfaSecretBase64 = mfaB64;
                recVer.MfaConfirmedByAuthenticatorCode = false;
                recVer.LastPasswordChangedUtcIso = rec.CreatedUtcIso;

                // If an Admin creates an account (e.g. replacement attempt), carry over zero implicit privileges (default-deny)!
                _store.Accounts.Add(rec);
                AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "CREATE_ACCOUNT", rec.AccountId, "ALLOW",
                    "Seat & Authority Verified", "Created " + normRole + " account '" + rec.Username + "' [credentials stored in separate PQC Password DB]");
                PersistSplitDatabasesUnlocked("rbac:create-account", true, true);
                createdDto = rec.ToRedactedDto();
                message = "Created " + normRole + " account '" + rec.Username + "'.";
                return true;
            }
        }

        public bool CreateInvitation(
            string callerToken,
            string invitedUsername,
            string invitedEmail,
            string assignedRole,
            int validHours,
            out PendingInvitationRecord invitationDto,
            out string rawInvitationToken,
            out string message)
        {
            invitationDto = null;
            rawInvitationToken = "";
            lock (_syncLock)
            {
                ExpireStaleInvitationsUnlocked();
                string effTok = ResolveEffectiveTokenUnlocked(callerToken);
                SubscriptionAccountRecord caller;
                AccountSessionRecord sess;
                if (!TryResolveAuthenticatedCallerUnlocked(effTok, out caller, out sess, out message))
                {
                    return false;
                }

                SubscriptionPlanDefinition plan = GetPlanDefinitionUnlocked(_store.PlanTierLevel);
                if (!plan.AllowsInvitations)
                {
                    AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "CREATE_INVITE", invitedUsername ?? "?", "DENY",
                        "Tier 1 Single-Seat Boundary", "Invitations are disabled on Tier 1 Individual plans");
                    message = "Invitations are disabled on Tier 1 (Individual) plans. Upgrade to PRO or ENTERPRISE to invite team members.";
                    return false;
                }

                string normRole = SubscriptionRoles.NormalizeCustomerRole(assignedRole);
                if (!AuthorizeAccountManagementActionUnlocked(effTok, caller, normRole, "CREATE_INVITE", invitedUsername, out message))
                {
                    return false;
                }

                string cleanUser = SanitizeUsername(invitedUsername);
                if (string.IsNullOrEmpty(cleanUser) || cleanUser.Length < 3)
                {
                    message = "Invited username must be at least 3 characters.";
                    return false;
                }
                if (FindAccountByUsernameUnlocked(cleanUser) != null)
                {
                    message = "An account with username '" + cleanUser + "' already exists.";
                    return false;
                }

                string seatErr;
                if (!CheckSeatCapacityForAdditionUnlocked(normRole, null, out seatErr))
                {
                    AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "CREATE_INVITE", cleanUser, "DENY",
                        "Transactional Seat Reservation", seatErr);
                    message = seatErr;
                    return false;
                }

                int hrs = validHours <= 0 ? 48 : Math.Min(validHours, 168);
                rawInvitationToken = "WSPCI-" + GenerateRandomHex(24);
                PendingInvitationRecord inv = new PendingInvitationRecord
                {
                    InvitationId = "INV-" + GenerateRandomHex(6),
                    SubscriptionId = _store.SubscriptionId,
                    InvitedUsername = cleanUser,
                    InvitedEmail = InputSecurityGuard.SanitizeBoundedText((invitedEmail ?? "").Trim(), 120, false),
                    AssignedRole = normRole,
                    TokenSha384Hex = ComputeSha384Hex(Encoding.UTF8.GetBytes(rawInvitationToken)),
                    Status = "PENDING",
                    CreatedByAccountId = caller.AccountId,
                    CreatedUtcIso = NowUtc().ToString("o", CultureInfo.InvariantCulture),
                    ExpiresUtcIso = NowUtc().AddHours(hrs).ToString("o", CultureInfo.InvariantCulture)
                };
                _store.Invitations.Add(inv);
                AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "CREATE_INVITE", inv.InvitationId, "ALLOW",
                    "Seat Reserved", "Reserved " + normRole + " seat for '" + cleanUser + "' (expires " + inv.ExpiresUtcIso + ") [token REDACTED]");
                PersistStoreUnlocked("rbac:create-invite");
                invitationDto = inv.ToRedactedDto();
                message = "Invitation created and 1 " + normRole + " seat reserved.";
                return true;
            }
        }

        public bool CancelInvitation(string callerToken, string invitationId, out string message)
        {
            lock (_syncLock)
            {
                ExpireStaleInvitationsUnlocked();
                string effTok = ResolveEffectiveTokenUnlocked(callerToken);
                SubscriptionAccountRecord caller;
                AccountSessionRecord sess;
                if (!TryResolveAuthenticatedCallerUnlocked(effTok, out caller, out sess, out message)) return false;

                PendingInvitationRecord found = null;
                for (int i = 0; i < _store.Invitations.Count; i++)
                {
                    if (_store.Invitations[i] != null &&
                        string.Equals(_store.Invitations[i].InvitationId, invitationId, StringComparison.OrdinalIgnoreCase))
                    {
                        found = _store.Invitations[i];
                        break;
                    }
                }
                if (found == null || !string.Equals(found.Status, "PENDING", StringComparison.OrdinalIgnoreCase))
                {
                    message = "Pending invitation not found.";
                    return false;
                }

                if (!AuthorizeAccountManagementActionUnlocked(effTok, caller, found.AssignedRole, "CANCEL_INVITE", found.InvitationId, out message))
                {
                    return false;
                }

                found.Status = "CANCELED";
                AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "CANCEL_INVITE", found.InvitationId, "ALLOW",
                    "Seat Released", "Canceled pending invitation for '" + found.InvitedUsername + "' and released reserved seat");
                PersistStoreUnlocked("rbac:cancel-invite");
                message = "Canceled invitation and released reserved seat.";
                return true;
            }
        }

        public bool AcceptInvitation(
            string rawInvitationToken,
            string displayName,
            string chosenPassword,
            out SubscriptionAccountRecord createdDto,
            out string message)
        {
            string unusedMfaHex;
            return AcceptInvitation(rawInvitationToken, displayName, chosenPassword, out createdDto, out unusedMfaHex, out message);
        }

        public bool AcceptInvitation(
            string rawInvitationToken,
            string displayName,
            string chosenPassword,
            out SubscriptionAccountRecord createdDto,
            out string enrolledMfaSecretHex,
            out string message)
        {
            createdDto = null;
            enrolledMfaSecretHex = "";
            lock (_syncLock)
            {
                ExpireStaleInvitationsUnlocked();
                DateTime? paidThrough = ParseNullableIsoUtc(_store.PaidThroughUtcIso);
                DateTime? graceUntil = ParseNullableIsoUtc(_store.GraceUntilUtcIso);
                if (!SubscriptionBillingStates.AllowsProductAccess(_store.BillingState, NowUtc(), paidThrough, graceUntil))
                {
                    message = "Subscription is currently " + _store.BillingState + "; invitations cannot be redeemed until billing is active.";
                    return false;
                }
                if (string.IsNullOrWhiteSpace(rawInvitationToken))
                {
                    message = "Invitation token is required.";
                    return false;
                }
                if (string.IsNullOrWhiteSpace(chosenPassword) || chosenPassword.Length < 10)
                {
                    message = "Password must be at least 10 characters.";
                    return false;
                }

                string hashHex = ComputeSha384Hex(Encoding.UTF8.GetBytes(rawInvitationToken.Trim()));
                PendingInvitationRecord found = null;
                for (int i = 0; i < _store.Invitations.Count; i++)
                {
                    PendingInvitationRecord inv = _store.Invitations[i];
                    if (inv != null && ConstantTimeHexEquals(inv.TokenSha384Hex, hashHex))
                    {
                        found = inv;
                        break;
                    }
                }
                if (found == null)
                {
                    message = "Invalid invitation token.";
                    return false;
                }
                if (!string.Equals(found.Status, "PENDING", StringComparison.OrdinalIgnoreCase))
                {
                    message = "Invitation is no longer valid (status: " + found.Status + ").";
                    return false;
                }
                if (FindAccountByUsernameUnlocked(found.InvitedUsername) != null)
                {
                    found.Status = "CANCELED";
                    message = "Username '" + found.InvitedUsername + "' is already registered.";
                    return false;
                }

                //Temporarily mark accepted before seat check so its own reservation isn't double-counted, reverting on failure!
                found.Status = "ACCEPTING_CHECK";
                string seatErr;
                if (!CheckSeatCapacityForAdditionUnlocked(found.AssignedRole, null, out seatErr))
                {
                    found.Status = "CANCELED";
                    message = seatErr;
                    return false;
                }
                found.Status = "ACCEPTED";

                byte[] salt;
                byte[] pwHash;
                HashPasswordPbkdf2Sha512(chosenPassword, DefaultPbkdf2Iterations, out salt, out pwHash);

                bool forceMfa = _store.RequireMfaForPrivilegedAccounts &&
                                (found.AssignedRole == SubscriptionRoles.SuperAdmin || found.AssignedRole == SubscriptionRoles.Admin);
                string mfaB64 = "";
                if (forceMfa)
                {
                    byte[] mfaBytes = new byte[20];
                    using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider()) rng.GetBytes(mfaBytes);
                    mfaB64 = Convert.ToBase64String(mfaBytes);
                    enrolledMfaSecretHex = BytesToHexUpper(mfaBytes);
                }

                SubscriptionAccountRecord acc;

                acc = new SubscriptionAccountRecord
                {
                    AccountId = "ACC-" + GenerateRandomHex(8),
                    SubscriptionId = _store.SubscriptionId,
                    Username = found.InvitedUsername,
                    DisplayName = InputSecurityGuard.SanitizeBoundedText(string.IsNullOrWhiteSpace(displayName) ? found.InvitedUsername : displayName.Trim(), 80, false),
                    Email = found.InvitedEmail,
                    EmailVerified = !string.IsNullOrWhiteSpace(found.InvitedEmail) && found.InvitedEmail.IndexOf('@') > 0 && !found.InvitedEmail.EndsWith("@subscription.local", StringComparison.OrdinalIgnoreCase),
                    Role = found.AssignedRole,
                    Status = AccountLifecycleStates.Active,
                    InitialSetupCompleted = true,
                    Pbkdf2Iterations = DefaultPbkdf2Iterations,
                    MfaEnabled = forceMfa,
                    GroupIds = found.GroupIds != null ? new List<string>(found.GroupIds) : new List<string>(),
                    CreatedUtcIso = NowUtc().ToString("o", CultureInfo.InvariantCulture)
                };

                PasswordAccountVerifierRecord invVer = GetOrCreatePasswordVerifierUnlocked(acc.AccountId);
                invVer.PasswordSaltBase64 = Convert.ToBase64String(salt);
                invVer.PasswordHashSha512Base64 = Convert.ToBase64String(pwHash);
                invVer.Pbkdf2Iterations = DefaultPbkdf2Iterations;
                invVer.MfaSecretBase64 = mfaB64;
                invVer.MfaConfirmedByAuthenticatorCode = forceMfa;
                invVer.LastPasswordChangedUtcIso = acc.CreatedUtcIso;
                if (found.PreAssignedPermissions != null)
                {
                    for (int p = 0; p < found.PreAssignedPermissions.Count; p++)
                    {
                        if (found.PreAssignedPermissions[p] != null)
                        {
                            acc.IndividualPermissions.Add(found.PreAssignedPermissions[p].Clone());
                        }
                    }
                }
                _store.Accounts.Add(acc);
                AppendAuditUnlocked(acc.AccountId, acc.Username, acc.Role, "ACCEPT_INVITE", found.InvitationId, "ALLOW",
                    "Invitation Accepted", "Activated invited " + acc.Role + " account '" + acc.Username + "'");
                PersistStoreUnlocked("rbac:accept-invite");
                createdDto = acc.ToRedactedDto();
                message = "Invitation accepted for '" + acc.Username + "'.";
                return true;
            }
        }

        private bool AuthorizeAccountManagementActionUnlocked(
            string effTok,
            SubscriptionAccountRecord caller,
            string targetRole,
            string auditAction,
            string auditTarget,
            out string denyMessage)
        {
            denyMessage = "";
            if (string.Equals(caller.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase))
            {
                if (string.Equals(targetRole, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase) &&
                    !GetPlanDefinitionUnlocked(_store.PlanTierLevel).AllowsMultipleSuperAdmins)
                {
                    denyMessage = "Only Enterprise Super Admins may add additional Super Admins.";
                    AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, auditAction, auditTarget ?? "?", "DENY",
                        "Plan Super Admin Limit", denyMessage);
                    return false;
                }
                return true;
            }

            if (!string.Equals(caller.Role, SubscriptionRoles.Admin, StringComparison.OrdinalIgnoreCase))
            {
                denyMessage = "Standard Users cannot create, invite, or manage accounts.";
                AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, auditAction, auditTarget ?? "?", "DENY",
                    "Role Boundary", denyMessage);
                return false;
            }

            if (string.Equals(targetRole, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase))
            {
                denyMessage = "Admins cannot create, invite, or modify Super Admin accounts.";
                AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, auditAction, auditTarget ?? "?", "DENY",
                    "Authority Hierarchy", denyMessage);
                return false;
            }

            string reqPerm = string.Equals(targetRole, SubscriptionRoles.Admin, StringComparison.OrdinalIgnoreCase)
                ? PermissionCatalog.AdminManageOtherAdmins
                : PermissionCatalog.AdminAccountsManage;
            PermissionDecisionResult dec = EvaluateAccessUnlocked(effTok, _store.SubscriptionId, reqPerm, PermissionVerbs.Manage);
            if (!dec.Allowed)
            {
                denyMessage = dec.PlainExplanation;
                AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, auditAction, auditTarget ?? "?", "DENY",
                    dec.DecisionSource, denyMessage);
                return false;
            }
            return true;
        }

        private int CountActiveSuperAdminsUnlocked()
        {
            int count = 0;
            for (int i = 0; i < _store.Accounts.Count; i++)
            {
                SubscriptionAccountRecord a = _store.Accounts[i];
                if (a != null &&
                    a.Status == AccountLifecycleStates.Active &&
                    string.Equals(a.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase))
                {
                    count++;
                }
            }
            return count;
        }

        private static bool HasSuperAdminDenyRestrictions(SubscriptionAccountRecord acc)
        {
            if (acc == null || acc.IndividualPermissions == null) return false;
            for (int i = 0; i < acc.IndividualPermissions.Count; i++)
            {
                PermissionRuleEntry r = acc.IndividualPermissions[i];
                if (r != null && r.IsSuperAdminRestriction && string.Equals(r.Effect, PermissionEffects.Deny, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            return false;
        }

        public bool ChangeAccountStatusOrRole(
            string callerToken,
            string targetAccountId,
            string newStatusOptional,
            string newRoleOptional,
            string reauthPasswordOptional,
            out string message)
        {
            lock (_syncLock)
            {
                ExpireStaleInvitationsUnlocked();
                string effTok = ResolveEffectiveTokenUnlocked(callerToken);
                SubscriptionAccountRecord caller;
                AccountSessionRecord sess;
                if (!TryResolveAuthenticatedCallerUnlocked(effTok, out caller, out sess, out message))
                {
                    return false;
                }

                SubscriptionAccountRecord target = FindAccountByIdUnlocked(targetAccountId);
                if (target == null || target.Status == AccountLifecycleStates.Removed)
                {
                    message = "Target account not found.";
                    return false;
                }

                bool isSelf = string.Equals(caller.AccountId, target.AccountId, StringComparison.OrdinalIgnoreCase);
                string desiredStatus = string.IsNullOrWhiteSpace(newStatusOptional) ? target.Status : newStatusOptional.Trim().ToUpperInvariant();
                string desiredRole = string.IsNullOrWhiteSpace(newRoleOptional) ? target.Role : SubscriptionRoles.NormalizeCustomerRole(newRoleOptional);

                // Admins & Standard Users can NEVER modify their own role/status (anti-self-promotion!)
                if (isSelf && !string.Equals(caller.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase))
                {
                    AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "MODIFY_ACCOUNT", target.AccountId, "DENY",
                        "Anti-Self-Promotion Guard", "Subordinate account attempted self-modification");
                    message = "Accounts cannot modify their own role or administrative status.";
                    return false;
                }

                // Admins can NEVER modify a Super Admin or promote anyone to Super Admin, nor remove/replace an account under Super Admin restriction!
                if (string.Equals(caller.Role, SubscriptionRoles.Admin, StringComparison.OrdinalIgnoreCase))
                {
                    if (string.Equals(target.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(desiredRole, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase))
                    {
                        AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "MODIFY_ACCOUNT", target.AccountId, "DENY",
                            "Authority Hierarchy", "Admin attempted to modify or promote a Super Admin");
                        message = "Admins cannot modify Super Admins or promote accounts to Super Admin.";
                        return false;
                    }
                    if (HasSuperAdminDenyRestrictions(target) &&
                        (desiredRole != target.Role || desiredStatus == AccountLifecycleStates.Removed))
                    {
                        AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "MODIFY_ACCOUNT", target.AccountId, "DENY",
                            "Super Admin Restriction Guard", "Admin attempted to bypass Super Admin restriction via role change or account replacement");
                        message = "Admins cannot bypass a Super Admin restriction via role change or account removal.";
                        return false;
                    }
                    bool involvesAdminRole = string.Equals(target.Role, SubscriptionRoles.Admin, StringComparison.OrdinalIgnoreCase) ||
                                             string.Equals(desiredRole, SubscriptionRoles.Admin, StringComparison.OrdinalIgnoreCase);
                    string reqPerm = involvesAdminRole ? PermissionCatalog.AdminManageOtherAdmins : PermissionCatalog.AdminAccountsManage;
                    PermissionDecisionResult dec = EvaluateAccessUnlocked(effTok, _store.SubscriptionId, reqPerm, PermissionVerbs.Manage);
                    if (!dec.Allowed)
                    {
                        AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "MODIFY_ACCOUNT", target.AccountId, "DENY",
                            dec.DecisionSource, dec.PlainExplanation);
                        message = dec.PlainExplanation;
                        return false;
                    }
                }
                else if (!string.Equals(caller.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase))
                {
                    message = "Standard Users cannot modify accounts.";
                    return false;
                }

                // Prevent bypassing 12-attempt permanent brute-force lockout via generic ChangeAccountStatusOrRole!
                PasswordAccountVerifierRecord targetVerLock = FindPasswordVerifierUnlocked(target.AccountId);
                if ((target.Status == AccountLifecycleStates.DisabledLockout || (targetVerLock != null && targetVerLock.PermanentlyDisabledByBruteForce)) &&
                    desiredStatus == AccountLifecycleStates.Active)
                {
                    if (string.Equals(target.Role, SubscriptionRoles.Admin, StringComparison.OrdinalIgnoreCase) &&
                        !string.Equals(caller.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase))
                    {
                        AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "MODIFY_ACCOUNT", target.AccountId, "DENY",
                            "Super Admin Exclusive Re-Enable Rule", "Admin attempted to re-enable a brute-force-disabled Admin via status change");
                        message = "Only a Super Admin can re-enable a permanently disabled Admin account.";
                        return false;
                    }
                    if (!VerifyAccountPasswordUnlocked(caller, reauthPasswordOptional))
                    {
                        AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "MODIFY_ACCOUNT", target.AccountId, "DENY",
                            "Reauthentication Required", "Caller failed reauthentication while re-enabling brute-force locked account");
                        message = "Reauthentication required: use Re-Enable Locked Account with your current password.";
                        return false;
                    }
                    if (targetVerLock != null)
                    {
                        targetVerLock.PermanentlyDisabledByBruteForce = false;
                        targetVerLock.ConsecutiveFailedAttempts = 0;
                        targetVerLock.NextAllowedAttemptUtcIso = "";
                    }
                }

                // Sole active Super Admin protection: NEVER allow suspending, removing, or demoting the last active Super Admin!
                bool targetIsActiveSuper = target.Status == AccountLifecycleStates.Active &&
                                           string.Equals(target.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase);
                bool willStopBeingActiveSuper = desiredStatus != AccountLifecycleStates.Active ||
                                                !string.Equals(desiredRole, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase);
                if (targetIsActiveSuper && willStopBeingActiveSuper && CountActiveSuperAdminsUnlocked() <= 1)
                {
                    AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "MODIFY_ACCOUNT", target.AccountId, "DENY",
                        "Sole Super Admin Invariant", "Blocked attempt to suspend, delete, or demote the last active Super Admin");
                    message = "Cannot suspend, delete, or demote the last active Super Admin. Perform an atomic Ownership Transfer first.";
                    return false;
                }

                // Recheck seat capacity transactionally when reactivating a suspended account or changing role!
                bool becomingActive = target.Status != AccountLifecycleStates.Active && desiredStatus == AccountLifecycleStates.Active;
                bool changingRoleWhileActive = desiredStatus == AccountLifecycleStates.Active && !string.Equals(target.Role, desiredRole, StringComparison.OrdinalIgnoreCase);
                if (becomingActive || changingRoleWhileActive)
                {
                    string excludeId = target.Status == AccountLifecycleStates.Active ? target.AccountId : null;
                    string seatErr;
                    if (!CheckSeatCapacityForAdditionUnlocked(desiredRole, excludeId, out seatErr))
                    {
                        AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "MODIFY_ACCOUNT", target.AccountId, "DENY",
                            "Transactional Seat Check", seatErr);
                        message = seatErr;
                        return false;
                    }
                }

                string oldRole = target.Role;
                string oldStatus = target.Status;
                target.Role = desiredRole;
                target.Status = desiredStatus;

                if (desiredStatus != AccountLifecycleStates.Active || oldRole != desiredRole)
                {
                    RevokeAllSessionsForAccountUnlocked(target.AccountId, "Account status/role updated");
                }

                AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "MODIFY_ACCOUNT", target.AccountId, "ALLOW",
                    "Authority & Seat Verified",
                    string.Format(CultureInfo.InvariantCulture, "Account '{0}': Role {1}->{2}, Status {3}->{4}",
                        target.Username, oldRole, desiredRole, oldStatus, desiredStatus));
                PersistStoreUnlocked("rbac:modify-account");
                message = "Updated account '" + target.Username + "' (" + desiredRole + " · " + desiredStatus + ").";
                return true;
            }
        }

        /// <summary>
        /// Atomic Ownership Transfer required to replace the sole Super Admin on Tier 1 / Tier 2 (or sole Enterprise Super Admin),
        /// requiring explicit password reauthentication of the current Super Admin.
        /// </summary>
        public bool TransferSoleSuperAdminOwnership(
            string callerToken,
            string reauthPassword,
            string targetAccountId,
            string demoteFormerSuperAdminToRole,
            out string message)
        {
            lock (_syncLock)
            {
                string effTok = ResolveEffectiveTokenUnlocked(callerToken);
                SubscriptionAccountRecord caller;
                AccountSessionRecord sess;
                if (!TryResolveAuthenticatedCallerUnlocked(effTok, out caller, out sess, out message))
                {
                    return false;
                }
                if (!string.Equals(caller.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase))
                {
                    message = "Only an active Super Admin can transfer Super Admin ownership.";
                    return false;
                }
                if (!VerifyAccountPasswordUnlocked(caller, reauthPassword))
                {
                    AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "TRANSFER_SUPER_ADMIN", targetAccountId ?? "?", "DENY",
                        "Reauthentication Required", "Failed Super Admin password reauthentication [REDACTED]");
                    message = "Reauthentication failed: enter your current Super Admin password to transfer ownership.";
                    return false;
                }

                SubscriptionAccountRecord successor = FindAccountByIdUnlocked(targetAccountId);
                if (successor == null || successor.Status != AccountLifecycleStates.Active ||
                    string.Equals(successor.AccountId, caller.AccountId, StringComparison.OrdinalIgnoreCase))
                {
                    message = "Select an active subordinate account on this subscription to receive Super Admin ownership.";
                    return false;
                }

                string formerNewRole = SubscriptionRoles.NormalizeCustomerRole(demoteFormerSuperAdminToRole);
                if (formerNewRole == SubscriptionRoles.SuperAdmin)
                {
                    formerNewRole = SubscriptionRoles.Admin;
                }

                // Validate destination seat availability for the demoted former Super Admin when swapping roles!
                if (!string.Equals(successor.Role, formerNewRole, StringComparison.OrdinalIgnoreCase))
                {
                    string seatErr;
                    if (!CheckSeatCapacityForAdditionUnlocked(formerNewRole, caller.AccountId, out seatErr))
                    {
                        message = seatErr;
                        return false;
                    }
                }

                // Atomic swap inside _syncLock: subscription never has 0 or >Max Super Admins at any point!
                successor.Role = SubscriptionRoles.SuperAdmin;
                successor.IndividualPermissions.Clear();
                caller.Role = formerNewRole;
                RevokeAllSessionsForAccountUnlocked(caller.AccountId, "Super Admin ownership transferred");
                RevokeAllSessionsForAccountUnlocked(successor.AccountId, "Promoted to Super Admin");

                AppendAuditUnlocked(caller.AccountId, caller.Username, SubscriptionRoles.SuperAdmin, "TRANSFER_SUPER_ADMIN", successor.AccountId, "ALLOW",
                    "Atomic Reauthenticated Transfer", "Transferred Super Admin ownership to '" + successor.Username + "'; former Super Admin -> " + formerNewRole);
                PersistStoreUnlocked("rbac:transfer-ownership");
                message = "Ownership transferred atomically to '" + successor.Username + "'.";
                return true;
            }
        }

        // ============================================================================================
        // GRANULAR PERMISSION & GROUP ASSIGNMENT WITH DELEGATION & ANTI-ESCALATION GUARDS
        // ============================================================================================

        public bool SetAccountPermissionRule(
            string callerToken,
            string targetAccountId,
            string permissionId,
            string verb,
            string effect,
            bool allowTargetToDelegate,
            out string message)
        {
            lock (_syncLock)
            {
                string effTok = ResolveEffectiveTokenUnlocked(callerToken);
                SubscriptionAccountRecord caller;
                AccountSessionRecord sess;
                if (!TryResolveAuthenticatedCallerUnlocked(effTok, out caller, out sess, out message))
                {
                    return false;
                }

                SubscriptionAccountRecord target = FindAccountByIdUnlocked(targetAccountId);
                if (target == null || target.Status == AccountLifecycleStates.Removed)
                {
                    message = "Target account not found.";
                    return false;
                }

                PermissionDescriptor desc = PermissionCatalog.Get(permissionId);
                if (desc == null)
                {
                    message = "Unknown permission identifier '" + permissionId + "'.";
                    return false;
                }

                string normVerb = string.IsNullOrWhiteSpace(verb) || verb == "*" ? "*" : PermissionVerbs.Normalize(verb);
                string normEffect = PermissionEffects.Normalize(effect);

                if (string.Equals(target.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase))
                {
                    message = "Super Admins have full authority within purchased plan entitlements and cannot be restricted by subordinate rules.";
                    return false;
                }

                if (string.Equals(caller.AccountId, target.AccountId, StringComparison.OrdinalIgnoreCase))
                {
                    AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "SET_PERMISSION", target.AccountId, "DENY",
                        "Anti-Self-Privilege-Change", "Account attempted to modify own permissions");
                    message = "Accounts cannot modify their own permissions.";
                    return false;
                }

                bool callerIsSuper = string.Equals(caller.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase);
                if (!callerIsSuper)
                {
                    if (!string.Equals(caller.Role, SubscriptionRoles.Admin, StringComparison.OrdinalIgnoreCase))
                    {
                        message = "Standard Users cannot modify permissions.";
                        return false;
                    }

                    // Admin modifying another Admin requires explicit AdminManageOtherAdmins!
                    if (string.Equals(target.Role, SubscriptionRoles.Admin, StringComparison.OrdinalIgnoreCase))
                    {
                        PermissionDecisionResult manageAdminsDec = EvaluateAccessUnlocked(effTok, _store.SubscriptionId, PermissionCatalog.AdminManageOtherAdmins, PermissionVerbs.Manage);
                        if (!manageAdminsDec.Allowed)
                        {
                            AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "SET_PERMISSION", target.AccountId, "DENY",
                                manageAdminsDec.DecisionSource, "Admin lacks explicit authority to manage other Admins");
                            message = "You do not have delegated authority to modify another Admin's permissions.";
                            return false;
                        }
                    }

                    // Admin must possess AdminPermissionsAssign ( or LlmDelegatePermissions for llm.* ) AND both possess + be allowed to DELEGATE the exact permission!
                    PermissionDecisionResult assignGate = EvaluateAccessUnlocked(effTok, _store.SubscriptionId, PermissionCatalog.AdminPermissionsAssign, PermissionVerbs.Delegate);
                    bool hasModuleDelegation = desc.PermissionId.StartsWith("llm.", StringComparison.OrdinalIgnoreCase) &&
                        EvaluateAccessUnlocked(effTok, _store.SubscriptionId, PermissionCatalog.LlmDelegatePermissions, PermissionVerbs.Delegate).Allowed;
                    if (!assignGate.Allowed && !hasModuleDelegation)
                    {
                        AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "SET_PERMISSION", desc.PermissionId, "DENY",
                            "Delegation Gate", "Admin lacks permission delegation authority");
                        message = "You do not have authority to delegate permissions.";
                        return false;
                    }

                    string checkVerb = normVerb == "*" ? desc.DefaultVerb : normVerb;
                    PermissionDecisionResult possessDec = EvaluateAccessUnlocked(effTok, _store.SubscriptionId, desc.PermissionId, checkVerb);
                    if (!possessDec.Allowed || !possessDec.CanDelegate)
                    {
                        AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "SET_PERMISSION", desc.PermissionId, "DENY",
                            "Possession + Delegate Rule", "Admin attempted to grant '" + desc.PermissionId + "' without both possessing and having DELEGATE rights");
                        message = "Admins may only grant permissions they both possess and are authorized to delegate ('" + desc.DisplayName + "').";
                        return false;
                    }

                    // Admin cannot further empower another subordinate to re-delegate unless Super Admin grants it, nor touch a Super Admin restriction!
                    allowTargetToDelegate = false;

                    for (int i = 0; i < target.IndividualPermissions.Count; i++)
                    {
                        PermissionRuleEntry existing = target.IndividualPermissions[i];
                        if (existing != null &&
                            string.Equals(existing.PermissionId, desc.PermissionId, StringComparison.OrdinalIgnoreCase) &&
                            existing.IsSuperAdminRestriction)
                        {
                            AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "SET_PERMISSION", desc.PermissionId, "DENY",
                                "Super Admin Restriction Immutable", "Admin attempted to override a Super Admin restriction");
                            message = "Cannot modify '" + desc.DisplayName + "': a Super Admin restriction is locked on this account.";
                            return false;
                        }
                    }
                }
                else
                {
                    // Even Super Admin cannot grant capabilities above purchased plan tier!
                    if (desc.RequiredPlanTier > _store.PlanTierLevel)
                    {
                        message = "'" + desc.DisplayName + "' requires Tier " + desc.RequiredPlanTier + " (" + PqcLicenseManager.GetTierBadgeName(desc.RequiredPlanTier) + ").";
                        return false;
                    }
                }

                for (int i = target.IndividualPermissions.Count - 1; i >= 0; i--)
                {
                    PermissionRuleEntry existing = target.IndividualPermissions[i];
                    if (existing != null &&
                        string.Equals(existing.PermissionId, desc.PermissionId, StringComparison.OrdinalIgnoreCase) &&
                        string.Equals(existing.Verb, normVerb, StringComparison.OrdinalIgnoreCase))
                    {
                        target.IndividualPermissions.RemoveAt(i);
                    }
                }

                if (normEffect != PermissionEffects.Inherit)
                {
                    target.IndividualPermissions.Add(new PermissionRuleEntry
                    {
                        PermissionId = desc.PermissionId,
                        Verb = normVerb,
                        Effect = normEffect,
                        CanDelegate = callerIsSuper && allowTargetToDelegate && string.Equals(target.Role, SubscriptionRoles.Admin, StringComparison.OrdinalIgnoreCase),
                        IsSuperAdminRestriction = callerIsSuper && (normEffect == PermissionEffects.Deny),
                        GrantedByAccountId = caller.AccountId,
                        GrantedByRole = caller.Role,
                        UpdatedUtcIso = NowUtc().ToString("o", CultureInfo.InvariantCulture)
                    });
                }

                AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "SET_PERMISSION", target.AccountId, "ALLOW",
                    callerIsSuper ? "Super Admin Assignment" : "Delegated Admin Assignment",
                    string.Format(CultureInfo.InvariantCulture, "Target='{0}' Perm='{1}' ({2}) -> {3} (Delegate={4})",
                        target.Username, desc.PermissionId, normVerb, normEffect, allowTargetToDelegate));
                PersistStoreUnlocked("rbac:set-permission");
                message = "Updated permission '" + desc.DisplayName + "' -> " + normEffect + " for '" + target.Username + "' (applied immediately to active sessions).";
                return true;
            }
        }

        public bool CreateOrUpdateGroup(
            string callerToken,
            string groupIdOptional,
            string groupName,
            string description,
            List<PermissionRuleEntry> rules,
            out PermissionGroupRecord savedGroup,
            out string message)
        {
            savedGroup = null;
            lock (_syncLock)
            {
                string effTok = ResolveEffectiveTokenUnlocked(callerToken);
                SubscriptionAccountRecord caller;
                AccountSessionRecord sess;
                if (!TryResolveAuthenticatedCallerUnlocked(effTok, out caller, out sess, out message)) return false;

                if (!string.Equals(caller.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase))
                {
                    AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "MANAGE_GROUP", groupName ?? "?", "DENY",
                        "Super Admin Authority", "Only Super Admins may create or edit subscription-wide permission groups");
                    message = "Only Super Admins may create or modify permission groups.";
                    return false;
                }

                if (!GetPlanDefinitionUnlocked(_store.PlanTierLevel).AllowsMultiAccountAdminPanel)
                {
                    message = "Permission groups require Tier 2 (PRO) or Tier 3 (ENTERPRISE).";
                    return false;
                }

                string cleanName = InputSecurityGuard.SanitizeBoundedText((groupName ?? "").Trim(), 64, false);
                if (string.IsNullOrEmpty(cleanName))
                {
                    message = "Group name is required.";
                    return false;
                }

                PermissionGroupRecord grp = FindGroupByIdUnlocked(groupIdOptional);
                if (grp == null)
                {
                    grp = new PermissionGroupRecord
                    {
                        GroupId = "GRP-" + GenerateRandomHex(6),
                        SubscriptionId = _store.SubscriptionId
                    };
                    _store.Groups.Add(grp);
                }
                grp.Name = cleanName;
                grp.Description = InputSecurityGuard.SanitizeBoundedText((description ?? "").Trim(), 140, false);
                grp.Rules.Clear();
                if (rules != null)
                {
                    for (int i = 0; i < rules.Count; i++)
                    {
                        PermissionRuleEntry r = rules[i];
                        if (r == null || !PermissionCatalog.IsKnown(r.PermissionId)) continue;
                        PermissionDescriptor d = PermissionCatalog.Get(r.PermissionId);
                        if (d.RequiredPlanTier > _store.PlanTierLevel) continue;
                        PermissionRuleEntry copy = r.Clone();
                        copy.Effect = PermissionEffects.Normalize(copy.Effect);
                        copy.IsSuperAdminRestriction = (copy.Effect == PermissionEffects.Deny);
                        copy.GrantedByAccountId = caller.AccountId;
                        copy.GrantedByRole = caller.Role;
                        copy.UpdatedUtcIso = NowUtc().ToString("o", CultureInfo.InvariantCulture);
                        grp.Rules.Add(copy);
                    }
                }

                AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "MANAGE_GROUP", grp.GroupId, "ALLOW",
                    "Super Admin Group Config", "Saved permission group '" + grp.Name + "' (" + grp.Rules.Count + " rules)");
                PersistStoreUnlocked("rbac:save-group");
                savedGroup = grp.Clone();
                message = "Saved permission group '" + grp.Name + "'.";
                return true;
            }
        }

        public bool AssignAccountToGroup(string callerToken, string targetAccountId, string groupId, bool addMembership, out string message)
        {
            lock (_syncLock)
            {
                string effTok = ResolveEffectiveTokenUnlocked(callerToken);
                SubscriptionAccountRecord caller;
                AccountSessionRecord sess;
                if (!TryResolveAuthenticatedCallerUnlocked(effTok, out caller, out sess, out message)) return false;

                SubscriptionAccountRecord target = FindAccountByIdUnlocked(targetAccountId);
                PermissionGroupRecord grp = FindGroupByIdUnlocked(groupId);
                if (target == null || grp == null)
                {
                    message = "Target account or group not found.";
                    return false;
                }
                if (string.Equals(caller.AccountId, target.AccountId, StringComparison.OrdinalIgnoreCase))
                {
                    AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "ASSIGN_GROUP", target.AccountId, "DENY",
                        "Anti-Self-Promotion", "Account attempted to alter own group memberships");
                    message = "Accounts cannot modify their own group memberships.";
                    return false;
                }

                if (!string.Equals(caller.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase))
                {
                    if (!string.Equals(caller.Role, SubscriptionRoles.Admin, StringComparison.OrdinalIgnoreCase))
                    {
                        message = "Standard Users cannot assign groups.";
                        return false;
                    }
                    if (string.Equals(target.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase) ||
                        (string.Equals(target.Role, SubscriptionRoles.Admin, StringComparison.OrdinalIgnoreCase) &&
                         !EvaluateAccessUnlocked(effTok, _store.SubscriptionId, PermissionCatalog.AdminManageOtherAdmins, PermissionVerbs.Manage).Allowed))
                    {
                        message = "Insufficient authority to modify target account's groups.";
                        return false;
                    }
                    // Verify Admin possesses + can delegate EVERY ALLOW rule inside that group!
                    for (int i = 0; i < grp.Rules.Count; i++)
                    {
                        PermissionRuleEntry r = grp.Rules[i];
                        if (r != null && r.Effect == PermissionEffects.Allow)
                        {
                            PermissionDescriptor d = PermissionCatalog.Get(r.PermissionId);
                            string v = (string.IsNullOrEmpty(r.Verb) || r.Verb == "*") ? (d != null ? d.DefaultVerb : PermissionVerbs.View) : r.Verb;
                            PermissionDecisionResult check = EvaluateAccessUnlocked(effTok, _store.SubscriptionId, r.PermissionId, v);
                            if (!check.Allowed || !check.CanDelegate)
                            {
                                AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "ASSIGN_GROUP", grp.GroupId, "DENY",
                                    "Group Escalation Guard", "Admin lacks DELEGATE right for group rule '" + r.PermissionId + "'");
                                message = "Cannot assign group '" + grp.Name + "': it grants '" + r.PermissionId + "' which you cannot delegate.";
                                return false;
                            }
                        }
                    }
                }

                if (addMembership)
                {
                    bool exists = false;
                    for (int i = 0; i < target.GroupIds.Count; i++)
                    {
                        if (string.Equals(target.GroupIds[i], grp.GroupId, StringComparison.OrdinalIgnoreCase)) exists = true;
                    }
                    if (!exists) target.GroupIds.Add(grp.GroupId);
                }
                else
                {
                    for (int i = target.GroupIds.Count - 1; i >= 0; i--)
                    {
                        if (string.Equals(target.GroupIds[i], grp.GroupId, StringComparison.OrdinalIgnoreCase))
                            target.GroupIds.RemoveAt(i);
                    }
                }

                AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "ASSIGN_GROUP", target.AccountId, "ALLOW",
                    "Group Membership Updated", (addMembership ? "Added '" : "Removed '") + target.Username + "' -> group '" + grp.Name + "'");
                PersistStoreUnlocked("rbac:assign-group");
                message = (addMembership ? "Added " : "Removed ") + "'" + target.Username + "' " + (addMembership ? "to " : "from ") + "group '" + grp.Name + "'.";
                return true;
            }
        }

        // ============================================================================================
        // GRANULAR FIELD-LEVEL SETTING ENFORCEMENT (SECTION 4 — LLM & ALL MODULES)
        // ============================================================================================

        /// <summary>
        /// Enforces individual LLM capabilities across bulk SAVE_LLM_SETTINGS updates.
        /// Rejects any activation request that simultaneously attempts an unauthorized provider,
        /// endpoint, credential, model, or configuration change!
        /// </summary>
        public bool AuthorizeGranularLlmSettingsUpdate(
            string callerToken,
            LlmSettingsConfig currentSaved,
            LlmSettingsConfig incomingCandidate,
            out string denyMessage)
        {
            denyMessage = "";
            if (incomingCandidate == null)
            {
                denyMessage = "Invalid LLM configuration payload.";
                return false;
            }
            LlmSettingsConfig cur = currentSaved ?? new LlmSettingsConfig();

            lock (_syncLock)
            {
                string effTok = ResolveEffectiveTokenUnlocked(callerToken);
                List<string> requiredPerms = new List<string>();

                if (cur.ActivateLlm != incomingCandidate.ActivateLlm)
                {
                    requiredPerms.Add(PermissionCatalog.LlmActivateDeactivate);
                }

                bool modelChanged = !StrEq(cur.LocalModelName, incomingCandidate.LocalModelName) ||
                                    !StrEq(cur.CloudModelName, incomingCandidate.CloudModelName) ||
                                    !StrEq(cur.EmbeddedGgufModelPath, incomingCandidate.EmbeddedGgufModelPath);
                if (modelChanged)
                {
                    requiredPerms.Add(PermissionCatalog.LlmSelectApprovedModel);
                }

                bool providerOrEndpointChanged =
                    !StrEq(cur.ConnectionType, incomingCandidate.ConnectionType) ||
                    !StrEq(cur.CloudProvider, incomingCandidate.CloudProvider) ||
                    !StrEq(cur.LocalBaseUrl, incomingCandidate.LocalBaseUrl) ||
                    cur.LocalPort != incomingCandidate.LocalPort ||
                    !StrEq(cur.PinnedTlsCertThumbprint, incomingCandidate.PinnedTlsCertThumbprint) ||
                    cur.EnableManagedSshTunnel != incomingCandidate.EnableManagedSshTunnel ||
                    !StrEq(cur.SshTunnelHost, incomingCandidate.SshTunnelHost) ||
                    cur.SshTunnelPort != incomingCandidate.SshTunnelPort ||
                    !StrEq(cur.SshTunnelUser, incomingCandidate.SshTunnelUser) ||
                    !StrEq(cur.SshTunnelKeyPath, incomingCandidate.SshTunnelKeyPath) ||
                    !StrEq(cur.SshTunnelRemoteTargetHost, incomingCandidate.SshTunnelRemoteTargetHost) ||
                    cur.SshTunnelRemoteTargetPort != incomingCandidate.SshTunnelRemoteTargetPort;
                if (providerOrEndpointChanged)
                {
                    requiredPerms.Add(PermissionCatalog.LlmChangeProviderEndpoint);
                }

                bool credentialsChanged =
                    IsSecretFieldModified(cur.LocalAuthToken, incomingCandidate.LocalAuthToken) ||
                    IsSecretFieldModified(cur.CloudApiKey, incomingCandidate.CloudApiKey) ||
                    IsSecretFieldModified(cur.VirusTotalApiKey, incomingCandidate.VirusTotalApiKey);
                if (credentialsChanged)
                {
                    requiredPerms.Add(PermissionCatalog.LlmManageApiCredentials);
                }

                bool generalConfigChanged =
                    cur.AutoIntervalMinutes != incomingCandidate.AutoIntervalMinutes ||
                    cur.RequestTimeoutSeconds != incomingCandidate.RequestTimeoutSeconds ||
                    cur.EmbeddedContextSize != incomingCandidate.EmbeddedContextSize ||
                    cur.EmbeddedGpuLayers != incomingCandidate.EmbeddedGpuLayers ||
                    cur.AutoDownload3B4BGguf != incomingCandidate.AutoDownload3B4BGguf ||
                    cur.AutoDownload8B9BGguf != incomingCandidate.AutoDownload8B9BGguf ||
                    cur.OverrideHardwareAndAdvisoryGate != incomingCandidate.OverrideHardwareAndAdvisoryGate ||
                    cur.EnableBlueTeamLogicGates != incomingCandidate.EnableBlueTeamLogicGates ||
                    cur.LogicGateAutoContainHighConfidence != incomingCandidate.LogicGateAutoContainHighConfidence ||
                    cur.LogicGateSmart8020EscalationOnly != incomingCandidate.LogicGateSmart8020EscalationOnly ||
                    cur.AutoBlockMaliciousTraffic != incomingCandidate.AutoBlockMaliciousTraffic ||
                    cur.AutoStopKillMaliciousProcesses != incomingCandidate.AutoStopKillMaliciousProcesses ||
                    cur.EnableVirusTotalVerification != incomingCandidate.EnableVirusTotalVerification ||
                    cur.EnableVirusTotalAutoUpload != incomingCandidate.EnableVirusTotalAutoUpload ||
                    cur.EnableMicrosoftCatalogHashChecks != incomingCandidate.EnableMicrosoftCatalogHashChecks ||
                    !StrEq(cur.EmbeddedLlamaServerExePath, incomingCandidate.EmbeddedLlamaServerExePath);
                if (generalConfigChanged)
                {
                    requiredPerms.Add(PermissionCatalog.LlmEditConfigPromptsLimits);
                }

                if (requiredPerms.Count == 0)
                {
                    requiredPerms.Add(PermissionCatalog.LlmViewAndUse);
                }

                SubscriptionAccountRecord caller;
                AccountSessionRecord sess;
                if (!TryResolveAuthenticatedCallerUnlocked(effTok, out caller, out sess, out denyMessage))
                {
                    return false;
                }

                for (int i = 0; i < requiredPerms.Count; i++)
                {
                    PermissionDescriptor d = PermissionCatalog.Get(requiredPerms[i]);
                    PermissionDecisionResult dec = EvaluateAccessUnlocked(effTok, _store.SubscriptionId, requiredPerms[i], d != null ? d.DefaultVerb : PermissionVerbs.Configure);
                    if (!dec.Allowed)
                    {
                        AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "SAVE_LLM_SETTINGS", requiredPerms[i], "DENY",
                            dec.DecisionSource, "Blocked unauthorized LLM field change (" + requiredPerms[i] + ") [secrets REDACTED]");
                        denyMessage = dec.PlainExplanation;
                        return false;
                    }
                }

                // Also verify approved model restriction if subordinate selected a model and account has an ApprovedLlmModels allowlist!
                if (modelChanged &&
                    !string.Equals(caller.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase) &&
                    caller.ApprovedLlmModels != null &&
                    caller.ApprovedLlmModels.Count > 0)
                {
                    string candidateModel = string.Equals(incomingCandidate.ConnectionType, "Cloud", StringComparison.OrdinalIgnoreCase)
                        ? (incomingCandidate.CloudModelName ?? "").Trim()
                        : (string.Equals(incomingCandidate.ConnectionType, "Embedded", StringComparison.OrdinalIgnoreCase)
                            ? System.IO.Path.GetFileName(incomingCandidate.EmbeddedGgufModelPath ?? "")
                            : (incomingCandidate.LocalModelName ?? "").Trim());
                    bool approved = false;
                    for (int m = 0; m < caller.ApprovedLlmModels.Count; m++)
                    {
                        if (string.Equals(caller.ApprovedLlmModels[m], candidateModel, StringComparison.OrdinalIgnoreCase))
                        {
                            approved = true;
                            break;
                        }
                    }
                    if (!approved)
                    {
                        denyMessage = "Model '" + candidateModel + "' is not in your Super Admin approved LLM model list.";
                        AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "SAVE_LLM_SETTINGS", candidateModel, "DENY",
                            "Approved Model Allowlist", denyMessage);
                        return false;
                    }
                }

                AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "SAVE_LLM_SETTINGS", string.Join(",", requiredPerms.ToArray()), "ALLOW",
                    "Granular Field Gate", "Authorized LLM update across [" + string.Join(", ", requiredPerms.ToArray()) + "] [secrets REDACTED]");
                PersistStoreUnlocked("rbac:audit-llm");
                return true;
            }
        }

        // ============================================================================================
        // BILLING LIFECYCLE, IDEMPOTENT PROVIDER EVENTS, DOWNGRADE CUTOVER & SECURITY POLICY (SECTION 6)
        // ============================================================================================

        public bool ProcessProviderBillingEventIdempotent(
            string callerToken,
            string providerEventId,
            string providerName,
            string eventType,
            int newPlanTierLevel,
            string billingCycle,
            string resultingBillingState,
            DateTime? paidThroughUtc,
            string retainedSuperAdminIdForDowngrade,
            List<string> retainedAccountIdsForDowngrade,
            out string message)
        {
            lock (_syncLock)
            {
                string effTok = ResolveEffectiveTokenUnlocked(callerToken);
                SubscriptionAccountRecord caller;
                AccountSessionRecord sess;
                if (!TryResolveAuthenticatedCallerUnlocked(effTok, out caller, out sess, out message))
                {
                    return false;
                }
                if (!sess.IsPlatformOwnerSession && !string.Equals(caller.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase))
                {
                    AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "BILLING_EVENT", providerEventId ?? "?", "DENY",
                        "Billing Authority Gate", "Subordinate account attempted billing state modification");
                    message = "Only Platform Owner or verified Super Admin billing handlers may process subscription billing events.";
                    return false;
                }

                if (string.IsNullOrWhiteSpace(providerEventId))
                {
                    message = "Provider event ID is required for idempotent billing verification.";
                    return false;
                }
                string cleanEvtId = InputSecurityGuard.SanitizeBoundedText(providerEventId.Trim(), 96, false);
                for (int i = 0; i < _store.ProcessedProviderEventIds.Count; i++)
                {
                    if (string.Equals(_store.ProcessedProviderEventIds[i], cleanEvtId, StringComparison.OrdinalIgnoreCase))
                    {
                        message = "Billing event '" + cleanEvtId + "' was already processed idempotently (no duplicate state or seat mutation).";
                        return true;
                    }
                }

                int targetTier = newPlanTierLevel <= 1 ? 1 : (newPlanTierLevel == 2 ? 2 : 3);
                // Customer Super Admins cannot exceed the cryptographically ML-DSA-87 verified hardware license tier ceiling!
                if (!sess.IsPlatformOwnerSession && _licenseManager != null && _licenseManager.IsLicensed)
                {
                    int licMaxTier = Math.Min(3, Math.Max(1, _licenseManager.GetStatusSnapshot().TierLevel));
                    if (targetTier > licMaxTier)
                    {
                        AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "BILLING_EVENT", cleanEvtId, "DENY",
                            "PQC License Entitlement Ceiling", "Blocked tier escalation above ML-DSA-87 license tier " + licMaxTier);
                        message = "Cannot raise subscription tier above verified Post-Quantum license entitlement (Tier " + licMaxTier + "). Activate an upgraded ML-DSA-87 license key first.";
                        return false;
                    }
                }
                if (targetTier < _store.PlanTierLevel)
                {
                    string dgErr;
                    if (!ValidateAndApplyDowngradeSelectionUnlocked(targetTier, retainedSuperAdminIdForDowngrade, retainedAccountIdsForDowngrade, out dgErr))
                    {
                        message = dgErr;
                        return false;
                    }
                }

                _store.PlanTierLevel = targetTier;
                if (!string.IsNullOrWhiteSpace(billingCycle))
                {
                    _store.BillingCycle = string.Equals(billingCycle.Trim(), "MONTHLY", StringComparison.OrdinalIgnoreCase) ? "MONTHLY" : "ANNUAL";
                }
                if (!string.IsNullOrWhiteSpace(resultingBillingState))
                {
                    _store.BillingState = resultingBillingState.Trim().ToUpperInvariant();
                }
                if (paidThroughUtc.HasValue)
                {
                    DateTime pt = paidThroughUtc.Value.ToUniversalTime();
                    _store.PaidThroughUtcIso = pt.ToString("o", CultureInfo.InvariantCulture);
                    int graceDays = _store.ConfiguredGraceDays > 0 ? _store.ConfiguredGraceDays : GetPlanDefinitionUnlocked(targetTier).DefaultGraceDays;
                    _store.GraceUntilUtcIso = pt.AddDays(graceDays).ToString("o", CultureInfo.InvariantCulture);
                }

                _store.ProcessedProviderEventIds.Add(cleanEvtId);
                _store.BillingHistory.Insert(0, new BillingEventLedgerRecord
                {
                    EventId = cleanEvtId,
                    ProviderName = InputSecurityGuard.SanitizeBoundedText((providerName ?? "CommercialBilling").Trim(), 48, false),
                    EventType = InputSecurityGuard.SanitizeBoundedText((eventType ?? "UPDATE").Trim().ToUpperInvariant(), 48, false),
                    BillingCycle = _store.BillingCycle,
                    PlanTierLevel = _store.PlanTierLevel,
                    ResultingStatus = _store.BillingState,
                    PaidThroughUtcIso = _store.PaidThroughUtcIso ?? "—",
                    ProcessedUtcIso = NowUtc().ToString("o", CultureInfo.InvariantCulture),
                    Summary = string.Format(CultureInfo.InvariantCulture, "{0} -> Tier {1} ({2} · {3})",
                        eventType ?? "UPDATE", _store.PlanTierLevel, _store.BillingCycle, _store.BillingState)
                });
                while (_store.BillingHistory.Count > MaxBillingEntries) _store.BillingHistory.RemoveAt(_store.BillingHistory.Count - 1);

                AppendAuditUnlocked("BILLING", providerName ?? "BillingProvider", "SYSTEM", "BILLING_EVENT", cleanEvtId, "ALLOW",
                    "Idempotent Provider Reconciliation",
                    "Processed event " + cleanEvtId + ": Tier=" + _store.PlanTierLevel + ", State=" + _store.BillingState);
                PersistStoreUnlocked("rbac:billing-event");
                message = "Processed billing event '" + cleanEvtId + "' (Tier " + _store.PlanTierLevel + " · " + _store.BillingState + ").";
                return true;
            }
        }

        public bool ExecuteControlledPlanDowngrade(
            string callerToken,
            string reauthPassword,
            int targetTierLevel,
            string retainedSuperAdminAccountId,
            List<string> retainedSubordinateAccountIds,
            out string message)
        {
            lock (_syncLock)
            {
                string effTok = ResolveEffectiveTokenUnlocked(callerToken);
                SubscriptionAccountRecord caller;
                AccountSessionRecord sess;
                if (!TryResolveAuthenticatedCallerUnlocked(effTok, out caller, out sess, out message)) return false;

                if (!string.Equals(caller.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase))
                {
                    message = "Only a Super Admin can execute a subscription plan downgrade cutover.";
                    return false;
                }
                if (!VerifyAccountPasswordUnlocked(caller, reauthPassword))
                {
                    message = "Super Admin password reauthentication is required before plan downgrade cutover.";
                    return false;
                }

                int normTier = targetTierLevel <= 1 ? 1 : (targetTierLevel == 2 ? 2 : 3);
                if (!ValidateAndApplyDowngradeSelectionUnlocked(normTier, retainedSuperAdminAccountId, retainedSubordinateAccountIds, out message))
                {
                    return false;
                }

                _store.PlanTierLevel = normTier;
                AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "PLAN_DOWNGRADE_CUTOVER", "TIER-" + normTier, "ALLOW",
                    "Controlled Downgrade Cutover", "Downgraded plan to Tier " + normTier + "; excess accounts suspended without data deletion");
                PersistStoreUnlocked("rbac:downgrade");
                message = "Plan downgraded cleanly to " + GetPlanDefinitionUnlocked(normTier).DisplayName + " (excess accounts suspended; data preserved).";
                return true;
            }
        }

        private bool ValidateAndApplyDowngradeSelectionUnlocked(
            int targetTier,
            string retainedSuperAdminId,
            List<string> retainedSubordinateIds,
            out string error)
        {
            error = "";
            ExpireStaleInvitationsUnlocked();
            SubscriptionPlanDefinition targetPlan = GetPlanDefinitionUnlocked(targetTier);

            List<SubscriptionAccountRecord> activeSupers = new List<SubscriptionAccountRecord>();
            List<SubscriptionAccountRecord> activeAdmins = new List<SubscriptionAccountRecord>();
            List<SubscriptionAccountRecord> activeStds = new List<SubscriptionAccountRecord>();
            for (int i = 0; i < _store.Accounts.Count; i++)
            {
                SubscriptionAccountRecord a = _store.Accounts[i];
                if (a == null || a.Status != AccountLifecycleStates.Active) continue;
                if (a.Role == SubscriptionRoles.SuperAdmin) activeSupers.Add(a);
                else if (a.Role == SubscriptionRoles.Admin) activeAdmins.Add(a);
                else activeStds.Add(a);
            }

            bool excessSupers = targetPlan.MaxSuperAdmins >= 0 && activeSupers.Count > targetPlan.MaxSuperAdmins;
            bool excessAdmins = targetPlan.MaxAdmins >= 0 && activeAdmins.Count > targetPlan.MaxAdmins;
            bool excessStds = targetPlan.MaxStandardUsers >= 0 && activeStds.Count > targetPlan.MaxStandardUsers;

            if (excessSupers && string.IsNullOrWhiteSpace(retainedSuperAdminId))
            {
                error = "Downgrade requires selecting the 1 retained active Super Admin (" + activeSupers.Count + " Super Admins currently active).";
                return false;
            }
            if ((excessAdmins || excessStds) && retainedSubordinateIds == null)
            {
                error = string.Format(CultureInfo.InvariantCulture,
                    "Downgrade to {0} has excess accounts ({1} Admins, {2} Standard Users). Select which eligible accounts to retain active before cutover.",
                    targetPlan.DisplayName, activeAdmins.Count, activeStds.Count);
                return false;
            }

            EnforceAutomaticDowngradeSeatTrimUnlocked(targetTier, retainedSuperAdminId, retainedSubordinateIds);
            return true;
        }

        private void EnforceAutomaticDowngradeSeatTrimUnlocked(
            int targetTier,
            string preferredSuperAdminId,
            List<string> preferredRetainedIds)
        {
            SubscriptionPlanDefinition plan = GetPlanDefinitionUnlocked(targetTier);
            for (int i = 0; i < _store.Invitations.Count; i++)
            {
                if (_store.Invitations[i] != null && _store.Invitations[i].Status == "PENDING")
                {
                    _store.Invitations[i].Status = "CANCELED";
                }
            }

            SubscriptionAccountRecord keepSuper = FindAccountByIdUnlocked(preferredSuperAdminId);
            if (keepSuper == null || keepSuper.Status != AccountLifecycleStates.Active || keepSuper.Role != SubscriptionRoles.SuperAdmin)
            {
                keepSuper = FindFirstActiveSuperAdminUnlocked();
            }

            HashSet<string> keepSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (keepSuper != null) keepSet.Add(keepSuper.AccountId);

            int keptSupers = keepSuper != null ? 1 : 0;
            int keptAdmins = 0;
            int keptStds = 0;

            if (preferredRetainedIds != null)
            {
                for (int i = 0; i < preferredRetainedIds.Count; i++)
                {
                    SubscriptionAccountRecord cand = FindAccountByIdUnlocked(preferredRetainedIds[i]);
                    if (cand == null || cand.Status != AccountLifecycleStates.Active || keepSet.Contains(cand.AccountId)) continue;
                    if (cand.Role == SubscriptionRoles.SuperAdmin && (plan.MaxSuperAdmins < 0 || keptSupers < plan.MaxSuperAdmins))
                    {
                        keepSet.Add(cand.AccountId);
                        keptSupers++;
                    }
                    else if (cand.Role == SubscriptionRoles.Admin && (plan.MaxAdmins < 0 || keptAdmins < plan.MaxAdmins))
                    {
                        keepSet.Add(cand.AccountId);
                        keptAdmins++;
                    }
                    else if (cand.Role == SubscriptionRoles.StandardUser && (plan.MaxStandardUsers < 0 || keptStds < plan.MaxStandardUsers))
                    {
                        keepSet.Add(cand.AccountId);
                        keptStds++;
                    }
                }
            }

            for (int i = 0; i < _store.Accounts.Count; i++)
            {
                SubscriptionAccountRecord a = _store.Accounts[i];
                if (a == null || a.Status != AccountLifecycleStates.Active) continue;
                if (keepSet.Contains(a.AccountId)) continue;

                bool canKeep = false;
                if (a.Role == SubscriptionRoles.SuperAdmin && (plan.MaxSuperAdmins < 0 || keptSupers < plan.MaxSuperAdmins))
                {
                    keptSupers++;
                    canKeep = true;
                }
                else if (a.Role == SubscriptionRoles.Admin && (plan.MaxAdmins < 0 || keptAdmins < plan.MaxAdmins))
                {
                    keptAdmins++;
                    canKeep = true;
                }
                else if (a.Role == SubscriptionRoles.StandardUser && (plan.MaxStandardUsers < 0 || keptStds < plan.MaxStandardUsers))
                {
                    keptStds++;
                    canKeep = true;
                }

                if (!canKeep)
                {
                    a.Status = AccountLifecycleStates.Suspended;
                    a.SuspendedReason = "Suspended due to plan downgrade seat limit (data preserved)";
                    RevokeAllSessionsForAccountUnlocked(a.AccountId, a.SuspendedReason);
                }
            }
        }

        public bool AuthorizeLoggingGovernance(string callerToken, bool requireConfigure, string actionTag, out string denyMessage)
        {
            denyMessage = "";
            lock (_syncLock)
            {
                string effTok = ResolveEffectiveTokenUnlocked(callerToken);
                SubscriptionAccountRecord caller;
                AccountSessionRecord sess;
                if (!TryResolveAuthenticatedCallerUnlocked(effTok, out caller, out sess, out denyMessage))
                {
                    return false;
                }
                if (sess != null && sess.IsPlatformOwnerSession)
                {
                    return true;
                }
                if (string.Equals(caller.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase))
                {
                    if (requireConfigure && !string.IsNullOrEmpty(actionTag))
                    {
                        AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, actionTag, "LOGGING_GOVERNANCE", "ALLOW",
                            "Super Admin Authority", "Authorized log governance / PQC+PFS archive configuration.");
                    }
                    return true;
                }

                PermissionDecisionResult secDec = EvaluateAccessUnlocked(effTok, _store.SubscriptionId, PermissionCatalog.AdminSecurityPolicyConfigure, PermissionVerbs.Configure);
                if (secDec.Allowed)
                {
                    if (requireConfigure && !string.IsNullOrEmpty(actionTag))
                    {
                        AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, actionTag, "LOGGING_GOVERNANCE", "ALLOW",
                            secDec.DecisionSource, "Authorized delegated Admin log governance action.");
                    }
                    return true;
                }

                // Allow Admin role with AdminConsoleView unless explicitly restricted by a DENY rule on AdminSecurityPolicyConfigure
                if (string.Equals(caller.Role, SubscriptionRoles.Admin, StringComparison.OrdinalIgnoreCase))
                {
                    bool explicitSecDeny = secDec.DecisionSource != null &&
                        secDec.DecisionSource.IndexOf("DENY", StringComparison.OrdinalIgnoreCase) >= 0 &&
                        secDec.DecisionSource.IndexOf("Default Deny", StringComparison.OrdinalIgnoreCase) < 0;
                    PermissionDecisionResult conDec = EvaluateAccessUnlocked(effTok, _store.SubscriptionId, PermissionCatalog.AdminConsoleView, PermissionVerbs.View);
                    if (!explicitSecDeny && conDec.Allowed)
                    {
                        if (requireConfigure && !string.IsNullOrEmpty(actionTag))
                        {
                            AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, actionTag, "LOGGING_GOVERNANCE", "ALLOW",
                                "Admin Console Authority", "Authorized Admin log governance action.");
                        }
                        return true;
                    }
                }

                denyMessage = "Only Super Admin or authorized Admin accounts may modify WinSecurePC log rotation, archiving, or remote PQC+PFS logging server policy.";
                AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, string.IsNullOrEmpty(actionTag) ? "LOGGING_GOVERNANCE" : actionTag,
                    "LOGGING_GOVERNANCE", "DENY", secDec.DecisionSource, denyMessage);
                return false;
            }
        }

        public bool ConfigureSecurityPolicy(
            string callerToken,
            bool requireMfaForPrivileged,
            bool requireExplicitDesktopSignIn,
            out string message)
        {
            bool curAll = false;
            lock (_syncLock) { curAll = _store != null && _store.RequireMfaForAllAccounts; }
            return ConfigureSecurityPolicy(callerToken, requireMfaForPrivileged, curAll, requireExplicitDesktopSignIn, out message);
        }

        public bool ConfigureSecurityPolicy(
            string callerToken,
            bool requireMfaForPrivileged,
            bool requireMfaForAllAccounts,
            bool requireExplicitDesktopSignIn,
            out string message)
        {
            lock (_syncLock)
            {
                string effTok = ResolveEffectiveTokenUnlocked(callerToken);
                PermissionDecisionResult dec = EvaluateAccessUnlocked(effTok, _store.SubscriptionId, PermissionCatalog.AdminSecurityPolicyConfigure, PermissionVerbs.Configure);
                SubscriptionAccountRecord caller;
                AccountSessionRecord sess;
                if (!TryResolveAuthenticatedCallerUnlocked(effTok, out caller, out sess, out message)) return false;

                if (!string.Equals(caller.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase) && !dec.Allowed)
                {
                    AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "CONFIGURE_SECURITY", "SUBSCRIPTION", "DENY",
                        dec.DecisionSource, dec.PlainExplanation);
                    message = dec.PlainExplanation;
                    return false;
                }

                if (IsStrictMandatoryAuthModeUnlocked())
                {
                    if (!requireExplicitDesktopSignIn)
                    {
                        AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "CONFIGURE_SECURITY", "SUBSCRIPTION", "DENY",
                            "Mandatory Authentication Standard",
                            "Blocked attempt to disable mandatory authentication on launch");
                        message = "Mandatory authentication for all accounts is permanently required.";
                        return false;
                    }
                }

                if ((requireMfaForPrivileged || requireMfaForAllAccounts) && !caller.MfaEnabled)
                {
                    message = "Enroll MFA on your own account first before enforcing mandatory MFA across subscription accounts.";
                    return false;
                }

                _store.RequireMfaForPrivilegedAccounts = requireMfaForPrivileged;
                _store.RequireMfaForAllAccounts = requireMfaForAllAccounts;
                _store.RequireExplicitDesktopSignIn = requireExplicitDesktopSignIn;
                if (requireMfaForPrivileged || requireMfaForAllAccounts)
                {
                    foreach (KeyValuePair<string, AccountSessionRecord> kv in _sessionsByTokenHash)
                    {
                        AccountSessionRecord s = kv.Value;
                        if (s == null || s.Revoked || s.IsPlatformOwnerSession) continue;
                        bool affected = requireMfaForAllAccounts ||
                                        s.Role == SubscriptionRoles.SuperAdmin ||
                                        s.Role == SubscriptionRoles.Admin;
                        if (affected)
                        {
                            SubscriptionAccountRecord acc = FindAccountByIdUnlocked(s.AccountId);
                            if (acc == null || !acc.MfaEnabled || !s.MfaVerified)
                            {
                                s.Revoked = true;
                                s.RevokedReason = "Revoked: mandatory MFA enforced in Admin Settings";
                            }
                        }
                    }
                }
                AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "CONFIGURE_SECURITY", "SUBSCRIPTION", "ALLOW",
                    "Security Policy Updated",
                    "RequireMfaForPrivileged=" + requireMfaForPrivileged + ", RequireMfaForAllAccounts=" + requireMfaForAllAccounts + ", RequireExplicitSignIn=" + requireExplicitDesktopSignIn);
                PersistStoreUnlocked("rbac:security-policy");
                message = "Updated subscription MFA and sign-in security requirements.";
                return true;
            }
        }

        /// <summary>
        /// Admin Settings per-account MFA enforcement &amp; live Email / Phone verification testing.
        /// EmailVerified and PhoneVerified are set true ONLY when a real test message delivers cleanly through EmergencyAlertDispatcher!
        /// </summary>
        public bool AdminConfigureAccountMfaAndVerifiedChannels(
            string callerToken,
            string callerReauthPassword,
            string callerVerifiedWindowsSid,
            string targetAccountId,
            bool? setMfaRequiredOptional,
            string emailOptional,
            bool testAndVerifyEmail,
            string phoneOptional,
            bool testAndVerifyPhone,
            out string message)
        {
            string emailToTest = null;
            string phoneToTest = null;
            string targetUserForNotice = "";

            lock (_syncLock)
            {
                string effTok = ResolveEffectiveTokenUnlocked(callerToken);
                SubscriptionAccountRecord caller;
                AccountSessionRecord sess;
                if (!TryResolveAuthenticatedCallerUnlocked(effTok, out caller, out sess, out message)) return false;

                SubscriptionAccountRecord target = string.IsNullOrWhiteSpace(targetAccountId)
                    ? caller
                    : FindAccountByIdUnlocked(targetAccountId);
                if (target == null || target.Status == AccountLifecycleStates.Removed)
                {
                    message = "Target account not found.";
                    return false;
                }

                string hierarchyErr;
                if (!AuthorizeCredentialModificationHierarchyUnlocked(effTok, caller, target, "ADMIN_CONFIGURE_ACCOUNT_MFA", out hierarchyErr))
                {
                    message = hierarchyErr;
                    return false;
                }
                if (!VerifyCallerReauthenticationUnlocked(caller, callerReauthPassword, callerVerifiedWindowsSid))
                {
                    AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "ADMIN_CONFIGURE_ACCOUNT_MFA", target.AccountId, "DENY",
                        "Reauthentication Required", "Caller failed reauthentication before MFA/channel update [REDACTED]");
                    message = "Reauthentication required: enter your current password before changing account MFA or verified channels.";
                    return false;
                }

                if (emailOptional != null)
                {
                    string cleanEm = InputSecurityGuard.SanitizeBoundedText(emailOptional.Trim(), 120, false);
                    if (!string.Equals(target.Email, cleanEm, StringComparison.OrdinalIgnoreCase))
                    {
                        target.Email = cleanEm;
                        target.EmailVerified = false;
                    }
                }
                if (phoneOptional != null)
                {
                    string cleanPh = InputSecurityGuard.SanitizeBoundedText(phoneOptional.Trim(), 64, false);
                    if (!string.Equals(target.PhoneNumber, cleanPh, StringComparison.OrdinalIgnoreCase))
                    {
                        target.PhoneNumber = cleanPh;
                        target.PhoneVerified = false;
                    }
                }
                if (setMfaRequiredOptional.HasValue)
                {
                    target.MfaRequired = setMfaRequiredOptional.Value;
                    PasswordAccountVerifierRecord tVer = GetOrCreatePasswordVerifierUnlocked(target.AccountId);
                    if (target.MfaRequired && string.IsNullOrEmpty(tVer.MfaSecretBase64) && string.IsNullOrEmpty(tVer.PendingMfaSecretBase64))
                    {
                        byte[] mfaBytes = new byte[20];
                        using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider()) rng.GetBytes(mfaBytes);
                        tVer.PendingMfaSecretBase64 = Convert.ToBase64String(mfaBytes);
                    }
                    if (target.MfaRequired && !HasVerifiedMfaEnrolledUnlocked(target, tVer))
                    {
                        // Revoke any un-MFA'd active sessions for this user so their next interaction forces first-login MFA setup
                        foreach (KeyValuePair<string, AccountSessionRecord> kv in _sessionsByTokenHash)
                        {
                            AccountSessionRecord s = kv.Value;
                            if (s != null && !s.Revoked && string.Equals(s.AccountId, target.AccountId, StringComparison.OrdinalIgnoreCase) && !s.MfaVerified)
                            {
                                if (!string.Equals(s.AccountId, caller.AccountId, StringComparison.OrdinalIgnoreCase))
                                {
                                    s.Revoked = true;
                                    s.RevokedReason = "Revoked: mandatory MFA enabled on account";
                                }
                            }
                        }
                    }
                }

                targetUserForNotice = target.Username;
                if (testAndVerifyEmail) emailToTest = target.Email;
                if (testAndVerifyPhone) phoneToTest = target.PhoneNumber;
                PersistSplitDatabasesUnlocked("rbac:admin-account-mfa-pre", true, true);
            }

            List<string> notes = new List<string>();
            bool allTestsOk = true;

            if (testAndVerifyEmail)
            {
                if (_emergencyAlerts == null)
                {
                    allTestsOk = false;
                    notes.Add("Email verification failed: SMTP dispatcher unavailable.");
                }
                else
                {
                    string det;
                    bool emSent = _emergencyAlerts.SendAccountSpecificEmail(
                        emailToTest,
                        "[WinSecurePC] Account Email MFA & Recovery Verification Test",
                        "Your WinSecurePC account '" + targetUserForNotice + "' email channel has been tested and verified for MFA and recovery.",
                        out det);
                    lock (_syncLock)
                    {
                        SubscriptionAccountRecord t = string.IsNullOrWhiteSpace(targetAccountId) ? null : FindAccountByIdUnlocked(targetAccountId);
                        if (t == null) t = FindAccountByUsernameUnlocked(targetUserForNotice);
                        if (t != null)
                        {
                            t.EmailVerified = emSent;
                            PersistSplitDatabasesUnlocked("rbac:verify-email-channel", true, false);
                        }
                    }
                    if (!emSent) allTestsOk = false;
                    notes.Add("Email test: " + det);
                }
            }

            if (testAndVerifyPhone)
            {
                if (_emergencyAlerts == null)
                {
                    allTestsOk = false;
                    notes.Add("Phone verification failed: Telephony/SMS dispatcher unavailable.");
                }
                else
                {
                    string det;
                    bool phSent = _emergencyAlerts.SendAccountSpecificPhoneCode(
                        phoneToTest,
                        "[WinSecurePC] Verified phone MFA channel for account '" + targetUserForNotice + "'.",
                        "WinSecure P C phone multifactor channel verified for account " + targetUserForNotice + ".",
                        out det);
                    lock (_syncLock)
                    {
                        SubscriptionAccountRecord t = string.IsNullOrWhiteSpace(targetAccountId) ? null : FindAccountByIdUnlocked(targetAccountId);
                        if (t == null) t = FindAccountByUsernameUnlocked(targetUserForNotice);
                        if (t != null)
                        {
                            t.PhoneVerified = phSent;
                            PersistSplitDatabasesUnlocked("rbac:verify-phone-channel", true, false);
                        }
                    }
                    if (!phSent) allTestsOk = false;
                    notes.Add("Phone test: " + det);
                }
            }

            message = notes.Count > 0
                ? ("Updated MFA policy for '" + targetUserForNotice + "' · " + string.Join(" · ", notes.ToArray()))
                : ("Updated MFA policy & contact settings for '" + targetUserForNotice + "'.");
            return allTestsOk;
        }

        public bool SendMfaLoginOrEnrollmentChannelCode(
            string usernameOrEnrollmentTicket,
            bool isFirstLoginEnrollmentTicket,
            string channel,
            out string deliverySummary,
            out string errorMessage)
        {
            deliverySummary = "";
            errorMessage = "";
            string normCh = (channel ?? "").Trim().ToUpperInvariant();
            if (normCh != "EMAIL" && normCh != "PHONE")
            {
                errorMessage = "Select EMAIL or PHONE to dispatch a 6-digit verification code.";
                return false;
            }

            string targetDest = "";
            string targetUser = "";
            string targetAccId = "";
            string sixDigitCode = "";

            lock (_syncLock)
            {
                SubscriptionAccountRecord acc = null;
                PasswordAccountVerifierRecord ver = null;

                if (isFirstLoginEnrollmentTicket)
                {
                    if (!TryResolveFirstLoginEnrollmentTicketUnlocked(usernameOrEnrollmentTicket, out acc, out ver, out errorMessage))
                    {
                        return false;
                    }
                }
                else if (!string.IsNullOrWhiteSpace(usernameOrEnrollmentTicket) &&
                         usernameOrEnrollmentTicket.Trim().StartsWith("WSPCMFA2ND-", StringComparison.Ordinal))
                {
                    if (!TryResolveSecondStepMfaTicketUnlocked(usernameOrEnrollmentTicket, out acc, out ver, out errorMessage))
                    {
                        return false;
                    }
                    string lockMsgStep2;
                    if (!CheckBruteForcePreGateUnlocked(acc, ver, "SEND_MFA_CODE", out lockMsgStep2))
                    {
                        errorMessage = lockMsgStep2;
                        return false;
                    }
                }
                else
                {
                    acc = FindAccountByUsernameUnlocked(usernameOrEnrollmentTicket);
                    if (acc == null || acc.Status != AccountLifecycleStates.Active)
                    {
                        errorMessage = "Verified MFA channel is unavailable for that account.";
                        return false;
                    }
                    ver = GetOrCreatePasswordVerifierUnlocked(acc.AccountId);
                    string lockMsg;
                    if (!CheckBruteForcePreGateUnlocked(acc, ver, "SEND_MFA_CODE", out lockMsg))
                    {
                        errorMessage = lockMsg;
                        return false;
                    }
                }

                if (normCh == "EMAIL")
                {
                    if (!acc.EmailVerified || string.IsNullOrEmpty(acc.Email))
                    {
                        errorMessage = "Account '" + acc.Username + "' does not have a tested and verified email address.";
                        return false;
                    }
                    targetDest = acc.Email;
                }
                else
                {
                    if (!acc.PhoneVerified || string.IsNullOrEmpty(acc.PhoneNumber))
                    {
                        errorMessage = "Account '" + acc.Username + "' does not have a tested and verified phone number.";
                        return false;
                    }
                    targetDest = acc.PhoneNumber;
                }

                byte[] rnd = new byte[4];
                using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider()) rng.GetBytes(rnd);
                uint rawVal = BitConverter.ToUInt32(rnd, 0) % 1000000U;
                sixDigitCode = rawVal.ToString("D6", CultureInfo.InvariantCulture);

                ver.PendingOtpSha384Hex = ComputeSha384Hex(Encoding.UTF8.GetBytes(sixDigitCode));
                ver.PendingOtpChannel = normCh;
                ver.PendingOtpExpiresUtcIso = NowUtc().AddMinutes(10).ToString("o", CultureInfo.InvariantCulture);
                ver.PendingOtpFailedAttempts = 0;
                targetUser = acc.Username;
                targetAccId = acc.AccountId;
                PersistSplitDatabasesUnlocked("rbac:issue-mfa-otp", false, true);
            }

            if (_emergencyAlerts == null)
            {
                errorMessage = "External encrypted Email/Phone dispatcher is unavailable.";
                return false;
            }

            string det;
            bool sent = normCh == "EMAIL"
                ? _emergencyAlerts.SendAccountSpecificEmail(
                    targetDest,
                    "[WinSecurePC] Your 6-Digit MFA Verification Code",
                    "WinSecurePC 6-digit MFA verification code for account '" + targetUser + "': " + sixDigitCode + "\r\n\r\nExpires in 10 minutes.",
                    out det)
                : _emergencyAlerts.SendAccountSpecificPhoneCode(
                    targetDest,
                    "[WinSecurePC] 6-digit MFA code for '" + targetUser + "': " + sixDigitCode + " (valid 10m).",
                    "Your WinSecure P C verification code is " + string.Join(" ", sixDigitCode.ToCharArray()) + ".",
                    out det);

            lock (_syncLock)
            {
                PasswordAccountVerifierRecord ver = FindPasswordVerifierUnlocked(targetAccId);
                if (!sent)
                {
                    if (ver != null)
                    {
                        ver.PendingOtpSha384Hex = "";
                        ver.PendingOtpChannel = "";
                        ver.PendingOtpExpiresUtcIso = "";
                        PersistSplitDatabasesUnlocked("rbac:revoke-unsent-otp", false, true);
                    }
                    errorMessage = "Failed to send 6-digit code via " + normCh + ": " + det;
                    return false;
                }
                AppendAuditUnlocked(targetAccId, targetUser, "USER", "SEND_MFA_OTP_" + normCh, targetAccId, "ALLOW",
                    "Verified " + normCh + " Channel", "Dispatched 10-minute 6-digit MFA verification code [code REDACTED]");
                PersistSplitDatabasesUnlocked("rbac:audit-mfa-otp", true, false);
            }

            deliverySummary = normCh == "EMAIL"
                ? ("Sent 6-digit MFA code to verified email " + MaskEmailForDisplay(targetDest) + ".")
                : ("Sent 6-digit MFA code to verified phone " + MaskPhoneForDisplay(targetDest) + ".");
            return true;
        }

        private bool TryResolveFirstLoginEnrollmentTicketUnlocked(
            string rawTicket,
            out SubscriptionAccountRecord matchedAccount,
            out PasswordAccountVerifierRecord matchedVerifier,
            out string errorMessage)
        {
            matchedAccount = null;
            matchedVerifier = null;
            errorMessage = "";

            string clean = (rawTicket ?? "").Trim();
            if (string.IsNullOrEmpty(clean) || !clean.StartsWith("WSPCMFA1ST-", StringComparison.Ordinal))
            {
                errorMessage = "First-login MFA setup session expired or invalid. Sign in again to restart MFA setup.";
                return false;
            }
            string hash = ComputeSha384Hex(Encoding.UTF8.GetBytes(clean));
            DateTime now = NowUtc();

            for (int i = 0; i < _passwordStore.AccountVerifiers.Count; i++)
            {
                PasswordAccountVerifierRecord v = _passwordStore.AccountVerifiers[i];
                if (v == null || string.IsNullOrEmpty(v.PendingFirstLoginTicketSha384Hex)) continue;
                if (!ConstantTimeHexEquals(v.PendingFirstLoginTicketSha384Hex, hash)) continue;

                DateTime exp;
                if (string.IsNullOrEmpty(v.PendingFirstLoginExpiresUtcIso) ||
                    !DateTime.TryParse(v.PendingFirstLoginExpiresUtcIso, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out exp) ||
                    now > exp.ToUniversalTime())
                {
                    v.PendingFirstLoginTicketSha384Hex = "";
                    v.PendingFirstLoginExpiresUtcIso = "";
                    errorMessage = "First-login MFA setup window (10 minutes) expired. Sign in again to restart MFA setup.";
                    return false;
                }

                SubscriptionAccountRecord acc = FindAccountByIdUnlocked(v.AccountId);
                if (acc == null || acc.Status != AccountLifecycleStates.Active)
                {
                    errorMessage = "Account is no longer active.";
                    return false;
                }
                matchedAccount = acc;
                matchedVerifier = v;
                return true;
            }

            errorMessage = "First-login MFA setup session expired or invalid. Sign in again to restart MFA setup.";
            return false;
        }

        private bool TryResolveSecondStepMfaTicketUnlocked(
            string rawTicket,
            out SubscriptionAccountRecord matchedAccount,
            out PasswordAccountVerifierRecord matchedVerifier,
            out string errorMessage)
        {
            matchedAccount = null;
            matchedVerifier = null;
            errorMessage = "";

            string clean = (rawTicket ?? "").Trim();
            if (string.IsNullOrEmpty(clean) || !clean.StartsWith("WSPCMFA2ND-", StringComparison.Ordinal))
            {
                errorMessage = "MFA verification session expired or invalid. Sign in again to continue.";
                return false;
            }

            string hash = ComputeSha384Hex(Encoding.UTF8.GetBytes(clean));
            DateTime now = NowUtc();

            for (int i = 0; i < _passwordStore.AccountVerifiers.Count; i++)
            {
                PasswordAccountVerifierRecord v = _passwordStore.AccountVerifiers[i];
                if (v == null || string.IsNullOrEmpty(v.PendingStep2TicketSha384Hex)) continue;
                if (!ConstantTimeHexEquals(v.PendingStep2TicketSha384Hex, hash)) continue;

                DateTime exp;
                if (string.IsNullOrEmpty(v.PendingStep2ExpiresUtcIso) ||
                    !DateTime.TryParse(v.PendingStep2ExpiresUtcIso, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out exp) ||
                    now > exp.ToUniversalTime())
                {
                    v.PendingStep2TicketSha384Hex = "";
                    v.PendingStep2ExpiresUtcIso = "";
                    v.PendingStep2FailedAttempts = 0;
                    PersistSplitDatabasesUnlocked("rbac:expire-step2-mfa", false, true);
                    errorMessage = "MFA verification window (5 minutes) expired. Return to Sign In and enter your password again.";
                    return false;
                }

                if (v.PendingStep2FailedAttempts >= 3)
                {
                    v.PendingStep2TicketSha384Hex = "";
                    v.PendingStep2ExpiresUtcIso = "";
                    v.PendingStep2FailedAttempts = 0;
                    PersistSplitDatabasesUnlocked("rbac:revoke-step2-mfa", false, true);
                    errorMessage = "Too many invalid MFA codes for this challenge. Return to Sign In and authenticate again.";
                    return false;
                }

                SubscriptionAccountRecord acc = FindAccountByIdUnlocked(v.AccountId);
                if (acc == null || acc.Status != AccountLifecycleStates.Active)
                {
                    errorMessage = acc != null
                        ? ("Account '" + acc.Username + "' is currently " + acc.Status + ".")
                        : "Account is no longer active.";
                    return false;
                }

                matchedAccount = acc;
                matchedVerifier = v;
                return true;
            }

            errorMessage = "MFA verification session expired or invalid. Return to Sign In and authenticate again.";
            return false;
        }

        public bool VerifySecondStepMfaChallenge(
            string challengeTicket,
            string sixDigitCode,
            bool setAsLocalDesktopActiveSession,
            out string issuedSessionToken,
            out ActiveAccountContextDto context,
            out string errorMessage)
        {
            issuedSessionToken = "";
            context = null;
            errorMessage = "";

            string cleanCode = (sixDigitCode ?? "").Trim();
            if (cleanCode.Length != 6)
            {
                errorMessage = "Enter your 6-digit MFA verification code.";
                return false;
            }

            lock (_syncLock)
            {
                SubscriptionAccountRecord acc;
                PasswordAccountVerifierRecord ver;
                if (!TryResolveSecondStepMfaTicketUnlocked(challengeTicket, out acc, out ver, out errorMessage))
                {
                    return false;
                }

                string lockDenyMsg;
                if (!CheckBruteForcePreGateUnlocked(acc, ver, "VERIFY_SECOND_STEP_MFA", out lockDenyMsg))
                {
                    errorMessage = lockDenyMsg;
                    return false;
                }

                DateTime now = NowUtc();
                if (!VerifyAnyEnrolledMfaCodeUnlocked(acc, ver, cleanCode, now))
                {
                    ver.PendingStep2FailedAttempts++;
                    string bfMsg;
                    RecordFailedAuthenticationAttemptUnlocked(acc, ver, "Invalid 6-digit Step-2 MFA code [REDACTED]", out bfMsg);
                    if (ver.PendingStep2FailedAttempts >= 3)
                    {
                        ver.PendingStep2TicketSha384Hex = "";
                        ver.PendingStep2ExpiresUtcIso = "";
                        ver.PendingStep2FailedAttempts = 0;
                        PersistSplitDatabasesUnlocked("rbac:revoke-step2-after-3-fails", false, true);
                    }
                    errorMessage = (!string.IsNullOrEmpty(bfMsg) && !bfMsg.StartsWith("Invalid username", StringComparison.Ordinal))
                        ? bfMsg
                        : ("Invalid 6-digit MFA verification code. " + BuildActiveCooldownSuffixUnlocked(ver)).Trim();
                    return false;
                }

                // Consume single-use Step-2 MFA ticket immediately on verification
                ver.PendingStep2TicketSha384Hex = "";
                ver.PendingStep2ExpiresUtcIso = "";
                ver.PendingStep2FailedAttempts = 0;
                ver.ConsecutiveFailedAttempts = 0;
                ver.NextAllowedAttemptUtcIso = "";
                acc.LastLoginUtcIso = now.ToString("o", CultureInfo.InvariantCulture);

                issuedSessionToken = IssueSessionUnlocked(acc, true, false);
                if (setAsLocalDesktopActiveSession)
                {
                    _activeLocalDesktopSessionToken = issuedSessionToken;
                }

                AppendAuditUnlocked(acc.AccountId, acc.Username, acc.Role, "SIGN_IN_MFA_VERIFIED", acc.AccountId, "ALLOW",
                    "Second-Step MFA Verified", "Completed Step-2 MFA verification and signed in as " + acc.Role + (acc.IsOwnerLicenseAccount ? " (Owner License)" : ""));
                PersistSplitDatabasesUnlocked("rbac:step2-mfa-verified", true, true);
                context = BuildActiveAccountContextUnlocked(issuedSessionToken);
                return true;
            }
        }

        public bool CompleteFirstLoginMfaEnrollment(
            string enrollmentTicket,
            string chosenChannel,
            string sixDigitCode,
            bool setAsLocalDesktopActiveSession,
            out string issuedSessionToken,
            out ActiveAccountContextDto context,
            out string errorMessage)
        {
            issuedSessionToken = "";
            context = null;
            errorMessage = "";
            string normCh = (chosenChannel ?? "TOTP").Trim().ToUpperInvariant();
            string cleanCode = (sixDigitCode ?? "").Trim();
            if (cleanCode.Length != 6)
            {
                errorMessage = "Enter the 6-digit verification code to confirm your MFA method works before completing first-login setup.";
                return false;
            }

            lock (_syncLock)
            {
                SubscriptionAccountRecord acc;
                PasswordAccountVerifierRecord ver;
                if (!TryResolveFirstLoginEnrollmentTicketUnlocked(enrollmentTicket, out acc, out ver, out errorMessage))
                {
                    return false;
                }

                DateTime now = NowUtc();
                if (normCh == "TOTP")
                {
                    if (string.IsNullOrEmpty(ver.PendingMfaSecretBase64) ||
                        !VerifyTotpCodeUnlocked(ver.PendingMfaSecretBase64, cleanCode, now))
                    {
                        AppendAuditUnlocked(acc.AccountId, acc.Username, acc.Role, "FIRST_LOGIN_MFA_SETUP", acc.AccountId, "DENY",
                            "Authenticator Verification", "Invalid 6-digit Authenticator code during first-login MFA setup [REDACTED]");
                        errorMessage = "Invalid 6-digit Authenticator code. Scan the QR code in Google or Microsoft Authenticator and enter the current 6-digit code.";
                        return false;
                    }
                    ver.MfaSecretBase64 = ver.PendingMfaSecretBase64;
                    ver.PendingMfaSecretBase64 = "";
                    ver.MfaConfirmedByAuthenticatorCode = true;
                    acc.ActiveMfaMethod = "TOTP";
                }
                else if (normCh == "EMAIL" || normCh == "PHONE")
                {
                    if (normCh == "EMAIL" && (!acc.EmailVerified || string.IsNullOrEmpty(acc.Email)))
                    {
                        errorMessage = "Email channel is not tested and verified on this account.";
                        return false;
                    }
                    if (normCh == "PHONE" && (!acc.PhoneVerified || string.IsNullOrEmpty(acc.PhoneNumber)))
                    {
                        errorMessage = "Phone channel is not tested and verified on this account.";
                        return false;
                    }
                    DateTime otpExp;
                    if (string.IsNullOrEmpty(ver.PendingOtpSha384Hex) ||
                        !string.Equals(ver.PendingOtpChannel, normCh, StringComparison.OrdinalIgnoreCase) ||
                        string.IsNullOrEmpty(ver.PendingOtpExpiresUtcIso) ||
                        !DateTime.TryParse(ver.PendingOtpExpiresUtcIso, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out otpExp) ||
                        now > otpExp.ToUniversalTime() ||
                        ver.PendingOtpFailedAttempts >= 5)
                    {
                        errorMessage = "Click 'Send 6-Digit Verification Code' first to test and verify your " + normCh.ToLowerInvariant() + " channel.";
                        return false;
                    }
                    string codeHash = ComputeSha384Hex(Encoding.UTF8.GetBytes(cleanCode));
                    if (!ConstantTimeHexEquals(ver.PendingOtpSha384Hex, codeHash))
                    {
                        ver.PendingOtpFailedAttempts++;
                        PersistSplitDatabasesUnlocked("rbac:first-login-otp-fail", false, true);
                        errorMessage = "Invalid 6-digit " + normCh.ToLowerInvariant() + " verification code.";
                        return false;
                    }
                    ver.PendingOtpSha384Hex = "";
                    ver.PendingOtpChannel = "";
                    ver.PendingOtpExpiresUtcIso = "";
                    ver.PendingOtpFailedAttempts = 0;
                    if (normCh == "EMAIL") ver.EmailMfaEnrolled = true;
                    else ver.PhoneMfaEnrolled = true;
                    acc.ActiveMfaMethod = normCh;
                }
                else
                {
                    errorMessage = "Select a supported MFA method: Google/Microsoft Authenticator (TOTP), Verified Email, or Verified Phone.";
                    return false;
                }

                acc.MfaEnabled = true;
                ver.PendingFirstLoginTicketSha384Hex = "";
                ver.PendingFirstLoginExpiresUtcIso = "";
                ver.ConsecutiveFailedAttempts = 0;
                ver.NextAllowedAttemptUtcIso = "";
                acc.LastLoginUtcIso = now.ToString("o", CultureInfo.InvariantCulture);

                issuedSessionToken = IssueSessionUnlocked(acc, true, false);
                if (setAsLocalDesktopActiveSession)
                {
                    _activeLocalDesktopSessionToken = issuedSessionToken;
                }

                AppendAuditUnlocked(acc.AccountId, acc.Username, acc.Role, "FIRST_LOGIN_MFA_ENROLLED", acc.AccountId, "ALLOW",
                    "Mandatory First-Login MFA Verified", "Completed first-login MFA setup via " + normCh + " and signed in [secrets REDACTED]");
                PersistSplitDatabasesUnlocked("rbac:first-login-mfa-complete", true, true);
                context = BuildActiveAccountContextUnlocked(issuedSessionToken);
                return true;
            }
        }

        /// <summary>
        /// Platform Owner ONLY: toggles global module availability or plan catalog restrictions.
        /// Customer Super Admins are strictly rejected!
        /// </summary>
        public bool SetPlatformOwnerGlobalModuleRestriction(string platformOwnerSessionToken, string modulePrefix, bool disableGlobally, out string message)
        {
            lock (_syncLock)
            {
                AccountSessionRecord sess = ResolveSessionByRawTokenUnlocked(platformOwnerSessionToken);
                if (sess == null || !sess.IsPlatformOwnerSession)
                {
                    SubscriptionAccountRecord custCaller;
                    AccountSessionRecord custSess;
                    string dummy;
                    if (TryResolveAuthenticatedCallerUnlocked(ResolveEffectiveTokenUnlocked(platformOwnerSessionToken), out custCaller, out custSess, out dummy))
                    {
                        AppendAuditUnlocked(custCaller.AccountId, custCaller.Username, custCaller.Role, "PLATFORM_RESTRICT_MODULE", modulePrefix ?? "?", "DENY",
                            "Platform Boundary", "Customer account attempted Platform Owner global module restriction");
                    }
                    message = "Access denied: only Platform Owner sessions may alter platform-wide module restrictions.";
                    return false;
                }

                string cleanMod = InputSecurityGuard.SanitizeBoundedText((modulePrefix ?? "").Trim().ToLowerInvariant(), 48, false);
                if (string.IsNullOrEmpty(cleanMod))
                {
                    message = "Module prefix is required.";
                    return false;
                }

                for (int i = _store.GloballyDisabledModules.Count - 1; i >= 0; i--)
                {
                    if (string.Equals(_store.GloballyDisabledModules[i], cleanMod, StringComparison.OrdinalIgnoreCase))
                        _store.GloballyDisabledModules.RemoveAt(i);
                }
                if (disableGlobally)
                {
                    _store.GloballyDisabledModules.Add(cleanMod);
                }
                PersistStoreUnlocked("rbac:platform-module");
                message = (disableGlobally ? "Globally restricted module '" : "Re-enabled module '") + cleanMod + "'.";
                return true;
            }
        }

        // ============================================================================================
        // SNAPSHOT & ADMINISTRATION CONSOLE VIEW BUILDERS
        // ============================================================================================

        public ActiveAccountContextDto GetActiveAccountContext(string sessionToken)
        {
            lock (_syncLock)
            {
                string effTok = ResolveEffectiveTokenUnlocked(sessionToken);
                return BuildActiveAccountContextUnlocked(effTok);
            }
        }

        private ActiveAccountContextDto BuildActiveAccountContextUnlocked(string resolvedToken)
        {
            ExpireStaleInvitationsUnlocked();
            SeatUsageSummaryDto seats = ComputeSeatUsageUnlocked(_store.PlanTierLevel);
            SubscriptionPlanDefinition plan = GetPlanDefinitionUnlocked(_store.PlanTierLevel);

            bool needsSetup = RequiresInitialSuperAdminSetupUnlocked();
            SubscriptionAccountRecord initSuper = needsSetup ? FindFirstActiveSuperAdminUnlocked() : null;
            string uSeedShort = (_userDbVault != null && !string.IsNullOrEmpty(_userDbVault.SeedFingerprintSha256Hex) && _userDbVault.SeedFingerprintSha256Hex.Length >= 12)
                ? _userDbVault.SeedFingerprintSha256Hex.Substring(0, 12)
                : "";
            string pSeedShort = (_passwordDbVault != null && !string.IsNullOrEmpty(_passwordDbVault.SeedFingerprintSha256Hex) && _passwordDbVault.SeedFingerprintSha256Hex.Length >= 12)
                ? _passwordDbVault.SeedFingerprintSha256Hex.Substring(0, 12)
                : "";

            SubscriptionAccountRecord caller;
            AccountSessionRecord sess;
            string err;
            if (!TryResolveAuthenticatedCallerUnlocked(resolvedToken, out caller, out sess, out err))
            {
                return new ActiveAccountContextDto
                {
                    IsAuthenticated = false,
                    RequireExplicitSignIn = IsStrictMandatoryAuthModeUnlocked(),
                    RequiresInitialSuperAdminSetup = needsSetup,
                    InitialSuperAdminUsername = initSuper != null ? initSuper.Username : "",
                    UserDbSeedFingerprintShort = uSeedShort,
                    PasswordDbSeedFingerprintShort = pSeedShort,
                    SubscriptionId = _store.SubscriptionId,
                    PlanTierLevel = plan.TierLevel,
                    PlanDisplayName = plan.DisplayName,
                    SubscriptionBillingState = _store.BillingState,
                    BillingCycle = _store.BillingCycle,
                    PaidThroughUtcIso = _store.PaidThroughUtcIso ?? "—",
                    GraceUntilUtcIso = _store.GraceUntilUtcIso ?? "—",
                    PermissionEpoch = _store.PermissionEpoch,
                    CanOpenAdminConsole = false,
                    SeatUsage = seats
                };
            }

            List<string> allowedIds = new List<string>();
            IList<PermissionDescriptor> allPerms = PermissionCatalog.GetAll();
            for (int i = 0; i < allPerms.Count; i++)
            {
                PermissionDescriptor d = allPerms[i];
                PermissionDecisionResult dec = EvaluateAccessUnlocked(resolvedToken, _store.SubscriptionId, d.PermissionId, d.DefaultVerb);
                if (dec.Allowed)
                {
                    allowedIds.Add(d.PermissionId);
                }
            }

            bool canOpenAdmin = sess.IsPlatformOwnerSession ||
                                (plan.AllowsMultiAccountAdminPanel &&
                                 (string.Equals(caller.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase) ||
                                  allowedIds.Contains(PermissionCatalog.AdminConsoleView)));

            List<string> approvedModels = new List<string>();
            if (caller.ApprovedLlmModels != null) approvedModels.AddRange(caller.ApprovedLlmModels);

            return new ActiveAccountContextDto
            {
                IsAuthenticated = true,
                RequireExplicitSignIn = IsStrictMandatoryAuthModeUnlocked(),
                RequiresInitialSuperAdminSetup = false,
                InitialSuperAdminUsername = "",
                IsOwnerLicenseAccount = caller.IsOwnerLicenseAccount,
                HasWindowsSsoLinked = !string.IsNullOrEmpty(caller.LinkedWindowsSid),
                LinkedWindowsUsername = caller.LinkedWindowsUsername ?? "",
                UserDbSeedFingerprintShort = uSeedShort,
                PasswordDbSeedFingerprintShort = pSeedShort,
                SessionId = sess.SessionId,
                SubscriptionId = _store.SubscriptionId,
                AccountId = caller.AccountId,
                Username = caller.Username,
                DisplayName = string.IsNullOrEmpty(caller.DisplayName) ? caller.Username : caller.DisplayName,
                Role = caller.Role,
                IsPlatformOwner = sess.IsPlatformOwnerSession,
                MfaRequired = IsMfaRequiredForAccountUnlocked(caller),
                MfaEnabled = caller.MfaEnabled,
                ActiveMfaMethod = caller.ActiveMfaMethod ?? "",
                RequireMfaForPrivileged = _store.RequireMfaForPrivilegedAccounts,
                RequireMfaForAllUsers = _store.RequireMfaForAllAccounts,
                Email = caller.Email ?? "",
                EmailVerified = caller.EmailVerified,
                PhoneNumber = caller.PhoneNumber ?? "",
                PhoneVerified = caller.PhoneVerified,
                PlanTierLevel = plan.TierLevel,
                PlanDisplayName = plan.DisplayName,
                SubscriptionBillingState = _store.BillingState,
                BillingCycle = _store.BillingCycle,
                PaidThroughUtcIso = string.IsNullOrEmpty(_store.PaidThroughUtcIso) ? "—" : _store.PaidThroughUtcIso,
                GraceUntilUtcIso = string.IsNullOrEmpty(_store.GraceUntilUtcIso) ? "—" : _store.GraceUntilUtcIso,
                PermissionEpoch = _store.PermissionEpoch,
                CanOpenAdminConsole = canOpenAdmin,
                SeatUsage = seats,
                AllowedPermissionIds = allowedIds,
                ApprovedLlmModels = approvedModels
            };
        }

        public bool TryBuildAdminOverview(
            string callerToken,
            string inspectTargetAccountIdOptional,
            out SubscriptionAdminOverviewDto overview,
            out string denyMessage)
        {
            overview = null;
            lock (_syncLock)
            {
                ExpireStaleInvitationsUnlocked();
                string effTok = ResolveEffectiveTokenUnlocked(callerToken);
                SubscriptionAccountRecord caller;
                AccountSessionRecord sess;
                if (!TryResolveAuthenticatedCallerUnlocked(effTok, out caller, out sess, out denyMessage))
                {
                    return false;
                }

                bool isPlatformOwner = sess.IsPlatformOwnerSession;
                bool isSuper = string.Equals(caller.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase);

                if (!isPlatformOwner)
                {
                    PermissionDecisionResult consoleDec = EvaluateAccessUnlocked(effTok, _store.SubscriptionId, PermissionCatalog.AdminConsoleView, PermissionVerbs.View);
                    if (!consoleDec.Allowed)
                    {
                        AppendAuditUnlocked(caller.AccountId, caller.Username, caller.Role, "OPEN_ADMIN_CONSOLE", _store.SubscriptionId, "DENY",
                            consoleDec.DecisionSource, consoleDec.PlainExplanation);
                        denyMessage = consoleDec.PlainExplanation;
                        return false;
                    }
                }

                bool authAccounts = isPlatformOwner || isSuper ||
                    EvaluateAccessUnlocked(effTok, _store.SubscriptionId, PermissionCatalog.AdminAccountsManage, PermissionVerbs.Manage).Allowed ||
                    EvaluateAccessUnlocked(effTok, _store.SubscriptionId, PermissionCatalog.AdminManageOtherAdmins, PermissionVerbs.Manage).Allowed;
                bool authPerms = isPlatformOwner || isSuper ||
                    EvaluateAccessUnlocked(effTok, _store.SubscriptionId, PermissionCatalog.AdminPermissionsAssign, PermissionVerbs.Delegate).Allowed ||
                    EvaluateAccessUnlocked(effTok, _store.SubscriptionId, PermissionCatalog.LlmDelegatePermissions, PermissionVerbs.Delegate).Allowed;
                bool authSessions = isPlatformOwner || isSuper ||
                    EvaluateAccessUnlocked(effTok, _store.SubscriptionId, PermissionCatalog.AdminSessionsManage, PermissionVerbs.Manage).Allowed;
                bool authSecurity = isPlatformOwner || isSuper ||
                    EvaluateAccessUnlocked(effTok, _store.SubscriptionId, PermissionCatalog.AdminSecurityPolicyConfigure, PermissionVerbs.Configure).Allowed;
                bool authBilling = isPlatformOwner || isSuper;
                bool authAudit = isPlatformOwner || isSuper ||
                    EvaluateAccessUnlocked(effTok, _store.SubscriptionId, PermissionCatalog.AdminAuditReview, PermissionVerbs.View).Allowed;
                bool authLogging = isPlatformOwner || isSuper || authSecurity ||
                    (string.Equals(caller.Role, SubscriptionRoles.Admin, StringComparison.OrdinalIgnoreCase) &&
                     EvaluateAccessUnlocked(effTok, _store.SubscriptionId, PermissionCatalog.AdminConsoleView, PermissionVerbs.View).Allowed);

                List<SubscriptionPlanDefinition> plans = new List<SubscriptionPlanDefinition>();
                for (int i = 0; i < _store.PlanCatalog.Count; i++) plans.Add(_store.PlanCatalog[i].Clone());

                List<SubscriptionAccountRecord> accounts = new List<SubscriptionAccountRecord>();
                if (authAccounts || authPerms)
                {
                    for (int i = 0; i < _store.Accounts.Count; i++)
                    {
                        if (_store.Accounts[i] != null && _store.Accounts[i].Status != AccountLifecycleStates.Removed)
                            accounts.Add(_store.Accounts[i].ToRedactedDto());
                    }
                }

                List<PendingInvitationRecord> invites = new List<PendingInvitationRecord>();
                if (authAccounts)
                {
                    for (int i = 0; i < _store.Invitations.Count; i++)
                    {
                        if (_store.Invitations[i] != null && _store.Invitations[i].Status == "PENDING")
                            invites.Add(_store.Invitations[i].ToRedactedDto());
                    }
                }

                List<PermissionGroupRecord> groups = new List<PermissionGroupRecord>();
                if (authPerms)
                {
                    for (int i = 0; i < _store.Groups.Count; i++)
                    {
                        if (_store.Groups[i] != null) groups.Add(_store.Groups[i].Clone());
                    }
                }

                List<AccountSessionRecord> sessions = new List<AccountSessionRecord>();
                if (authSessions)
                {
                    foreach (KeyValuePair<string, AccountSessionRecord> kv in _sessionsByTokenHash)
                    {
                        if (kv.Value != null && !kv.Value.Revoked && !kv.Value.IsPlatformOwnerSession)
                        {
                            sessions.Add(kv.Value.ToRedactedDto());
                        }
                    }
                }

                List<BillingEventLedgerRecord> billing = new List<BillingEventLedgerRecord>();
                if (authBilling) billing.AddRange(_store.BillingHistory);

                List<SubscriptionAuditRecord> audits = new List<SubscriptionAuditRecord>();
                if (authAudit) audits.AddRange(_store.AuditHistory);

                // Build live Effective Decision + Source matrix for the inspected target account!
                string targetId = inspectTargetAccountIdOptional;
                SubscriptionAccountRecord inspectedAcc = !string.IsNullOrWhiteSpace(targetId)
                    ? FindAccountByIdUnlocked(targetId)
                    : null;
                if ((inspectedAcc == null || inspectedAcc.Status == AccountLifecycleStates.Removed) && accounts.Count > 0)
                {
                    targetId = accounts[0].AccountId;
                    for (int i = 0; i < accounts.Count; i++)
                    {
                        if (accounts[i].Role != SubscriptionRoles.SuperAdmin)
                        {
                            targetId = accounts[i].AccountId;
                            break;
                        }
                    }
                    inspectedAcc = FindAccountByIdUnlocked(targetId);
                }

                List<PermissionDecisionResult> inspected = new List<PermissionDecisionResult>();
                if (inspectedAcc != null && inspectedAcc.Status != AccountLifecycleStates.Removed && authPerms)
                {
                    string synthTok = IssueTransientInspectionSessionUnlocked(inspectedAcc);
                    try
                    {
                        IList<PermissionDescriptor> allPerms = PermissionCatalog.GetAll();
                        for (int i = 0; i < allPerms.Count; i++)
                        {
                            PermissionDescriptor d = allPerms[i];
                            inspected.Add(EvaluateAccessUnlocked(synthTok, _store.SubscriptionId, d.PermissionId, d.DefaultVerb));
                        }
                    }
                    finally
                    {
                        RemoveTransientInspectionSessionUnlocked(synthTok);
                    }
                }

                overview = new SubscriptionAdminOverviewDto
                {
                    ActiveCaller = BuildActiveAccountContextUnlocked(effTok),
                    SeatUsage = ComputeSeatUsageUnlocked(_store.PlanTierLevel),
                    PlanCatalog = plans,
                    Accounts = accounts,
                    PendingInvitations = invites,
                    Groups = groups,
                    ActiveSessions = sessions,
                    BillingHistory = billing,
                    AuditHistory = audits,
                    InspectedTargetAccountId = targetId ?? "",
                    InspectedTargetDecisions = inspected,
                    GloballyDisabledModules = new List<string>(_store.GloballyDisabledModules),
                    AuthorizedAccountsSection = authAccounts,
                    AuthorizedPermissionsSection = authPerms,
                    AuthorizedSessionsSection = authSessions,
                    AuthorizedSecuritySection = authSecurity,
                    AuthorizedBillingSection = authBilling,
                    AuthorizedAuditSection = authAudit,
                    AuthorizedLoggingSection = authLogging,
                    AuthorizedPlatformOwnerSection = isPlatformOwner
                };
                denyMessage = "";
                return true;
            }
        }

        private string IssueTransientInspectionSessionUnlocked(SubscriptionAccountRecord acc)
        {
            string rawTok = "WSPCINSPECT-" + GenerateRandomHex(16);
            string hash = ComputeSha384Hex(Encoding.UTF8.GetBytes(rawTok));
            _sessionsByTokenHash[hash] = new AccountSessionRecord
            {
                SessionId = "INSPECT",
                TokenSha384Hex = hash,
                SubscriptionId = acc.SubscriptionId,
                AccountId = acc.AccountId,
                Username = acc.Username,
                Role = acc.Role,
                MfaVerified = true,
                CreatedUtcIso = NowUtc().ToString("o", CultureInfo.InvariantCulture),
                ExpiresUtcIso = NowUtc().AddMinutes(1).ToString("o", CultureInfo.InvariantCulture),
                Revoked = false
            };
            return rawTok;
        }

        private void RemoveTransientInspectionSessionUnlocked(string rawTok)
        {
            if (string.IsNullOrEmpty(rawTok)) return;
            string hash = ComputeSha384Hex(Encoding.UTF8.GetBytes(rawTok));
            _sessionsByTokenHash.Remove(hash);
        }

        // ============================================================================================
        // POST-QUANTUM SAFE CRYPTOGRAPHIC HELPERS & TAMPER-EVIDENT REDACTED AUDIT CHAIN
        // ============================================================================================

        private void AppendAuditUnlocked(
            string actorId,
            string actorUsername,
            string actorRole,
            string action,
            string targetId,
            string outcome,
            string decisionSource,
            string rawChangeSummary)
        {
            string ts = NowUtc().ToString("o", CultureInfo.InvariantCulture);
            long seq = _store.NextAuditSeq++;
            string redacted = RedactSensitiveText(rawChangeSummary);
            string prev = _store.LastAuditHashSha384 ?? "GENESIS";

            string canonical = string.Format(CultureInfo.InvariantCulture,
                "{0}|{1}|{2}|{3}|{4}|{5}|{6}|{7}|{8}|{9}",
                seq, ts, _store.SubscriptionId, actorId, actorRole, action, targetId, outcome, redacted, prev);
            string entryHash = ComputeSha384Hex(Encoding.UTF8.GetBytes(canonical));
            _store.LastAuditHashSha384 = entryHash;

            _store.AuditHistory.Insert(0, new SubscriptionAuditRecord
            {
                Sequence = seq,
                TimestampUtcIso = ts,
                SubscriptionId = _store.SubscriptionId,
                ActorAccountId = actorId ?? "",
                ActorUsername = actorUsername ?? "",
                ActorRole = actorRole ?? "",
                Action = action ?? "",
                TargetId = targetId ?? "",
                Outcome = outcome ?? "",
                DecisionSource = decisionSource ?? "",
                RedactedChanges = redacted,
                PrevHashSha384 = prev,
                EntryHashSha384 = entryHash
            });
            while (_store.AuditHistory.Count > MaxAuditEntries) _store.AuditHistory.RemoveAt(_store.AuditHistory.Count - 1);
        }

        public bool VerifyAuditChainIntegrity(out string detail)
        {
            lock (_syncLock)
            {
                if (_store.AuditHistory == null || _store.AuditHistory.Count == 0)
                {
                    detail = "Audit chain empty (GENESIS intact).";
                    return true;
                }
                // AuditHistory is stored newest-first (index Count-1 is oldest retained)
                for (int i = _store.AuditHistory.Count - 1; i >= 0; i--)
                {
                    SubscriptionAuditRecord r = _store.AuditHistory[i];
                    string canonical = string.Format(CultureInfo.InvariantCulture,
                        "{0}|{1}|{2}|{3}|{4}|{5}|{6}|{7}|{8}|{9}",
                        r.Sequence, r.TimestampUtcIso, r.SubscriptionId, r.ActorAccountId, r.ActorRole,
                        r.Action, r.TargetId, r.Outcome, r.RedactedChanges, r.PrevHashSha384);
                    string expected = ComputeSha384Hex(Encoding.UTF8.GetBytes(canonical));
                    if (!ConstantTimeHexEquals(expected, r.EntryHashSha384))
                    {
                        detail = "Audit chain tamper detected at sequence #" + r.Sequence;
                        return false;
                    }
                    if (i > 0)
                    {
                        SubscriptionAuditRecord newer = _store.AuditHistory[i - 1];
                        if (!ConstantTimeHexEquals(newer.PrevHashSha384, r.EntryHashSha384))
                        {
                            detail = "Audit chain link break between #" + r.Sequence + " and #" + newer.Sequence;
                            return false;
                        }
                    }
                }
                detail = "Verified " + _store.AuditHistory.Count + " SHA-384 chained audit entries.";
                return true;
            }
        }

        private static string RedactSensitiveText(string input)
        {
            if (string.IsNullOrEmpty(input)) return "";
            string s = InputSecurityGuard.SanitizeBoundedText(input, 360, false);
            string[] secretPrefixes = new string[] { "WSPCSESS-", "WSPCI-", "WSPCREC-", "WSPC1-", "WSPCMFA1ST-", "WSPCMFA2ND-", "sk-", "ghp_", "github_pat_" };
            for (int i = 0; i < secretPrefixes.Length; i++)
            {
                int idx = s.IndexOf(secretPrefixes[i], StringComparison.OrdinalIgnoreCase);
                while (idx >= 0)
                {
                    int end = idx + secretPrefixes[i].Length;
                    while (end < s.Length && !char.IsWhiteSpace(s[end]) && s[end] != '"' && s[end] != '\'') end++;
                    s = s.Substring(0, idx) + "[REDACTED]" + s.Substring(end);
                    idx = s.IndexOf(secretPrefixes[i], idx + 10, StringComparison.OrdinalIgnoreCase);
                }
            }
            return s;
        }

        private static void HashPasswordPbkdf2Sha512(string password, int iterations, out byte[] salt, out byte[] hash)
        {
            salt = new byte[32];
            using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
            {
                rng.GetBytes(salt);
            }
            hash = DerivePbkdf2HmacSha512(Encoding.UTF8.GetBytes(password), salt, iterations, 64);
        }

        private bool VerifyAccountPasswordUnlocked(SubscriptionAccountRecord acc, string candidatePassword)
        {
            if (acc == null || string.IsNullOrEmpty(candidatePassword))
            {
                return false;
            }
            PasswordAccountVerifierRecord ver = FindPasswordVerifierUnlocked(acc.AccountId);
            string saltB64 = (ver != null && !string.IsNullOrEmpty(ver.PasswordSaltBase64)) ? ver.PasswordSaltBase64 : acc.PasswordSaltBase64;
            string hashB64 = (ver != null && !string.IsNullOrEmpty(ver.PasswordHashSha512Base64)) ? ver.PasswordHashSha512Base64 : acc.PasswordHashSha512Base64;
            int iters = (ver != null && ver.Pbkdf2Iterations >= 100000)
                ? ver.Pbkdf2Iterations
                : (acc.Pbkdf2Iterations >= 100000 ? acc.Pbkdf2Iterations : DefaultPbkdf2Iterations);
            if (string.IsNullOrEmpty(saltB64) || string.IsNullOrEmpty(hashB64))
            {
                return false;
            }
            try
            {
                byte[] salt = Convert.FromBase64String(saltB64);
                byte[] expected = Convert.FromBase64String(hashB64);
                byte[] actual = DerivePbkdf2HmacSha512(Encoding.UTF8.GetBytes(candidatePassword), salt, iters, expected.Length);
                return ConstantTimeBytesEquals(expected, actual);
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Pure RFC 2898 PBKDF2-HMAC-SHA-512 (works on .NET Framework 4.x without HashAlgorithmName overload limitations).
        /// </summary>
        private static byte[] DerivePbkdf2HmacSha512(byte[] password, byte[] salt, int iterations, int dkLen)
        {
            using (HMACSHA512 hmac = new HMACSHA512(password))
            {
                int hLen = 64;
                int blocks = (dkLen + hLen - 1) / hLen;
                byte[] output = new byte[dkLen];
                byte[] saltBlock = new byte[salt.Length + 4];
                Buffer.BlockCopy(salt, 0, saltBlock, 0, salt.Length);

                for (int b = 1; b <= blocks; b++)
                {
                    saltBlock[salt.Length] = (byte)((b >> 24) & 0xFF);
                    saltBlock[salt.Length + 1] = (byte)((b >> 16) & 0xFF);
                    saltBlock[salt.Length + 2] = (byte)((b >> 8) & 0xFF);
                    saltBlock[salt.Length + 3] = (byte)(b & 0xFF);

                    byte[] u = hmac.ComputeHash(saltBlock);
                    byte[] f = new byte[hLen];
                    Buffer.BlockCopy(u, 0, f, 0, hLen);

                    for (int iter = 1; iter < iterations; iter++)
                    {
                        u = hmac.ComputeHash(u);
                        for (int k = 0; k < hLen; k++) f[k] ^= u[k];
                    }

                    int destPos = (b - 1) * hLen;
                    int copyLen = Math.Min(hLen, dkLen - destPos);
                    Buffer.BlockCopy(f, 0, output, destPos, copyLen);
                }
                return output;
            }
        }

        public static string GenerateTotpCodeForSecretBase64(string secretBase64, DateTime utcTime)
        {
            byte[] secret = Convert.FromBase64String(secretBase64);
            return TotpQrCodeGenerator.ComputeTotpSha1SixDigits(secret, utcTime);
        }

        private static bool VerifyTotpCodeUnlocked(string secretBase64, string candidateCode, DateTime nowUtc)
        {
            if (string.IsNullOrWhiteSpace(secretBase64) || string.IsNullOrWhiteSpace(candidateCode)) return false;
            string clean = candidateCode.Trim();
            if (clean.Length != 6) return false;
            try
            {
                for (int w = -1; w <= 1; w++)
                {
                    string valid = GenerateTotpCodeForSecretBase64(secretBase64, nowUtc.AddSeconds(w * 30));
                    if (ConstantTimeHexEquals(valid, clean)) return true;
                }
            }
            catch { }
            return false;
        }

        private static DateTime? ParseNullableIsoUtc(string iso)
        {
            if (string.IsNullOrWhiteSpace(iso) || iso == "—") return null;
            DateTime dt;
            if (DateTime.TryParse(iso.Trim(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out dt))
            {
                return dt.ToUniversalTime();
            }
            return null;
        }

        private static string SanitizeUsername(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return "";
            StringBuilder sb = new StringBuilder(36);
            string s = raw.Trim();
            for (int i = 0; i < s.Length && sb.Length < 36; i++)
            {
                char c = s[i];
                if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')
                {
                    sb.Append(char.ToLowerInvariant(c));
                }
            }
            return sb.ToString();
        }

        private static string SanitizeIdentifier(string raw, int maxLen)
        {
            if (string.IsNullOrWhiteSpace(raw)) return "DEFAULT";
            StringBuilder sb = new StringBuilder(maxLen);
            string s = raw.Trim();
            for (int i = 0; i < s.Length && sb.Length < maxLen; i++)
            {
                char c = s[i];
                if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_')
                {
                    sb.Append(c);
                }
            }
            return sb.Length > 0 ? sb.ToString() : "DEFAULT";
        }

        private static string GenerateRandomHex(int byteCount)
        {
            byte[] b = new byte[byteCount];
            using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
            {
                rng.GetBytes(b);
            }
            return BytesToHexUpper(b);
        }

        private static string BytesToHexUpper(byte[] b)
        {
            StringBuilder sb = new StringBuilder(b.Length * 2);
            for (int i = 0; i < b.Length; i++) sb.Append(b[i].ToString("X2", CultureInfo.InvariantCulture));
            return sb.ToString();
        }

        private static string ComputeSha384Hex(byte[] data)
        {
            using (SHA384 sha = SHA384.Create())
            {
                byte[] h = sha.ComputeHash(data);
                StringBuilder sb = new StringBuilder(h.Length * 2);
                for (int i = 0; i < h.Length; i++) sb.Append(h[i].ToString("x2", CultureInfo.InvariantCulture));
                return sb.ToString();
            }
        }

        private static bool ConstantTimeBytesEquals(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++) diff |= (a[i] ^ b[i]);
            return diff == 0;
        }

        private static bool ConstantTimeHexEquals(string a, string b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++) diff |= (char.ToLowerInvariant(a[i]) ^ char.ToLowerInvariant(b[i]));
            return diff == 0;
        }

        private static bool IsSecretFieldModified(string curVal, string incomingVal)
        {
            string inc = (incomingVal ?? "").Trim();
            if (string.Equals(inc, LlmSettingsConfig.SecretKeepPlaceholder, StringComparison.Ordinal)) return false;
            return !StrEq(curVal, inc);
        }

        private static bool StrEq(string a, string b)
        {
            return string.Equals((a ?? "").Trim(), (b ?? "").Trim(), StringComparison.Ordinal);
        }
    }
}

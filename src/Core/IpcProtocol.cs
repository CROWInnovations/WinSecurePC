using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace WinSecurePC.Core
{
    public sealed class IpcRequest
    {
        public string Command { get; set; }
        public string Key { get; set; }
        public string Value { get; set; }
        public string Extra { get; set; }
        public string StartIso { get; set; }
        public string EndIso { get; set; }
        public string ServiceFilter { get; set; }
        public string DstFilter { get; set; }
        public string DomainFilter { get; set; }
        public string DirFilter { get; set; }
        public bool BoolFlag { get; set; }
        public int Minutes { get; set; }

        public string AdminUser { get; set; }
        public string AdminDomain { get; set; }
        public string AdminPassword { get; set; }
        public string AdminTicket { get; set; }
        public uint CredUiPackage { get; set; }
        public string CredUiBufferBase64 { get; set; }
    }

    public sealed class IpcResponse
    {
        public bool Ok { get; set; }
        public bool AuthRequired { get; set; }
        public bool NeedsElevation { get; set; }
        public string AdminTicket { get; set; }
        public string Message { get; set; }
        public string ExtraMeta { get; set; }
        public TelemetrySnapshot Snapshot { get; set; }
        public TlsCertInspectionReport CertReport { get; set; }
        public ProcessForensicReport ForensicReport { get; set; }
        public AccessTopologyReport AccessReport { get; set; }
        public SoftwareLogsOverviewReport SoftwareLogsReport { get; set; }
        public List<ConnectionRecord> SearchResults { get; set; }
    }

    /// <summary>
    /// Local-only Named Pipe IPC server (explicitly denies remote network SMB pipe access
    /// and enforces Administrator credential verification on all policy/log mutations).
    /// </summary>
    public sealed class LocalIpcServer : IDisposable
    {
        private readonly ConnectionTrackerEngine _engine;
        private readonly string _pipeName;
        private readonly bool _requireAdminAuth;
        private volatile bool _running;
        private Thread _acceptThread;

        public LocalIpcServer(ConnectionTrackerEngine engine)
            : this(engine, AppConstants.PipeName, true)
        {
        }

        public LocalIpcServer(ConnectionTrackerEngine engine, string pipeName)
            : this(engine, pipeName, true)
        {
        }

        public LocalIpcServer(ConnectionTrackerEngine engine, string pipeName, bool requireAdminAuth)
        {
            _engine = engine;
            _pipeName = string.IsNullOrEmpty(pipeName) ? AppConstants.PipeName : pipeName;
            _requireAdminAuth = requireAdminAuth;
        }

        public void Start()
        {
            if (_running) return;
            _running = true;
            for (int i = 0; i < 2; i++)
            {
                Thread t = new Thread(AcceptLoop);
                t.IsBackground = true;
                t.Name = "WinSecurePC.LocalIpcServer." + i;
                t.Start();
                if (i == 0) _acceptThread = t;
            }
        }

        private static PipeSecurity BuildLocalOnlySecurity()
        {
            PipeSecurity ps = new PipeSecurity();
            SecurityIdentifier currentOwner = WindowsIdentity.GetCurrent().User;
            if (currentOwner != null)
            {
                ps.AddAccessRule(new PipeAccessRule(
                    currentOwner,
                    PipeAccessRights.FullControl,
                    AccessControlType.Allow));
            }
            ps.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                PipeAccessRights.FullControl,
                AccessControlType.Allow));
            ps.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                PipeAccessRights.FullControl,
                AccessControlType.Allow));
            ps.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
                PipeAccessRights.ReadWrite,
                AccessControlType.Allow));
            ps.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
                PipeAccessRights.FullControl,
                AccessControlType.Deny));
            return ps;
        }

        private void AcceptLoop()
        {
            PipeSecurity security = BuildLocalOnlySecurity();
            while (_running)
            {
                NamedPipeServerStream pipe = null;
                try
                {
                    pipe = new NamedPipeServerStream(
                        _pipeName,
                        PipeDirection.InOut,
                        8,
                        PipeTransmissionMode.Byte,
                        PipeOptions.Asynchronous,
                        65536,
                        65536,
                        security);

                    IAsyncResult ar = pipe.BeginWaitForConnection(null, null);
                    while (_running && !ar.AsyncWaitHandle.WaitOne(400))
                    {
                    }
                    if (!_running)
                    {
                        pipe.Dispose();
                        break;
                    }
                    pipe.EndWaitForConnection(ar);

                    NamedPipeServerStream clientPipe = pipe;
                    pipe = null;
                    ThreadPool.QueueUserWorkItem(HandleClient, clientPipe);
                }
                catch
                {
                    if (pipe != null)
                    {
                        try { pipe.Dispose(); } catch { }
                    }
                    Thread.Sleep(250);
                }
            }
        }

        private void HandleClient(object state)
        {
            using (NamedPipeServerStream pipe = (NamedPipeServerStream)state)
            {
                try
                {
                    StreamReader sr = new StreamReader(pipe, Encoding.UTF8, false, 8192, true);
                    StreamWriter sw = new StreamWriter(pipe, new UTF8Encoding(false), 16384, true);
                    sw.AutoFlush = true;

                    string reqJson = sr.ReadLine();
                    if (string.IsNullOrEmpty(reqJson)) return;

                    JavaScriptSerializer ser = new JavaScriptSerializer();
                    ser.MaxJsonLength = 8 * 1024 * 1024;
                    IpcRequest req = ser.Deserialize<IpcRequest>(reqJson);

                    bool callerPipeIsElevatedAdmin = false;
                    if (req != null && req.Command == "AUTH_ADMIN" && req.BoolFlag)
                    {
                        try
                        {
                            pipe.RunAsClient(delegate
                            {
                                callerPipeIsElevatedAdmin = AdminPrivilegeGuard.IsCurrentProcessElevated();
                            });
                        }
                        catch
                        {
                            callerPipeIsElevatedAdmin = false;
                        }
                    }

                    IpcResponse resp = ExecuteCommand(_engine, req, _requireAdminAuth, callerPipeIsElevatedAdmin);
                    sw.WriteLine(ser.Serialize(resp));
                }
                catch
                {
                }
            }
        }

        public static bool IsReadOnlyCommand(string cmd)
        {
            if (string.IsNullOrEmpty(cmd)) return false;
            switch (cmd)
            {
                case "GET_SNAPSHOT":
                case "SEARCH_HISTORY":
                case "VERIFY_CERT":
                case "INVESTIGATE_PROCESS":
                case "GET_ACCESS_TOPOLOGY":
                case "GET_SOFTWARE_LOGS":
                case "VERIFY_PQC_VAULT":
                case "EXPORT_CSV":
                case "ACK_ALERTS":
                case "AUTH_ADMIN":
                    return true;
                default:
                    return false;
            }
        }

        public static IpcResponse ExecuteCommand(ConnectionTrackerEngine engine, IpcRequest req)
        {
            return ExecuteCommand(engine, req, true, false);
        }

        public static IpcResponse ExecuteCommand(ConnectionTrackerEngine engine, IpcRequest req, bool requireAdminAuth, bool callerPipeIsElevatedAdmin)
        {
            if (req == null || string.IsNullOrEmpty(req.Command))
            {
                return new IpcResponse { Ok = false, Message = "Empty IPC command" };
            }

            try
            {
                if (req.Command == "AUTH_ADMIN")
                {
                    if (callerPipeIsElevatedAdmin)
                    {
                        string uacTicket = AdminPrivilegeGuard.IssueAdminSessionTicket("ElevatedAdmin", TimeSpan.FromMinutes(2));
                        return new IpcResponse { Ok = true, AdminTicket = uacTicket, Message = "Administrator privileges verified." };
                    }

                    string normUser;
                    string authErr;
                    if (!string.IsNullOrEmpty(req.CredUiBufferBase64))
                    {
                        if (AdminPrivilegeGuard.ValidatePackedCredUiBuffer(req.CredUiPackage, req.CredUiBufferBase64, out normUser, out authErr))
                        {
                            string pinTicket = AdminPrivilegeGuard.IssueAdminSessionTicket(normUser, TimeSpan.FromMinutes(2));
                            return new IpcResponse { Ok = true, AdminTicket = pinTicket, Message = "Administrator verified (" + normUser + ")." };
                        }
                        if (!string.IsNullOrEmpty(req.AdminUser) && !string.IsNullOrEmpty(req.AdminPassword) &&
                            AdminPrivilegeGuard.ValidateWindowsAdminCredentials(req.AdminUser, req.AdminDomain, req.AdminPassword, out normUser, out authErr))
                        {
                            string fallbackTicket = AdminPrivilegeGuard.IssueAdminSessionTicket(normUser, TimeSpan.FromMinutes(2));
                            return new IpcResponse { Ok = true, AdminTicket = fallbackTicket, Message = "Administrator verified (" + normUser + ")." };
                        }
                        return new IpcResponse { Ok = false, AuthRequired = true, Message = authErr ?? "Windows PIN / Security verification failed." };
                    }

                    if (AdminPrivilegeGuard.ValidateWindowsAdminCredentials(req.AdminUser, req.AdminDomain, req.AdminPassword, out normUser, out authErr))
                    {
                        string ticket = AdminPrivilegeGuard.IssueAdminSessionTicket(normUser, TimeSpan.FromMinutes(2));
                        return new IpcResponse { Ok = true, AdminTicket = ticket, Message = "Administrator verified (" + normUser + ")." };
                    }
                    return new IpcResponse { Ok = false, AuthRequired = true, Message = authErr ?? "Administrator password required." };
                }

                if (requireAdminAuth && !IsReadOnlyCommand(req.Command))
                {
                    bool authorized = AdminPrivilegeGuard.ValidateAdminSessionTicket(req.AdminTicket);
                    if (!authorized && !string.IsNullOrEmpty(req.AdminUser))
                    {
                        string norm;
                        string err;
                        authorized = AdminPrivilegeGuard.ValidateWindowsAdminCredentials(req.AdminUser, req.AdminDomain, req.AdminPassword, out norm, out err);
                    }
                    if (!authorized)
                    {
                        return new IpcResponse
                        {
                            Ok = false,
                            AuthRequired = true,
                            Message = "Administrator privileges password required to modify WinSecurePC data, policies, or logs."
                        };
                    }
                }

                switch (req.Command)
                {
                    case "GET_SNAPSHOT":
                        return new IpcResponse { Ok = true, Snapshot = engine.GetSnapshot() };

                    case "SET_REGION":
                        engine.UpdatePolicy(delegate(SecurityPolicyConfig p)
                        {
                            if (req.Key == "CN") p.BlockChina = req.BoolFlag;
                            else if (req.Key == "RU") p.BlockRussia = req.BoolFlag;
                            else if (req.Key == "IR") p.BlockIran = req.BoolFlag;
                            else if (req.Key == "ME") p.BlockMiddleEast = req.BoolFlag;
                            else if (req.Key == "APAC") p.BlockAsiaPacific = req.BoolFlag;
                            else if (req.Key == "DNS") p.BlockDisallowedDomains = req.BoolFlag;
                            else if (req.Key == "ENFORCE") p.EnforcementEnabled = req.BoolFlag;
                        });
                        return new IpcResponse { Ok = true, Snapshot = engine.GetSnapshot() };

                    case "SET_COUNTRY":
                        engine.UpdatePolicy(delegate(SecurityPolicyConfig p)
                        {
                            if (!string.IsNullOrEmpty(req.Key))
                            {
                                p.CountryOverrides[req.Key.ToUpperInvariant()] = req.BoolFlag;
                            }
                        });
                        return new IpcResponse { Ok = true, Snapshot = engine.GetSnapshot() };

                    case "ADD_CUSTOM_REGION":
                        string addMsg = null;
                        bool addOk = false;
                        engine.UpdatePolicy(delegate(SecurityPolicyConfig p)
                        {
                            string rawCode = (req.Key ?? "").Trim();
                            string rawName = (req.Value ?? "").Trim();
                            string kind = (req.Extra ?? "Country").Trim();

                            if (rawCode.StartsWith(".") || string.Equals(kind, "Tld", StringComparison.OrdinalIgnoreCase))
                            {
                                string domCode = rawCode.Trim().TrimEnd('.').ToLowerInvariant();
                                if (!domCode.StartsWith(".") && !domCode.Contains("."))
                                    domCode = "." + domCode;
                                if (domCode.Length < 2)
                                {
                                    addMsg = "Enter a valid TLD or domain (e.g. .xyz or tracker.org).";
                                    return;
                                }
                                for (int i = 0; i < p.CustomRegions.Count; i++)
                                {
                                    if (string.Equals(p.CustomRegions[i].Code, domCode, StringComparison.OrdinalIgnoreCase))
                                    {
                                        p.CustomRegions[i].Enabled = true;
                                        addOk = true;
                                        addMsg = "Enabled custom domain/TLD block policy: " + domCode;
                                        return;
                                    }
                                }
                                string label = string.IsNullOrEmpty(rawName) ? ("Block " + domCode + " Domain/TLD") : rawName;
                                p.CustomRegions.Add(new CustomRegionPolicy
                                {
                                    Id = Guid.NewGuid().ToString("N").Substring(0, 8),
                                    Kind = "Tld",
                                    Code = domCode,
                                    Name = label,
                                    Enabled = true
                                });
                                addOk = true;
                                addMsg = "Added custom block policy: " + label;
                            }
                            else
                            {
                                string iso = rawCode.ToUpperInvariant();
                                if (iso.Length != 2 || !char.IsLetter(iso[0]) || !char.IsLetter(iso[1]))
                                {
                                    addMsg = "Enter a 2-letter ISO country/territory code (e.g. DE, BR, VE) or a .tld suffix.";
                                    return;
                                }
                                if (iso == "LAN")
                                {
                                    addMsg = "Cannot add Local Network (LAN) to region block policies.";
                                    return;
                                }
                                CountryMeta meta = CountryCatalog.Lookup(iso);
                                if (meta.DefaultBlocked)
                                {
                                    addMsg = meta.Name + " (" + iso + ") is already part of the default built-in block regions.";
                                    return;
                                }
                                for (int i = 0; i < p.CustomRegions.Count; i++)
                                {
                                    if (string.Equals(p.CustomRegions[i].Code, iso, StringComparison.OrdinalIgnoreCase))
                                    {
                                        p.CustomRegions[i].Enabled = true;
                                        addOk = true;
                                        addMsg = "Enabled custom region policy: " + p.CustomRegions[i].Name;
                                        return;
                                    }
                                }
                                string dispName = !string.IsNullOrEmpty(rawName)
                                    ? rawName
                                    : (meta.Name != iso ? ("Block " + meta.Name + " (" + iso + ")") : ("Block Territory " + iso));
                                p.CustomRegions.Add(new CustomRegionPolicy
                                {
                                    Id = Guid.NewGuid().ToString("N").Substring(0, 8),
                                    Kind = "Country",
                                    Code = iso,
                                    Name = dispName,
                                    Enabled = true
                                });
                                addOk = true;
                                addMsg = "Added custom region block policy: " + dispName;
                            }
                        });
                        return new IpcResponse { Ok = addOk, Message = addMsg, Snapshot = engine.GetSnapshot() };

                    case "TOGGLE_CUSTOM_REGION":
                        engine.UpdatePolicy(delegate(SecurityPolicyConfig p)
                        {
                            for (int i = 0; i < p.CustomRegions.Count; i++)
                            {
                                if (p.CustomRegions[i].Id == req.Key || string.Equals(p.CustomRegions[i].Code, req.Key, StringComparison.OrdinalIgnoreCase))
                                {
                                    p.CustomRegions[i].Enabled = req.BoolFlag;
                                }
                            }
                        });
                        return new IpcResponse { Ok = true, Snapshot = engine.GetSnapshot() };

                    case "REMOVE_CUSTOM_REGION":
                        int removedCount = 0;
                        engine.UpdatePolicy(delegate(SecurityPolicyConfig p)
                        {
                            removedCount = p.CustomRegions.RemoveAll(delegate(CustomRegionPolicy cr)
                            {
                                return cr != null && (cr.Id == req.Key || string.Equals(cr.Code, req.Key, StringComparison.OrdinalIgnoreCase));
                            });
                        });
                        if (removedCount == 0)
                        {
                            return new IpcResponse
                            {
                                Ok = false,
                                Message = "Default built-in countries/regions cannot be deleted (uncheck the region box to disable blocking).",
                                Snapshot = engine.GetSnapshot()
                            };
                        }
                        return new IpcResponse { Ok = true, Message = "Removed custom region policy.", Snapshot = engine.GetSnapshot() };

                    case "RESET_OVERRIDES":
                        engine.UpdatePolicy(delegate(SecurityPolicyConfig p)
                        {
                            p.CountryOverrides.Clear();
                            p.Blocklist.Clear();
                            p.BlockChina = true;
                            p.BlockRussia = true;
                            p.BlockIran = true;
                            p.BlockMiddleEast = true;
                            p.BlockAsiaPacific = true;
                            p.BlockDisallowedDomains = true;
                            p.EnforcementEnabled = true;
                            p.MonitorOnlyUntilUtcIso = null;
                        });
                        bool resetElev;
                        WfpFirewallManager.TryClearWinSecurePcFirewallRules(out resetElev);
                        return new IpcResponse { Ok = true, NeedsElevation = resetElev, Message = "Reset to default FVEY / GeoBlock policy", Snapshot = engine.GetSnapshot() };

                    case "SET_MONITOR":
                        engine.UpdatePolicy(delegate(SecurityPolicyConfig p)
                        {
                            if (req.Minutes > 0)
                            {
                                p.MonitorOnlyUntilUtcIso = DateTime.UtcNow.AddMinutes(req.Minutes).ToString("o");
                            }
                            else
                            {
                                p.MonitorOnlyUntilUtcIso = null;
                                p.EnforcementEnabled = true;
                            }
                        });
                        return new IpcResponse { Ok = true, Snapshot = engine.GetSnapshot() };

                    case "ADD_ALLOW":
                        engine.UpdatePolicy(delegate(SecurityPolicyConfig p)
                        {
                            string expIso = req.Minutes > 0 ? DateTime.UtcNow.AddMinutes(req.Minutes).ToString("o") : null;
                            p.Allowlist.Add(new AllowlistEntry
                            {
                                Id = Guid.NewGuid().ToString("N").Substring(0, 8),
                                Kind = req.Key ?? "Ip",
                                Value = (req.Value ?? "").Trim(),
                                Note = req.Extra ?? "",
                                ExpiresUtcIso = expIso
                            });
                        });
                        return new IpcResponse { Ok = true, Snapshot = engine.GetSnapshot() };

                    case "ADD_QUICK_BLOCK":
                        bool qbElev;
                        string qbMsg;
                        bool qbOk = engine.AddQuickBlockRule(req.Value, req.Minutes, out qbElev, out qbMsg);
                        if (!qbOk && !qbElev)
                        {
                            return new IpcResponse { Ok = false, Message = qbMsg, Snapshot = engine.GetSnapshot() };
                        }
                        return new IpcResponse
                        {
                            Ok = true,
                            NeedsElevation = qbElev && !qbOk,
                            Message = qbMsg,
                            Snapshot = engine.GetSnapshot()
                        };

                    case "PAUSE_BLOCK_15M":
                        bool pbElev;
                        string pbMsg;
                        bool pbOk = engine.PauseBlockFor15Minutes(req.Key, req.Value, req.Extra, out pbElev, out pbMsg);
                        return new IpcResponse
                        {
                            Ok = pbOk,
                            NeedsElevation = pbElev,
                            Message = pbMsg,
                            Snapshot = engine.GetSnapshot()
                        };

                    case "REMOVE_ALLOW":
                        string removedSpec = null;
                        engine.UpdatePolicy(delegate(SecurityPolicyConfig p)
                        {
                            for (int i = 0; i < p.Allowlist.Count; i++)
                            {
                                if (p.Allowlist[i].Id == req.Key &&
                                    (string.Equals(p.Allowlist[i].Kind, "Ip", StringComparison.OrdinalIgnoreCase) ||
                                     string.Equals(p.Allowlist[i].Kind, "Cidr", StringComparison.OrdinalIgnoreCase) ||
                                     string.Equals(p.Allowlist[i].Kind, "IpRange", StringComparison.OrdinalIgnoreCase)))
                                {
                                    removedSpec = p.Allowlist[i].Value;
                                }
                            }
                            for (int i = 0; i < p.Blocklist.Count; i++)
                            {
                                if (p.Blocklist[i].Id == req.Key &&
                                    (string.Equals(p.Blocklist[i].Kind, "Ip", StringComparison.OrdinalIgnoreCase) ||
                                     string.Equals(p.Blocklist[i].Kind, "Cidr", StringComparison.OrdinalIgnoreCase) ||
                                     string.Equals(p.Blocklist[i].Kind, "IpRange", StringComparison.OrdinalIgnoreCase)))
                                {
                                    removedSpec = p.Blocklist[i].Value;
                                }
                            }
                            p.Allowlist.RemoveAll(delegate(AllowlistEntry item) { return item.Id == req.Key; });
                            p.Blocklist.RemoveAll(delegate(AllowlistEntry item) { return item.Id == req.Key; });
                        });
                        bool remElev = false;
                        if (!string.IsNullOrEmpty(removedSpec))
                        {
                            WfpFirewallManager.TryRemoveWindowsFirewallRuleForIp(removedSpec, out remElev);
                        }
                        return new IpcResponse { Ok = true, NeedsElevation = remElev, Snapshot = engine.GetSnapshot() };

                    case "SET_CONNECTION_FIREWALL":
                        bool fwNeedsElev;
                        string fwMsg;
                        bool fwOk = engine.SetConnectionFirewallRule(req.Key, req.Value, req.Extra, req.BoolFlag, out fwNeedsElev, out fwMsg);
                        return new IpcResponse
                        {
                            Ok = true,
                            NeedsElevation = fwNeedsElev && !fwOk,
                            Message = fwMsg,
                            Snapshot = engine.GetSnapshot()
                        };

                    case "CLEAR_LOGS":
                        engine.ClearAllLogs();
                        return new IpcResponse { Ok = true, Message = "Cleared connection and blocked event logs.", Snapshot = engine.GetSnapshot() };

                    case "ACK_ALERTS":
                        string ackIso = engine.AckUnreadAlerts();
                        return new IpcResponse { Ok = true, Message = "Acknowledged unread alerts (" + DateTime.Now.ToString("HH:mm:ss") + ").", ExtraMeta = ackIso, Snapshot = engine.GetSnapshot() };

                    case "ADD_IGNORE_RULE":
                        string igMsg;
                        int igPid = req.Minutes;
                        int igPort = 0;
                        int.TryParse(req.ServiceFilter ?? "0", out igPort);
                        bool igOk = engine.AddIgnoreNoiseRule(igPid, req.Key, req.Value, igPort, req.DomainFilter, req.Extra, out igMsg);
                        return new IpcResponse { Ok = igOk, Message = igMsg, Snapshot = engine.GetSnapshot() };

                    case "REMOVE_IGNORE_RULE":
                        string remIgMsg;
                        bool remIgOk = engine.RemoveIgnoreNoiseRule(req.Key, out remIgMsg);
                        return new IpcResponse { Ok = remIgOk, Message = remIgMsg, Snapshot = engine.GetSnapshot() };

                    case "EXPORT_CSV":
                        string savedPath = engine.ExportLogsCsv(req.Value);
                        return new IpcResponse { Ok = true, Message = savedPath, Snapshot = engine.GetSnapshot() };

                    case "VERIFY_CERT":
                        int port = req.Minutes > 0 ? req.Minutes : 443;
                        TlsCertInspectionReport certRep = engine.InspectDomainCertificateNow(req.Key, req.Extra, "", req.Value, port);
                        return new IpcResponse
                        {
                            Ok = true,
                            Message = certRep != null ? certRep.VerifyStatusLine : "Verification unavailable",
                            CertReport = certRep,
                            Snapshot = engine.GetSnapshot()
                        };

                    case "INVESTIGATE_PROCESS":
                        int targetPid = req.Minutes;
                        ProcessForensicReport fRep = ProcessForensicsAnalyzer.Investigate(targetPid, req.Key, req.Value, engine);
                        return new IpcResponse
                        {
                            Ok = true,
                            ForensicReport = fRep,
                            Message = "Forensic investigation completed for " + (fRep != null ? fRep.ProcessName : "process")
                        };

                    case "GET_ACCESS_TOPOLOGY":
                        AccessTopologyReport accRep = engine.GetAccessTopology(req.Key, req.StartIso, req.EndIso, req.BoolFlag);
                        return new IpcResponse
                        {
                            Ok = true,
                            AccessReport = accRep,
                            Message = accRep != null ? accRep.StatusNote : "Access topology ready"
                        };

                    case "VERIFY_PQC_VAULT":
                        string pqcMsg;
                        bool pqcOk = engine.VerifyPqcVaultNow(out pqcMsg);
                        return new IpcResponse
                        {
                            Ok = pqcOk,
                            Message = pqcMsg,
                            Snapshot = engine.GetSnapshot()
                        };

                    case "GET_SOFTWARE_LOGS":
                        SoftwareLogsOverviewReport logsOverview = engine.GetSoftwareLogsOverview(req.Key, req.Minutes > 0 ? req.Minutes : 300);
                        return new IpcResponse
                        {
                            Ok = true,
                            SoftwareLogsReport = logsOverview,
                            Message = logsOverview != null ? logsOverview.TotalFootprintSummary : "Ready"
                        };

                    case "SAVE_LOG_POLICY":
                        int maxMb = 50, retDays = 90, maxRot = 14;
                        int.TryParse(req.Key ?? "50", out maxMb);
                        int.TryParse(req.Value ?? "90", out retDays);
                        int.TryParse(req.Extra ?? "14", out maxRot);
                        bool doGzip = req.BoolFlag;
                        bool doJsonl = string.Equals(req.ServiceFilter, "1", StringComparison.Ordinal);
                        bool suppressLoop = !string.Equals(req.DirFilter, "0", StringComparison.Ordinal);
                        SoftwareLogsOverviewReport savedPolRep = engine.SaveSoftwareLogPolicy(
                            new SoftwareLogPolicyConfig
                            {
                                MaxSizeMb = maxMb,
                                RetentionDays = retDays,
                                MaxRotations = maxRot,
                                CompressArchives = doGzip,
                                WriteJsonlMirror = doJsonl,
                                SuppressLoopbackNoise = suppressLoop
                            },
                            req.DomainFilter);
                        return new IpcResponse
                        {
                            Ok = true,
                            SoftwareLogsReport = savedPolRep,
                            Message = string.Format("Saved WinSecurePC Software Log Policy ({0} MB max · {1}d retention · {2} archives).", maxMb, retDays, maxRot)
                        };

                    case "ROTATE_LOGS_NOW":
                        string rotMsg;
                        SoftwareLogsOverviewReport rotRep = engine.RotateSoftwareLogsNow(req.Key, out rotMsg);
                        return new IpcResponse
                        {
                            Ok = true,
                            SoftwareLogsReport = rotRep,
                            Message = rotMsg
                        };

                    case "SEARCH_HISTORY":
                        DateTime? sLocal = null;
                        DateTime? eLocal = null;
                        DateTime parsedStart;
                        if (!string.IsNullOrEmpty(req.StartIso) && DateTime.TryParse(req.StartIso, out parsedStart))
                            sLocal = parsedStart;
                        DateTime parsedEnd;
                        if (!string.IsNullOrEmpty(req.EndIso) && DateTime.TryParse(req.EndIso, out parsedEnd))
                            eLocal = parsedEnd;
                        int cap = req.Minutes > 0 ? req.Minutes : 1000;
                        List<ConnectionRecord> hits = engine.SearchConnections(new LogSearchCriteria
                        {
                            ProcessOrQuery = req.Key,
                            VerdictFilter = req.Value,
                            ServiceFilter = req.ServiceFilter,
                            DstFilter = req.DstFilter,
                            DomainFilter = req.DomainFilter,
                            DirectionFilter = req.DirFilter,
                            StartLocalInclusive = sLocal,
                            EndLocalInclusive = eLocal,
                            MaxResults = cap
                        });
                        return new IpcResponse
                        {
                            Ok = true,
                            SearchResults = hits
                        };

                    default:
                        return new IpcResponse { Ok = false, Message = "Unknown command: " + req.Command };
                }
            }
            catch (Exception ex)
            {
                return new IpcResponse { Ok = false, Message = ex.Message };
            }
        }

        public void Dispose()
        {
            _running = false;
        }
    }

    public static class LocalIpcClient
    {
        public static IpcResponse TrySend(IpcRequest req, int timeoutMs)
        {
            return TrySend(req, timeoutMs, AppConstants.PipeName);
        }

        public static IpcResponse TrySend(IpcRequest req, int timeoutMs, string pipeName)
        {
            try
            {
                string targetPipe = string.IsNullOrEmpty(pipeName) ? AppConstants.PipeName : pipeName;
                using (NamedPipeClientStream client = new NamedPipeClientStream(".", targetPipe, PipeDirection.InOut, PipeOptions.None))
                {
                    client.Connect(timeoutMs);
                    StreamWriter sw = new StreamWriter(client, new UTF8Encoding(false), 8192, true);
                    sw.AutoFlush = true;
                    StreamReader sr = new StreamReader(client, Encoding.UTF8, false, 16384, true);

                    JavaScriptSerializer ser = new JavaScriptSerializer();
                    ser.MaxJsonLength = 8 * 1024 * 1024;
                    sw.WriteLine(ser.Serialize(req));
                    string line = sr.ReadLine();
                    if (string.IsNullOrEmpty(line)) return null;
                    return ser.Deserialize<IpcResponse>(line);
                }
            }
            catch
            {
                return null;
            }
        }
    }
}

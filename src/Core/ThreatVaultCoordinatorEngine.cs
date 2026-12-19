using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Web.Script.Serialization;

namespace WinSecurePC.Core
{
    internal sealed class PersistedThreatVaultStateDto
    {
        public int SchemaVersion { get; set; }
        public ThreatVaultSettingsConfig Settings { get; set; }
        public string ProtectedRecoveryPassphrase { get; set; }
        public List<DeceptionIncidentEventRecord> Incidents { get; set; }
        public List<MalwareVaultSpecimenRecord> SpecimensWithProtectedPasswords { get; set; }
        public List<ThreatWhitePaperReportRecord> WhitePapers { get; set; }

        public PersistedThreatVaultStateDto()
        {
            SchemaVersion = 1;
            Settings = new ThreatVaultSettingsConfig();
            Incidents = new List<DeceptionIncidentEventRecord>();
            SpecimensWithProtectedPasswords = new List<MalwareVaultSpecimenRecord>();
            WhitePapers = new List<ThreatWhitePaperReportRecord>();
        }
    }

    public sealed class PortablePasswordEncryptedSpecimenPackage
    {
        public string FormatMagic { get; set; }
        public int SchemaVersion { get; set; }
        public string SpecimenId { get; set; }
        public string OriginalFileName { get; set; }
        public string CapturedUtcIso { get; set; }
        public long OriginalSizeBytes { get; set; }
        public string Sha384Hex { get; set; }
        public string Sha256Hex { get; set; }
        public string KdfAlgorithm { get; set; }
        public int Pbkdf2Iterations { get; set; }
        public string CipherAlgorithm { get; set; }
        public string SaltBase64 { get; set; }
        public string NonceBase64 { get; set; }
        public string TagBase64 { get; set; }
        public string AadText { get; set; }
        public string CiphertextBase64 { get; set; }
        public string PqcMlDsaSignatureBase64 { get; set; }
        public string DecryptionNotice { get; set; }
    }

    internal sealed class PqcRemoteArchivePayloadBundle
    {
        public string ArchiveCreatedUtcIso { get; set; }
        public string HostMachine { get; set; }
        public string WinSecurePcVersion { get; set; }
        public List<MalwareVaultSpecimenRecord> Specimens { get; set; }
        public Dictionary<string, string> EncryptedQuarantineBlobsBase64 { get; set; }
        public List<DeceptionIncidentEventRecord> RelatedIncidents { get; set; }
        public List<ThreatWhitePaperReportRecord> RelatedWhitePapers { get; set; }

        public PqcRemoteArchivePayloadBundle()
        {
            Specimens = new List<MalwareVaultSpecimenRecord>();
            EncryptedQuarantineBlobsBase64 = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            RelatedIncidents = new List<DeceptionIncidentEventRecord>();
            RelatedWhitePapers = new List<ThreatWhitePaperReportRecord>();
        }
    }

    /// <summary>
    /// v5.0.0 Unified Threat Vault, System/Boot Baseline, Trip Wire Deception, Isolated Decoy Sandbox,
    /// Password-Encrypted Malware Quarantine Vault (with Zero-Wipe Delete &amp; PQC Remote Archive),
    /// and 5W1H Threat Intelligence WhitePaper Coordinator.
    /// </summary>
    public sealed class ThreatVaultCoordinatorEngine : IDisposable
    {
        private const string VaultStateArtifactName = "threat-vault-state-index";
        private const int SpecimenPbkdf2Iterations = 600000;
        private const uint BCRYPT_ALG_HANDLE_HMAC_FLAG = 0x00000008;

        [DllImport("bcrypt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int BCryptOpenAlgorithmProvider(
            out IntPtr phAlgorithm,
            string pszAlgId,
            string pszImplementation,
            uint dwFlags);

        [DllImport("bcrypt.dll", ExactSpelling = true)]
        private static extern int BCryptCloseAlgorithmProvider(IntPtr hAlgorithm, uint dwFlags);

        [DllImport("bcrypt.dll", ExactSpelling = true)]
        private static extern int BCryptDeriveKeyPBKDF2(
            IntPtr hPrf,
            byte[] pbPassword,
            int cbPassword,
            byte[] pbSalt,
            int cbSalt,
            ulong cIterations,
            byte[] pbDerivedKey,
            int cbDerivedKey,
            uint dwFlags);

        private readonly object _sync = new object();
        private readonly string _dataDir;
        private readonly string _specimensDir;
        private readonly PqcVaultEngine _pqcVault;
        private readonly GeoIpDatabase _geoDb;
        private readonly GeoIpCityDatabase _geoCityDb;
        private readonly EmergencyAlertDispatcher _alertDispatcher;
        private readonly WindowsTelemetryIngestor _telemetryIngestor;
        private readonly EventLogStore _logStore;
        private readonly Func<List<ConnectionRecord>> _getLiveConnectionsCallback;
        private readonly Action<int, string, string> _triggerDeepCompromiseAnalysisCallback;
        private readonly JavaScriptSerializer _json;

        private readonly SystemBootBaselineEngine _baselineEngine;
        private readonly TripwireAndSandboxEngine _tripwireAndSandbox;

        private ThreatVaultSettingsConfig _settings = new ThreatVaultSettingsConfig();
        private string _protectedArchiveRecoveryPassphrase = "";
        private readonly List<DeceptionIncidentEventRecord> _incidents = new List<DeceptionIncidentEventRecord>();
        private readonly List<MalwareVaultSpecimenRecord> _specimens = new List<MalwareVaultSpecimenRecord>();
        private readonly List<ThreatWhitePaperReportRecord> _whitePapers = new List<ThreatWhitePaperReportRecord>();
        private volatile bool _disposed;

        public SystemBootBaselineEngine BaselineEngine { get { return _baselineEngine; } }
        public TripwireAndSandboxEngine TripwireAndSandbox { get { return _tripwireAndSandbox; } }

        public ThreatVaultCoordinatorEngine(
            string dataDir,
            PqcVaultEngine pqcVault,
            HardwareResourceTelemetryEngine hwTelemetry,
            ProcessInspector procInspector,
            GeoIpDatabase geoDb,
            EmergencyAlertDispatcher alertDispatcher,
            EventLogStore logStore,
            Func<List<ConnectionRecord>> getLiveConnectionsCallback,
            Action<int, string, string> triggerDeepCompromiseAnalysisCallback,
            string customDecoyRootOverride = null,
            WindowsTelemetryIngestor telemetryIngestor = null,
            bool isIsolatedTestInstance = false)
        {
            _dataDir = dataDir;
            _specimensDir = Path.Combine(dataDir, @"threat-vault\specimens");
            _pqcVault = pqcVault;
            _geoDb = geoDb;
            _geoCityDb = GeoIpCityDatabase.LoadDefault(Path.GetDirectoryName(dataDir));
            _alertDispatcher = alertDispatcher;
            _telemetryIngestor = telemetryIngestor;
            _logStore = logStore;
            _getLiveConnectionsCallback = getLiveConnectionsCallback;
            _triggerDeepCompromiseAnalysisCallback = triggerDeepCompromiseAnalysisCallback;
            _json = new JavaScriptSerializer { MaxJsonLength = 32 * 1024 * 1024 };

            EnsureHardenedVaultDirectory(_specimensDir);
            LoadSealedState();

            _baselineEngine = new SystemBootBaselineEngine(
                pqcVault,
                hwTelemetry,
                logStore,
                OnBaselineOrBootTamperDetected);

            _tripwireAndSandbox = new TripwireAndSandboxEngine(
                dataDir,
                pqcVault,
                procInspector,
                logStore,
                OnDeceptionBreachSignal,
                customDecoyRootOverride,
                isIsolatedTestInstance);

            if (_telemetryIngestor != null)
            {
                _tripwireAndSandbox.SetAudit4663EnabledProbe(delegate
                {
                    WindowsTelemetryIngestionStatus st = _telemetryIngestor.GetStatus();
                    return st != null && st.FileSystem4663Enabled;
                });
            }

            _baselineEngine.ApplySettings(_settings);
        }

        public void Start()
        {
            if (_disposed) return;
            ThreatVaultSettingsConfig snap;
            lock (_sync) { snap = _settings; }
            _baselineEngine.Start();
            _tripwireAndSandbox.Start(snap);
        }

        public ThreatVaultSettingsConfig GetSettingsSnapshot()
        {
            lock (_sync)
            {
                string raw = _json.Serialize(_settings);
                ThreatVaultSettingsConfig copy = _json.Deserialize<ThreatVaultSettingsConfig>(raw);
                copy.ClampAndSanitize();
                // NEVER return the raw archive recovery passphrase over IPC snapshots
                copy.ArchiveRecoveryPassphrase = "";
                copy.HasArchiveRecoveryPassphrase = !string.IsNullOrEmpty(_protectedArchiveRecoveryPassphrase);
                copy.ClearArchiveRecoveryPassphrase = false;
                return copy;
            }
        }

        public bool SaveSettings(ThreatVaultSettingsConfig incoming, out string statusMessage)
        {
            if (incoming == null)
            {
                statusMessage = "Invalid Threat Vault settings.";
                return false;
            }
            incoming.ClampAndSanitize();

            lock (_sync)
            {
                if (incoming.ClearArchiveRecoveryPassphrase)
                {
                    _protectedArchiveRecoveryPassphrase = "";
                }
                else if (!string.IsNullOrEmpty(incoming.ArchiveRecoveryPassphrase) &&
                         incoming.ArchiveRecoveryPassphrase != ThreatVaultSettingsConfig.SecretKeepPlaceholder)
                {
                    _protectedArchiveRecoveryPassphrase = incoming.ArchiveRecoveryPassphrase.Trim();
                }

                incoming.ArchiveRecoveryPassphrase = "";
                incoming.ClearArchiveRecoveryPassphrase = false;
                incoming.HasArchiveRecoveryPassphrase = !string.IsNullOrEmpty(_protectedArchiveRecoveryPassphrase);

                _settings = incoming;
                PersistSealedStateUnlocked();
            }

            _baselineEngine.ApplySettings(incoming);
            _tripwireAndSandbox.ApplySettingsAndSyncState(incoming);

            statusMessage = string.Format(
                "Threat Vault v" + AppConstants.Version + " settings saved (Baseline={0} · Multi-Profile TripWires={1} · DecoyPorts={2} · VaultCap={3} MB · EmailReport={4} · DiscordReport={5}).",
                incoming.EnableSystemAndBootBaseline ? "ON" : "OFF",
                incoming.EnableTripwireDecoys ? "ON" : "OFF",
                incoming.EnableInboundDecoyPortTraps ? incoming.DecoyPortsCsv : "OFF",
                incoming.MaxVaultStorageMb,
                incoming.ApproveEmailBreachAlerts ? "APPROVED" : "OFF",
                incoming.ApproveDiscordBreachAlerts ? "APPROVED" : "OFF");
            return true;
        }

        public ThreatVaultOverviewReport BuildOverviewReport()
        {
            ThreatVaultOverviewReport rep = new ThreatVaultOverviewReport();
            SystemBaselineSummary baseSum;
            List<BaselineArtifactRecord> baseArts;
            _baselineEngine.GetSnapshot(out baseSum, out baseArts);

            rep.BaselineSummary = baseSum;
            // Limit overview table to 350 items (prioritizing DRIFT_TAMPER and OS_UPDATED at top) for snappy IPC
            int maxBase = Math.Min(350, baseArts.Count);
            for (int i = 0; i < maxBase; i++)
            {
                rep.BaselineArtifacts.Add(baseArts[i]);
            }

            rep.TripwireFiles = _tripwireAndSandbox.GetTripwireFilesSnapshot();
            rep.DecoyPorts = _tripwireAndSandbox.GetDecoyPortStatusesSnapshot();
            rep.SandboxSessions = _tripwireAndSandbox.GetSandboxSessionsSnapshot();
            rep.FrozenProcesses = _tripwireAndSandbox.GetFrozenProcessesSnapshot();

            long totalVaultBytes = 0;
            lock (_sync)
            {
                rep.Settings = GetSettingsSnapshot();
                rep.VaultMaxBytes = (long)_settings.MaxVaultStorageMb * 1024L * 1024L;

                for (int i = 0; i < _incidents.Count && i < 150; i++)
                {
                    rep.Incidents.Add(_incidents[i]);
                }

                for (int i = 0; i < _specimens.Count; i++)
                {
                    totalVaultBytes += _specimens[i].EncryptedVaultSizeBytes;
                    // CRITICAL SECURITY INVARIANT: Always strip unique decryption passwords in overview snapshots!
                    rep.VaultSpecimens.Add(_specimens[i].ToMaskedClientCopy());
                }

                for (int i = 0; i < _whitePapers.Count && i < 100; i++)
                {
                    rep.WhitePapers.Add(_whitePapers[i]);
                }

                rep.VaultUsedBytes = totalVaultBytes;
                rep.StealthAlertActive = _incidents.Count > 0 || baseSum.TamperDriftAlertsCount > 0;
            }

            int activePorts = 0;
            for (int i = 0; i < rep.DecoyPorts.Count; i++)
            {
                if (rep.DecoyPorts[i].State.StartsWith("LISTENING", StringComparison.OrdinalIgnoreCase)) activePorts++;
            }

            rep.DecoyFirewallRuleStatus = _tripwireAndSandbox.DecoyFirewallRuleStatus;
            rep.ProtectedProfilesCount = _tripwireAndSandbox.ProtectedProfilesCount;
            if (_telemetryIngestor != null)
            {
                WindowsTelemetryIngestionStatus ts = _telemetryIngestor.GetStatus();
                if (ts != null)
                {
                    rep.FileSystemAudit4663Status = ts.FileSystem4663Status;
                    rep.FileSystemAudit4663Enabled = ts.FileSystem4663Enabled;
                }
            }

            rep.StatusHeadline = string.Format(
                "Baseline: {0} files + Boot ({1}) · Trip Wires: {2} across {3} profiles · Decoy Sandboxes: {4} listening · Vault: {5} specimens ({6:0.0} / {7} MB)",
                baseSum.HashedSystemFilesCount,
                baseSum.BootChain != null ? baseSum.BootChain.OverallVerdict : "INTACT",
                rep.TripwireFiles.Count,
                rep.ProtectedProfilesCount,
                activePorts,
                rep.VaultSpecimens.Count,
                totalVaultBytes / (1024.0 * 1024.0),
                rep.Settings.MaxVaultStorageMb);
            return rep;
        }

        public bool TryResumeFrozenProcess(int pid, out string statusMessage)
        {
            return _tripwireAndSandbox.TryResumeFrozenProcess(pid, out statusMessage);
        }

        public bool TryTerminateFrozenProcess(int pid, out string statusMessage)
        {
            return _tripwireAndSandbox.TryTerminateFrozenProcess(pid, out statusMessage);
        }

        // ============================================================================================
        // PASSWORD-ENCRYPTED MALWARE QUARANTINE VAULT (UNIQUE PQC-DB-ONLY PASSWORD PER SPECIMEN)
        // ============================================================================================

        public bool QuarantineFileOrBytesToVault(
            byte[] rawPayloadBytes,
            string originalFileName,
            string originalSourcePathOrUrl,
            string captureSource,
            string linkedIncidentId,
            string mitreTechniques,
            out MalwareVaultSpecimenRecord maskedRecordOut,
            out string statusMessage)
        {
            maskedRecordOut = null;
            statusMessage = "";

            if (rawPayloadBytes == null || rawPayloadBytes.Length == 0)
            {
                statusMessage = "Cannot quarantine empty payload.";
                return false;
            }

            long maxSingleBytes;
            long maxTotalBytes;
            long currentUsedBytes = 0;
            string sha256 = SystemBootBaselineEngine.ComputeBytesSha256Hex(rawPayloadBytes, 0, rawPayloadBytes.Length);
            string sha384 = SystemBootBaselineEngine.ComputeBytesSha384Hex(rawPayloadBytes, 0, rawPayloadBytes.Length);

            lock (_sync)
            {
                maxSingleBytes = (long)_settings.MaxSingleSpecimenMb * 1024L * 1024L;
                maxTotalBytes = (long)_settings.MaxVaultStorageMb * 1024L * 1024L;

                // Deduplicate identical SHA-384 already in vault
                for (int i = 0; i < _specimens.Count; i++)
                {
                    currentUsedBytes += _specimens[i].EncryptedVaultSizeBytes;
                    if (string.Equals(_specimens[i].Sha384Hex, sha384, StringComparison.OrdinalIgnoreCase))
                    {
                        maskedRecordOut = _specimens[i].ToMaskedClientCopy();
                        statusMessage = "Identical specimen SHA-384 already sealed in Malware Vault (" + _specimens[i].SpecimenId + ").";
                        return true;
                    }
                }
            }

            if (rawPayloadBytes.Length > maxSingleBytes)
            {
                statusMessage = string.Format("Payload exceeds single-specimen cap ({0} MB).", maxSingleBytes / (1024 * 1024));
                return false;
            }
            if (currentUsedBytes + rawPayloadBytes.Length > maxTotalBytes)
            {
                statusMessage = string.Format("Malware Vault storage cap reached ({0} MB). Archive to PQC Bundle or delete old specimens to free space.", maxTotalBytes / (1024 * 1024));
                return false;
            }

            try
            {
                EnsureHardenedVaultDirectory(_specimensDir);

                string specId = "SPEC-" + DateTime.UtcNow.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture) + "-" + GenerateRandomHexUpper(6);
                string uniquePassword = GenerateUniqueVaultPassword24();
                byte[] salt = GenerateRandomBytes(32);
                byte[] derivedKey32 = DeriveKeyPbkdf2Sha512(uniquePassword, salt, SpecimenPbkdf2Iterations, 32);

                byte[] compressedPlain = CompressGzip(rawPayloadBytes);
                string capturedIso = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture);
                string safeOrigName = InputSecurityGuard.SanitizeBoundedText(string.IsNullOrWhiteSpace(originalFileName) ? "captured_payload.bin" : Path.GetFileName(originalFileName), 120, false);
                string aadText = "WSPC-MALWARE-VAULT-V5|" + specId + "|" + sha384 + "|" + sha256 + "|" + capturedIso;

                byte[] nonce12;
                byte[] tag16;
                byte[] cipherBytes = CngAesGcm.Encrypt(derivedKey32, compressedPlain, Encoding.UTF8.GetBytes(aadText), out nonce12, out tag16);
                SecureMemoryVault.ZeroBytes(derivedKey32);

                string sigTranscript = aadText + "|" + Convert.ToBase64String(salt) + "|" + Convert.ToBase64String(nonce12) + "|" + Convert.ToBase64String(tag16) + "|" + SystemBootBaselineEngine.ComputeBytesSha384Hex(cipherBytes, 0, cipherBytes.Length);
                string pqcSig = _pqcVault != null ? _pqcVault.SignDetachedPayload(Encoding.UTF8.GetBytes(sigTranscript)) : "";

                string vaultFileName = specId + ".wspc-quarantine";
                string vaultFilePath = Path.Combine(_specimensDir, vaultFileName);
                if (File.Exists(vaultFilePath) && (File.GetAttributes(vaultFilePath) & FileAttributes.ReparsePoint) != 0)
                {
                    statusMessage = "Refused quarantine write: target path is a reparse point.";
                    return false;
                }

                using (FileStream fs = new FileStream(vaultFilePath, FileMode.Create, FileAccess.Write, FileShare.None))
                {
                    fs.Write(cipherBytes, 0, cipherBytes.Length);
                    fs.Flush(true);
                }
                StripExecuteAndHardenSpecimenAcl(vaultFilePath);

                MalwareVaultSpecimenRecord fullRec = new MalwareVaultSpecimenRecord
                {
                    SpecimenId = specId,
                    CapturedUtcIso = capturedIso,
                    OriginalFileName = safeOrigName + " [DEFANGED]",
                    OriginalSourcePathOrUrl = InputSecurityGuard.SanitizeBoundedText(originalSourcePathOrUrl ?? "", 260, false),
                    CaptureSource = string.IsNullOrEmpty(captureSource) ? "Deception Capture" : captureSource,
                    OriginalSizeBytes = rawPayloadBytes.Length,
                    EncryptedVaultSizeBytes = cipherBytes.Length,
                    Sha384Hex = sha384,
                    Sha256Hex = sha256,
                    EncryptionSuite = "AES-256-GCM + PBKDF2-SHA512 (600k) + ML-DSA-87",
                    VaultFileName = vaultFileName,
                    SaltBase64 = Convert.ToBase64String(salt),
                    NonceBase64 = Convert.ToBase64String(nonce12),
                    TagBase64 = Convert.ToBase64String(tag16),
                    AadText = aadText,
                    PqcSignatureBase64 = pqcSig,
                    UniquePasswordProtected = uniquePassword,
                    LinkedIncidentId = linkedIncidentId ?? "",
                    MitreTechniques = string.IsNullOrEmpty(mitreTechniques) ? "T1552 / T1059 · Captured Payload" : mitreTechniques
                };

                lock (_sync)
                {
                    _specimens.Insert(0, fullRec);
                    PersistSealedStateUnlocked();
                }

                if (_pqcVault != null)
                {
                    _pqcVault.RecordAuditCheckpoint(
                        "malware-vault:quarantine",
                        string.Format("Sealed specimen {0} ({1} · SHA384 {2}…)", specId, safeOrigName, sha384.Substring(0, 12)),
                        false);
                }

                maskedRecordOut = fullRec.ToMaskedClientCopy();
                statusMessage = string.Format("Specimen {0} encrypted with unique password & sealed in PQC Vault ({1:0.0} KB).", specId, cipherBytes.Length / 1024.0);
                return true;
            }
            catch (Exception ex)
            {
                statusMessage = "Quarantine encryption failed: " + ex.Message;
                return false;
            }
        }

        /// <summary>
        /// Administrator-authenticated dashboard-only password retrieval.
        /// Never exposed in GET_THREAT_VAULT_OVERVIEW, logs, emails, or Discord.
        /// </summary>
        public bool TryRevealSpecimenPasswordAdminOnly(string specimenId, out string uniquePasswordOut, out string messageOut)
        {
            uniquePasswordOut = "";
            messageOut = "";
            if (string.IsNullOrWhiteSpace(specimenId))
            {
                messageOut = "Specimen ID required.";
                return false;
            }

            lock (_sync)
            {
                MalwareVaultSpecimenRecord rec = FindSpecimenUnlocked(specimenId.Trim());
                if (rec == null)
                {
                    messageOut = "Specimen not found in Malware Vault.";
                    return false;
                }
                uniquePasswordOut = rec.UniquePasswordProtected ?? "";
                messageOut = "Unique decryption password retrieved from PQC-sealed database for " + rec.SpecimenId + ".";
                return !string.IsNullOrEmpty(uniquePasswordOut);
            }
        }

        /// <summary>
        /// Verifies that a password-encrypted specimen decrypts cleanly with its unique dashboard password (used by self-tests &amp; analysts).
        /// </summary>
        public bool TryDecryptSpecimenWithPassword(string specimenId, string password, out byte[] recoveredOriginalBytes, out string errorMessage)
        {
            recoveredOriginalBytes = null;
            errorMessage = "";

            MalwareVaultSpecimenRecord rec;
            lock (_sync)
            {
                rec = FindSpecimenUnlocked(specimenId);
            }
            if (rec == null)
            {
                errorMessage = "Specimen not found.";
                return false;
            }

            string vaultPath = Path.Combine(_specimensDir, rec.VaultFileName);
            if (!File.Exists(vaultPath))
            {
                errorMessage = "Encrypted quarantine blob is missing on disk.";
                return false;
            }

            byte[] salt = Convert.FromBase64String(rec.SaltBase64);
            byte[] nonce = Convert.FromBase64String(rec.NonceBase64);
            byte[] tag = Convert.FromBase64String(rec.TagBase64);
            byte[] cipher = File.ReadAllBytes(vaultPath);

            byte[] key32 = DeriveKeyPbkdf2Sha512(password ?? "", salt, SpecimenPbkdf2Iterations, 32);
            byte[] compressed;
            bool ok = CngAesGcm.TryDecrypt(key32, nonce, cipher, tag, Encoding.UTF8.GetBytes(rec.AadText ?? ""), out compressed);
            SecureMemoryVault.ZeroBytes(key32);
            if (!ok || compressed == null)
            {
                errorMessage = "Decryption failed (wrong password or tampered ciphertext).";
                return false;
            }

            byte[] raw = DecompressGzip(compressed);
            string actual384 = SystemBootBaselineEngine.ComputeBytesSha384Hex(raw, 0, raw.Length);
            if (!string.Equals(actual384, rec.Sha384Hex, StringComparison.OrdinalIgnoreCase))
            {
                errorMessage = "SHA-384 integrity mismatch after decompression.";
                return false;
            }

            recoveredOriginalBytes = raw;
            return true;
        }

        /// <summary>
        /// Downloads/exports a portable password-encrypted specimen package (.wspc-specimen.enc) to a user-selected folder.
        /// The unique decryption password is NEVER included in the exported file—it stays strictly inside the WinSecurePC dashboard.
        /// </summary>
        public bool ExportPasswordEncryptedSpecimenPackage(string specimenId, string destinationFolder, out string exportedFilePath, out string statusMessage)
        {
            exportedFilePath = "";
            statusMessage = "";
            if (string.IsNullOrWhiteSpace(specimenId) || string.IsNullOrWhiteSpace(destinationFolder))
            {
                statusMessage = "Specimen ID and destination folder are required.";
                return false;
            }

            MalwareVaultSpecimenRecord rec;
            lock (_sync)
            {
                rec = FindSpecimenUnlocked(specimenId.Trim());
            }
            if (rec == null)
            {
                statusMessage = "Specimen not found.";
                return false;
            }

            try
            {
                Directory.CreateDirectory(destinationFolder);
                if ((File.GetAttributes(destinationFolder) & FileAttributes.ReparsePoint) != 0)
                {
                    statusMessage = "Refused export: destination folder is a symlink/reparse point.";
                    return false;
                }

                string vaultPath = Path.Combine(_specimensDir, rec.VaultFileName);
                if (!File.Exists(vaultPath))
                {
                    statusMessage = "Quarantine file missing from vault storage.";
                    return false;
                }

                byte[] cipherBytes = File.ReadAllBytes(vaultPath);
                PortablePasswordEncryptedSpecimenPackage pkg = new PortablePasswordEncryptedSpecimenPackage
                {
                    FormatMagic = "WINSECUREPC-ENCRYPTED-MALWARE-SPECIMEN",
                    SchemaVersion = 5,
                    SpecimenId = rec.SpecimenId,
                    OriginalFileName = rec.OriginalFileName,
                    CapturedUtcIso = rec.CapturedUtcIso,
                    OriginalSizeBytes = rec.OriginalSizeBytes,
                    Sha384Hex = rec.Sha384Hex,
                    Sha256Hex = rec.Sha256Hex,
                    KdfAlgorithm = "PBKDF2-HMAC-SHA512",
                    Pbkdf2Iterations = SpecimenPbkdf2Iterations,
                    CipherAlgorithm = "AES-256-GCM (GZip Defanged Payload)",
                    SaltBase64 = rec.SaltBase64,
                    NonceBase64 = rec.NonceBase64,
                    TagBase64 = rec.TagBase64,
                    AadText = rec.AadText,
                    CiphertextBase64 = Convert.ToBase64String(cipherBytes),
                    PqcMlDsaSignatureBase64 = rec.PqcSignatureBase64,
                    DecryptionNotice = "PASSWORD NOT INCLUDED. Retrieve the unique 24-character decryption password strictly from the WinSecurePC Threat Vault dashboard."
                };

                string outName = rec.SpecimenId + ".wspc-specimen.enc";
                string fullOut = Path.Combine(destinationFolder, outName);
                File.WriteAllText(fullOut, _json.Serialize(pkg), new UTF8Encoding(false));

                exportedFilePath = fullOut;
                statusMessage = "Exported password-encrypted specimen (password stays strictly in dashboard): " + fullOut;
                return true;
            }
            catch (Exception ex)
            {
                statusMessage = "Export failed: " + ex.Message;
                return false;
            }
        }

        /// <summary>
        /// Zero-wipe secure deletion of one or all specimens from local disk to maintain low disk usage.
        /// </summary>
        public bool DeleteSpecimenZeroWipe(string specimenIdOrAll, out string statusMessage)
        {
            if (string.IsNullOrWhiteSpace(specimenIdOrAll))
            {
                statusMessage = "Specimen ID required.";
                return false;
            }

            bool deleteAll = string.Equals(specimenIdOrAll.Trim(), "ALL", StringComparison.OrdinalIgnoreCase);
            int deletedCount = 0;
            long freedBytes = 0;

            lock (_sync)
            {
                for (int i = _specimens.Count - 1; i >= 0; i--)
                {
                    MalwareVaultSpecimenRecord rec = _specimens[i];
                    if (!deleteAll && !string.Equals(rec.SpecimenId, specimenIdOrAll.Trim(), StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    string vaultPath = Path.Combine(_specimensDir, rec.VaultFileName);
                    freedBytes += ZeroWipeAndDeleteFileSafe(vaultPath);
                    _specimens.RemoveAt(i);
                    deletedCount++;
                }

                if (deletedCount > 0)
                {
                    PersistSealedStateUnlocked();
                }
            }

            if (deletedCount == 0)
            {
                statusMessage = "No matching Malware Vault specimen found to delete.";
                return false;
            }

            if (_pqcVault != null)
            {
                _pqcVault.RecordAuditCheckpoint(
                    "malware-vault:zero-wipe-delete",
                    string.Format("Zero-wiped & deleted {0} specimen(s) ({1:0.0} KB reclaimed)", deletedCount, freedBytes / 1024.0),
                    false);
            }

            statusMessage = string.Format("Zero-wiped and deleted {0} specimen(s) ({1:0.0} KB disk space reclaimed).", deletedCount, freedBytes / 1024.0);
            return true;
        }

        /// <summary>
        /// Packages one or all Malware Vault specimens + full chain-of-custody metadata &amp; WhitePaper reports into
        /// a CNSA 2.0 PQC-encrypted &amp; ML-DSA-87 signed cold-storage archive (.wspc-pqc) for remote/NAS storage,
        /// and optionally zero-wipes local copies ONLY AFTER verifying the archive decrypts cleanly from disk.
        /// </summary>
        public bool ArchiveToPqcRemoteBundle(
            string specimenIdOrAll,
            string destinationFolder,
            bool purgeLocalAfterVerifiedWrite,
            out string archiveFilePathOut,
            out string statusMessage)
        {
            archiveFilePathOut = "";
            statusMessage = "";

            if (_pqcVault == null)
            {
                statusMessage = "PQC Vault Engine is unavailable.";
                return false;
            }
            if (string.IsNullOrWhiteSpace(destinationFolder))
            {
                statusMessage = "Destination folder is required for PQC Archive.";
                return false;
            }

            bool archiveAll = string.IsNullOrWhiteSpace(specimenIdOrAll) ||
                              string.Equals(specimenIdOrAll.Trim(), "ALL", StringComparison.OrdinalIgnoreCase);

            PqcRemoteArchivePayloadBundle bundle = new PqcRemoteArchivePayloadBundle
            {
                ArchiveCreatedUtcIso = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture),
                HostMachine = Environment.MachineName,
                WinSecurePcVersion = AppConstants.Version
            };

            List<string> archivedIds = new List<string>();
            lock (_sync)
            {
                for (int i = 0; i < _specimens.Count; i++)
                {
                    MalwareVaultSpecimenRecord s = _specimens[i];
                    if (!archiveAll && !string.Equals(s.SpecimenId, specimenIdOrAll.Trim(), StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    string path = Path.Combine(_specimensDir, s.VaultFileName);
                    if (File.Exists(path))
                    {
                        bundle.EncryptedQuarantineBlobsBase64[s.SpecimenId] = Convert.ToBase64String(File.ReadAllBytes(path));
                    }
                    bundle.Specimens.Add(s);
                    archivedIds.Add(s.SpecimenId);
                }

                bundle.RelatedIncidents.AddRange(_incidents);
                bundle.RelatedWhitePapers.AddRange(_whitePapers);
            }

            if (bundle.Specimens.Count == 0)
            {
                statusMessage = "No Malware Vault specimens matched to archive.";
                return false;
            }

            try
            {
                Directory.CreateDirectory(destinationFolder);
                string fileName = string.Format("WinSecurePC-PQC-ThreatArchive-{0}.wspc-pqc",
                    DateTime.UtcNow.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture));
                string destFile = Path.Combine(destinationFolder, fileName);

                byte[] jsonUtf8 = new UTF8Encoding(false).GetBytes(_json.Serialize(bundle));
                byte[] compressedBundle = CompressGzip(jsonUtf8);

                string recPassSnap;
                lock (_sync) { recPassSnap = _protectedArchiveRecoveryPassphrase; }

                string pqcMsg;
                if (!_pqcVault.ExportPqcEncryptedArchiveBundle(destFile, compressedBundle, "ThreatVaultRemoteArchive", out pqcMsg, recPassSnap))
                {
                    statusMessage = pqcMsg;
                    return false;
                }

                // Mandatory Upgrade-Verification Readback Check BEFORE purging any local copy!
                byte[] verifiedReadback;
                string verifyErr;
                if (!_pqcVault.TryOpenPqcEncryptedArchiveBundle(destFile, out verifiedReadback, out verifyErr, recPassSnap) ||
                    verifiedReadback == null || verifiedReadback.Length != compressedBundle.Length)
                {
                    statusMessage = "PQC Archive written, but post-write decapsulation check failed (" + verifyErr + "); local files kept intact.";
                    return false;
                }

                long reclaimedBytes = 0;
                if (purgeLocalAfterVerifiedWrite)
                {
                    lock (_sync)
                    {
                        for (int i = _specimens.Count - 1; i >= 0; i--)
                        {
                            if (archivedIds.Contains(_specimens[i].SpecimenId))
                            {
                                string vPath = Path.Combine(_specimensDir, _specimens[i].VaultFileName);
                                reclaimedBytes += ZeroWipeAndDeleteFileSafe(vPath);
                                _specimens.RemoveAt(i);
                            }
                        }
                        PersistSealedStateUnlocked();
                    }
                }

                archiveFilePathOut = destFile;
                statusMessage = purgeLocalAfterVerifiedWrite
                    ? string.Format("Archived {0} specimen(s) to PQC bundle ({1}) and reclaimed {2:0.0} KB locally.", archivedIds.Count, destFile, reclaimedBytes / 1024.0)
                    : string.Format("Archived {0} specimen(s) to PQC cold-storage bundle: {1}", archivedIds.Count, destFile);
                return true;
            }
            catch (Exception ex)
            {
                statusMessage = "PQC Remote Archive error: " + ex.Message;
                return false;
            }
        }

        /// <summary>
        /// Restores / loads Malware Vault specimens (including their unique dashboard-only passwords), incidents,
        /// and 5W1H WhitePapers from a .wspc-pqc archive bundle—using local ML-KEM-1024 + Master Vault DEK on this PC
        /// or the Cross-PC Portable Recovery Passphrase on a separate forensic workstation.
        /// </summary>
        public bool RestoreFromPqcRemoteBundle(
            string archiveFilePath,
            string optionalPassphraseOverride,
            out int restoredSpecimensCount,
            out string statusMessage)
        {
            restoredSpecimensCount = 0;
            statusMessage = "";

            if (_pqcVault == null)
            {
                statusMessage = "PQC Vault Engine is unavailable.";
                return false;
            }
            if (string.IsNullOrWhiteSpace(archiveFilePath) || !File.Exists(archiveFilePath))
            {
                statusMessage = "Selected .wspc-pqc archive file does not exist.";
                return false;
            }
            if ((File.GetAttributes(archiveFilePath) & FileAttributes.ReparsePoint) != 0)
            {
                statusMessage = "Refused archive load: file is a symlink/reparse point.";
                return false;
            }

            FileInfo fi = new FileInfo(archiveFilePath);
            if (fi.Length <= 0 || fi.Length > 512L * 1024L * 1024L)
            {
                statusMessage = "Archive file exceeds 512 MB safety ceiling or is empty.";
                return false;
            }

            string passToUse = !string.IsNullOrWhiteSpace(optionalPassphraseOverride)
                ? optionalPassphraseOverride.Trim()
                : "";
            if (string.IsNullOrEmpty(passToUse))
            {
                lock (_sync) { passToUse = _protectedArchiveRecoveryPassphrase; }
            }

            byte[] compressedPayload;
            string openErr;
            if (!_pqcVault.TryOpenPqcEncryptedArchiveBundle(archiveFilePath, out compressedPayload, out openErr, passToUse) ||
                compressedPayload == null)
            {
                statusMessage = "Failed to unlock PQC archive: " + openErr;
                return false;
            }

            try
            {
                byte[] rawJson = DecompressGzip(compressedPayload);
                PqcRemoteArchivePayloadBundle bundle = _json.Deserialize<PqcRemoteArchivePayloadBundle>(Encoding.UTF8.GetString(rawJson));
                if (bundle == null || bundle.Specimens == null)
                {
                    statusMessage = "Decoded PQC archive contained no valid specimen manifest.";
                    return false;
                }

                EnsureHardenedVaultDirectory(_specimensDir);
                int addedSpecs = 0;
                int addedWps = 0;

                lock (_sync)
                {
                    for (int i = 0; i < bundle.Specimens.Count; i++)
                    {
                        MalwareVaultSpecimenRecord s = bundle.Specimens[i];
                        if (s == null || string.IsNullOrEmpty(s.SpecimenId)) continue;

                        string safeFile = Path.GetFileName(string.IsNullOrEmpty(s.VaultFileName) ? (s.SpecimenId + ".wspc-quarantine") : s.VaultFileName);
                        s.VaultFileName = safeFile;
                        string destPath = Path.Combine(_specimensDir, safeFile);

                        string b64Blob;
                        if (bundle.EncryptedQuarantineBlobsBase64 != null &&
                            bundle.EncryptedQuarantineBlobsBase64.TryGetValue(s.SpecimenId, out b64Blob) &&
                            !string.IsNullOrEmpty(b64Blob))
                        {
                            byte[] cipherBytes = Convert.FromBase64String(b64Blob);
                            using (FileStream fs = new FileStream(destPath, FileMode.Create, FileAccess.Write, FileShare.None))
                            {
                                fs.Write(cipherBytes, 0, cipherBytes.Length);
                                fs.Flush(true);
                            }
                            StripExecuteAndHardenSpecimenAcl(destPath);
                        }

                        if (FindSpecimenUnlocked(s.SpecimenId) == null)
                        {
                            _specimens.Insert(0, s);
                            addedSpecs++;
                        }
                    }

                    if (bundle.RelatedIncidents != null)
                    {
                        for (int i = 0; i < bundle.RelatedIncidents.Count; i++)
                        {
                            DeceptionIncidentEventRecord inc = bundle.RelatedIncidents[i];
                            if (inc != null && !ContainsIncidentUnlocked(inc.IncidentId))
                            {
                                _incidents.Add(inc);
                            }
                        }
                    }

                    if (bundle.RelatedWhitePapers != null)
                    {
                        for (int i = 0; i < bundle.RelatedWhitePapers.Count; i++)
                        {
                            ThreatWhitePaperReportRecord wp = bundle.RelatedWhitePapers[i];
                            if (wp != null && !ContainsWhitePaperUnlocked(wp.ReportId))
                            {
                                _whitePapers.Add(wp);
                                addedWps++;
                            }
                        }
                    }

                    PersistSealedStateUnlocked();
                }

                restoredSpecimensCount = addedSpecs;
                statusMessage = string.Format("Restored {0} specimen(s) and {1} WhitePaper(s) from PQC archive {2}.",
                    addedSpecs, addedWps, Path.GetFileName(archiveFilePath));
                return true;
            }
            catch (Exception ex)
            {
                statusMessage = "PQC Archive restore error: " + ex.Message;
                return false;
            }
        }

        private bool ContainsIncidentUnlocked(string id)
        {
            for (int i = 0; i < _incidents.Count; i++)
            {
                if (string.Equals(_incidents[i].IncidentId, id, StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        private bool ContainsWhitePaperUnlocked(string id)
        {
            for (int i = 0; i < _whitePapers.Count; i++)
            {
                if (string.Equals(_whitePapers[i].ReportId, id, StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        // ============================================================================================
        // BREACH SIGNAL INGESTION & 5W1H THREAT INTELLIGENCE WHITEPAPER GENERATOR
        // ============================================================================================

        private void OnBaselineOrBootTamperDetected(BaselineArtifactRecord tamperRec)
        {
            if (_disposed || tamperRec == null) return;

            byte[] capturedBytes = null;
            string capturedName = "";
            if (!string.IsNullOrEmpty(tamperRec.PathOrLocation) && File.Exists(tamperRec.PathOrLocation))
            {
                try
                {
                    FileInfo fi = new FileInfo(tamperRec.PathOrLocation);
                    int capBytes = _settings.MaxSingleSpecimenMb * 1024 * 1024;
                    if (_settings.AutoQuarantineSuspiciousBinaries && fi.Length > 0 && fi.Length <= capBytes)
                    {
                        capturedBytes = File.ReadAllBytes(tamperRec.PathOrLocation);
                        capturedName = fi.Name;
                    }
                }
                catch { }
            }

            DeceptionBreachSignal sig = new DeceptionBreachSignal
            {
                SourceKind = string.Equals(tamperRec.Category, "BootSector", StringComparison.OrdinalIgnoreCase) ? "BOOT_CHAIN_TAMPER" : "BASELINE_TAMPER",
                TargetArtifact = tamperRec.PathOrLocation,
                MatchedCanaryId = "PQC-BASELINE-DRIFT",
                AttackerIpOrAccount = tamperRec.OwnerAccount ?? "LocalHost",
                CulpritProcessOrBanner = tamperRec.SignerSummary ?? "Unverified Modification",
                CulpritPid = 0,
                CulpritExecutablePath = tamperRec.PathOrLocation,
                ParentLineage = "System & Bootsector PQC Baseline Verifier",
                CapturedTranscriptOrAction = tamperRec.ChangeNote ?? "Unauthorized modification detected against PQC baseline.",
                ContainmentTaken = "Flagged Tamper Drift & Preserved Baseline Hash (Remote IPs Not Auto-Blocked)",
                CapturedPayloadBytes = capturedBytes,
                CapturedPayloadName = capturedName,
                ObservedUrlsAndIps = new List<string>()
            };

            OnDeceptionBreachSignal(sig);
        }

        public void OnDeceptionBreachSignal(DeceptionBreachSignal sig)
        {
            if (_disposed || sig == null) return;

            string nowIso = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture);
            string incId = "INC-" + DateTime.UtcNow.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture) + "-" + GenerateRandomHexUpper(4);

            // 1. Resolve GeoIP context & correlate any active outbound network IPs/domains for CulpritPid (LOG ONLY, NO AUTO-BLOCK)
            string geoSummary = ResolveGeoSummaryForEndpoint(sig.AttackerIpOrAccount);
            List<string> correlatedIocs = new List<string>();
            if (sig.ObservedUrlsAndIps != null)
            {
                for (int i = 0; i < sig.ObservedUrlsAndIps.Count; i++)
                {
                    if (!correlatedIocs.Contains(sig.ObservedUrlsAndIps[i]))
                        correlatedIocs.Add(sig.ObservedUrlsAndIps[i]);
                }
            }

            if (sig.CulpritPid > 4 && _getLiveConnectionsCallback != null)
            {
                try
                {
                    List<ConnectionRecord> liveConns = _getLiveConnectionsCallback();
                    if (liveConns != null)
                    {
                        for (int i = 0; i < liveConns.Count; i++)
                        {
                            ConnectionRecord c = liveConns[i];
                            if (c != null && c.ProcessId == sig.CulpritPid && !string.IsNullOrEmpty(c.RemoteIp))
                            {
                                string iocTag = string.Format("{0}:{1} ({2} · {3}) [LOGGED_ONLY_NOT_AUTO_BLOCKED]",
                                    c.RemoteIp,
                                    c.RemotePort,
                                    string.IsNullOrEmpty(c.Domain) ? "No-SNI" : c.Domain,
                                    string.IsNullOrEmpty(c.CountryCode) ? "—" : c.CountryCode);
                                if (!correlatedIocs.Contains(iocTag)) correlatedIocs.Add(iocTag);
                            }
                        }
                    }
                }
                catch { }
            }

            // 2. Seal any captured tool / dropper payload into Password-Encrypted Malware Vault
            string linkedSpecimenId = "";
            List<string> toolHashes = new List<string>();
            if (sig.CapturedPayloadBytes != null && sig.CapturedPayloadBytes.Length > 0 && _settings.AutoQuarantineSuspiciousBinaries)
            {
                MalwareVaultSpecimenRecord specOut;
                string qMsg;
                string mitre = DeriveMitreChain(sig.SourceKind, sig.MatchedCanaryId);
                if (QuarantineFileOrBytesToVault(
                    sig.CapturedPayloadBytes,
                    sig.CapturedPayloadName,
                    sig.TargetArtifact,
                    sig.SourceKind,
                    incId,
                    mitre,
                    out specOut,
                    out qMsg) && specOut != null)
                {
                    linkedSpecimenId = specOut.SpecimenId;
                    toolHashes.Add("SHA-256: " + specOut.Sha256Hex + " | SHA-384: " + specOut.Sha384Hex + " (" + specOut.SpecimenId + ")");
                }
            }

            // 3. Build 5W1H WhitePaper Report (Who, What, Where, When, Why, How + MITRE ATT&CK + PQC Chain of Custody)
            ThreatWhitePaperReportRecord wp = Build5W1HWhitePaper(incId, nowIso, sig, geoSummary, correlatedIocs, toolHashes, linkedSpecimenId);

            DeceptionIncidentEventRecord inc = new DeceptionIncidentEventRecord
            {
                IncidentId = incId,
                TimestampUtcIso = nowIso,
                SourceKind = sig.SourceKind,
                Severity = "CRITICAL",
                TargetArtifact = sig.TargetArtifact ?? "",
                MatchedCanaryId = string.IsNullOrEmpty(sig.MatchedCanaryId) ? "—" : sig.MatchedCanaryId,
                AttackerIpOrAccount = sig.AttackerIpOrAccount ?? "—",
                AttackerGeoSummary = geoSummary,
                CulpritProcessOrBanner = sig.CulpritProcessOrBanner ?? "—",
                CulpritPid = sig.CulpritPid,
                ParentLineage = sig.ParentLineage ?? "—",
                CapturedCommandsOrAction = sig.CapturedTranscriptOrAction ?? "",
                ContainmentTaken = sig.ContainmentTaken ?? "Stealth Logged (Remote IPs/Domains Not Auto-Blocked)",
                LinkedVaultSpecimenId = linkedSpecimenId,
                LinkedWhitePaperId = wp.ReportId
            };

            ThreatVaultSettingsConfig cfgSnap;
            lock (_sync)
            {
                _incidents.Insert(0, inc);
                if (_incidents.Count > 250) _incidents.RemoveAt(_incidents.Count - 1);

                _whitePapers.Insert(0, wp);
                if (_whitePapers.Count > 150) _whitePapers.RemoveAt(_whitePapers.Count - 1);

                cfgSnap = _settings;
                PersistSealedStateUnlocked();
            }

            // 4. Trigger 5-Layer Blue-Team Logic Gates + LLM Director Compromise Triage in background
            if (_triggerDeepCompromiseAnalysisCallback != null)
            {
                try
                {
                    _triggerDeepCompromiseAnalysisCallback(
                        sig.CulpritPid,
                        sig.TargetArtifact ?? sig.SourceKind,
                        "COMPROMISE MINDSET TRIAGE: " + sig.SourceKind + " triggered on " + sig.TargetArtifact + " by " + sig.CulpritProcessOrBanner);
                }
                catch { }
            }

            // 5. Silent Out-of-Band Alerting (ZERO desktop popups; strictly obeys explicit Email & Discord approval checkboxes!)
            if (_alertDispatcher != null && (cfgSnap.ApproveEmailBreachAlerts || cfgSnap.ApproveDiscordBreachAlerts))
            {
                string subj = string.Format("[WinSecurePC STEALTH {0}] {1} · {2}",
                    inc.Severity,
                    inc.SourceKind,
                    inc.IncidentId);

                string body = cfgSnap.ApproveAttachWhitePaperToReports
                    ? wp.FullMarkdownBody
                    : string.Format(
                        "WINSECUREPC STEALTH DECEPTION & BASELINE ALERT (NO DESKTOP POPUP SHOWN)\r\n" +
                        "Incident ID: {0}\r\n" +
                        "Time (UTC):  {1}\r\n" +
                        "Trigger:     {2} -> {3}\r\n" +
                        "Canary Link: {4}\r\n" +
                        "Actor / IP:  {5} ({6})\r\n" +
                        "Process:     {7} | Lineage: {8}\r\n" +
                        "Containment: {9}\r\n" +
                        "Vault Spec:  {10} (Password stored strictly inside WinSecurePC PQC Dashboard)\r\n" +
                        "WhitePaper:  {11}",
                        inc.IncidentId,
                        nowIso,
                        inc.SourceKind,
                        inc.TargetArtifact,
                        inc.MatchedCanaryId,
                        inc.AttackerIpOrAccount,
                        inc.AttackerGeoSummary,
                        inc.CulpritProcessOrBanner,
                        inc.ParentLineage,
                        inc.ContainmentTaken,
                        string.IsNullOrEmpty(linkedSpecimenId) ? "None" : linkedSpecimenId,
                        wp.ReportId);

                string sendOut;
                _alertDispatcher.DispatchApprovedStealthBreachReport(
                    cfgSnap.ApproveEmailBreachAlerts,
                    cfgSnap.ApproveDiscordBreachAlerts,
                    subj,
                    body,
                    out sendOut);
            }
        }

        private ThreatWhitePaperReportRecord Build5W1HWhitePaper(
            string incidentId,
            string nowIso,
            DeceptionBreachSignal sig,
            string geoSummary,
            List<string> iocEndpoints,
            List<string> toolHashes,
            string specimenId)
        {
            string wpId = "WP-" + incidentId.Substring(4);
            string mitre = DeriveMitreChain(sig.SourceKind, sig.MatchedCanaryId);

            string who = string.Format("Origin/Account: {0} ({1}) · Client/Actor: {2}",
                string.IsNullOrEmpty(sig.AttackerIpOrAccount) ? "Local Actor" : sig.AttackerIpOrAccount,
                geoSummary,
                string.IsNullOrEmpty(sig.CulpritProcessOrBanner) ? "Unknown" : sig.CulpritProcessOrBanner);

            string what = string.Format("{0} triggered against [{1}]. Captured Action: {2}",
                sig.SourceKind,
                sig.TargetArtifact,
                string.IsNullOrEmpty(sig.CapturedTranscriptOrAction) ? "Unauthorized touch/probe" : sig.CapturedTranscriptOrAction);

            string where = string.Format("Host {0} · Target Surface: {1} · Canary Correlation: {2}",
                Environment.MachineName,
                sig.TargetArtifact,
                string.IsNullOrEmpty(sig.MatchedCanaryId) ? "Direct Probe" : sig.MatchedCanaryId);

            string when = string.Format("{0} (Detected in real time via WinSecurePC v{1} Kernel/Sandbox Telemetry)", nowIso, AppConstants.Version);

            string why = DeriveStrategicObjectiveWhy(sig.SourceKind, sig.MatchedCanaryId, sig.CapturedTranscriptOrAction);

            string how = string.Format("Lineage/Vector: {0} · Containment: {1}",
                string.IsNullOrEmpty(sig.ParentLineage) ? "Direct Network Probe" : sig.ParentLineage,
                sig.ContainmentTaken);

            StringBuilder md = new StringBuilder(4096);
            md.AppendLine("# WinSecurePC Threat Intelligence & Incident WhitePaper (" + wpId + ")");
            md.AppendLine();
            md.AppendLine("- **Incident Reference:** `" + incidentId + "`");
            md.AppendLine("- **Classification / Severity:** `" + sig.SourceKind + "` · **CRITICAL**");
            md.AppendLine("- **MITRE ATT&CK Chain:** `" + mitre + "`");
            md.AppendLine("- **Quarantined Specimen:** `" + (string.IsNullOrEmpty(specimenId) ? "None (No file payload dropped)" : (specimenId + " [AES-256-GCM Password Stored Only in Dashboard]")) + "`");
            md.AppendLine();
            md.AppendLine("## 1. Executive 5W1H Attribution & Intrusion Breakdown");
            md.AppendLine("- **WHO (Actor, Origin & Fingerprint):** " + who);
            md.AppendLine("- **WHAT (Observed Intrusion Activity):** " + what);
            md.AppendLine("- **WHERE (Targeted Asset & Decoy Surface):** " + where);
            md.AppendLine("- **WHEN (Timeline & Detection Timestamp):** " + when);
            md.AppendLine("- **WHY (Assessed Adversary Objective):** " + why);
            md.AppendLine("- **HOW (Initial Vector, Execution Lineage & Containment):** " + how);
            md.AppendLine();
            md.AppendLine("## 2. Observed Network & Host Indicators of Compromise (IOCs)");
            md.AppendLine("> **Relay Safety Policy:** Observed remote domains and IPs are logged for forensic correlation without automatic blocking so legitimate cloud/CDN relays cannot be weaponized for self-denial-of-service.");
            if (iocEndpoints.Count == 0)
            {
                md.AppendLine("- `Local Host Activity Only (No external socket observed at trigger instant)`");
            }
            else
            {
                for (int i = 0; i < iocEndpoints.Count; i++)
                {
                    md.AppendLine("- `" + iocEndpoints[i] + "`");
                }
            }
            md.AppendLine();
            md.AppendLine("## 3. Captured Tool / Payload Cryptographic Digests");
            if (toolHashes.Count == 0)
            {
                md.AppendLine("- `No binary payload dropped during this event.`");
            }
            else
            {
                for (int i = 0; i < toolHashes.Count; i++)
                {
                    md.AppendLine("- `" + toolHashes[i] + "`");
                }
            }
            md.AppendLine();
            md.AppendLine("## 4. Captured Command / Session Transcript");
            md.AppendLine("```text");
            md.AppendLine(string.IsNullOrEmpty(sig.CapturedTranscriptOrAction) ? "(No interactive transcript)" : sig.CapturedTranscriptOrAction);
            md.AppendLine("```");

            byte[] bodyBytes = Encoding.UTF8.GetBytes(md.ToString());
            string bodySha384 = SystemBootBaselineEngine.ComputeBytesSha384Hex(bodyBytes, 0, bodyBytes.Length);
            string pqcSig = _pqcVault != null ? _pqcVault.SignDetachedPayload(bodyBytes) : "";
            string sigBadge = !string.IsNullOrEmpty(pqcSig) ? "CNSA 2.0 ML-DSA-87 Signed · SHA384:" + bodySha384.Substring(0, 16) : "SHA384:" + bodySha384.Substring(0, 16);

            md.AppendLine();
            md.AppendLine("---");
            md.AppendLine("**Chain of Custody (`SHA-384`):** `" + bodySha384 + "`  ");
            md.AppendLine("**PQC Verification:** `" + sigBadge + "`");

            return new ThreatWhitePaperReportRecord
            {
                ReportId = wpId,
                GeneratedUtcIso = nowIso,
                Title = string.Format("{0}: {1} ({2})", wpId, sig.SourceKind, Path.GetFileName(sig.TargetArtifact ?? "Target")),
                Severity = "CRITICAL",
                WhoSummary = who,
                WhatSummary = what,
                WhereSummary = where,
                WhenSummary = when,
                WhySummary = why,
                HowSummary = how,
                MitreMatrixLine = mitre,
                ObservedIocIpsAndDomains = iocEndpoints,
                ObservedToolHashes = toolHashes,
                FullMarkdownBody = md.ToString(),
                ChainOfCustodySha384 = bodySha384,
                PqcSignatureBadge = sigBadge
            };
        }

        public bool ExportWhitePaperMarkdown(string reportId, string destinationFolder, out string savedPathOut, out string statusMessage)
        {
            savedPathOut = "";
            statusMessage = "";
            if (string.IsNullOrWhiteSpace(reportId) || string.IsNullOrWhiteSpace(destinationFolder))
            {
                statusMessage = "Report ID and destination folder are required.";
                return false;
            }

            ThreatWhitePaperReportRecord wp = null;
            lock (_sync)
            {
                for (int i = 0; i < _whitePapers.Count; i++)
                {
                    if (string.Equals(_whitePapers[i].ReportId, reportId.Trim(), StringComparison.OrdinalIgnoreCase))
                    {
                        wp = _whitePapers[i];
                        break;
                    }
                }
            }
            if (wp == null)
            {
                statusMessage = "WhitePaper report not found.";
                return false;
            }

            try
            {
                Directory.CreateDirectory(destinationFolder);
                if ((File.GetAttributes(destinationFolder) & FileAttributes.ReparsePoint) != 0)
                {
                    statusMessage = "Refused export: destination folder is a symlink/reparse point.";
                    return false;
                }
                string outPath = Path.Combine(destinationFolder, wp.ReportId + "-Threat-WhitePaper.md");
                File.WriteAllText(outPath, wp.FullMarkdownBody, new UTF8Encoding(false));
                savedPathOut = outPath;
                statusMessage = "Exported 5W1H Threat WhitePaper: " + outPath;
                return true;
            }
            catch (Exception ex)
            {
                statusMessage = "WhitePaper export error: " + ex.Message;
                return false;
            }
        }

        private string ResolveGeoSummaryForEndpoint(string rawIpOrAcct)
        {
            if (string.IsNullOrEmpty(rawIpOrAcct)) return "Local Host";
            string ipPart = rawIpOrAcct;
            int colon = ipPart.IndexOf(':');
            if (colon > 0 && ipPart.IndexOf('.') > 0) ipPart = ipPart.Substring(0, colon);

            System.Net.IPAddress ip;
            if (!System.Net.IPAddress.TryParse(ipPart, out ip)) return "Local Account";
            if (System.Net.IPAddress.IsLoopback(ip)) return "Loopback (127.0.0.1)";

            try
            {
                if (_geoDb != null)
                {
                    string cc = _geoDb.Lookup(ipPart).CountryCode;
                    string city = _geoCityDb != null ? _geoCityDb.Lookup(ipPart).FormatCompactCityState() : "";
                    if (!string.IsNullOrEmpty(city)) return city + " [" + cc + "]";
                    if (!string.IsNullOrEmpty(cc)) return CountryCatalog.Lookup(cc).Name + " [" + cc + "]";
                }
            }
            catch { }
            return ipPart;
        }

        private static string DeriveMitreChain(string sourceKind, string canaryId)
        {
            if (sourceKind == "TRIPWIRE_FILE")
            {
                return "T1083 (File Discovery) -> T1552.001 (Unsecured Credentials / Honeytoken) -> T1005 (Local Data Collection)";
            }
            if (sourceKind == "DECOY_PORT_SANDBOX")
            {
                bool usedStolenCanary = !string.IsNullOrEmpty(canaryId) && canaryId != "—";
                return usedStolenCanary
                    ? "T1046 (Network Service Scan) -> T1078 (Valid/Canary Accounts Replay) -> T1021 (Lateral Movement Sandbox)"
                    : "T1595 (Active Scanning) -> T1110 (Credential Access) -> T1059 (Command & Scripting Interpreter)";
            }
            if (sourceKind == "BOOT_CHAIN_TAMPER")
            {
                return "T1542.003 (Pre-OS Boot: Bootkit / MBR-VBR-UEFI Modification)";
            }
            return "T1543 / T1547 (System Binary or Fileless Persistence Tampering)";
        }

        private static string DeriveStrategicObjectiveWhy(string sourceKind, string canaryId, string transcript)
        {
            if (sourceKind == "TRIPWIRE_FILE")
            {
                return "Credential harvesting and privilege escalation (adversary enumerated local SSH/Cloud/PKI key stores to pivot laterally).";
            }
            if (sourceKind == "DECOY_PORT_SANDBOX")
            {
                if (!string.IsNullOrEmpty(canaryId) && canaryId != "—")
                {
                    return "Confirmed lateral movement replay using stolen local Trip Wire credential (" + canaryId + ") against exposed management service.";
                }
                return "Initial access reconnaissance, credential brute-forcing, and stage-2 payload staging against exposed administrative port.";
            }
            if (sourceKind == "BOOT_CHAIN_TAMPER")
            {
                return "Kernel-level persistence bypassing OS integrity controls via bootsector/BCD tampering.";
            }
            return "Unauthorized host persistence or system binary replacement outside official TrustedInstaller servicing.";
        }

        // ============================================================================================
        // CRYPTOGRAPHIC & STORAGE HELPERS (NATIVE BCRYPT PBKDF2-SHA512 + ZERO-WIPE + PQC SEAL)
        // ============================================================================================

        public static byte[] DeriveKeyPbkdf2Sha512(string password, byte[] salt, int iterations, int keyBytesLen)
        {
            byte[] pwdBytes = Encoding.UTF8.GetBytes(password ?? "");
            byte[] outKey = new byte[keyBytesLen];
            IntPtr hAlg = IntPtr.Zero;
            try
            {
                int st = BCryptOpenAlgorithmProvider(out hAlg, "SHA512", null, BCRYPT_ALG_HANDLE_HMAC_FLAG);
                if (st == 0 && hAlg != IntPtr.Zero)
                {
                    int pst = BCryptDeriveKeyPBKDF2(
                        hAlg,
                        pwdBytes,
                        pwdBytes.Length,
                        salt,
                        salt.Length,
                        (ulong)iterations,
                        outKey,
                        outKey.Length,
                        0);
                    if (pst == 0)
                    {
                        SecureMemoryVault.ZeroBytes(pwdBytes);
                        return outKey;
                    }
                }
            }
            catch { }
            finally
            {
                if (hAlg != IntPtr.Zero)
                {
                    try { BCryptCloseAlgorithmProvider(hAlg, 0); } catch { }
                }
            }

            // RFC-8018 Constant-Time Managed PBKDF2-HMAC-SHA512 Fallback
            byte[] fallback = ManagedPbkdf2HmacSha512(pwdBytes, salt, iterations, keyBytesLen);
            SecureMemoryVault.ZeroBytes(pwdBytes);
            return fallback;
        }

        private static byte[] ManagedPbkdf2HmacSha512(byte[] password, byte[] salt, int iterations, int dkLen)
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
                    saltBlock[salt.Length] = (byte)(b >> 24);
                    saltBlock[salt.Length + 1] = (byte)(b >> 16);
                    saltBlock[salt.Length + 2] = (byte)(b >> 8);
                    saltBlock[salt.Length + 3] = (byte)b;

                    byte[] u = hmac.ComputeHash(saltBlock);
                    byte[] t = new byte[hLen];
                    Buffer.BlockCopy(u, 0, t, 0, hLen);

                    for (int iter = 1; iter < iterations; iter++)
                    {
                        u = hmac.ComputeHash(u);
                        for (int k = 0; k < hLen; k++) t[k] ^= u[k];
                    }

                    int destPos = (b - 1) * hLen;
                    int copyLen = Math.Min(hLen, dkLen - destPos);
                    Buffer.BlockCopy(t, 0, output, destPos, copyLen);
                }
                return output;
            }
        }

        private static string GenerateUniqueVaultPassword24()
        {
            const string alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*-_";
            byte[] rnd = GenerateRandomBytes(24);
            char[] chars = new char[24];
            for (int i = 0; i < 24; i++)
            {
                chars[i] = alphabet[rnd[i] % alphabet.Length];
            }
            SecureMemoryVault.ZeroBytes(rnd);
            return new string(chars);
        }

        private static long ZeroWipeAndDeleteFileSafe(string filePath)
        {
            try
            {
                if (string.IsNullOrEmpty(filePath) || !File.Exists(filePath)) return 0;
                if ((File.GetAttributes(filePath) & FileAttributes.ReparsePoint) != 0) return 0;

                File.SetAttributes(filePath, FileAttributes.Normal);
                long len = new FileInfo(filePath).Length;
                if (len > 0)
                {
                    byte[] zeros = new byte[Math.Min(65536L, len)];
                    using (FileStream fs = new FileStream(filePath, FileMode.Open, FileAccess.Write, FileShare.None))
                    {
                        long rem = len;
                        while (rem > 0)
                        {
                            int chunk = (int)Math.Min(zeros.Length, rem);
                            fs.Write(zeros, 0, chunk);
                            rem -= chunk;
                        }
                        fs.Flush(true);
                    }
                }
                File.Delete(filePath);
                return len;
            }
            catch
            {
                return 0;
            }
        }

        private static void EnsureHardenedVaultDirectory(string dir)
        {
            try
            {
                Directory.CreateDirectory(dir);
                PqcVaultEngine.HardenDirectoryAclStatic(dir);
            }
            catch { }
        }

        private static void StripExecuteAndHardenSpecimenAcl(string filePath)
        {
            try
            {
                FileSecurity fs = new FileSecurity();
                fs.SetAccessRuleProtection(true, false);
                SecurityIdentifier sys = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
                SecurityIdentifier adm = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                SecurityIdentifier cur = WindowsIdentity.GetCurrent().User;

                FileSystemRights nonExecReadWrite = FileSystemRights.Read | FileSystemRights.Write |
                                                    FileSystemRights.Delete | FileSystemRights.ChangePermissions |
                                                    FileSystemRights.Synchronize;
                SecurityIdentifier everyone = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
                fs.AddAccessRule(new FileSystemAccessRule(everyone, FileSystemRights.ExecuteFile, AccessControlType.Deny));
                fs.AddAccessRule(new FileSystemAccessRule(sys, nonExecReadWrite, AccessControlType.Allow));
                fs.AddAccessRule(new FileSystemAccessRule(adm, nonExecReadWrite, AccessControlType.Allow));
                if (cur != null)
                {
                    fs.AddAccessRule(new FileSystemAccessRule(cur, nonExecReadWrite, AccessControlType.Allow));
                }
                File.SetAccessControl(filePath, fs);
            }
            catch { }
        }

        private static byte[] CompressGzip(byte[] raw)
        {
            using (MemoryStream ms = new MemoryStream())
            {
                using (GZipStream gz = new GZipStream(ms, CompressionMode.Compress, true))
                {
                    gz.Write(raw, 0, raw.Length);
                }
                return ms.ToArray();
            }
        }

        private static byte[] DecompressGzip(byte[] compressed)
        {
            using (MemoryStream input = new MemoryStream(compressed))
            using (GZipStream gz = new GZipStream(input, CompressionMode.Decompress))
            using (MemoryStream outMs = new MemoryStream())
            {
                byte[] buf = new byte[16384];
                int r;
                while ((r = gz.Read(buf, 0, buf.Length)) > 0)
                {
                    outMs.Write(buf, 0, r);
                }
                return outMs.ToArray();
            }
        }

        private MalwareVaultSpecimenRecord FindSpecimenUnlocked(string id)
        {
            for (int i = 0; i < _specimens.Count; i++)
            {
                if (string.Equals(_specimens[i].SpecimenId, id, StringComparison.OrdinalIgnoreCase))
                {
                    return _specimens[i];
                }
            }
            return null;
        }

        private void LoadSealedState()
        {
            if (_pqcVault == null) return;
            try
            {
                string raw;
                if (_pqcVault.TryUnsealArtifact(VaultStateArtifactName, out raw) && !string.IsNullOrEmpty(raw))
                {
                    PersistedThreatVaultStateDto dto = _json.Deserialize<PersistedThreatVaultStateDto>(raw);
                    if (dto != null)
                    {
                        lock (_sync)
                        {
                            if (dto.Settings != null)
                            {
                                dto.Settings.ClampAndSanitize();
                                _settings = dto.Settings;
                            }
                            _protectedArchiveRecoveryPassphrase = dto.ProtectedRecoveryPassphrase ?? "";
                            _incidents.Clear();
                            if (dto.Incidents != null)
                            {
                                for (int i = 0; i < dto.Incidents.Count; i++)
                                {
                                    DeceptionIncidentEventRecord inc = dto.Incidents[i];
                                    if (inc == null) continue;
                                    // Clean up v5.0.0 pre-isolation test self-trip artifact on legacy unprefixed ProgramData slot
                                    if (inc.AttackerIpOrAccount == "LocalFileSystemWatch" &&
                                        (inc.MatchedCanaryId ?? "").IndexOf(" [", StringComparison.Ordinal) < 0 &&
                                        (inc.TargetArtifact ?? "").IndexOf(@"C:\ProgramData\CorpRecoveryEscrow\", StringComparison.OrdinalIgnoreCase) >= 0)
                                    {
                                        continue;
                                    }
                                    _incidents.Add(inc);
                                }
                            }
                            _specimens.Clear();
                            if (dto.SpecimensWithProtectedPasswords != null) _specimens.AddRange(dto.SpecimensWithProtectedPasswords);
                            _whitePapers.Clear();
                            if (dto.WhitePapers != null)
                            {
                                for (int i = 0; i < dto.WhitePapers.Count; i++)
                                {
                                    ThreatWhitePaperReportRecord wp = dto.WhitePapers[i];
                                    if (wp == null) continue;
                                    if ((wp.WhoSummary ?? "").IndexOf("Origin/Account: LocalFileSystemWatch", StringComparison.OrdinalIgnoreCase) >= 0 &&
                                        (wp.WhereSummary ?? "").IndexOf(@"C:\ProgramData\CorpRecoveryEscrow\", StringComparison.OrdinalIgnoreCase) >= 0)
                                    {
                                        continue;
                                    }
                                    _whitePapers.Add(wp);
                                }
                            }
                        }
                    }
                }
            }
            catch { }
        }

        private void PersistSealedStateUnlocked()
        {
            if (_pqcVault == null) return;
            try
            {
                PersistedThreatVaultStateDto dto = new PersistedThreatVaultStateDto
                {
                    Settings = _settings,
                    ProtectedRecoveryPassphrase = _protectedArchiveRecoveryPassphrase
                };
                dto.Incidents.AddRange(_incidents);
                dto.SpecimensWithProtectedPasswords.AddRange(_specimens);
                dto.WhitePapers.AddRange(_whitePapers);
                _pqcVault.SealArtifactAndRecordCheckpoint(VaultStateArtifactName, _json.Serialize(dto), "threat-vault:state-seal", false);
            }
            catch { }
        }

        private static byte[] GenerateRandomBytes(int len)
        {
            byte[] b = new byte[len];
            using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
            {
                rng.GetBytes(b);
            }
            return b;
        }

        private static string GenerateRandomHexUpper(int chars)
        {
            byte[] b = GenerateRandomBytes((chars + 1) / 2);
            return SystemBootBaselineEngine.BytesToHexLower(b).ToUpperInvariant().Substring(0, chars);
        }

        public void Dispose()
        {
            _disposed = true;
            try { _tripwireAndSandbox.Dispose(); } catch { }
            try { _baselineEngine.Dispose(); } catch { }
        }
    }
}

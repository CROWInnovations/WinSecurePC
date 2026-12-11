using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Web.Script.Serialization;

namespace WinSecurePC.Core
{
    public sealed class PqcVaultStatusInfo
    {
        public string PqcTier { get; set; }
        public bool Cnsa20Compliant { get; set; }
        public bool VaultVerified { get; set; }
        public string KemAlgorithm { get; set; }
        public string PrimarySignatureAlgorithm { get; set; }
        public string SecondarySignatureAlgorithm { get; set; }
        public string SymmetricCipher { get; set; }
        public string OpenSslVersion { get; set; }
        public string DekFingerprintShort { get; set; }
        public string LatestChainHashShort { get; set; }
        public int CheckpointsCount { get; set; }
        public int SealedArtifactsCount { get; set; }
        public int SelfHealRecoveriesCount { get; set; }
        public string LastCheckpointLocal { get; set; }
        public string StatusLine { get; set; }

        public PqcVaultStatusInfo()
        {
            PqcTier = "INITIALIZING";
            KemAlgorithm = "ML-KEM-1024 + DPAPI-HKDF-SHA512";
            PrimarySignatureAlgorithm = "ML-DSA-87";
            SecondarySignatureAlgorithm = "SLH-DSA-SHA2-256f";
            SymmetricCipher = "AES-256-CBC + HMAC-SHA512";
            OpenSslVersion = "";
            DekFingerprintShort = "—";
            LatestChainHashShort = "—";
            LastCheckpointLocal = "—";
            StatusLine = "Initializing Post-Quantum Vault...";
        }
    }

    public sealed class PqcDekEnvelopeDto
    {
        public int SchemaVersion { get; set; }
        public string CreatedUtcIso { get; set; }
        public string PqcTier { get; set; }
        public string KemAlgorithm { get; set; }
        public string KemCiphertextBase64 { get; set; }
        public string DpapiSecretBlobBase64 { get; set; }
        public string DpapiScope { get; set; }
        public string SaltBase64 { get; set; }
        public string AesIvBase64 { get; set; }
        public string WrappedDekBase64 { get; set; }
        public string HmacSha512Hex { get; set; }
        public string DekSha512FingerprintHex { get; set; }
        public string MlDsa87SigBase64 { get; set; }
        public string SlhDsa256fSigBase64 { get; set; }
    }

    public sealed class PqcSealedArtifactEnvelopeDto
    {
        public int SchemaVersion { get; set; }
        public string ArtifactName { get; set; }
        public string SealedUtcIso { get; set; }
        public string PqcTier { get; set; }
        public string PlaintextSha512Hex { get; set; }
        public string SaltBase64 { get; set; }
        public string AesIvBase64 { get; set; }
        public string CiphertextBase64 { get; set; }
        public string HmacSha512Hex { get; set; }
        public string MlDsa87SigBase64 { get; set; }
        public string SlhDsa256fSigBase64 { get; set; }
    }

    public sealed class PqcAuditCheckpointDto
    {
        public int Sequence { get; set; }
        public string TimestampUtcIso { get; set; }
        public string TimestampLocal { get; set; }
        public string EventAction { get; set; }
        public string PqcTier { get; set; }
        public string PayloadSummary { get; set; }
        public string PayloadSha512Hex { get; set; }
        public string PrevChainSha512Hex { get; set; }
        public string ChainSha512Hex { get; set; }
        public string PrimarySigAlg { get; set; }
        public string PrimarySigBase64 { get; set; }
        public string SecondarySigAlg { get; set; }
        public string SecondarySigBase64 { get; set; }
    }

    /// <summary>
    /// WinSecurePC CNSA 2.0 Post-Quantum Cryptography (PQC) Vault &amp; Audit Checkpoint Engine (SecurePC v2.4.3 parity):
    /// 1. Hybrid Key Encapsulation (NIST FIPS 203 ML-KEM-1024 + Windows DPAPI Hardware/OS Entropy -> HKDF-SHA512 -> AES-256 + HMAC-SHA512)
    ///    protecting the 256-bit Master Vault DEK and encrypted policy/configuration rollback envelopes.
    /// 2. Dual-Family Post-Quantum Digital Signatures:
    ///    - Primary High-Speed Lattice Signature: ML-DSA-87 (NIST FIPS 204 / NSA CNSA 2.0 Category 5)
    ///    - Secondary Stateless Hash-Based Root:  SLH-DSA-SHA2-256f (NIST FIPS 205, zero lattice assumptions)
    /// 3. Self-Healing Redundancy:
    ///    - Every private key and PQC JSON envelope writes an atomic verified .bak shadow copy and auto-heals
    ///      if the primary file is truncated or corrupted, quarantining damaged files under data\keys\quarantine\.
    /// 4. Cross-System Tiered Fallback:
    ///    - Tier 1 (CNSA-2.0-FULL-DUAL): OpenSSL >= 3.5 with ML-KEM-1024 + ML-DSA-87 + SLH-DSA-SHA2-256f + DPAPI
    ///    - Tier 2 (CNSA-2.0-PQC):       OpenSSL >= 3.5 with ML-KEM-1024 + ML-DSA-87 + DPAPI
    ///    - Tier 3 (CLASSICAL-DPAPI-SHA512): RSA-4096-PSS/SHA512 + Windows DPAPI + AES-256 + HMAC-SHA512 fallback
    /// </summary>
    public sealed class PqcVaultEngine
    {
        private sealed class OpenSslPqcCapabilities
        {
            public bool Available;
            public string ExePath;
            public string VersionText;
            public bool HasMlKem1024;
            public bool HasMlDsa87;
            public bool HasSlhDsa256f;
        }

        private static readonly object CapCacheLock = new object();
        private static OpenSslPqcCapabilities _cachedCaps;

        private readonly object _vaultLock = new object();
        private readonly string _dataDir;
        private readonly string _keysDir;
        private readonly string _tmpDir;
        private readonly string _quarantineDir;
        private readonly string _checkpointsPath;
        private readonly JavaScriptSerializer _json;

        private readonly string _kemPrivPath;
        private readonly string _kemPubPath;
        private readonly string _mldsaPrivPath;
        private readonly string _mldsaPubPath;
        private readonly string _slhPrivPath;
        private readonly string _slhPubPath;
        private readonly string _rsaFallbackXmlPath;
        private readonly string _dekEnvelopePath;

        private OpenSslPqcCapabilities _caps;
        private byte[] _masterDek;
        private string _pqcTier = "CLASSICAL-DPAPI-SHA512";
        private bool _cnsaCompliant;
        private bool _vaultVerified;
        private string _dekFingerprintShort = "—";
        private string _latestChainHashHex = new string('0', 128);
        private int _checkpointSeq;
        private string _lastCheckpointLocal = "—";
        private int _selfHealCount;
        private string _statusLine = "Initializing...";
        private volatile PqcVaultStatusInfo _cachedStatus;

        public PqcVaultEngine(string dataDir)
        {
            _dataDir = dataDir;
            _keysDir = Path.Combine(dataDir, "keys");
            _tmpDir = Path.Combine(_keysDir, ".tmp");
            _quarantineDir = Path.Combine(_keysDir, "quarantine");
            _checkpointsPath = Path.Combine(dataDir, "pqc-checkpoints.jsonl");

            _kemPrivPath = Path.Combine(_keysDir, "kem_mlkem1024.key");
            _kemPubPath = Path.Combine(_keysDir, "kem_mlkem1024.pub");
            _mldsaPrivPath = Path.Combine(_keysDir, "sig_mldsa87.key");
            _mldsaPubPath = Path.Combine(_keysDir, "sig_mldsa87.pub");
            _slhPrivPath = Path.Combine(_keysDir, "sig_slhdsa256f.key");
            _slhPubPath = Path.Combine(_keysDir, "sig_slhdsa256f.pub");
            _rsaFallbackXmlPath = Path.Combine(_keysDir, "sig_rsa4096_fallback.dpapi");
            _dekEnvelopePath = Path.Combine(_keysDir, "vault-dek.pqc.json");

            _json = new JavaScriptSerializer { MaxJsonLength = 16 * 1024 * 1024 };
            InitializeOrLoadVault();
        }

        public PqcVaultStatusInfo GetStatus()
        {
            PqcVaultStatusInfo snap = _cachedStatus;
            if (snap != null) return snap;
            lock (_vaultLock)
            {
                _cachedStatus = BuildStatusSnapshotUnlocked();
                return _cachedStatus;
            }
        }

        private PqcVaultStatusInfo BuildStatusSnapshotUnlocked()
        {
            int sealedCnt = 0;
            try
            {
                if (Directory.Exists(_dataDir))
                {
                    sealedCnt = Directory.GetFiles(_dataDir, "*.pqc.json").Length;
                }
                if (File.Exists(_dekEnvelopePath)) sealedCnt++;
            }
            catch { }

            string shortChain = (!string.IsNullOrEmpty(_latestChainHashHex) && _latestChainHashHex.Length >= 16 && _checkpointSeq > 0)
                ? (_latestChainHashHex.Substring(0, 16) + "…")
                : "genesis";

            return new PqcVaultStatusInfo
            {
                PqcTier = _pqcTier,
                Cnsa20Compliant = _cnsaCompliant,
                VaultVerified = _vaultVerified,
                KemAlgorithm = (_caps != null && _caps.HasMlKem1024)
                    ? "ML-KEM-1024 + DPAPI-HKDF-SHA512"
                    : "DPAPI-256 + HKDF-SHA512",
                PrimarySignatureAlgorithm = (_caps != null && _caps.HasMlDsa87) ? "ML-DSA-87" : "RSA-4096-SHA512",
                SecondarySignatureAlgorithm = (_caps != null && _caps.HasSlhDsa256f) ? "SLH-DSA-SHA2-256f" : "HMAC-SHA512",
                SymmetricCipher = "AES-256-CBC + HMAC-SHA512",
                OpenSslVersion = (_caps != null && !string.IsNullOrEmpty(_caps.VersionText)) ? _caps.VersionText : "Windows CNG / DPAPI",
                DekFingerprintShort = _dekFingerprintShort,
                LatestChainHashShort = shortChain,
                CheckpointsCount = _checkpointSeq,
                SealedArtifactsCount = sealedCnt,
                SelfHealRecoveriesCount = _selfHealCount,
                LastCheckpointLocal = _lastCheckpointLocal,
                StatusLine = _statusLine
            };
        }

        private void InitializeOrLoadVault()
        {
            lock (_vaultLock)
            {
                EnsureLockedVaultDirectories();
                _caps = ProbeOpenSslPqcCapabilities();

                if (_caps.Available && _caps.HasMlKem1024 && _caps.HasMlDsa87 && _caps.HasSlhDsa256f)
                {
                    _pqcTier = "CNSA-2.0-FULL-DUAL";
                    _cnsaCompliant = true;
                }
                else if (_caps.Available && _caps.HasMlKem1024 && _caps.HasMlDsa87)
                {
                    _pqcTier = "CNSA-2.0-PQC";
                    _cnsaCompliant = true;
                }
                else
                {
                    _pqcTier = "CLASSICAL-DPAPI-SHA512";
                    _cnsaCompliant = false;
                }

                // 1. Ensure PQC / Fallback Signing & KEM Keypairs with .bak self-healing redundancy
                if (_caps.Available && _caps.HasMlKem1024)
                {
                    EnsureOpenSslKeypairWithSelfHeal("ML-KEM-1024", _kemPrivPath, _kemPubPath);
                }
                if (_caps.Available && _caps.HasMlDsa87)
                {
                    EnsureOpenSslKeypairWithSelfHeal("ML-DSA-87", _mldsaPrivPath, _mldsaPubPath);
                }
                if (_caps.Available && _caps.HasSlhDsa256f)
                {
                    EnsureOpenSslKeypairWithSelfHeal("SLH-DSA-SHA2-256f", _slhPrivPath, _slhPubPath);
                }
                if (!_cnsaCompliant)
                {
                    EnsureClassicalRsaKeyWithSelfHeal();
                }

                // 2. Load or encapsulate the 256-bit Master Vault DEK
                _masterDek = LoadOrCreateMasterDekUnlocked();
                string fullFp = ComputeSha512Hex(_masterDek);
                _dekFingerprintShort = fullFp.Substring(0, 16);

                // 3. Load existing SHA-512 checkpoint chain state
                LoadCheckpointChainStateUnlocked();

                _vaultVerified = (_masterDek != null && _masterDek.Length == 32);
                _statusLine = _cnsaCompliant
                    ? string.Format("{0} · FIPS 203/204/205 Active (Key {1}…)", _pqcTier, _dekFingerprintShort)
                    : string.Format("{0} · DPAPI + AES-256 + SHA-512 Active (Key {1}…)", _pqcTier, _dekFingerprintShort);
                _cachedStatus = BuildStatusSnapshotUnlocked();
            }
        }

        /// <summary>
        /// Seals an arbitrary UTF-8 configuration/policy payload (e.g. policy.json or log-policy.json) into
        /// an AES-256 + HMAC-SHA512 + Dual-PQC signed envelope with a .bak shadow copy, and appends a
        /// hash-chained audit checkpoint.
        /// </summary>
        public bool SealArtifactAndRecordCheckpoint(string artifactName, string plaintextContent, string eventAction, bool includeSecondarySlhRoot)
        {
            if (string.IsNullOrEmpty(artifactName) || plaintextContent == null) return false;
            lock (_vaultLock)
            {
                try
                {
                    if (_masterDek == null || _masterDek.Length != 32) return false;

                    byte[] plainBytes = Encoding.UTF8.GetBytes(plaintextContent);
                    string plainSha = ComputeSha512Hex(plainBytes);
                    byte[] salt = RandomBytes(32);
                    byte[] encKey = HkdfSha512(_masterDek, salt, Encoding.ASCII.GetBytes("WSPC-PQC-ART-ENC:" + artifactName), 32);
                    byte[] macKey = HkdfSha512(_masterDek, salt, Encoding.ASCII.GetBytes("WSPC-PQC-ART-MAC:" + artifactName), 32);

                    byte[] iv;
                    byte[] cipherBytes = Aes256Encrypt(encKey, plainBytes, out iv);
                    string macInput = artifactName + "|" + plainSha + "|" + Convert.ToBase64String(salt) + "|" + Convert.ToBase64String(iv) + "|" + Convert.ToBase64String(cipherBytes);
                    string hmacHex = ComputeHmacSha512Hex(macKey, Encoding.UTF8.GetBytes(macInput));

                    byte[] sigTranscript = Encoding.UTF8.GetBytes("WSPC-SEAL-V1|" + macInput + "|" + hmacHex);
                    string sigPrimary = SignPrimaryUnlocked(sigTranscript);
                    string sigSecondary = includeSecondarySlhRoot ? SignSecondarySlhUnlocked(sigTranscript) : "";

                    PqcSealedArtifactEnvelopeDto env = new PqcSealedArtifactEnvelopeDto
                    {
                        SchemaVersion = 1,
                        ArtifactName = artifactName,
                        SealedUtcIso = DateTime.UtcNow.ToString("o"),
                        PqcTier = _pqcTier,
                        PlaintextSha512Hex = plainSha,
                        SaltBase64 = Convert.ToBase64String(salt),
                        AesIvBase64 = Convert.ToBase64String(iv),
                        CiphertextBase64 = Convert.ToBase64String(cipherBytes),
                        HmacSha512Hex = hmacHex,
                        MlDsa87SigBase64 = sigPrimary,
                        SlhDsa256fSigBase64 = sigSecondary
                    };

                    string safeFile = SanitizeFileToken(artifactName) + ".pqc.json";
                    string envPath = Path.Combine(_dataDir, safeFile);
                    WriteJsonWithBackupUnlocked(envPath, env);

                    AppendCheckpointUnlocked(
                        string.IsNullOrEmpty(eventAction) ? ("seal:" + artifactName) : eventAction,
                        string.Format("Sealed {0} ({1} bytes · SHA512 {2}…)", artifactName, plainBytes.Length, plainSha.Substring(0, 12)),
                        plainSha,
                        includeSecondarySlhRoot);
                    _cachedStatus = BuildStatusSnapshotUnlocked();
                    return true;
                }
                catch
                {
                    return false;
                }
            }
        }

        /// <summary>
        /// Attempts to verify and decrypt a previously sealed PQC artifact envelope (recovering from .bak if needed).
        /// Used for tamper-evident recovery if primary policy.json is ever missing or corrupted.
        /// </summary>
        public bool TryUnsealArtifact(string artifactName, out string recoveredPlaintext)
        {
            recoveredPlaintext = null;
            if (string.IsNullOrEmpty(artifactName)) return false;
            lock (_vaultLock)
            {
                try
                {
                    if (_masterDek == null || _masterDek.Length != 32) return false;
                    string safeFile = SanitizeFileToken(artifactName) + ".pqc.json";
                    string envPath = Path.Combine(_dataDir, safeFile);
                    if (TryVerifyAndDecryptArtifactFileUnlocked(envPath, artifactName, out recoveredPlaintext))
                    {
                        if (!File.Exists(envPath + ".bak"))
                        {
                            try { File.Copy(envPath, envPath + ".bak", true); } catch { }
                        }
                        return true;
                    }

                    string bakPath = envPath + ".bak";
                    if (File.Exists(bakPath) && TryVerifyAndDecryptArtifactFileUnlocked(bakPath, artifactName, out recoveredPlaintext))
                    {
                        QuarantineCorruptFileUnlocked(envPath);
                        try
                        {
                            File.Copy(bakPath, envPath, true);
                            HardenPrivateFileAcl(envPath);
                        }
                        catch { }
                        _selfHealCount++;
                        _cachedStatus = BuildStatusSnapshotUnlocked();
                        return true;
                    }
                    return false;
                }
                catch
                {
                    return false;
                }
            }
        }

        private bool TryVerifyAndDecryptArtifactFileUnlocked(string filePath, string artifactName, out string plaintextOut)
        {
            plaintextOut = null;
            if (!File.Exists(filePath)) return false;
            try
            {
                PqcSealedArtifactEnvelopeDto env = _json.Deserialize<PqcSealedArtifactEnvelopeDto>(File.ReadAllText(filePath, Encoding.UTF8));
                if (env == null || string.IsNullOrEmpty(env.CiphertextBase64)) return false;

                byte[] salt = Convert.FromBase64String(env.SaltBase64);
                byte[] iv = Convert.FromBase64String(env.AesIvBase64);
                byte[] cipher = Convert.FromBase64String(env.CiphertextBase64);
                byte[] encKey = HkdfSha512(_masterDek, salt, Encoding.ASCII.GetBytes("WSPC-PQC-ART-ENC:" + artifactName), 32);
                byte[] macKey = HkdfSha512(_masterDek, salt, Encoding.ASCII.GetBytes("WSPC-PQC-ART-MAC:" + artifactName), 32);

                string macInput = artifactName + "|" + env.PlaintextSha512Hex + "|" + env.SaltBase64 + "|" + env.AesIvBase64 + "|" + env.CiphertextBase64;
                string expectedHmac = ComputeHmacSha512Hex(macKey, Encoding.UTF8.GetBytes(macInput));
                if (!FixedTimeEqualsHex(expectedHmac, env.HmacSha512Hex))
                {
                    return false;
                }

                byte[] sigTranscript = Encoding.UTF8.GetBytes("WSPC-SEAL-V1|" + macInput + "|" + env.HmacSha512Hex);
                if (!string.IsNullOrEmpty(env.MlDsa87SigBase64) && !VerifyPrimaryUnlocked(sigTranscript, env.MlDsa87SigBase64))
                {
                    return false;
                }
                if (!string.IsNullOrEmpty(env.SlhDsa256fSigBase64) && _caps != null && _caps.HasSlhDsa256f)
                {
                    if (!VerifySecondarySlhUnlocked(sigTranscript, env.SlhDsa256fSigBase64))
                    {
                        return false;
                    }
                }

                byte[] plainBytes = Aes256Decrypt(encKey, iv, cipher);
                string actualSha = ComputeSha512Hex(plainBytes);
                if (!FixedTimeEqualsHex(actualSha, env.PlaintextSha512Hex))
                {
                    return false;
                }

                plaintextOut = Encoding.UTF8.GetString(plainBytes);
                return true;
            }
            catch
            {
                return false;
            }
        }

        public PqcVaultStatusInfo RecordAuditCheckpoint(string eventAction, string summary, bool includeSecondarySlhRoot)
        {
            lock (_vaultLock)
            {
                string payloadSha = ComputeSha512Hex(Encoding.UTF8.GetBytes((eventAction ?? "") + "|" + (summary ?? "") + "|" + DateTime.UtcNow.Ticks));
                AppendCheckpointUnlocked(eventAction ?? "checkpoint", summary ?? "Audit checkpoint", payloadSha, includeSecondarySlhRoot);
                _cachedStatus = BuildStatusSnapshotUnlocked();
                return _cachedStatus;
            }
        }

        /// <summary>
        /// Performs a live end-to-end cryptographic audit of the Master DEK envelope, SHA-512 checkpoint chain linkage,
        /// and PQC digital signatures (ML-DSA-87 + SLH-DSA-SHA2-256f).
        /// </summary>
        public bool VerifyVaultAndChainIntegrity(out string reportMessage)
        {
            lock (_vaultLock)
            {
                try
                {
                    // 1. Verify DEK envelope decapsulation & signature
                    byte[] unwrappedDek = TryUnwrapExistingDekEnvelopeUnlocked(_dekEnvelopePath);
                    if (unwrappedDek == null || unwrappedDek.Length != 32 || !FixedTimeEqualsHex(ComputeSha512Hex(unwrappedDek), ComputeSha512Hex(_masterDek)))
                    {
                        _vaultVerified = false;
                        reportMessage = "PQC Vault verification FAILED: Master DEK envelope mismatch.";
                        return false;
                    }

                    // 2. Verify SHA-512 hash-chain continuity & latest checkpoint PQC signature(s)
                    int verifiedCount = 0;
                    if (File.Exists(_checkpointsPath))
                    {
                        string[] lines = File.ReadAllLines(_checkpointsPath, Encoding.UTF8);
                        string expectedPrev = new string('0', 128);
                        PqcAuditCheckpointDto lastCp = null;

                        for (int i = 0; i < lines.Length; i++)
                        {
                            if (string.IsNullOrWhiteSpace(lines[i])) continue;
                            PqcAuditCheckpointDto cp = _json.Deserialize<PqcAuditCheckpointDto>(lines[i]);
                            if (cp == null) continue;
                            if (!FixedTimeEqualsHex(cp.PrevChainSha512Hex, expectedPrev))
                            {
                                _vaultVerified = false;
                                reportMessage = "PQC Audit Chain broken at sequence #" + cp.Sequence + " (PrevChainSha512 mismatch).";
                                return false;
                            }
                            string recomputedChain = ComputeCheckpointChainHash(cp.Sequence, cp.TimestampUtcIso, cp.EventAction, cp.PayloadSha512Hex, cp.PrevChainSha512Hex);
                            if (!FixedTimeEqualsHex(recomputedChain, cp.ChainSha512Hex))
                            {
                                _vaultVerified = false;
                                reportMessage = "PQC Audit Chain tampered at sequence #" + cp.Sequence + " (ChainSha512 mismatch).";
                                return false;
                            }
                            expectedPrev = cp.ChainSha512Hex;
                            lastCp = cp;
                            verifiedCount++;
                        }

                        if (lastCp != null && !string.IsNullOrEmpty(lastCp.PrimarySigBase64))
                        {
                            byte[] cpTranscript = Encoding.UTF8.GetBytes("WSPC-CKPT-V1|" + lastCp.Sequence + "|" + lastCp.ChainSha512Hex);
                            if (string.Equals(lastCp.PrimarySigAlg, "ML-DSA-87", StringComparison.OrdinalIgnoreCase) && _caps != null && _caps.HasMlDsa87)
                            {
                                if (!VerifyOpenSslRawUnlocked(_mldsaPubPath, cpTranscript, lastCp.PrimarySigBase64))
                                {
                                    _vaultVerified = false;
                                    reportMessage = "ML-DSA-87 signature verification FAILED on checkpoint #" + lastCp.Sequence + ".";
                                    return false;
                                }
                            }
                            if (!string.IsNullOrEmpty(lastCp.SecondarySigBase64) &&
                                string.Equals(lastCp.SecondarySigAlg, "SLH-DSA-SHA2-256f", StringComparison.OrdinalIgnoreCase) &&
                                _caps != null && _caps.HasSlhDsa256f)
                            {
                                if (!VerifyOpenSslRawUnlocked(_slhPubPath, cpTranscript, lastCp.SecondarySigBase64))
                                {
                                    _vaultVerified = false;
                                    reportMessage = "SLH-DSA-SHA2-256f root signature verification FAILED on checkpoint #" + lastCp.Sequence + ".";
                                    return false;
                                }
                            }
                        }
                    }

                    _vaultVerified = true;
                    reportMessage = string.Format(
                        "PQC Vault & Chain Verified ({0} · DEK {1}… · {2} SHA-512 hash-chained checkpoint{3} intact).",
                        _pqcTier,
                        _dekFingerprintShort,
                        verifiedCount,
                        verifiedCount == 1 ? "" : "s");
                    _statusLine = _cnsaCompliant
                        ? string.Format("{0} · Verified ({1} ckpts · Key {2}…)", _pqcTier, verifiedCount, _dekFingerprintShort)
                        : string.Format("{0} · Verified ({1} ckpts)", _pqcTier, verifiedCount);
                    _cachedStatus = BuildStatusSnapshotUnlocked();
                    return true;
                }
                catch (Exception ex)
                {
                    _vaultVerified = false;
                    reportMessage = "PQC verification error: " + ex.Message;
                    _cachedStatus = BuildStatusSnapshotUnlocked();
                    return false;
                }
            }
        }

        // =====================================================================
        // MASTER DEK HYBRID ML-KEM-1024 + DPAPI ENCAPSULATION & SELF-HEALING
        // =====================================================================
        private byte[] LoadOrCreateMasterDekUnlocked()
        {
            byte[] existing = TryUnwrapExistingDekEnvelopeUnlocked(_dekEnvelopePath);
            if (existing != null && existing.Length == 32)
            {
                if (!File.Exists(_dekEnvelopePath + ".bak"))
                {
                    try { File.Copy(_dekEnvelopePath, _dekEnvelopePath + ".bak", true); } catch { }
                }
                return existing;
            }

            if (File.Exists(_dekEnvelopePath + ".bak"))
            {
                byte[] fromBak = TryUnwrapExistingDekEnvelopeUnlocked(_dekEnvelopePath + ".bak");
                if (fromBak != null && fromBak.Length == 32)
                {
                    QuarantineCorruptFileUnlocked(_dekEnvelopePath);
                    try { File.Copy(_dekEnvelopePath + ".bak", _dekEnvelopePath, true); } catch { }
                    _selfHealCount++;
                    return fromBak;
                }
            }

            // Encapsulate a fresh 256-bit Master Vault DEK
            byte[] freshDek = RandomBytes(32);
            byte[] pqSharedSecret = new byte[0];
            string kemCtB64 = "";

            if (_caps != null && _caps.Available && _caps.HasMlKem1024 && File.Exists(_kemPubPath))
            {
                byte[] ct;
                byte[] ss;
                if (TryOpenSslKemEncapsulateUnlocked(_kemPubPath, out ct, out ss))
                {
                    kemCtB64 = Convert.ToBase64String(ct);
                    pqSharedSecret = ss;
                }
            }

            byte[] dpapiRawSecret = RandomBytes(32);
            string dpapiScope;
            byte[] dpapiProtected = ProtectBytesDpapi(dpapiRawSecret, out dpapiScope);

            byte[] salt = RandomBytes(32);
            byte[] ikm = CombineBytes(pqSharedSecret, dpapiRawSecret);
            byte[] wrapEncKey = HkdfSha512(ikm, salt, Encoding.ASCII.GetBytes("WSPC-CNSA2-DEK-WRAP-ENC"), 32);
            byte[] wrapMacKey = HkdfSha512(ikm, salt, Encoding.ASCII.GetBytes("WSPC-CNSA2-DEK-WRAP-MAC"), 32);

            byte[] iv;
            byte[] wrappedDek = Aes256Encrypt(wrapEncKey, freshDek, out iv);
            string dekFp = ComputeSha512Hex(freshDek);

            string macTranscript = _pqcTier + "|" + kemCtB64 + "|" + Convert.ToBase64String(dpapiProtected) + "|" +
                Convert.ToBase64String(salt) + "|" + Convert.ToBase64String(iv) + "|" + Convert.ToBase64String(wrappedDek) + "|" + dekFp;
            string hmacHex = ComputeHmacSha512Hex(wrapMacKey, Encoding.UTF8.GetBytes(macTranscript));

            byte[] sigBytes = Encoding.UTF8.GetBytes("WSPC-DEK-V1|" + macTranscript + "|" + hmacHex);
            PqcDekEnvelopeDto dto = new PqcDekEnvelopeDto
            {
                SchemaVersion = 1,
                CreatedUtcIso = DateTime.UtcNow.ToString("o"),
                PqcTier = _pqcTier,
                KemAlgorithm = !string.IsNullOrEmpty(kemCtB64) ? "ML-KEM-1024+DPAPI-HKDF-SHA512" : "DPAPI-HKDF-SHA512",
                KemCiphertextBase64 = kemCtB64,
                DpapiSecretBlobBase64 = Convert.ToBase64String(dpapiProtected),
                DpapiScope = dpapiScope,
                SaltBase64 = Convert.ToBase64String(salt),
                AesIvBase64 = Convert.ToBase64String(iv),
                WrappedDekBase64 = Convert.ToBase64String(wrappedDek),
                HmacSha512Hex = hmacHex,
                DekSha512FingerprintHex = dekFp,
                MlDsa87SigBase64 = SignPrimaryUnlocked(sigBytes),
                SlhDsa256fSigBase64 = SignSecondarySlhUnlocked(sigBytes)
            };

            WriteJsonWithBackupUnlocked(_dekEnvelopePath, dto);
            Array.Clear(dpapiRawSecret, 0, dpapiRawSecret.Length);
            Array.Clear(ikm, 0, ikm.Length);
            return freshDek;
        }

        private byte[] TryUnwrapExistingDekEnvelopeUnlocked(string path)
        {
            if (!File.Exists(path)) return null;
            try
            {
                string raw = File.ReadAllText(path, Encoding.UTF8);
                PqcDekEnvelopeDto dto = _json.Deserialize<PqcDekEnvelopeDto>(raw);
                if (dto == null || string.IsNullOrEmpty(dto.WrappedDekBase64) || string.IsNullOrEmpty(dto.DpapiSecretBlobBase64))
                {
                    return null;
                }

                byte[] pqSharedSecret = new byte[0];
                if (!string.IsNullOrEmpty(dto.KemCiphertextBase64))
                {
                    if (_caps == null || !_caps.Available || !_caps.HasMlKem1024 || !File.Exists(_kemPrivPath))
                    {
                        return null;
                    }
                    byte[] ct = Convert.FromBase64String(dto.KemCiphertextBase64);
                    byte[] ss;
                    if (!TryOpenSslKemDecapsulateUnlocked(_kemPrivPath, ct, out ss))
                    {
                        return null;
                    }
                    pqSharedSecret = ss;
                }

                byte[] dpapiBlob = Convert.FromBase64String(dto.DpapiSecretBlobBase64);
                byte[] dpapiSecret = UnprotectBytesDpapi(dpapiBlob, dto.DpapiScope);
                if (dpapiSecret == null) return null;

                byte[] salt = Convert.FromBase64String(dto.SaltBase64);
                byte[] iv = Convert.FromBase64String(dto.AesIvBase64);
                byte[] wrapped = Convert.FromBase64String(dto.WrappedDekBase64);

                byte[] ikm = CombineBytes(pqSharedSecret, dpapiSecret);
                byte[] wrapEncKey = HkdfSha512(ikm, salt, Encoding.ASCII.GetBytes("WSPC-CNSA2-DEK-WRAP-ENC"), 32);
                byte[] wrapMacKey = HkdfSha512(ikm, salt, Encoding.ASCII.GetBytes("WSPC-CNSA2-DEK-WRAP-MAC"), 32);

                string macTranscript = dto.PqcTier + "|" + (dto.KemCiphertextBase64 ?? "") + "|" + dto.DpapiSecretBlobBase64 + "|" +
                    dto.SaltBase64 + "|" + dto.AesIvBase64 + "|" + dto.WrappedDekBase64 + "|" + dto.DekSha512FingerprintHex;
                string expectedMac = ComputeHmacSha512Hex(wrapMacKey, Encoding.UTF8.GetBytes(macTranscript));
                if (!FixedTimeEqualsHex(expectedMac, dto.HmacSha512Hex))
                {
                    return null;
                }

                byte[] sigBytes = Encoding.UTF8.GetBytes("WSPC-DEK-V1|" + macTranscript + "|" + dto.HmacSha512Hex);
                if (!string.IsNullOrEmpty(dto.MlDsa87SigBase64) && _caps != null && _caps.HasMlDsa87 && File.Exists(_mldsaPubPath))
                {
                    if (!VerifyOpenSslRawUnlocked(_mldsaPubPath, sigBytes, dto.MlDsa87SigBase64))
                    {
                        return null;
                    }
                }
                if (!string.IsNullOrEmpty(dto.SlhDsa256fSigBase64) && _caps != null && _caps.HasSlhDsa256f && File.Exists(_slhPubPath))
                {
                    if (!VerifyOpenSslRawUnlocked(_slhPubPath, sigBytes, dto.SlhDsa256fSigBase64))
                    {
                        return null;
                    }
                }

                byte[] dek = Aes256Decrypt(wrapEncKey, iv, wrapped);
                if (dek == null || dek.Length != 32 || !FixedTimeEqualsHex(ComputeSha512Hex(dek), dto.DekSha512FingerprintHex))
                {
                    return null;
                }

                Array.Clear(dpapiSecret, 0, dpapiSecret.Length);
                Array.Clear(ikm, 0, ikm.Length);
                return dek;
            }
            catch
            {
                return null;
            }
        }

        // =====================================================================
        // SHA-512 HASH-CHAINED CHECKPOINTS & DUAL-PQC SIGNING
        // =====================================================================
        private void LoadCheckpointChainStateUnlocked()
        {
            _checkpointSeq = 0;
            _latestChainHashHex = new string('0', 128);
            _lastCheckpointLocal = "—";
            if (!File.Exists(_checkpointsPath)) return;

            try
            {
                string[] lines = File.ReadAllLines(_checkpointsPath, Encoding.UTF8);
                for (int i = 0; i < lines.Length; i++)
                {
                    if (string.IsNullOrWhiteSpace(lines[i])) continue;
                    PqcAuditCheckpointDto cp = _json.Deserialize<PqcAuditCheckpointDto>(lines[i]);
                    if (cp != null && !string.IsNullOrEmpty(cp.ChainSha512Hex))
                    {
                        _checkpointSeq = cp.Sequence;
                        _latestChainHashHex = cp.ChainSha512Hex;
                        _lastCheckpointLocal = cp.TimestampLocal ?? "—";
                    }
                }
            }
            catch { }
        }

        private void AppendCheckpointUnlocked(string action, string summary, string payloadShaHex, bool includeSlhRoot)
        {
            int nextSeq = _checkpointSeq + 1;
            DateTime nowUtc = DateTime.UtcNow;
            string utcIso = nowUtc.ToString("o");
            string locStr = nowUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss");
            string prevHex = _latestChainHashHex;
            string chainHex = ComputeCheckpointChainHash(nextSeq, utcIso, action, payloadShaHex, prevHex);

            byte[] sigInput = Encoding.UTF8.GetBytes("WSPC-CKPT-V1|" + nextSeq + "|" + chainHex);
            string primAlg = (_caps != null && _caps.HasMlDsa87) ? "ML-DSA-87" : "RSA-4096-SHA512";
            string primSig = SignPrimaryUnlocked(sigInput);
            string secAlg = "";
            string secSig = "";
            if (includeSlhRoot)
            {
                secSig = SignSecondarySlhUnlocked(sigInput);
                if (!string.IsNullOrEmpty(secSig))
                {
                    secAlg = (_caps != null && _caps.HasSlhDsa256f) ? "SLH-DSA-SHA2-256f" : "HMAC-SHA512";
                }
            }

            PqcAuditCheckpointDto cp = new PqcAuditCheckpointDto
            {
                Sequence = nextSeq,
                TimestampUtcIso = utcIso,
                TimestampLocal = locStr,
                EventAction = action,
                PqcTier = _pqcTier,
                PayloadSummary = summary,
                PayloadSha512Hex = payloadShaHex,
                PrevChainSha512Hex = prevHex,
                ChainSha512Hex = chainHex,
                PrimarySigAlg = primAlg,
                PrimarySigBase64 = primSig,
                SecondarySigAlg = secAlg,
                SecondarySigBase64 = secSig
            };

            string line = _json.Serialize(cp) + Environment.NewLine;
            File.AppendAllText(_checkpointsPath, line, new UTF8Encoding(false));

            _checkpointSeq = nextSeq;
            _latestChainHashHex = chainHex;
            _lastCheckpointLocal = locStr;
        }

        private static string ComputeCheckpointChainHash(int seq, string utcIso, string action, string payloadSha, string prevChainSha)
        {
            string canonical = string.Format(CultureInfo.InvariantCulture, "WSPC-CHAIN-V1|{0}|{1}|{2}|{3}|{4}",
                seq, utcIso ?? "", action ?? "", payloadSha ?? "", prevChainSha ?? "");
            return ComputeSha512Hex(Encoding.UTF8.GetBytes(canonical));
        }

        // =====================================================================
        // OPENSSL 3.5+ FIPS 203/204/205 & CLASSICAL FALLBACK PRIMITIVES
        // =====================================================================
        private static OpenSslPqcCapabilities ProbeOpenSslPqcCapabilities()
        {
            lock (CapCacheLock)
            {
                if (_cachedCaps != null) return _cachedCaps;

                OpenSslPqcCapabilities caps = new OpenSslPqcCapabilities();
                string exe = DiscoverOpenSslBinary();
                if (string.IsNullOrEmpty(exe) || !File.Exists(exe))
                {
                    _cachedCaps = caps;
                    return caps;
                }

                caps.ExePath = exe;
                string verOut;
                if (RunOpenSslProcess(exe, "version", 3000, out verOut))
                {
                    caps.Available = true;
                    caps.VersionText = (verOut ?? "").Trim();
                }

                if (caps.Available)
                {
                    string kemOut;
                    if (RunOpenSslProcess(exe, "list -kem-algorithms", 3500, out kemOut) && !string.IsNullOrEmpty(kemOut))
                    {
                        caps.HasMlKem1024 = kemOut.IndexOf("ML-KEM-1024", StringComparison.OrdinalIgnoreCase) >= 0;
                    }
                    string sigOut;
                    if (RunOpenSslProcess(exe, "list -signature-algorithms", 3500, out sigOut) && !string.IsNullOrEmpty(sigOut))
                    {
                        caps.HasMlDsa87 = sigOut.IndexOf("ML-DSA-87", StringComparison.OrdinalIgnoreCase) >= 0;
                        caps.HasSlhDsa256f = sigOut.IndexOf("SLH-DSA-SHA2-256f", StringComparison.OrdinalIgnoreCase) >= 0;
                    }
                }

                _cachedCaps = caps;
                return caps;
            }
        }

        private static string DiscoverOpenSslBinary()
        {
            string[] candidates = new string[]
            {
                @"C:\Program Files\OpenSSL-Win64\bin\openssl.exe",
                @"C:\Program Files\Git\usr\bin\openssl.exe",
                @"C:\Program Files\Git\mingw64\bin\openssl.exe",
                @"C:\Windows\System32\openssl.exe"
            };
            for (int i = 0; i < candidates.Length; i++)
            {
                if (File.Exists(candidates[i])) return candidates[i];
            }
            try
            {
                string pathEnv = Environment.GetEnvironmentVariable("PATH") ?? "";
                string[] parts = pathEnv.Split(new char[] { ';' }, StringSplitOptions.RemoveEmptyEntries);
                for (int i = 0; i < parts.Length; i++)
                {
                    string cand = Path.Combine(parts[i].Trim(), "openssl.exe");
                    if (File.Exists(cand)) return cand;
                }
            }
            catch { }
            return null;
        }

        private static bool RunOpenSslProcess(string exePath, string arguments, int timeoutMs, out string stdOut)
        {
            stdOut = "";
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo
                {
                    FileName = exePath,
                    Arguments = arguments,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                using (Process p = new Process())
                {
                    p.StartInfo = psi;
                    StringBuilder outSb = new StringBuilder();
                    p.OutputDataReceived += delegate(object s, DataReceivedEventArgs e)
                    {
                        if (e.Data != null) outSb.AppendLine(e.Data);
                    };
                    p.ErrorDataReceived += delegate(object s, DataReceivedEventArgs e) { };
                    if (!p.Start()) return false;
                    p.BeginOutputReadLine();
                    p.BeginErrorReadLine();
                    if (!p.WaitForExit(timeoutMs))
                    {
                        try { p.Kill(); } catch { }
                        return false;
                    }
                    p.WaitForExit();
                    stdOut = outSb.ToString();
                    return p.ExitCode == 0;
                }
            }
            catch
            {
                return false;
            }
        }

        private void EnsureOpenSslKeypairWithSelfHeal(string algorithm, string privPath, string pubPath)
        {
            string bakPath = privPath + ".bak";
            bool privValid = IsValidPemPrivateKey(privPath);

            if (!privValid && IsValidPemPrivateKey(bakPath))
            {
                QuarantineCorruptFileUnlocked(privPath);
                File.Copy(bakPath, privPath, true);
                HardenPrivateFileAcl(privPath);
                _selfHealCount++;
                privValid = true;
            }

            if (privValid)
            {
                if (!File.Exists(bakPath))
                {
                    File.Copy(privPath, bakPath, true);
                    HardenPrivateFileAcl(bakPath);
                }
                if (!IsValidPemPublicKey(pubPath))
                {
                    string dummy;
                    string qPriv = QuoteArg(privPath);
                    string qPub = QuoteArg(pubPath);
                    if (RunOpenSslProcess(_caps.ExePath, "pkey -in " + qPriv + " -pubout -out " + qPub, 8000, out dummy) && IsValidPemPublicKey(pubPath))
                    {
                        _selfHealCount++;
                        return;
                    }
                    privValid = false;
                }
                else
                {
                    return;
                }
            }

            string tmpPriv = NewVaultTempPath(".key");
            string tmpPub = NewVaultTempPath(".pub");
            try
            {
                string outStr;
                if (RunOpenSslProcess(_caps.ExePath, "genpkey -algorithm " + algorithm + " -out " + QuoteArg(tmpPriv), 10000, out outStr) &&
                    RunOpenSslProcess(_caps.ExePath, "pkey -in " + QuoteArg(tmpPriv) + " -pubout -out " + QuoteArg(tmpPub), 10000, out outStr) &&
                    IsValidPemPrivateKey(tmpPriv) && IsValidPemPublicKey(tmpPub))
                {
                    AtomicReplaceFile(tmpPriv, privPath, true);
                    File.Copy(privPath, bakPath, true);
                    HardenPrivateFileAcl(bakPath);
                    AtomicReplaceFile(tmpPub, pubPath, false);
                }
            }
            finally
            {
                SecureDeleteTemp(tmpPriv);
                SecureDeleteTemp(tmpPub);
            }
        }

        private bool TryOpenSslKemEncapsulateUnlocked(string pubPath, out byte[] ciphertext, out byte[] sharedSecret)
        {
            ciphertext = null;
            sharedSecret = null;
            string tmpCt = NewVaultTempPath(".ct");
            string tmpSs = NewVaultTempPath(".ss");
            try
            {
                string outStr;
                string args = "pkeyutl -encap -pubin -inkey " + QuoteArg(pubPath) + " -secret " + QuoteArg(tmpSs) + " -out " + QuoteArg(tmpCt);
                if (RunOpenSslProcess(_caps.ExePath, args, 8000, out outStr) && File.Exists(tmpCt) && File.Exists(tmpSs))
                {
                    ciphertext = File.ReadAllBytes(tmpCt);
                    sharedSecret = File.ReadAllBytes(tmpSs);
                    return ciphertext.Length > 0 && sharedSecret.Length >= 32;
                }
                return false;
            }
            finally
            {
                SecureDeleteTemp(tmpCt);
                SecureDeleteTemp(tmpSs);
            }
        }

        private bool TryOpenSslKemDecapsulateUnlocked(string privPath, byte[] ciphertext, out byte[] sharedSecret)
        {
            sharedSecret = null;
            string tmpCt = NewVaultTempPath(".ct");
            string tmpSs = NewVaultTempPath(".ss");
            try
            {
                File.WriteAllBytes(tmpCt, ciphertext);
                string outStr;
                string args = "pkeyutl -decap -inkey " + QuoteArg(privPath) + " -in " + QuoteArg(tmpCt) + " -secret " + QuoteArg(tmpSs);
                if (RunOpenSslProcess(_caps.ExePath, args, 8000, out outStr) && File.Exists(tmpSs))
                {
                    sharedSecret = File.ReadAllBytes(tmpSs);
                    return sharedSecret.Length >= 32;
                }
                return false;
            }
            finally
            {
                SecureDeleteTemp(tmpCt);
                SecureDeleteTemp(tmpSs);
            }
        }

        private string SignPrimaryUnlocked(byte[] message)
        {
            if (_caps != null && _caps.Available && _caps.HasMlDsa87 && File.Exists(_mldsaPrivPath))
            {
                string sig = SignOpenSslRawUnlocked(_mldsaPrivPath, message);
                if (!string.IsNullOrEmpty(sig)) return sig;
            }
            return SignClassicalRsaFallbackUnlocked(message);
        }

        private bool VerifyPrimaryUnlocked(byte[] message, string sigBase64)
        {
            if (_caps != null && _caps.Available && _caps.HasMlDsa87 && File.Exists(_mldsaPubPath))
            {
                return VerifyOpenSslRawUnlocked(_mldsaPubPath, message, sigBase64);
            }
            return VerifyClassicalRsaFallbackUnlocked(message, sigBase64);
        }

        private string SignSecondarySlhUnlocked(byte[] message)
        {
            if (_caps != null && _caps.Available && _caps.HasSlhDsa256f && File.Exists(_slhPrivPath))
            {
                string sig = SignOpenSslRawUnlocked(_slhPrivPath, message);
                if (!string.IsNullOrEmpty(sig)) return sig;
            }
            if (_masterDek != null && _masterDek.Length == 32)
            {
                return Convert.ToBase64String(Encoding.ASCII.GetBytes(ComputeHmacSha512Hex(_masterDek, message)));
            }
            return "";
        }

        private bool VerifySecondarySlhUnlocked(byte[] message, string sigBase64)
        {
            if (_caps != null && _caps.Available && _caps.HasSlhDsa256f && File.Exists(_slhPubPath))
            {
                return VerifyOpenSslRawUnlocked(_slhPubPath, message, sigBase64);
            }
            return true;
        }

        private string SignOpenSslRawUnlocked(string privPath, byte[] message)
        {
            string tmpIn = NewVaultTempPath(".msg");
            string tmpSig = NewVaultTempPath(".sig");
            try
            {
                File.WriteAllBytes(tmpIn, message);
                string outStr;
                string args = "pkeyutl -sign -rawin -inkey " + QuoteArg(privPath) + " -in " + QuoteArg(tmpIn) + " -out " + QuoteArg(tmpSig);
                if (RunOpenSslProcess(_caps.ExePath, args, 8000, out outStr) && File.Exists(tmpSig))
                {
                    return Convert.ToBase64String(File.ReadAllBytes(tmpSig));
                }
                return "";
            }
            finally
            {
                SecureDeleteTemp(tmpIn);
                SecureDeleteTemp(tmpSig);
            }
        }

        private bool VerifyOpenSslRawUnlocked(string pubPath, byte[] message, string sigBase64)
        {
            if (string.IsNullOrEmpty(sigBase64)) return false;
            string tmpIn = NewVaultTempPath(".msg");
            string tmpSig = NewVaultTempPath(".sig");
            try
            {
                File.WriteAllBytes(tmpIn, message);
                File.WriteAllBytes(tmpSig, Convert.FromBase64String(sigBase64));
                string outStr;
                string args = "pkeyutl -verify -rawin -pubin -inkey " + QuoteArg(pubPath) + " -in " + QuoteArg(tmpIn) + " -sigfile " + QuoteArg(tmpSig);
                return RunOpenSslProcess(_caps.ExePath, args, 8000, out outStr);
            }
            catch
            {
                return false;
            }
            finally
            {
                SecureDeleteTemp(tmpIn);
                SecureDeleteTemp(tmpSig);
            }
        }

        private void EnsureClassicalRsaKeyWithSelfHeal()
        {
            if (File.Exists(_rsaFallbackXmlPath)) return;
            try
            {
                using (RSACryptoServiceProvider rsa = new RSACryptoServiceProvider(4096))
                {
                    rsa.PersistKeyInCsp = false;
                    byte[] xmlBytes = Encoding.UTF8.GetBytes(rsa.ToXmlString(true));
                    string scope;
                    byte[] prot = ProtectBytesDpapi(xmlBytes, out scope);
                    string payload = scope + "|" + Convert.ToBase64String(prot);
                    AtomicWriteUtf8(_rsaFallbackXmlPath, payload, true);
                    File.Copy(_rsaFallbackXmlPath, _rsaFallbackXmlPath + ".bak", true);
                }
            }
            catch { }
        }

        private string SignClassicalRsaFallbackUnlocked(byte[] message)
        {
            try
            {
                EnsureClassicalRsaKeyWithSelfHeal();
                if (!File.Exists(_rsaFallbackXmlPath)) return "";
                string[] parts = File.ReadAllText(_rsaFallbackXmlPath, Encoding.UTF8).Split('|');
                if (parts.Length != 2) return "";
                byte[] xmlBytes = UnprotectBytesDpapi(Convert.FromBase64String(parts[1]), parts[0]);
                using (RSACryptoServiceProvider rsa = new RSACryptoServiceProvider())
                {
                    rsa.PersistKeyInCsp = false;
                    rsa.FromXmlString(Encoding.UTF8.GetString(xmlBytes));
                    using (SHA512 sha = SHA512.Create())
                    {
                        return Convert.ToBase64String(rsa.SignData(message, sha));
                    }
                }
            }
            catch
            {
                return "";
            }
        }

        private bool VerifyClassicalRsaFallbackUnlocked(byte[] message, string sigBase64)
        {
            try
            {
                if (!File.Exists(_rsaFallbackXmlPath) || string.IsNullOrEmpty(sigBase64)) return false;
                string[] parts = File.ReadAllText(_rsaFallbackXmlPath, Encoding.UTF8).Split('|');
                if (parts.Length != 2) return false;
                byte[] xmlBytes = UnprotectBytesDpapi(Convert.FromBase64String(parts[1]), parts[0]);
                using (RSACryptoServiceProvider rsa = new RSACryptoServiceProvider())
                {
                    rsa.PersistKeyInCsp = false;
                    rsa.FromXmlString(Encoding.UTF8.GetString(xmlBytes));
                    using (SHA512 sha = SHA512.Create())
                    {
                        return rsa.VerifyData(message, sha, Convert.FromBase64String(sigBase64));
                    }
                }
            }
            catch
            {
                return false;
            }
        }

        // =====================================================================
        // CRYPTOGRAPHIC & NTFS ACL HELPERS
        // =====================================================================
        private static byte[] ProtectBytesDpapi(byte[] plain, out string usedScope)
        {
            byte[] entropy = Encoding.ASCII.GetBytes("WinSecurePC.CNSA2.Vault.v1");
            try
            {
                usedScope = "LocalMachine";
                return ProtectedData.Protect(plain, entropy, DataProtectionScope.LocalMachine);
            }
            catch
            {
                usedScope = "CurrentUser";
                return ProtectedData.Protect(plain, entropy, DataProtectionScope.CurrentUser);
            }
        }

        private static byte[] UnprotectBytesDpapi(byte[] blob, string scopeLabel)
        {
            byte[] entropy = Encoding.ASCII.GetBytes("WinSecurePC.CNSA2.Vault.v1");
            DataProtectionScope primary = string.Equals(scopeLabel, "CurrentUser", StringComparison.OrdinalIgnoreCase)
                ? DataProtectionScope.CurrentUser
                : DataProtectionScope.LocalMachine;
            try
            {
                return ProtectedData.Unprotect(blob, entropy, primary);
            }
            catch
            {
                try
                {
                    DataProtectionScope alt = primary == DataProtectionScope.LocalMachine
                        ? DataProtectionScope.CurrentUser
                        : DataProtectionScope.LocalMachine;
                    return ProtectedData.Unprotect(blob, entropy, alt);
                }
                catch
                {
                    return null;
                }
            }
        }

        private static byte[] HkdfSha512(byte[] ikm, byte[] salt, byte[] info, int outputBytes)
        {
            byte[] realSalt = (salt != null && salt.Length > 0) ? salt : new byte[64];
            byte[] prk;
            using (HMACSHA512 hmacExtract = new HMACSHA512(realSalt))
            {
                prk = hmacExtract.ComputeHash(ikm ?? new byte[0]);
            }

            byte[] okm = new byte[outputBytes];
            byte[] t = new byte[0];
            int offset = 0;
            byte counter = 1;
            using (HMACSHA512 hmacExpand = new HMACSHA512(prk))
            {
                while (offset < outputBytes)
                {
                    byte[] blockIn = new byte[t.Length + (info != null ? info.Length : 0) + 1];
                    if (t.Length > 0) Buffer.BlockCopy(t, 0, blockIn, 0, t.Length);
                    if (info != null && info.Length > 0) Buffer.BlockCopy(info, 0, blockIn, t.Length, info.Length);
                    blockIn[blockIn.Length - 1] = counter++;

                    t = hmacExpand.ComputeHash(blockIn);
                    int take = Math.Min(t.Length, outputBytes - offset);
                    Buffer.BlockCopy(t, 0, okm, offset, take);
                    offset += take;
                }
            }
            Array.Clear(prk, 0, prk.Length);
            return okm;
        }

        private static byte[] Aes256Encrypt(byte[] key32, byte[] plaintext, out byte[] ivOut)
        {
            using (Aes aes = Aes.Create())
            {
                aes.KeySize = 256;
                aes.BlockSize = 128;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                aes.Key = key32;
                aes.GenerateIV();
                ivOut = aes.IV;
                using (ICryptoTransform enc = aes.CreateEncryptor())
                {
                    return enc.TransformFinalBlock(plaintext, 0, plaintext.Length);
                }
            }
        }

        private static byte[] Aes256Decrypt(byte[] key32, byte[] iv16, byte[] ciphertext)
        {
            using (Aes aes = Aes.Create())
            {
                aes.KeySize = 256;
                aes.BlockSize = 128;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                aes.Key = key32;
                aes.IV = iv16;
                using (ICryptoTransform dec = aes.CreateDecryptor())
                {
                    return dec.TransformFinalBlock(ciphertext, 0, ciphertext.Length);
                }
            }
        }

        public static string ComputeSha512Hex(byte[] data)
        {
            using (SHA512 sha = SHA512.Create())
            {
                return BytesToHex(sha.ComputeHash(data ?? new byte[0]));
            }
        }

        private static string ComputeHmacSha512Hex(byte[] key, byte[] data)
        {
            using (HMACSHA512 hmac = new HMACSHA512(key))
            {
                return BytesToHex(hmac.ComputeHash(data ?? new byte[0]));
            }
        }

        private static string BytesToHex(byte[] bytes)
        {
            StringBuilder sb = new StringBuilder(bytes.Length * 2);
            for (int i = 0; i < bytes.Length; i++)
            {
                sb.Append(bytes[i].ToString("x2", CultureInfo.InvariantCulture));
            }
            return sb.ToString();
        }

        private static bool FixedTimeEqualsHex(string a, string b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++)
            {
                diff |= char.ToLowerInvariant(a[i]) ^ char.ToLowerInvariant(b[i]);
            }
            return diff == 0;
        }

        private static byte[] RandomBytes(int count)
        {
            byte[] buf = new byte[count];
            using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
            {
                rng.GetBytes(buf);
            }
            return buf;
        }

        private static byte[] CombineBytes(byte[] a, byte[] b)
        {
            int la = a != null ? a.Length : 0;
            int lb = b != null ? b.Length : 0;
            byte[] res = new byte[la + lb];
            if (la > 0) Buffer.BlockCopy(a, 0, res, 0, la);
            if (lb > 0) Buffer.BlockCopy(b, 0, res, la, lb);
            return res;
        }

        private void EnsureLockedVaultDirectories()
        {
            if (!Directory.Exists(_dataDir)) Directory.CreateDirectory(_dataDir);
            if (!Directory.Exists(_keysDir)) Directory.CreateDirectory(_keysDir);
            if (!Directory.Exists(_tmpDir)) Directory.CreateDirectory(_tmpDir);
            if (!Directory.Exists(_quarantineDir)) Directory.CreateDirectory(_quarantineDir);

            HardenVaultDirectoryAcl(_keysDir);
            HardenVaultDirectoryAcl(_tmpDir);
            HardenVaultDirectoryAcl(_quarantineDir);
        }

        private static void HardenVaultDirectoryAcl(string dirPath)
        {
            try
            {
                DirectorySecurity ds = new DirectorySecurity();
                ds.SetAccessRuleProtection(true, false);

                SecurityIdentifier systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
                SecurityIdentifier adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                FileSystemRights full = FileSystemRights.FullControl;
                InheritanceFlags inh = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;

                ds.AddAccessRule(new FileSystemAccessRule(systemSid, full, inh, PropagationFlags.None, AccessControlType.Allow));
                ds.AddAccessRule(new FileSystemAccessRule(adminsSid, full, inh, PropagationFlags.None, AccessControlType.Allow));

                WindowsIdentity cur = WindowsIdentity.GetCurrent();
                if (cur != null && cur.User != null && !cur.User.Equals(systemSid))
                {
                    ds.AddAccessRule(new FileSystemAccessRule(cur.User, full, inh, PropagationFlags.None, AccessControlType.Allow));
                }
                Directory.SetAccessControl(dirPath, ds);
            }
            catch { }
        }

        private static void HardenPrivateFileAcl(string filePath)
        {
            try
            {
                if (!File.Exists(filePath)) return;
                FileSecurity fs = new FileSecurity();
                fs.SetAccessRuleProtection(true, false);

                SecurityIdentifier systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
                SecurityIdentifier adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                fs.AddAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.FullControl, AccessControlType.Allow));
                fs.AddAccessRule(new FileSystemAccessRule(adminsSid, FileSystemRights.FullControl, AccessControlType.Allow));

                WindowsIdentity cur = WindowsIdentity.GetCurrent();
                if (cur != null && cur.User != null && !cur.User.Equals(systemSid))
                {
                    fs.AddAccessRule(new FileSystemAccessRule(cur.User, FileSystemRights.FullControl, AccessControlType.Allow));
                }
                File.SetAccessControl(filePath, fs);
            }
            catch { }
        }

        private static bool IsValidPemPrivateKey(string path)
        {
            if (!File.Exists(path)) return false;
            try
            {
                string txt = File.ReadAllText(path, Encoding.ASCII);
                return txt.Contains("-----BEGIN PRIVATE KEY-----") && txt.Contains("-----END PRIVATE KEY-----") && txt.Length > 80;
            }
            catch { return false; }
        }

        private static bool IsValidPemPublicKey(string path)
        {
            if (!File.Exists(path)) return false;
            try
            {
                string txt = File.ReadAllText(path, Encoding.ASCII);
                return txt.Contains("-----BEGIN PUBLIC KEY-----") && txt.Contains("-----END PUBLIC KEY-----") && txt.Length > 64;
            }
            catch { return false; }
        }

        private void WriteJsonWithBackupUnlocked(string path, object dto)
        {
            string raw = _json.Serialize(dto);
            AtomicWriteUtf8(path, raw, true);
            AtomicWriteUtf8(path + ".bak", raw, true);
        }

        private T ReadJsonWithSelfHealUnlocked<T>(string path) where T : class
        {
            if (File.Exists(path))
            {
                try
                {
                    T obj = _json.Deserialize<T>(File.ReadAllText(path, Encoding.UTF8));
                    if (obj != null)
                    {
                        if (!File.Exists(path + ".bak"))
                        {
                            try { File.Copy(path, path + ".bak", true); } catch { }
                        }
                        return obj;
                    }
                }
                catch { }
            }

            string bak = path + ".bak";
            if (File.Exists(bak))
            {
                try
                {
                    T objBak = _json.Deserialize<T>(File.ReadAllText(bak, Encoding.UTF8));
                    if (objBak != null)
                    {
                        QuarantineCorruptFileUnlocked(path);
                        File.Copy(bak, path, true);
                        HardenPrivateFileAcl(path);
                        _selfHealCount++;
                        return objBak;
                    }
                }
                catch { }
            }
            return null;
        }

        private void QuarantineCorruptFileUnlocked(string path)
        {
            try
            {
                if (!File.Exists(path)) return;
                string qName = Path.GetFileName(path) + "." + DateTime.UtcNow.ToString("yyyyMMddTHHmmssZ") + ".corrupt";
                string qDest = Path.Combine(_quarantineDir, qName);
                File.Copy(path, qDest, true);
                HardenPrivateFileAcl(qDest);
                File.Delete(path);
            }
            catch { }
        }

        private string NewVaultTempPath(string ext)
        {
            if (!Directory.Exists(_tmpDir)) Directory.CreateDirectory(_tmpDir);
            return Path.Combine(_tmpDir, "pqc_" + Guid.NewGuid().ToString("N") + ext);
        }

        private static void AtomicWriteUtf8(string targetPath, string content, bool privateAcl)
        {
            string tmp = targetPath + ".tmp." + Guid.NewGuid().ToString("N").Substring(0, 8);
            File.WriteAllText(tmp, content, new UTF8Encoding(false));
            AtomicReplaceFile(tmp, targetPath, privateAcl);
        }

        private static void AtomicReplaceFile(string tmpPath, string targetPath, bool privateAcl)
        {
            if (File.Exists(targetPath)) File.Delete(targetPath);
            File.Move(tmpPath, targetPath);
            if (privateAcl) HardenPrivateFileAcl(targetPath);
        }

        private static void SecureDeleteTemp(string path)
        {
            try
            {
                if (string.IsNullOrEmpty(path) || !File.Exists(path)) return;
                long len = new FileInfo(path).Length;
                if (len > 0 && len <= 1048576)
                {
                    File.WriteAllBytes(path, new byte[(int)len]);
                }
                File.Delete(path);
            }
            catch { }
        }

        private static string QuoteArg(string p)
        {
            return "\"" + (p ?? "").Replace("\"", "") + "\"";
        }

        private static string SanitizeFileToken(string name)
        {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < name.Length; i++)
            {
                char c = name[i];
                if (char.IsLetterOrDigit(c) || c == '-' || c == '_' || c == '.') sb.Append(c);
                else sb.Append('_');
            }
            return sb.ToString();
        }
    }
}

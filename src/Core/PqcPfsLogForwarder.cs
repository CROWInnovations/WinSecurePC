using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace WinSecurePC.Core
{
    public sealed class PqcPfsLogBatchEnvelopeDto
    {
        public int SchemaVersion { get; set; }
        public string SuiteId { get; set; }
        public string PayloadKind { get; set; }
        public string StreamName { get; set; }
        public long BatchSequence { get; set; }
        public int EventCount { get; set; }
        public string SentUtcIso { get; set; }
        public string SenderKeyFingerprintSha256Hex { get; set; }
        public string EphemeralX25519PubBase64 { get; set; }
        public string MlKem1024CiphertextBase64 { get; set; }
        public string HkdfSaltBase64 { get; set; }
        public string AesGcmNonceBase64 { get; set; }
        public string AesGcmTagBase64 { get; set; }
        public string AadContext { get; set; }
        public string GzipCiphertextBase64 { get; set; }
        public string MlDsa87SignatureBase64 { get; set; }
    }

    public sealed class PqcRemoteReceiverKeyBundleDto
    {
        public int SchemaVersion { get; set; }
        public string GeneratedUtcIso { get; set; }
        public string SuiteId { get; set; }
        public string ReceiverMlKem1024PublicKeyBase64 { get; set; }
        public string ReceiverMlKem1024PrivateKeyBase64 { get; set; }
        public string ReceiverX25519PublicKeyBase64 { get; set; }
        public string ReceiverX25519PrivateKeyBase64 { get; set; }
        public string PinnedSenderMlDsa87PublicKeyBase64 { get; set; }
        public string PinnedSenderMlDsa87FingerprintSha256Hex { get; set; }
    }

    public sealed class PqcPfsLogForwarder : IDisposable
    {
        public const string ProtocolSuiteId = "WSPC-PQC-PFS-X25519-MLKEM1024-HKDF512-AES256GCM-MLDSA87";
        public const int MaxQueuedLogEvents = 2048;
        public const int MaxArchiveUploadBytes = 32 * 1024 * 1024;

        private sealed class QueuedLogEntry
        {
            public string StreamName;
            public string Line;
            public string QueuedUtcIso;
        }

        private readonly object _sync = new object();
        private readonly string _keysDir;
        private readonly string _senderMlDsaPubPath;
        private readonly string _senderMlDsaPrivPath;
        private readonly JavaScriptSerializer _json;
        private readonly Queue<QueuedLogEntry> _eventQueue = new Queue<QueuedLogEntry>();
        private readonly Queue<KeyValuePair<string, string>> _archiveQueue = new Queue<KeyValuePair<string, string>>();
        private readonly AutoResetEvent _wakeSignal = new AutoResetEvent(false);

        private byte[] _senderMlDsaPubBytes;
        private byte[] _senderMlDsaPrivBytes;
        private string _senderPubFingerprintHex = "";
        private SoftwareLogPolicyConfig _policy = new SoftwareLogPolicyConfig();
        private Thread _workerThread;
        private volatile bool _disposed;

        private long _batchSeq;
        private long _batchesSent;
        private long _archivesSent;
        private long _eventsSent;
        private long _failedDeliveries;
        private long _droppedQueueEvents;
        private string _lastDeliveryUtcIso = "";
        private string _lastErrorSummary = "";
        private Func<Uri, string, bool> _customTransportHookForTests;

        public PqcPfsLogForwarder(string dataDir)
        {
            if (string.IsNullOrWhiteSpace(dataDir)) throw new ArgumentNullException("dataDir");
            _keysDir = Path.Combine(dataDir, "keys", "remote-log-shipper");
            _senderMlDsaPubPath = Path.Combine(_keysDir, "shipper_mldsa87.pub");
            _senderMlDsaPrivPath = Path.Combine(_keysDir, "shipper_mldsa87.dpapi");
            _json = new JavaScriptSerializer { MaxJsonLength = 48 * 1024 * 1024 };

            InitializeSenderSigningKey();
            StartBackgroundWorker();
        }

        public string SenderMlDsa87PublicKeyBase64
        {
            get
            {
                lock (_sync)
                {
                    return _senderMlDsaPubBytes != null ? Convert.ToBase64String(_senderMlDsaPubBytes) : "";
                }
            }
        }

        public string SenderMlDsa87FingerprintHex
        {
            get
            {
                lock (_sync) { return _senderPubFingerprintHex; }
            }
        }

        public void SetCustomTransportForTesting(Func<Uri, string, bool> transportHook)
        {
            lock (_sync)
            {
                _customTransportHookForTests = transportHook;
            }
        }

        public bool ValidateAndApplyPolicy(SoftwareLogPolicyConfig nextPolicy, bool allowLoopbackForTest, out string errorMessage)
        {
            errorMessage = "";
            if (nextPolicy == null)
            {
                errorMessage = "Policy cannot be null.";
                return false;
            }

            SoftwareLogPolicyConfig candidate = nextPolicy.Clone();
            if (candidate.LocalArchiveEnabled)
            {
                string canonicalDir;
                if (!InputSecurityGuard.TryValidateSafeLocalArchiveDirectory(candidate.LocalArchiveDirectory, out canonicalDir, out errorMessage))
                {
                    return false;
                }
                candidate.LocalArchiveDirectory = canonicalDir;
            }

            if (candidate.RemoteLoggingEnabled || candidate.RemoteArchiveEnabled)
            {
                Uri validUri;
                if (!InputSecurityGuard.TryValidateSafeRemoteLogHttpsEndpoint(candidate.RemoteEndpointUrl, allowLoopbackForTest, false, out validUri, out errorMessage))
                {
                    return false;
                }
                if (!TryValidateRecipientPublicKeys(
                    candidate.RemoteRecipientMlKem1024PublicKeyBase64,
                    candidate.RemoteRecipientX25519PublicKeyBase64,
                    out errorMessage))
                {
                    return false;
                }
            }

            lock (_sync)
            {
                _policy = candidate;
                if (!candidate.RemoteLoggingEnabled)
                {
                    _eventQueue.Clear();
                }
                if (!candidate.RemoteArchiveEnabled)
                {
                    _archiveQueue.Clear();
                }
            }
            _wakeSignal.Set();
            return true;
        }

        public static bool TryValidateRecipientPublicKeys(string mlKem1024PubBase64, string x25519PubBase64, out string errorMessage)
        {
            errorMessage = "";
            if (string.IsNullOrWhiteSpace(mlKem1024PubBase64))
            {
                errorMessage = "Remote server FIPS 203 ML-KEM-1024 public key is required when remote PQC+PFS shipping is enabled.";
                return false;
            }
            if (string.IsNullOrWhiteSpace(x25519PubBase64))
            {
                errorMessage = "Remote server X25519 public key is required for hybrid Perfect Forward Secrecy key exchange.";
                return false;
            }

            try
            {
                byte[] kemBytes = Convert.FromBase64String(mlKem1024PubBase64.Trim());
                MLKemPublicKeyParameters kemPub = MLKemPublicKeyParameters.FromEncoding(MLKemParameters.ml_kem_1024, kemBytes);
                if (kemPub == null || kemBytes.Length != 1568)
                {
                    errorMessage = "Remote server ML-KEM-1024 public key must be exactly 1,568 bytes.";
                    return false;
                }
            }
            catch (Exception ex)
            {
                errorMessage = "Invalid ML-KEM-1024 public key Base64: " + ex.Message;
                return false;
            }

            try
            {
                byte[] xBytes = Convert.FromBase64String(x25519PubBase64.Trim());
                if (xBytes.Length != 32 || IsAllZeroBuffer(xBytes))
                {
                    errorMessage = "Remote server X25519 public key must be a non-zero 32-byte RFC 7748 key.";
                    return false;
                }
                new X25519PublicKeyParameters(xBytes, 0);
            }
            catch (Exception ex)
            {
                errorMessage = "Invalid X25519 public key Base64: " + ex.Message;
                return false;
            }

            return true;
        }

        public bool GenerateAndExportReceiverKeyBundle(
            string exportJsonFilePath,
            out string mlKem1024PubBase64,
            out string x25519PubBase64,
            out string statusMessage)
        {
            mlKem1024PubBase64 = "";
            x25519PubBase64 = "";
            statusMessage = "";

            string canonicalOut = null;
            if (!string.IsNullOrWhiteSpace(exportJsonFilePath))
            {
                if (!InputSecurityGuard.TryValidateSafeLocalOutputFile(
                    exportJsonFilePath,
                    null,
                    new string[] { ".json" },
                    out canonicalOut,
                    out statusMessage))
                {
                    return false;
                }
            }

            byte[] kemPrivBytes = null;
            byte[] xPrivBytes = null;
            try
            {
                PqcRemoteReceiverKeyBundleDto bundle = CreateFreshReceiverKeyBundleInternal(
                    SenderMlDsa87PublicKeyBase64,
                    SenderMlDsa87FingerprintHex,
                    out kemPrivBytes,
                    out xPrivBytes);

                mlKem1024PubBase64 = bundle.ReceiverMlKem1024PublicKeyBase64;
                x25519PubBase64 = bundle.ReceiverX25519PublicKeyBase64;

                if (!string.IsNullOrEmpty(canonicalOut))
                {
                    string dir = Path.GetDirectoryName(canonicalOut);
                    if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                    {
                        Directory.CreateDirectory(dir);
                    }
                    string tmp = canonicalOut + ".tmp";
                    File.WriteAllText(tmp, _json.Serialize(bundle), new UTF8Encoding(false));
                    if (File.Exists(canonicalOut)) File.Delete(canonicalOut);
                    File.Move(tmp, canonicalOut);
                    bundle.ReceiverMlKem1024PrivateKeyBase64 = "";
                    bundle.ReceiverX25519PrivateKeyBase64 = "";
                    statusMessage = "Exported PQC+PFS remote receiver key bundle to " + canonicalOut + " and zeroized private keys from WinSecurePC memory.";
                }
                else
                {
                    bundle.ReceiverMlKem1024PrivateKeyBase64 = "";
                    bundle.ReceiverX25519PrivateKeyBase64 = "";
                    statusMessage = "Generated PQC+PFS receiver public keys (save bundle to deploy on remote server).";
                }
                return true;
            }
            catch (Exception ex)
            {
                statusMessage = "Receiver PQC key generation failed: " + ex.Message;
                return false;
            }
            finally
            {
                if (kemPrivBytes != null) SecureMemoryVault.ZeroBytes(kemPrivBytes);
                if (xPrivBytes != null) SecureMemoryVault.ZeroBytes(xPrivBytes);
            }
        }

        public static PqcRemoteReceiverKeyBundleDto CreateInMemoryReceiverKeyBundleForTest(
            string pinnedSenderMlDsaPubBase64,
            string pinnedSenderFingerprintHex)
        {
            byte[] kemPriv;
            byte[] xPriv;
            try
            {
                return CreateFreshReceiverKeyBundleInternal(
                    pinnedSenderMlDsaPubBase64,
                    pinnedSenderFingerprintHex,
                    out kemPriv,
                    out xPriv);
            }
            finally
            {
                // Caller owns Base64 fields inside DTO for unit-test verification
            }
        }

        private static PqcRemoteReceiverKeyBundleDto CreateFreshReceiverKeyBundleInternal(
            string senderPubBase64,
            string senderFpHex,
            out byte[] rawKemPrivOut,
            out byte[] rawXPrivOut)
        {
            SecureRandom rng = CreateSeededRandom();
            MLKemKeyPairGenerator kemGen = new MLKemKeyPairGenerator();
            kemGen.Init(new MLKemKeyGenerationParameters(rng, MLKemParameters.ml_kem_1024));
            AsymmetricCipherKeyPair kemKp = kemGen.GenerateKeyPair();
            byte[] kemPub = ((MLKemPublicKeyParameters)kemKp.Public).GetEncoded();
            rawKemPrivOut = ((MLKemPrivateKeyParameters)kemKp.Private).GetEncoded();

            X25519PrivateKeyParameters xPriv = new X25519PrivateKeyParameters(rng);
            X25519PublicKeyParameters xPub = xPriv.GeneratePublicKey();
            rawXPrivOut = xPriv.GetEncoded();
            byte[] xPubBytes = xPub.GetEncoded();

            return new PqcRemoteReceiverKeyBundleDto
            {
                SchemaVersion = 1,
                GeneratedUtcIso = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture),
                SuiteId = ProtocolSuiteId,
                ReceiverMlKem1024PublicKeyBase64 = Convert.ToBase64String(kemPub),
                ReceiverMlKem1024PrivateKeyBase64 = Convert.ToBase64String(rawKemPrivOut),
                ReceiverX25519PublicKeyBase64 = Convert.ToBase64String(xPubBytes),
                ReceiverX25519PrivateKeyBase64 = Convert.ToBase64String(rawXPrivOut),
                PinnedSenderMlDsa87PublicKeyBase64 = senderPubBase64 ?? "",
                PinnedSenderMlDsa87FingerprintSha256Hex = senderFpHex ?? ""
            };
        }

        public void EnqueueLiveLogLine(string streamName, string line)
        {
            if (_disposed || string.IsNullOrEmpty(line)) return;
            bool shouldWake = false;
            lock (_sync)
            {
                if (_policy == null || !_policy.RemoteLoggingEnabled) return;
                while (_eventQueue.Count >= MaxQueuedLogEvents)
                {
                    _eventQueue.Dequeue();
                    _droppedQueueEvents++;
                }
                _eventQueue.Enqueue(new QueuedLogEntry
                {
                    StreamName = streamName ?? "winsecurepc-app.log",
                    Line = line,
                    QueuedUtcIso = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture)
                });
                if (_eventQueue.Count >= Math.Max(10, _policy.RemoteMaxBatchEvents))
                {
                    shouldWake = true;
                }
            }
            if (shouldWake) _wakeSignal.Set();
        }

        public void EnqueueRotatedArchive(string archiveFilePath, string streamName)
        {
            if (_disposed || string.IsNullOrWhiteSpace(archiveFilePath)) return;
            lock (_sync)
            {
                if (_policy == null || !_policy.RemoteArchiveEnabled) return;
                if (_archiveQueue.Count >= 64) _archiveQueue.Dequeue();
                _archiveQueue.Enqueue(new KeyValuePair<string, string>(archiveFilePath, streamName ?? Path.GetFileName(archiveFilePath)));
            }
            _wakeSignal.Set();
        }

        public PqcRemoteLogStatusInfo GetStatusSnapshot()
        {
            lock (_sync)
            {
                bool active = _policy != null && (_policy.RemoteLoggingEnabled || _policy.RemoteArchiveEnabled);
                string badge = "DISABLED";
                if (active)
                {
                    if (!string.IsNullOrEmpty(_lastErrorSummary)) badge = "DEGRADED";
                    else if (_batchesSent > 0 || _archivesSent > 0) badge = "ACTIVE · PQC+PFS VERIFIED";
                    else badge = "ARMED · READY";
                }

                return new PqcRemoteLogStatusInfo
                {
                    ProtocolSuite = "X25519 + ML-KEM-1024 -> HKDF-SHA-512 -> AES-256-GCM + ML-DSA-87 (Per-Batch PFS)",
                    TransportSuite = "HTTPS TLS 1.3 / TLS 1.2 ECDHE (Strict Cert & No-Redirect)",
                    StateBadge = badge,
                    BatchesSent = _batchesSent,
                    ArchivesSent = _archivesSent,
                    EventsSent = _eventsSent,
                    FailedDeliveries = _failedDeliveries,
                    DroppedQueueEvents = _droppedQueueEvents,
                    QueuedEvents = _eventQueue.Count + _archiveQueue.Count,
                    LastDeliveryUtcIso = _lastDeliveryUtcIso,
                    LastErrorSummary = _lastErrorSummary,
                    SenderMlDsa87PublicKeyFingerprintHex = _senderPubFingerprintHex
                };
            }
        }

        public bool TestRemoteConnectionNow(SoftwareLogPolicyConfig overridePolicy, bool allowLoopbackForTest, out string diagnosticMessage)
        {
            SoftwareLogPolicyConfig cfg;
            lock (_sync)
            {
                cfg = overridePolicy != null ? overridePolicy.Clone() : (_policy != null ? _policy.Clone() : new SoftwareLogPolicyConfig());
            }

            Uri targetUri;
            if (!InputSecurityGuard.TryValidateSafeRemoteLogHttpsEndpoint(cfg.RemoteEndpointUrl, allowLoopbackForTest, true, out targetUri, out diagnosticMessage))
            {
                return false;
            }

            if (!TryValidateRecipientPublicKeys(
                cfg.RemoteRecipientMlKem1024PublicKeyBase64,
                cfg.RemoteRecipientX25519PublicKeyBase64,
                out diagnosticMessage))
            {
                return false;
            }

            try
            {
                string probePayload = _json.Serialize(new Dictionary<string, object>
                {
                    { "probe", "WSPC_PQC_PFS_LINK_VERIFY" },
                    { "utc", DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture) },
                    { "version", AppConstants.Version }
                });
                PqcPfsLogBatchEnvelopeDto env = SealPayloadWithEphemeralPfs(
                    "DIAGNOSTIC_PROBE",
                    "pqc-pfs-probe",
                    1,
                    Encoding.UTF8.GetBytes(probePayload),
                    false,
                    cfg.RemoteRecipientMlKem1024PublicKeyBase64,
                    cfg.RemoteRecipientX25519PublicKeyBase64);

                string wireJson = _json.Serialize(env);
                string sendErr;
                if (!TransmitHttpsEnvelope(targetUri, wireJson, out sendErr))
                {
                    lock (_sync)
                    {
                        _failedDeliveries++;
                        _lastErrorSummary = sendErr;
                    }
                    diagnosticMessage = "PQC+PFS envelope sealed cleanly, but HTTPS delivery failed: " + sendErr;
                    return false;
                }

                lock (_sync)
                {
                    _batchesSent++;
                    _lastDeliveryUtcIso = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture);
                    _lastErrorSummary = "";
                }
                diagnosticMessage = "PQC + Ephemeral PFS diagnostic batch sealed (X25519 + ML-KEM-1024 + AES-256-GCM + ML-DSA-87) and delivered to " + targetUri.Host + ".";
                return true;
            }
            catch (Exception ex)
            {
                diagnosticMessage = "PQC+PFS probe failed: " + ex.Message;
                return false;
            }
        }

        public PqcPfsLogBatchEnvelopeDto SealPayloadWithEphemeralPfs(
            string payloadKind,
            string streamName,
            int eventCount,
            byte[] rawPayloadBytes,
            bool payloadAlreadyGzipped,
            string recipientMlKem1024PubBase64,
            string recipientX25519PubBase64)
        {
            byte[] dummyKey;
            return SealPayloadWithEphemeralPfsInternal(
                payloadKind,
                streamName,
                eventCount,
                rawPayloadBytes,
                payloadAlreadyGzipped,
                recipientMlKem1024PubBase64,
                recipientX25519PubBase64,
                false,
                out dummyKey);
        }

        internal PqcPfsLogBatchEnvelopeDto SealPayloadWithEphemeralPfsInternal(
            string payloadKind,
            string streamName,
            int eventCount,
            byte[] rawPayloadBytes,
            bool payloadAlreadyGzipped,
            string recipientMlKem1024PubBase64,
            string recipientX25519PubBase64,
            bool exportDerivedKeyForUnitTestPfsProofOnly,
            out byte[] exportedKeyCopyForTest)
        {
            exportedKeyCopyForTest = null;
            if (rawPayloadBytes == null) throw new ArgumentNullException("rawPayloadBytes");

            byte[] ephSkRaw = null;
            byte[] ssX25519 = null;
            byte[] ssMlKem = null;
            byte[] ikm = null;
            byte[] batchKey32 = null;
            byte[] gzBytes = null;

            try
            {
                SecureRandom rng = CreateSeededRandom();
                long seq = Interlocked.Increment(ref _batchSeq);
                string sentIso = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture);

                // 1. Fresh single-use ephemeral X25519 key agreement (Classical PFS leg)
                byte[] recXBytes = Convert.FromBase64String(recipientX25519PubBase64.Trim());
                X25519PublicKeyParameters recXPub = new X25519PublicKeyParameters(recXBytes, 0);
                X25519PrivateKeyParameters ephXSk = new X25519PrivateKeyParameters(rng);
                ephSkRaw = ephXSk.GetEncoded();
                byte[] ephXPubBytes = ephXSk.GeneratePublicKey().GetEncoded();

                X25519Agreement xAgree = new X25519Agreement();
                xAgree.Init(ephXSk);
                ssX25519 = new byte[xAgree.AgreementSize];
                xAgree.CalculateAgreement(recXPub, ssX25519, 0);
                if (IsAllZeroBuffer(ssX25519))
                {
                    throw new CryptographicException("Rejected low-order X25519 shared secret.");
                }

                // 2. Fresh single-use randomized FIPS 203 ML-KEM-1024 encapsulation (Post-Quantum PFS leg)
                byte[] recKemBytes = Convert.FromBase64String(recipientMlKem1024PubBase64.Trim());
                MLKemPublicKeyParameters recKemPub = MLKemPublicKeyParameters.FromEncoding(MLKemParameters.ml_kem_1024, recKemBytes);
                MLKemEncapsulator kemEnc = new MLKemEncapsulator(MLKemParameters.ml_kem_1024);
                kemEnc.Init(new ParametersWithRandom(recKemPub, rng));
                byte[] ctMlKem = new byte[kemEnc.EncapsulationLength];
                ssMlKem = new byte[kemEnc.SecretLength];
                kemEnc.Encapsulate(ctMlKem, 0, ctMlKem.Length, ssMlKem, 0, ssMlKem.Length);

                // 3. Domain-separated HKDF-SHA-512 combining both ephemeral shared secrets and public transcript hash
                ikm = new byte[ssX25519.Length + ssMlKem.Length];
                Buffer.BlockCopy(ssX25519, 0, ikm, 0, ssX25519.Length);
                Buffer.BlockCopy(ssMlKem, 0, ikm, ssX25519.Length, ssMlKem.Length);

                byte[] salt32 = GenerateRandomBytes(32);
                string pubTranscriptHash = ComputeSha512Hex(ephXPubBytes, ctMlKem);
                string cleanKind = string.IsNullOrEmpty(payloadKind) ? "LOG_BATCH" : payloadKind;
                string cleanStream = string.IsNullOrEmpty(streamName) ? "all" : streamName;
                byte[] infoBytes = Encoding.UTF8.GetBytes(
                    string.Format(CultureInfo.InvariantCulture, "WSPC-PQC-PFS-V1|{0}|{1}|{2}|{3}", seq, cleanKind, cleanStream, pubTranscriptHash));

                batchKey32 = new byte[32];
                HkdfBytesGenerator hkdf = new HkdfBytesGenerator(new Sha512Digest());
                hkdf.Init(new HkdfParameters(ikm, salt32, infoBytes));
                hkdf.GenerateBytes(batchKey32, 0, batchKey32.Length);

                if (exportDerivedKeyForUnitTestPfsProofOnly)
                {
                    exportedKeyCopyForTest = new byte[32];
                    Buffer.BlockCopy(batchKey32, 0, exportedKeyCopyForTest, 0, 32);
                }

                // 4. GZip payload (unless rotated .gz archive is already compressed) & seal with CNG AES-256-GCM
                gzBytes = payloadAlreadyGzipped ? rawPayloadBytes : CompressGzipBytes(rawPayloadBytes);
                string senderFp;
                lock (_sync) { senderFp = _senderPubFingerprintHex; }

                string aadContext = string.Format(
                    CultureInfo.InvariantCulture,
                    "{0}|{1}|{2}|{3}|{4}|{5}|{6}",
                    ProtocolSuiteId,
                    seq,
                    cleanKind,
                    cleanStream,
                    sentIso,
                    senderFp,
                    pubTranscriptHash);

                byte[] nonce12;
                byte[] tag16;
                byte[] cipherBytes = CngAesGcm.Encrypt(batchKey32, gzBytes, Encoding.UTF8.GetBytes(aadContext), out nonce12, out tag16);

                PqcPfsLogBatchEnvelopeDto env = new PqcPfsLogBatchEnvelopeDto
                {
                    SchemaVersion = 1,
                    SuiteId = ProtocolSuiteId,
                    PayloadKind = cleanKind,
                    StreamName = cleanStream,
                    BatchSequence = seq,
                    EventCount = eventCount,
                    SentUtcIso = sentIso,
                    SenderKeyFingerprintSha256Hex = senderFp,
                    EphemeralX25519PubBase64 = Convert.ToBase64String(ephXPubBytes),
                    MlKem1024CiphertextBase64 = Convert.ToBase64String(ctMlKem),
                    HkdfSaltBase64 = Convert.ToBase64String(salt32),
                    AesGcmNonceBase64 = Convert.ToBase64String(nonce12),
                    AesGcmTagBase64 = Convert.ToBase64String(tag16),
                    AadContext = aadContext,
                    GzipCiphertextBase64 = Convert.ToBase64String(cipherBytes),
                    MlDsa87SignatureBase64 = ""
                };

                // 5. Sign complete envelope transcript with FIPS 204 ML-DSA-87
                byte[] sigTranscript = BuildEnvelopeSigningTranscript(env);
                env.MlDsa87SignatureBase64 = Convert.ToBase64String(SignWithSenderMlDsa87(sigTranscript));
                return env;
            }
            finally
            {
                // Immediate ephemeral secret zeroization guarantees Perfect Forward Secrecy
                if (ephSkRaw != null) SecureMemoryVault.ZeroBytes(ephSkRaw);
                if (ssX25519 != null) SecureMemoryVault.ZeroBytes(ssX25519);
                if (ssMlKem != null) SecureMemoryVault.ZeroBytes(ssMlKem);
                if (ikm != null) SecureMemoryVault.ZeroBytes(ikm);
                if (batchKey32 != null) SecureMemoryVault.ZeroBytes(batchKey32);
            }
        }

        public static bool TryVerifyAndOpenBatchOnReceiver(
            PqcPfsLogBatchEnvelopeDto env,
            string receiverMlKem1024PrivBase64,
            string receiverX25519PrivBase64,
            string pinnedSenderMlDsa87PubBase64,
            bool decompressGzipPayload,
            out byte[] openedPayloadBytes,
            out string errorMessage)
        {
            openedPayloadBytes = null;
            errorMessage = "";
            if (env == null || env.SchemaVersion != 1 || !string.Equals(env.SuiteId, ProtocolSuiteId, StringComparison.Ordinal))
            {
                errorMessage = "Unsupported or missing PQC+PFS batch envelope header.";
                return false;
            }

            byte[] kemPrivRaw = null;
            byte[] xPrivRaw = null;
            byte[] ssX25519 = null;
            byte[] ssMlKem = null;
            byte[] ikm = null;
            byte[] batchKey32 = null;

            try
            {
                // 1. Authenticate sender FIPS 204 ML-DSA-87 signature BEFORE any decapsulation
                byte[] senderPubRaw = Convert.FromBase64String((pinnedSenderMlDsa87PubBase64 ?? "").Trim());
                MLDsaPublicKeyParameters senderPub = MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_87, senderPubRaw);
                byte[] sigBytes = Convert.FromBase64String(env.MlDsa87SignatureBase64 ?? "");
                byte[] sigTranscript = BuildEnvelopeSigningTranscript(env);

                MLDsaSigner verifier = new MLDsaSigner(MLDsaParameters.ml_dsa_87, true);
                verifier.Init(false, senderPub);
                verifier.BlockUpdate(sigTranscript, 0, sigTranscript.Length);
                if (!verifier.VerifySignature(sigBytes))
                {
                    errorMessage = "ML-DSA-87 post-quantum sender signature verification failed.";
                    return false;
                }

                // 2. Reconstruct & verify canonical AAD binding
                byte[] ephXPubBytes = Convert.FromBase64String(env.EphemeralX25519PubBase64 ?? "");
                byte[] ctMlKem = Convert.FromBase64String(env.MlKem1024CiphertextBase64 ?? "");
                if (ephXPubBytes.Length != 32 || IsAllZeroBuffer(ephXPubBytes))
                {
                    errorMessage = "Invalid ephemeral X25519 public key.";
                    return false;
                }

                string pubTranscriptHash = ComputeSha512Hex(ephXPubBytes, ctMlKem);
                string expectedAad = string.Format(
                    CultureInfo.InvariantCulture,
                    "{0}|{1}|{2}|{3}|{4}|{5}|{6}",
                    ProtocolSuiteId,
                    env.BatchSequence,
                    env.PayloadKind ?? "",
                    env.StreamName ?? "",
                    env.SentUtcIso ?? "",
                    env.SenderKeyFingerprintSha256Hex ?? "",
                    pubTranscriptHash);
                if (!string.Equals(expectedAad, env.AadContext ?? "", StringComparison.Ordinal))
                {
                    errorMessage = "Envelope AAD context binding mismatch.";
                    return false;
                }

                // 3. Decapsulate X25519 + ML-KEM-1024
                xPrivRaw = Convert.FromBase64String(receiverX25519PrivBase64.Trim());
                X25519PrivateKeyParameters recXPriv = new X25519PrivateKeyParameters(xPrivRaw, 0);
                X25519PublicKeyParameters ephXPub = new X25519PublicKeyParameters(ephXPubBytes, 0);
                X25519Agreement xAgree = new X25519Agreement();
                xAgree.Init(recXPriv);
                ssX25519 = new byte[xAgree.AgreementSize];
                xAgree.CalculateAgreement(ephXPub, ssX25519, 0);
                if (IsAllZeroBuffer(ssX25519))
                {
                    errorMessage = "Rejected low-order X25519 shared secret.";
                    return false;
                }

                kemPrivRaw = Convert.FromBase64String(receiverMlKem1024PrivBase64.Trim());
                MLKemPrivateKeyParameters recKemPriv = MLKemPrivateKeyParameters.FromEncoding(MLKemParameters.ml_kem_1024, kemPrivRaw);
                MLKemDecapsulator kemDec = new MLKemDecapsulator(MLKemParameters.ml_kem_1024);
                kemDec.Init(recKemPriv);
                if (ctMlKem.Length != kemDec.EncapsulationLength)
                {
                    errorMessage = "Invalid ML-KEM-1024 ciphertext size.";
                    return false;
                }
                ssMlKem = new byte[kemDec.SecretLength];
                kemDec.Decapsulate(ctMlKem, 0, ctMlKem.Length, ssMlKem, 0, ssMlKem.Length);

                ikm = new byte[ssX25519.Length + ssMlKem.Length];
                Buffer.BlockCopy(ssX25519, 0, ikm, 0, ssX25519.Length);
                Buffer.BlockCopy(ssMlKem, 0, ikm, ssX25519.Length, ssMlKem.Length);

                byte[] salt32 = Convert.FromBase64String(env.HkdfSaltBase64 ?? "");
                byte[] infoBytes = Encoding.UTF8.GetBytes(
                    string.Format(CultureInfo.InvariantCulture, "WSPC-PQC-PFS-V1|{0}|{1}|{2}|{3}", env.BatchSequence, env.PayloadKind, env.StreamName, pubTranscriptHash));

                batchKey32 = new byte[32];
                HkdfBytesGenerator hkdf = new HkdfBytesGenerator(new Sha512Digest());
                hkdf.Init(new HkdfParameters(ikm, salt32, infoBytes));
                hkdf.GenerateBytes(batchKey32, 0, batchKey32.Length);

                byte[] gzPlain;
                if (!CngAesGcm.TryDecrypt(
                    batchKey32,
                    Convert.FromBase64String(env.AesGcmNonceBase64 ?? ""),
                    Convert.FromBase64String(env.GzipCiphertextBase64 ?? ""),
                    Convert.FromBase64String(env.AesGcmTagBase64 ?? ""),
                    Encoding.UTF8.GetBytes(env.AadContext),
                    out gzPlain) || gzPlain == null)
                {
                    errorMessage = "AES-256-GCM authenticated decryption failed (key or ciphertext tamper rejected).";
                    return false;
                }

                openedPayloadBytes = decompressGzipPayload ? DecompressGzipBytesBounded(gzPlain, MaxArchiveUploadBytes) : gzPlain;
                return true;
            }
            catch (Exception ex)
            {
                errorMessage = "PQC+PFS envelope open failed: " + ex.Message;
                return false;
            }
            finally
            {
                if (kemPrivRaw != null) SecureMemoryVault.ZeroBytes(kemPrivRaw);
                if (xPrivRaw != null) SecureMemoryVault.ZeroBytes(xPrivRaw);
                if (ssX25519 != null) SecureMemoryVault.ZeroBytes(ssX25519);
                if (ssMlKem != null) SecureMemoryVault.ZeroBytes(ssMlKem);
                if (ikm != null) SecureMemoryVault.ZeroBytes(ikm);
                if (batchKey32 != null) SecureMemoryVault.ZeroBytes(batchKey32);
            }
        }

        private void StartBackgroundWorker()
        {
            _workerThread = new Thread(WorkerLoop)
            {
                IsBackground = true,
                Name = "WSPC-PqcPfsLogForwarder"
            };
            _workerThread.Start();
        }

        private void WorkerLoop()
        {
            while (!_disposed)
            {
                int waitMs = 15000;
                lock (_sync)
                {
                    if (_policy != null)
                    {
                        waitMs = Math.Max(5, _policy.RemoteBatchIntervalSeconds) * 1000;
                    }
                }

                _wakeSignal.WaitOne(waitMs);
                if (_disposed) break;

                try
                {
                    DrainPendingBatchesOnce();
                }
                catch { }
            }
        }

        private void DrainPendingBatchesOnce()
        {
            SoftwareLogPolicyConfig cfg;
            List<QueuedLogEntry> batchEvents = null;
            List<KeyValuePair<string, string>> pendingArchives = null;

            lock (_sync)
            {
                if (_policy == null || (!_policy.RemoteLoggingEnabled && !_policy.RemoteArchiveEnabled))
                {
                    return;
                }
                cfg = _policy.Clone();

                if (cfg.RemoteLoggingEnabled && _eventQueue.Count > 0)
                {
                    int take = Math.Min(_eventQueue.Count, Math.Max(10, cfg.RemoteMaxBatchEvents));
                    batchEvents = new List<QueuedLogEntry>(take);
                    for (int i = 0; i < take; i++) batchEvents.Add(_eventQueue.Dequeue());
                }

                if (cfg.RemoteArchiveEnabled && _archiveQueue.Count > 0)
                {
                    pendingArchives = new List<KeyValuePair<string, string>>(_archiveQueue.Count);
                    while (_archiveQueue.Count > 0) pendingArchives.Add(_archiveQueue.Dequeue());
                }
            }

            if ((batchEvents == null || batchEvents.Count == 0) &&
                (pendingArchives == null || pendingArchives.Count == 0))
            {
                return;
            }

            bool allowLoopback = false;
            lock (_sync) { allowLoopback = _customTransportHookForTests != null; }

            Uri targetUri;
            string urlErr;
            if (!InputSecurityGuard.TryValidateSafeRemoteLogHttpsEndpoint(cfg.RemoteEndpointUrl, allowLoopback, true, out targetUri, out urlErr))
            {
                lock (_sync)
                {
                    _failedDeliveries++;
                    _lastErrorSummary = urlErr;
                }
                return;
            }

            string keyErr;
            if (!TryValidateRecipientPublicKeys(cfg.RemoteRecipientMlKem1024PublicKeyBase64, cfg.RemoteRecipientX25519PublicKeyBase64, out keyErr))
            {
                lock (_sync)
                {
                    _failedDeliveries++;
                    _lastErrorSummary = keyErr;
                }
                return;
            }

            if (batchEvents != null && batchEvents.Count > 0)
            {
                StringBuilder sb = new StringBuilder(batchEvents.Count * 160);
                for (int i = 0; i < batchEvents.Count; i++)
                {
                    QueuedLogEntry e = batchEvents[i];
                    sb.Append(_json.Serialize(new Dictionary<string, string>
                    {
                        { "utc", e.QueuedUtcIso },
                        { "stream", e.StreamName },
                        { "line", e.Line }
                    }));
                    sb.Append('\n');
                }

                PqcPfsLogBatchEnvelopeDto env = SealPayloadWithEphemeralPfs(
                    "LIVE_LOG_BATCH",
                    "multi-stream",
                    batchEvents.Count,
                    Encoding.UTF8.GetBytes(sb.ToString()),
                    false,
                    cfg.RemoteRecipientMlKem1024PublicKeyBase64,
                    cfg.RemoteRecipientX25519PublicKeyBase64);

                string txErr;
                if (TransmitHttpsEnvelope(targetUri, _json.Serialize(env), out txErr))
                {
                    lock (_sync)
                    {
                        _batchesSent++;
                        _eventsSent += batchEvents.Count;
                        _lastDeliveryUtcIso = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture);
                        _lastErrorSummary = "";
                    }
                }
                else
                {
                    lock (_sync)
                    {
                        _failedDeliveries++;
                        _lastErrorSummary = txErr;
                    }
                }
            }

            if (pendingArchives != null)
            {
                for (int i = 0; i < pendingArchives.Count; i++)
                {
                    string archPath = pendingArchives[i].Key;
                    string streamName = pendingArchives[i].Value;
                    try
                    {
                        if (!File.Exists(archPath)) continue;
                        FileInfo fi = new FileInfo(archPath);
                        if (fi.Length <= 0 || fi.Length > MaxArchiveUploadBytes) continue;

                        byte[] archBytes = File.ReadAllBytes(archPath);
                        bool isGz = archPath.EndsWith(".gz", StringComparison.OrdinalIgnoreCase);
                        PqcPfsLogBatchEnvelopeDto env = SealPayloadWithEphemeralPfs(
                            "ROTATED_ARCHIVE_GZ",
                            streamName,
                            1,
                            archBytes,
                            isGz,
                            cfg.RemoteRecipientMlKem1024PublicKeyBase64,
                            cfg.RemoteRecipientX25519PublicKeyBase64);

                        string txErr;
                        if (TransmitHttpsEnvelope(targetUri, _json.Serialize(env), out txErr))
                        {
                            lock (_sync)
                            {
                                _archivesSent++;
                                _lastDeliveryUtcIso = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture);
                                _lastErrorSummary = "";
                            }
                        }
                        else
                        {
                            lock (_sync)
                            {
                                _failedDeliveries++;
                                _lastErrorSummary = txErr;
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        lock (_sync)
                        {
                            _failedDeliveries++;
                            _lastErrorSummary = ex.Message;
                        }
                    }
                }
            }
        }

        private bool TransmitHttpsEnvelope(Uri targetUri, string jsonBody, out string errorMessage)
        {
            errorMessage = "";
            Func<Uri, string, bool> customHook = null;
            lock (_sync) { customHook = _customTransportHookForTests; }
            if (customHook != null)
            {
                bool ok = customHook(targetUri, jsonBody);
                if (!ok) errorMessage = "Simulated receiver rejected payload.";
                return ok;
            }

            try
            {
                // Enforce TLS 1.2 ECDHE and TLS 1.3 (0x3000 = 12288 on Windows 10/11 Schannel) for Transport PFS
                try
                {
                    ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12 | (SecurityProtocolType)12288;
                }
                catch
                {
                    ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
                }

                byte[] bodyBytes = Encoding.UTF8.GetBytes(jsonBody);
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(targetUri);
                req.Method = "POST";
                req.ContentType = "application/x-wspc-pqc-pfs+json; charset=utf-8";
                req.Accept = "application/json";
                req.AllowAutoRedirect = false;
                req.KeepAlive = false;
                req.Timeout = 8000;
                req.ReadWriteTimeout = 8000;
                req.UserAgent = "WinSecurePC-PqcPfsShipper/" + AppConstants.Version;
                req.Headers["X-WSPC-PQC-Suite"] = ProtocolSuiteId;
                req.ContentLength = bodyBytes.Length;

                using (Stream reqStream = req.GetRequestStream())
                {
                    reqStream.Write(bodyBytes, 0, bodyBytes.Length);
                }

                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                {
                    int code = (int)resp.StatusCode;
                    if (code >= 200 && code < 300)
                    {
                        return true;
                    }
                    errorMessage = "Remote logging server returned HTTP " + code + ".";
                    return false;
                }
            }
            catch (WebException wex)
            {
                HttpWebResponse errResp = wex.Response as HttpWebResponse;
                if (errResp != null)
                {
                    errorMessage = "Remote logging server HTTP " + ((int)errResp.StatusCode) + " (" + errResp.StatusDescription + ").";
                }
                else
                {
                    errorMessage = wex.Message;
                }
                return false;
            }
            catch (Exception ex)
            {
                errorMessage = ex.Message;
                return false;
            }
        }

        private void InitializeSenderSigningKey()
        {
            lock (_sync)
            {
                if (!Directory.Exists(_keysDir)) Directory.CreateDirectory(_keysDir);

                if (File.Exists(_senderMlDsaPubPath) && File.Exists(_senderMlDsaPrivPath))
                {
                    try
                    {
                        byte[] pub = File.ReadAllBytes(_senderMlDsaPubPath);
                        byte[] wrappedPriv = File.ReadAllBytes(_senderMlDsaPrivPath);
                        byte[] priv = ProtectedData.Unprotect(wrappedPriv, Encoding.UTF8.GetBytes("WSPC-REMOTE-LOG-MLDSA87-V1"), DataProtectionScope.LocalMachine);
                        MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_87, pub);
                        MLDsaPrivateKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_87, priv);
                        _senderMlDsaPubBytes = pub;
                        _senderMlDsaPrivBytes = priv;
                        _senderPubFingerprintHex = ComputeSha256Hex(pub);
                        return;
                    }
                    catch { }
                }

                SecureRandom rng = CreateSeededRandom();
                MLDsaKeyPairGenerator gen = new MLDsaKeyPairGenerator();
                gen.Init(new MLDsaKeyGenerationParameters(rng, MLDsaParameters.ml_dsa_87));
                AsymmetricCipherKeyPair kp = gen.GenerateKeyPair();

                _senderMlDsaPubBytes = ((MLDsaPublicKeyParameters)kp.Public).GetEncoded();
                _senderMlDsaPrivBytes = ((MLDsaPrivateKeyParameters)kp.Private).GetEncoded();
                _senderPubFingerprintHex = ComputeSha256Hex(_senderMlDsaPubBytes);

                byte[] dpapiPriv = ProtectedData.Protect(
                    _senderMlDsaPrivBytes,
                    Encoding.UTF8.GetBytes("WSPC-REMOTE-LOG-MLDSA87-V1"),
                    DataProtectionScope.LocalMachine);
                File.WriteAllBytes(_senderMlDsaPubPath, _senderMlDsaPubBytes);
                File.WriteAllBytes(_senderMlDsaPrivPath, dpapiPriv);
            }
        }

        private byte[] SignWithSenderMlDsa87(byte[] transcript)
        {
            byte[] privCopy;
            lock (_sync)
            {
                privCopy = new byte[_senderMlDsaPrivBytes.Length];
                Buffer.BlockCopy(_senderMlDsaPrivBytes, 0, privCopy, 0, privCopy.Length);
            }
            try
            {
                MLDsaPrivateKeyParameters privParams = MLDsaPrivateKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_87, privCopy);
                MLDsaSigner signer = new MLDsaSigner(MLDsaParameters.ml_dsa_87, true);
                signer.Init(true, privParams);
                signer.BlockUpdate(transcript, 0, transcript.Length);
                return signer.GenerateSignature();
            }
            finally
            {
                SecureMemoryVault.ZeroBytes(privCopy);
            }
        }

        private static byte[] BuildEnvelopeSigningTranscript(PqcPfsLogBatchEnvelopeDto env)
        {
            string s = string.Format(
                CultureInfo.InvariantCulture,
                "WSPC-PQC-LOG-SIG-V1|{0}|{1}|{2}|{3}|{4}|{5}|{6}|{7}|{8}|{9}|{10}|{11}|{12}|{13}",
                env.SchemaVersion,
                env.SuiteId ?? "",
                env.PayloadKind ?? "",
                env.StreamName ?? "",
                env.BatchSequence,
                env.EventCount,
                env.SentUtcIso ?? "",
                env.SenderKeyFingerprintSha256Hex ?? "",
                env.EphemeralX25519PubBase64 ?? "",
                env.MlKem1024CiphertextBase64 ?? "",
                env.HkdfSaltBase64 ?? "",
                env.AesGcmNonceBase64 ?? "",
                env.AesGcmTagBase64 ?? "",
                env.GzipCiphertextBase64 ?? "");
            return Encoding.UTF8.GetBytes(s);
        }

        private static byte[] CompressGzipBytes(byte[] raw)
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

        private static byte[] DecompressGzipBytesBounded(byte[] gzBytes, int maxOutputBytes)
        {
            using (MemoryStream inMs = new MemoryStream(gzBytes))
            using (GZipStream gz = new GZipStream(inMs, CompressionMode.Decompress))
            using (MemoryStream outMs = new MemoryStream())
            {
                byte[] buf = new byte[16384];
                int total = 0;
                while (true)
                {
                    int n = gz.Read(buf, 0, buf.Length);
                    if (n <= 0) break;
                    total += n;
                    if (total > maxOutputBytes)
                    {
                        throw new InvalidDataException("Decompressed PQC+PFS log payload exceeded maximum allowed byte bound.");
                    }
                    outMs.Write(buf, 0, n);
                }
                return outMs.ToArray();
            }
        }

        private static SecureRandom CreateSeededRandom()
        {
            SecureRandom sr = new SecureRandom();
            sr.SetSeed(GenerateRandomBytes(64));
            return sr;
        }

        private static byte[] GenerateRandomBytes(int length)
        {
            byte[] b = new byte[length];
            using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
            {
                rng.GetBytes(b);
            }
            return b;
        }

        private static bool IsAllZeroBuffer(byte[] buf)
        {
            if (buf == null || buf.Length == 0) return true;
            int acc = 0;
            for (int i = 0; i < buf.Length; i++) acc |= buf[i];
            return acc == 0;
        }

        private static string ComputeSha256Hex(byte[] data)
        {
            using (SHA256 sha = SHA256.Create())
            {
                byte[] h = sha.ComputeHash(data);
                StringBuilder sb = new StringBuilder(64);
                for (int i = 0; i < h.Length; i++) sb.Append(h[i].ToString("x2", CultureInfo.InvariantCulture));
                return sb.ToString();
            }
        }

        private static string ComputeSha512Hex(byte[] partA, byte[] partB)
        {
            byte[] joined = new byte[partA.Length + partB.Length];
            Buffer.BlockCopy(partA, 0, joined, 0, partA.Length);
            Buffer.BlockCopy(partB, 0, joined, partA.Length, partB.Length);
            using (SHA512 sha = SHA512.Create())
            {
                byte[] h = sha.ComputeHash(joined);
                StringBuilder sb = new StringBuilder(128);
                for (int i = 0; i < h.Length; i++) sb.Append(h[i].ToString("x2", CultureInfo.InvariantCulture));
                return sb.ToString();
            }
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            try { _wakeSignal.Set(); } catch { }
            lock (_sync)
            {
                if (_senderMlDsaPrivBytes != null)
                {
                    SecureMemoryVault.ZeroBytes(_senderMlDsaPrivBytes);
                }
            }
        }
    }
}

using System;
using System.Globalization;
using System.IO;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Web.Script.Serialization;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.EC;
using Org.BouncyCastle.Security;

namespace WinSecurePC.Core
{
    public sealed class PqcHybridDatabaseEnvelopeDto
    {
        public int SchemaVersion { get; set; }
        public string DatabaseDomain { get; set; }
        public string AlgorithmSuite { get; set; }
        public string SignatureAlgorithm { get; set; }
        public string SealedUtcIso { get; set; }
        public string SeedFingerprintSha256Hex { get; set; }
        public string MlKem1024CiphertextBase64 { get; set; }
        public string EphemeralP384PublicKeyBase64 { get; set; }
        public string HkdfSaltBase64 { get; set; }
        public string AesGcmNonceBase64 { get; set; }
        public string AesGcmTagBase64 { get; set; }
        public string AadText { get; set; }
        public string CiphertextBase64 { get; set; }
        public string MlDsa87SignatureBase64 { get; set; }
    }

    internal sealed class PqcSeedWrapEnvelopeDto
    {
        public int SchemaVersion { get; set; }
        public string DatabaseDomain { get; set; }
        public string CreatedUtcIso { get; set; }
        public string SeedSha256FingerprintHex { get; set; }
        public string MlKem1024CiphertextBase64 { get; set; }
        public string EphemeralP384PublicKeyBase64 { get; set; }
        public string DpapiEntropyBase64 { get; set; }
        public string HkdfSaltBase64 { get; set; }
        public string AesGcmNonceBase64 { get; set; }
        public string AesGcmTagBase64 { get; set; }
        public string AadText { get; set; }
        public string WrappedSeedCiphertextBase64 { get; set; }
        public string MlDsa87SignatureBase64 { get; set; }
    }

    /// <summary>
    /// Independent Post-Quantum Encrypted Database Store (CNSA 2.0 / NIST FIPS 203 &amp; FIPS 204):
    /// - Physically isolates a single logical database (such as the PQC User Directory DB or the PQC Password &amp; Verifier DB)
    ///   with its own dedicated ML-KEM-1024 keypair, dedicated ECDH-P384 keypair, dedicated ML-DSA-87 signing keypair,
    ///   and its own independent 32-byte SHA-256 CSPRNG random seed pinned in SecureMemoryVault.
    /// - Encrypts every record bundle with Hybrid P-384 + ML-KEM-1024 + SHA-256 Seed -> HKDF-SHA-384 -> AES-256-GCM + ML-DSA-87.
    /// - Also provides zero-bias Dual Elliptic-Curve (NIST P-384 + P-521 ECDH + CSPRNG + SHA-512/HMAC-SHA-512) 120-letter Super Admin recovery key generation.
    /// </summary>
    public sealed class PqcIsolatedDatabaseVault
    {
        public const string CurrentAlgorithmSuite = "P384-MLKEM1024-SHA256SEED-HKDF384-AES256GCM";
        public const string CurrentSignatureSuite = "ML-DSA-87";

        private readonly object _ioLock = new object();
        private readonly string _dbDomain;
        private readonly string _dataDir;
        private readonly string _keysDir;
        private readonly string _dbFilePath;
        private readonly string _seedEnvelopePath;
        private readonly string _kemPrivPath;
        private readonly string _kemPubPath;
        private readonly string _ecPrivPath;
        private readonly string _ecPubPath;
        private readonly string _mldsaPrivPath;
        private readonly string _mldsaPubPath;
        private readonly string _memSeedSlot;
        private readonly SecureMemoryVault _memVault = new SecureMemoryVault();
        private readonly JavaScriptSerializer _json;

        private byte[] _kemPubBytes;
        private byte[] _kemPrivBytes;
        private byte[] _ecPubBytes;
        private BigInteger _ecPrivD;
        private byte[] _mldsaPubBytes;
        private byte[] _mldsaPrivBytes;
        private string _seedFingerprintSha256Hex = "";
        private bool _initialized;

        public string DatabaseFilePath { get { return _dbFilePath; } }
        public string SeedEnvelopeFilePath { get { return _seedEnvelopePath; } }
        public string SeedFingerprintSha256Hex { get { lock (_ioLock) { return _seedFingerprintSha256Hex; } } }
        public bool IsInitialized { get { lock (_ioLock) { return _initialized; } } }

        public PqcIsolatedDatabaseVault(string dataDir, string dbDomain, string fileNameWithoutExt)
        {
            if (string.IsNullOrWhiteSpace(dataDir)) throw new ArgumentNullException("dataDir");
            if (string.IsNullOrWhiteSpace(dbDomain)) throw new ArgumentNullException("dbDomain");
            if (string.IsNullOrWhiteSpace(fileNameWithoutExt)) throw new ArgumentNullException("fileNameWithoutExt");

            _dataDir = dataDir;
            _dbDomain = SanitizeToken(dbDomain);
            _keysDir = Path.Combine(dataDir, "keys", "split-auth-" + _dbDomain);
            _dbFilePath = Path.Combine(dataDir, SanitizeToken(fileNameWithoutExt) + ".pqc.json");
            _seedEnvelopePath = Path.Combine(_keysDir, _dbDomain + "-sha256-seed.pqc.json");
            _kemPrivPath = Path.Combine(_keysDir, _dbDomain + "_mlkem1024.key");
            _kemPubPath = Path.Combine(_keysDir, _dbDomain + "_mlkem1024.pub");
            _ecPrivPath = Path.Combine(_keysDir, _dbDomain + "_p384.key");
            _ecPubPath = Path.Combine(_keysDir, _dbDomain + "_p384.pub");
            _mldsaPrivPath = Path.Combine(_keysDir, _dbDomain + "_mldsa87.key");
            _mldsaPubPath = Path.Combine(_keysDir, _dbDomain + "_mldsa87.pub");
            _memSeedSlot = "SplitDbSeed:" + _dbDomain + ":" + ComputeSha256Hex(Encoding.UTF8.GetBytes(Path.GetFullPath(_dbFilePath).ToLowerInvariant())).Substring(0, 16);
            _json = new JavaScriptSerializer { MaxJsonLength = 16 * 1024 * 1024 };

            InitializeKeysAndSeed();
        }

        private void InitializeKeysAndSeed()
        {
            lock (_ioLock)
            {
                EnsureLockedDirectory(_dataDir);
                EnsureLockedDirectory(Path.Combine(_dataDir, "keys"));
                EnsureLockedDirectory(_keysDir);

                EnsureMlKem1024KeypairUnlocked();
                EnsureP384KeypairUnlocked();
                EnsureMlDsa87KeypairUnlocked();

                byte[] seed32 = LoadOrCreateIndependentSha256SeedUnlocked();
                if (seed32 != null && seed32.Length == 32)
                {
                    _seedFingerprintSha256Hex = ComputeSha256Hex(seed32);
                    _initialized = _memVault.StoreSecretBytes(_memSeedSlot, seed32);
                    SecureMemoryVault.ZeroBytes(seed32);
                }
                else
                {
                    _initialized = false;
                }
            }
        }

        public bool DatabaseFileExists()
        {
            lock (_ioLock)
            {
                return File.Exists(_dbFilePath) || File.Exists(_dbFilePath + ".bak");
            }
        }

        public bool SaveDatabaseJson(string plaintextJson)
        {
            if (plaintextJson == null) return false;
            lock (_ioLock)
            {
                if (!_initialized) return false;

                byte[] plainBytes = Encoding.UTF8.GetBytes(plaintextJson);
                byte[] ssPq = null;
                byte[] ctPq = null;
                byte[] ssEcdh = null;
                byte[] ephEcPub = null;
                byte[] hkdfSalt = RandomBytes(32);
                byte[] ikm = null;
                byte[] recordKey = null;

                try
                {
                    EncapsulateMlKem1024Unlocked(out ctPq, out ssPq);
                    DeriveEphemeralP384SenderUnlocked(out ephEcPub, out ssEcdh);

                    byte[] seedCopy = null;
                    _memVault.UseSecretBytes(_memSeedSlot, delegate(byte[] s)
                    {
                        seedCopy = new byte[s.Length];
                        Buffer.BlockCopy(s, 0, seedCopy, 0, s.Length);
                    });
                    if (seedCopy == null || seedCopy.Length != 32) return false;

                    try
                    {
                        ikm = Concat3(seedCopy, ssEcdh, ssPq);
                    }
                    finally
                    {
                        SecureMemoryVault.ZeroBytes(seedCopy);
                    }

                    string sealedIso = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture);
                    string contextHash = ComputeSha384Hex(Concat2(ephEcPub, ctPq));
                    byte[] infoBytes = Encoding.UTF8.GetBytes("wspc-pqc-db-v1|" + _dbDomain + "|" + contextHash);
                    recordKey = DeriveHkdfSha384(ikm, hkdfSalt, infoBytes, 32);

                    string aadText = string.Format(CultureInfo.InvariantCulture,
                        "WSPC-SPLIT-PQC-DB-V1|{0}|{1}|{2}|{3}|{4}",
                        _dbDomain,
                        CurrentAlgorithmSuite,
                        _seedFingerprintSha256Hex,
                        sealedIso,
                        contextHash);
                    byte[] aadBytes = Encoding.UTF8.GetBytes(aadText);

                    byte[] nonce12;
                    byte[] tag16;
                    byte[] cipherBytes = CngAesGcm.Encrypt(recordKey, plainBytes, aadBytes, out nonce12, out tag16);

                    PqcHybridDatabaseEnvelopeDto env = new PqcHybridDatabaseEnvelopeDto
                    {
                        SchemaVersion = 1,
                        DatabaseDomain = _dbDomain,
                        AlgorithmSuite = CurrentAlgorithmSuite,
                        SignatureAlgorithm = CurrentSignatureSuite,
                        SealedUtcIso = sealedIso,
                        SeedFingerprintSha256Hex = _seedFingerprintSha256Hex,
                        MlKem1024CiphertextBase64 = Convert.ToBase64String(ctPq),
                        EphemeralP384PublicKeyBase64 = Convert.ToBase64String(ephEcPub),
                        HkdfSaltBase64 = Convert.ToBase64String(hkdfSalt),
                        AesGcmNonceBase64 = Convert.ToBase64String(nonce12),
                        AesGcmTagBase64 = Convert.ToBase64String(tag16),
                        AadText = aadText,
                        CiphertextBase64 = Convert.ToBase64String(cipherBytes),
                        MlDsa87SignatureBase64 = ""
                    };

                    byte[] sigTranscript = BuildDatabaseEnvelopeTranscript(env);
                    env.MlDsa87SignatureBase64 = Convert.ToBase64String(SignMlDsa87Unlocked(sigTranscript));

                    WriteAtomicWithBackupUnlocked(_dbFilePath, _json.Serialize(env));
                    return true;
                }
                catch
                {
                    return false;
                }
                finally
                {
                    SecureMemoryVault.ZeroBytes(plainBytes);
                    if (ssPq != null) SecureMemoryVault.ZeroBytes(ssPq);
                    if (ssEcdh != null) SecureMemoryVault.ZeroBytes(ssEcdh);
                    if (ikm != null) SecureMemoryVault.ZeroBytes(ikm);
                    if (recordKey != null) SecureMemoryVault.ZeroBytes(recordKey);
                }
            }
        }

        /// <summary>
        /// Strictly verifies and decrypts ONLY the primary database file without falling back to .bak.
        /// Used by integrity detectors and negative tamper-rejection self-tests.
        /// </summary>
        public bool TryVerifyAndLoadPrimaryOnly(out string plaintextJson, out string errorDetail)
        {
            plaintextJson = null;
            lock (_ioLock)
            {
                if (!_initialized)
                {
                    errorDetail = "PQC isolated database vault not initialized.";
                    return false;
                }
                return TryVerifyAndDecryptDatabaseFileUnlocked(_dbFilePath, out plaintextJson, out errorDetail);
            }
        }

        public bool TryLoadDatabaseJson(out string plaintextJson, out string errorDetail)
        {
            plaintextJson = null;
            lock (_ioLock)
            {
                if (!_initialized)
                {
                    errorDetail = "PQC isolated database vault not initialized.";
                    return false;
                }

                if (File.Exists(_dbFilePath))
                {
                    if (TryVerifyAndDecryptDatabaseFileUnlocked(_dbFilePath, out plaintextJson, out errorDetail))
                    {
                        return true;
                    }
                }
                else
                {
                    errorDetail = "Primary database file not present.";
                }

                // Crash-recovery fallback ONLY when primary file is missing or 0-byte truncated (never mask active tampering if caller checks primary!)
                string bakPath = _dbFilePath + ".bak";
                bool primaryMissingOrEmpty = !File.Exists(_dbFilePath) || (new FileInfo(_dbFilePath).Length == 0);
                if (primaryMissingOrEmpty && File.Exists(bakPath))
                {
                    string bakErr;
                    if (TryVerifyAndDecryptDatabaseFileUnlocked(bakPath, out plaintextJson, out bakErr))
                    {
                        try { File.Copy(bakPath, _dbFilePath, true); } catch { }
                        errorDetail = "";
                        return true;
                    }
                }

                return false;
            }
        }

        private bool TryVerifyAndDecryptDatabaseFileUnlocked(string path, out string plaintextJson, out string errorDetail)
        {
            plaintextJson = null;
            errorDetail = "";
            if (!File.Exists(path))
            {
                errorDetail = "Database envelope does not exist.";
                return false;
            }
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            {
                errorDetail = "Rejected symlink/reparse point on PQC database file.";
                return false;
            }

            byte[] ssPq = null;
            byte[] ssEcdh = null;
            byte[] ikm = null;
            byte[] recordKey = null;
            byte[] plainBytes = null;

            try
            {
                string raw = File.ReadAllText(path, Encoding.UTF8);
                if (string.IsNullOrWhiteSpace(raw))
                {
                    errorDetail = "Empty PQC database envelope.";
                    return false;
                }

                PqcHybridDatabaseEnvelopeDto env = _json.Deserialize<PqcHybridDatabaseEnvelopeDto>(raw);
                if (env == null || env.SchemaVersion != 1 ||
                    !string.Equals(env.DatabaseDomain, _dbDomain, StringComparison.Ordinal))
                {
                    errorDetail = "Database domain or schema mismatch (cross-database substitution rejected).";
                    return false;
                }

                if (string.IsNullOrEmpty(env.MlDsa87SignatureBase64))
                {
                    errorDetail = "Missing ML-DSA-87 envelope signature.";
                    return false;
                }

                byte[] sigBytes = Convert.FromBase64String(env.MlDsa87SignatureBase64);
                byte[] transcript = BuildDatabaseEnvelopeTranscript(env);
                if (!VerifyMlDsa87Unlocked(transcript, sigBytes))
                {
                    errorDetail = "ML-DSA-87 post-quantum signature verification failed on " + _dbDomain + " database.";
                    return false;
                }

                byte[] ctPq = Convert.FromBase64String(env.MlKem1024CiphertextBase64 ?? "");
                byte[] ephEcPub = Convert.FromBase64String(env.EphemeralP384PublicKeyBase64 ?? "");
                byte[] hkdfSalt = Convert.FromBase64String(env.HkdfSaltBase64 ?? "");
                byte[] nonce12 = Convert.FromBase64String(env.AesGcmNonceBase64 ?? "");
                byte[] tag16 = Convert.FromBase64String(env.AesGcmTagBase64 ?? "");
                byte[] cipherBytes = Convert.FromBase64String(env.CiphertextBase64 ?? "");
                byte[] aadBytes = Encoding.UTF8.GetBytes(env.AadText ?? "");

                string expectedCtxHash = ComputeSha384Hex(Concat2(ephEcPub, ctPq));
                string expectedAad = string.Format(CultureInfo.InvariantCulture,
                    "WSPC-SPLIT-PQC-DB-V1|{0}|{1}|{2}|{3}|{4}",
                    _dbDomain,
                    env.AlgorithmSuite ?? "",
                    _seedFingerprintSha256Hex,
                    env.SealedUtcIso ?? "",
                    expectedCtxHash);
                if (!ConstantTimeAsciiEquals(expectedAad, env.AadText ?? ""))
                {
                    errorDetail = "Database envelope AAD / SHA-256 seed binding mismatch.";
                    return false;
                }

                ssPq = DecapsulateMlKem1024Unlocked(ctPq);
                ssEcdh = DeriveP384ReceiverUnlocked(ephEcPub);

                byte[] seedCopy = null;
                _memVault.UseSecretBytes(_memSeedSlot, delegate(byte[] s)
                {
                    seedCopy = new byte[s.Length];
                    Buffer.BlockCopy(s, 0, seedCopy, 0, s.Length);
                });
                if (seedCopy == null || seedCopy.Length != 32)
                {
                    errorDetail = "Pinned SHA-256 database seed unavailable.";
                    return false;
                }

                try
                {
                    ikm = Concat3(seedCopy, ssEcdh, ssPq);
                }
                finally
                {
                    SecureMemoryVault.ZeroBytes(seedCopy);
                }

                byte[] infoBytes = Encoding.UTF8.GetBytes("wspc-pqc-db-v1|" + _dbDomain + "|" + expectedCtxHash);
                recordKey = DeriveHkdfSha384(ikm, hkdfSalt, infoBytes, 32);

                if (!CngAesGcm.TryDecrypt(recordKey, nonce12, cipherBytes, tag16, aadBytes, out plainBytes) || plainBytes == null)
                {
                    errorDetail = "AES-256-GCM authenticated decryption failed (tag or ciphertext tamper rejected).";
                    return false;
                }
                plaintextJson = Encoding.UTF8.GetString(plainBytes);
                return true;
            }
            catch (Exception ex)
            {
                errorDetail = "PQC database verification/decryption failed: " + ex.Message;
                return false;
            }
            finally
            {
                if (ssPq != null) SecureMemoryVault.ZeroBytes(ssPq);
                if (ssEcdh != null) SecureMemoryVault.ZeroBytes(ssEcdh);
                if (ikm != null) SecureMemoryVault.ZeroBytes(ikm);
                if (recordKey != null) SecureMemoryVault.ZeroBytes(recordKey);
                if (plainBytes != null) SecureMemoryVault.ZeroBytes(plainBytes);
            }
        }

        // ============================================================================================
        // ELLIPTIC-CURVE (NIST P-384 + P-521) SEEDED 120-LETTER SUPER ADMIN RECOVERY KEY GENERATOR
        // ============================================================================================

        public const int SuperAdminRecoveryKeyLetterCount = 120;
        public const int MaxRecoveryKeyCertificateFileBytes = 65536;

        /// <summary>
        /// Generates 120 uniform uppercase ASCII letters (A-Z, ~564 bits of entropy / >282-bit post-quantum Grover margin)
        /// seeded from fresh NIST P-384 (secp384r1) and NIST P-521 (secp521r1) elliptic-curve keypairs &amp; ECDH point
        /// multiplications mixed with 96 bytes (768 bits) of OS CSPRNG entropy through SHA-512 + HMAC-SHA-512 and
        /// zero-bias rejection sampling (234 = 26 * 9).
        /// Formatted into 4 rows of six 5-letter groups (30 letters per row, 120 letters total).
        /// </summary>
        public static string GenerateEllipticCurve120LetterRecoveryKey(out string normalized120LettersOnly)
        {
            byte[] osEntropy = RandomBytes(96);
            byte[] ecSharedP384 = null;
            byte[] ecSharedP521 = null;
            byte[] sha512Seed = null;
            byte[] hmacKey = null;

            try
            {
                SecureRandom bcRng = new SecureRandom();
                bcRng.SetSeed(osEntropy);

                // Curve 1: NIST P-384 (secp384r1)
                X9ECParameters curve384 = ECNamedCurveTable.GetByName("secp384r1");
                ECDomainParameters domain384 = new ECDomainParameters(curve384.Curve, curve384.G, curve384.N, curve384.H, curve384.GetSeed());
                ECKeyPairGenerator gen384 = new ECKeyPairGenerator();
                gen384.Init(new ECKeyGenerationParameters(domain384, bcRng));
                AsymmetricCipherKeyPair kp384A = gen384.GenerateKeyPair();
                AsymmetricCipherKeyPair kp384B = gen384.GenerateKeyPair();
                ECDHBasicAgreement agree384 = new ECDHBasicAgreement();
                agree384.Init(kp384A.Private);
                BigInteger z384 = agree384.CalculateAgreement(kp384B.Public);
                ecSharedP384 = BigIntegersToFixedLength(z384, agree384.GetFieldSize());

                // Curve 2: NIST P-521 (secp521r1) so combined elliptic-curve entropy exceeds 120-letter (>564-bit) output
                X9ECParameters curve521 = ECNamedCurveTable.GetByName("secp521r1");
                ECDomainParameters domain521 = new ECDomainParameters(curve521.Curve, curve521.G, curve521.N, curve521.H, curve521.GetSeed());
                ECKeyPairGenerator gen521 = new ECKeyPairGenerator();
                gen521.Init(new ECKeyGenerationParameters(domain521, bcRng));
                AsymmetricCipherKeyPair kp521A = gen521.GenerateKeyPair();
                AsymmetricCipherKeyPair kp521B = gen521.GenerateKeyPair();
                ECDHBasicAgreement agree521 = new ECDHBasicAgreement();
                agree521.Init(kp521A.Private);
                BigInteger z521 = agree521.CalculateAgreement(kp521B.Public);
                ecSharedP521 = BigIntegersToFixedLength(z521, agree521.GetFieldSize());

                byte[] pub384Encoded = ((ECPublicKeyParameters)kp384A.Public).Q.GetEncoded(true);
                byte[] pub521Encoded = ((ECPublicKeyParameters)kp521A.Public).Q.GetEncoded(true);
                byte[] ecCombined = Concat2(ecSharedP384, ecSharedP521);
                byte[] pubCombined = Concat2(pub384Encoded, pub521Encoded);
                byte[] seedInput = Concat3(ecCombined, osEntropy, pubCombined);
                using (SHA512 sha = SHA512.Create())
                {
                    sha512Seed = sha.ComputeHash(seedInput);
                }
                SecureMemoryVault.ZeroBytes(seedInput);

                hmacKey = Concat3(sha512Seed, ecCombined, osEntropy);
                SecureMemoryVault.ZeroBytes(ecCombined);

                char[] letters = new char[SuperAdminRecoveryKeyLetterCount];
                int filled = 0;
                uint counter = 1;

                using (HMACSHA512 hmac = new HMACSHA512(hmacKey))
                {
                    while (filled < SuperAdminRecoveryKeyLetterCount)
                    {
                        byte[] ctrBytes = new byte[20];
                        ctrBytes[0] = (byte)((counter >> 24) & 0xFF);
                        ctrBytes[1] = (byte)((counter >> 16) & 0xFF);
                        ctrBytes[2] = (byte)((counter >> 8) & 0xFF);
                        ctrBytes[3] = (byte)(counter & 0xFF);
                        byte[] fresh = RandomBytes(16);
                        Buffer.BlockCopy(fresh, 0, ctrBytes, 4, 16);
                        SecureMemoryVault.ZeroBytes(fresh);
                        counter++;

                        byte[] block = hmac.ComputeHash(ctrBytes);
                        for (int i = 0; i < block.Length && filled < SuperAdminRecoveryKeyLetterCount; i++)
                        {
                            // 26 * 9 = 234 -> reject [234..255] so every letter A..Z has exact 1/26 uniform probability
                            byte b = block[i];
                            if (b < 234)
                            {
                                letters[filled++] = (char)('A' + (b % 26));
                            }
                        }
                        SecureMemoryVault.ZeroBytes(block);
                    }
                }

                normalized120LettersOnly = new string(letters);
                string formatted = Format120LetterRecoveryKey4Rows(normalized120LettersOnly);
                for (int i = 0; i < letters.Length; i++) letters[i] = '\0';
                return formatted;
            }
            finally
            {
                SecureMemoryVault.ZeroBytes(osEntropy);
                if (ecSharedP384 != null) SecureMemoryVault.ZeroBytes(ecSharedP384);
                if (ecSharedP521 != null) SecureMemoryVault.ZeroBytes(ecSharedP521);
                if (sha512Seed != null) SecureMemoryVault.ZeroBytes(sha512Seed);
                if (hmacKey != null) SecureMemoryVault.ZeroBytes(hmacKey);
            }
        }

        public static string Format120LetterRecoveryKey4Rows(string normalized120Letters)
        {
            if (string.IsNullOrEmpty(normalized120Letters) || normalized120Letters.Length != SuperAdminRecoveryKeyLetterCount)
            {
                return normalized120Letters ?? "";
            }
            StringBuilder sb = new StringBuilder(148);
            for (int row = 0; row < 4; row++)
            {
                if (row > 0) sb.Append('\n');
                int rowStart = row * 30;
                for (int i = 0; i < 30; i++)
                {
                    if (i > 0 && (i % 5) == 0) sb.Append('-');
                    sb.Append(normalized120Letters[rowStart + i]);
                }
            }
            return sb.ToString();
        }

        public static int CountRecoveryKeyLetters(string rawInput, out bool hasInvalidCharacters)
        {
            hasInvalidCharacters = false;
            if (string.IsNullOrEmpty(rawInput)) return 0;
            int count = 0;
            for (int i = 0; i < rawInput.Length; i++)
            {
                char c = rawInput[i];
                if (c == '-' || c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
                if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))
                {
                    count++;
                }
                else
                {
                    hasInvalidCharacters = true;
                }
            }
            return count;
        }

        public static bool TryNormalize120LetterRecoveryKey(string rawInput, out string normalized120Letters)
        {
            return TryNormalizeExactLetterRecoveryKey(rawInput, SuperAdminRecoveryKeyLetterCount, out normalized120Letters);
        }

        public static bool TryNormalizeExactLetterRecoveryKey(string rawInput, int requiredLetters, out string normalizedLetters)
        {
            normalizedLetters = "";
            if (string.IsNullOrWhiteSpace(rawInput) || requiredLetters <= 0) return false;
            StringBuilder sb = new StringBuilder(requiredLetters);
            for (int i = 0; i < rawInput.Length; i++)
            {
                char c = rawInput[i];
                if (c == '-' || c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
                if (c >= 'a' && c <= 'z') c = (char)(c - 'a' + 'A');
                if (c < 'A' || c > 'Z') return false;
                if (sb.Length >= requiredLetters) return false;
                sb.Append(c);
            }
            if (sb.Length != requiredLetters) return false;
            normalizedLetters = sb.ToString();
            return true;
        }

        /// <summary>
        /// Parses either a raw/4-row 120-letter recovery key OR an exported WinSecurePC Super Admin
        /// Recovery Certificate (.txt) document without mixing header/MFA characters into the key.
        /// </summary>
        public static bool TryExtract120LetterRecoveryKeyFromCertificateOrInput(
            string rawText,
            out string formatted4RowKey,
            out string normalized120Letters)
        {
            formatted4RowKey = "";
            normalized120Letters = "";
            if (string.IsNullOrWhiteSpace(rawText)) return false;

            if (TryNormalize120LetterRecoveryKey(rawText, out normalized120Letters))
            {
                formatted4RowKey = Format120LetterRecoveryKey4Rows(normalized120Letters);
                return true;
            }

            string[] lines = rawText.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            StringBuilder rowCollector = new StringBuilder(160);
            for (int i = 0; i < lines.Length; i++)
            {
                string line = lines[i].Trim();
                if (line.Length == 0) continue;

                if (line.StartsWith("Letters Only", StringComparison.OrdinalIgnoreCase))
                {
                    int colon = line.IndexOf(':');
                    if (colon >= 0 && colon + 1 < line.Length)
                    {
                        string candidate = line.Substring(colon + 1);
                        if (TryNormalize120LetterRecoveryKey(candidate, out normalized120Letters))
                        {
                            formatted4RowKey = Format120LetterRecoveryKey4Rows(normalized120Letters);
                            return true;
                        }
                    }
                }
                else if (line.StartsWith("Row 1", StringComparison.OrdinalIgnoreCase) ||
                         line.StartsWith("Row 2", StringComparison.OrdinalIgnoreCase) ||
                         line.StartsWith("Row 3", StringComparison.OrdinalIgnoreCase) ||
                         line.StartsWith("Row 4", StringComparison.OrdinalIgnoreCase))
                {
                    int colon = line.IndexOf(':');
                    if (colon >= 0 && colon + 1 < line.Length)
                    {
                        rowCollector.Append(line.Substring(colon + 1)).Append('\n');
                    }
                }
            }

            if (rowCollector.Length > 0 && TryNormalize120LetterRecoveryKey(rowCollector.ToString(), out normalized120Letters))
            {
                formatted4RowKey = Format120LetterRecoveryKey4Rows(normalized120Letters);
                return true;
            }

            return false;
        }

        /// <summary>
        /// Safely loads and validates a 120-letter Super Admin Recovery Key from a local .txt file
        /// while blocking UNC SMB paths, reserved device names, NTFS junctions/symlinks, NUL bytes, and >64 KiB files.
        /// </summary>
        public static bool TryLoad120LetterRecoveryKeyFromSafeLocalFile(
            string rawFilePath,
            out string formatted4RowKey,
            out string normalized120Letters,
            out string error)
        {
            formatted4RowKey = "";
            normalized120Letters = "";
            error = "";

            if (!InputSecurityGuard.TryValidateLocalExportFilePath(rawFilePath, new string[] { ".txt" }, out error))
            {
                return false;
            }

            string fullPath;
            try
            {
                fullPath = Path.GetFullPath(rawFilePath.Trim());
            }
            catch (Exception ex)
            {
                error = "Invalid file path: " + ex.Message;
                return false;
            }

            if (!File.Exists(fullPath))
            {
                error = "Recovery key text file does not exist.";
                return false;
            }

            FileAttributes attrs = File.GetAttributes(fullPath);
            if ((attrs & FileAttributes.ReparsePoint) != 0 && !InputSecurityGuard.IsBenignCloudSyncReparsePoint(fullPath))
            {
                error = "Rejected symlink or NTFS junction on recovery key file.";
                return false;
            }

            FileInfo fi = new FileInfo(fullPath);
            if (fi.Length <= 0 || fi.Length > MaxRecoveryKeyCertificateFileBytes)
            {
                error = "Recovery key file must be non-empty and at most 64 KiB.";
                return false;
            }

            byte[] buf = null;
            try
            {
                using (FileStream fs = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    if (fs.Length <= 0 || fs.Length > MaxRecoveryKeyCertificateFileBytes)
                    {
                        error = "Recovery key file size out of safe bounds.";
                        return false;
                    }
                    int len = (int)fs.Length;
                    buf = new byte[len];
                    int offset = 0;
                    while (offset < len)
                    {
                        int n = fs.Read(buf, offset, len - offset);
                        if (n <= 0) break;
                        offset += n;
                    }
                    for (int i = 0; i < offset; i++)
                    {
                        if (buf[i] == 0)
                        {
                            error = "Rejected recovery key file containing binary NUL bytes.";
                            return false;
                        }
                    }
                    string text = Encoding.UTF8.GetString(buf, 0, offset);
                    if (!TryExtract120LetterRecoveryKeyFromCertificateOrInput(text, out formatted4RowKey, out normalized120Letters))
                    {
                        error = "No valid 120-letter (A–Z) Super Admin recovery key was found in the selected .txt file.";
                        return false;
                    }
                    return true;
                }
            }
            catch (Exception ex)
            {
                error = "Could not read recovery key file: " + ex.Message;
                return false;
            }
            finally
            {
                if (buf != null) SecureMemoryVault.ZeroBytes(buf);
            }
        }

        // ============================================================================================
        // INTERNAL PQC KEY MANAGEMENT & INDEPENDENT SHA-256 SEED WRAPPING
        // ============================================================================================

        private void EnsureMlKem1024KeypairUnlocked()
        {
            byte[] pub = TryReadProtectedBinaryWithBackup(_kemPubPath);
            byte[] priv = TryReadProtectedBinaryWithBackup(_kemPrivPath);
            if (pub != null && priv != null && pub.Length > 1000 && priv.Length > 2000)
            {
                try
                {
                    MLKemPublicKeyParameters.FromEncoding(MLKemParameters.ml_kem_1024, pub);
                    MLKemPrivateKeyParameters.FromEncoding(MLKemParameters.ml_kem_1024, priv);
                    _kemPubBytes = pub;
                    _kemPrivBytes = PopulateDpapiUnprotectedIfWrapped(priv);
                    return;
                }
                catch { }
            }

            // Also check DPAPI-wrapped private key format
            if (pub != null && priv != null)
            {
                byte[] unwrappedPriv = TryUnprotectDpapiMachine(priv);
                if (unwrappedPriv != null)
                {
                    try
                    {
                        MLKemPublicKeyParameters.FromEncoding(MLKemParameters.ml_kem_1024, pub);
                        MLKemPrivateKeyParameters.FromEncoding(MLKemParameters.ml_kem_1024, unwrappedPriv);
                        _kemPubBytes = pub;
                        _kemPrivBytes = unwrappedPriv;
                        return;
                    }
                    catch { }
                }
            }

            SecureRandom rng = CreateCsprngSecureRandom();
            MLKemKeyPairGenerator kpg = new MLKemKeyPairGenerator();
            kpg.Init(new MLKemKeyGenerationParameters(rng, MLKemParameters.ml_kem_1024));
            AsymmetricCipherKeyPair kp = kpg.GenerateKeyPair();

            _kemPubBytes = ((MLKemPublicKeyParameters)kp.Public).GetEncoded();
            _kemPrivBytes = ((MLKemPrivateKeyParameters)kp.Private).GetEncoded();

            WriteBinaryAtomicWithBackup(_kemPubPath, _kemPubBytes);
            WriteBinaryAtomicWithBackup(_kemPrivPath, ProtectDpapiMachine(_kemPrivBytes));
        }

        private void EnsureP384KeypairUnlocked()
        {
            X9ECParameters curve = ECNamedCurveTable.GetByName("secp384r1");
            ECDomainParameters domain = new ECDomainParameters(curve.Curve, curve.G, curve.N, curve.H, curve.GetSeed());

            byte[] pub = TryReadProtectedBinaryWithBackup(_ecPubPath);
            byte[] privWrapped = TryReadProtectedBinaryWithBackup(_ecPrivPath);
            if (pub != null && privWrapped != null)
            {
                byte[] privRaw = TryUnprotectDpapiMachine(privWrapped);
                if (privRaw != null && privRaw.Length >= 32 && pub.Length >= 49)
                {
                    try
                    {
                        curve.Curve.DecodePoint(pub);
                        BigInteger d = new BigInteger(1, privRaw);
                        if (d.CompareTo(BigInteger.One) >= 0 && d.CompareTo(domain.N) < 0)
                        {
                            _ecPubBytes = pub;
                            _ecPrivD = d;
                            SecureMemoryVault.ZeroBytes(privRaw);
                            return;
                        }
                    }
                    catch { }
                    SecureMemoryVault.ZeroBytes(privRaw);
                }
            }

            SecureRandom rng = CreateCsprngSecureRandom();
            ECKeyPairGenerator gen = new ECKeyPairGenerator();
            gen.Init(new ECKeyGenerationParameters(domain, rng));
            AsymmetricCipherKeyPair kp = gen.GenerateKeyPair();

            _ecPubBytes = ((ECPublicKeyParameters)kp.Public).Q.GetEncoded(true);
            _ecPrivD = ((ECPrivateKeyParameters)kp.Private).D;
            byte[] dBytes = BigIntegersToFixedLength(_ecPrivD, 48);
            try
            {
                WriteBinaryAtomicWithBackup(_ecPubPath, _ecPubBytes);
                WriteBinaryAtomicWithBackup(_ecPrivPath, ProtectDpapiMachine(dBytes));
            }
            finally
            {
                SecureMemoryVault.ZeroBytes(dBytes);
            }
        }

        private void EnsureMlDsa87KeypairUnlocked()
        {
            byte[] pub = TryReadProtectedBinaryWithBackup(_mldsaPubPath);
            byte[] privWrapped = TryReadProtectedBinaryWithBackup(_mldsaPrivPath);
            if (pub != null && privWrapped != null)
            {
                byte[] privRaw = TryUnprotectDpapiMachine(privWrapped);
                if (privRaw != null && pub.Length > 2000 && privRaw.Length > 4000)
                {
                    try
                    {
                        MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_87, pub);
                        MLDsaPrivateKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_87, privRaw);
                        _mldsaPubBytes = pub;
                        _mldsaPrivBytes = privRaw;
                        return;
                    }
                    catch { }
                    SecureMemoryVault.ZeroBytes(privRaw);
                }
            }

            SecureRandom rng = CreateCsprngSecureRandom();
            MLDsaKeyPairGenerator gen = new MLDsaKeyPairGenerator();
            gen.Init(new MLDsaKeyGenerationParameters(rng, MLDsaParameters.ml_dsa_87));
            AsymmetricCipherKeyPair kp = gen.GenerateKeyPair();

            _mldsaPubBytes = ((MLDsaPublicKeyParameters)kp.Public).GetEncoded();
            _mldsaPrivBytes = ((MLDsaPrivateKeyParameters)kp.Private).GetEncoded();

            WriteBinaryAtomicWithBackup(_mldsaPubPath, _mldsaPubBytes);
            WriteBinaryAtomicWithBackup(_mldsaPrivPath, ProtectDpapiMachine(_mldsaPrivBytes));
        }

        private byte[] LoadOrCreateIndependentSha256SeedUnlocked()
        {
            byte[] existing;
            if (TryUnwrapSeedEnvelopeUnlocked(_seedEnvelopePath, out existing) && existing != null && existing.Length == 32)
            {
                return existing;
            }
            if (TryUnwrapSeedEnvelopeUnlocked(_seedEnvelopePath + ".bak", out existing) && existing != null && existing.Length == 32)
            {
                try { File.Copy(_seedEnvelopePath + ".bak", _seedEnvelopePath, true); } catch { }
                return existing;
            }

            // Generate fresh 64-byte CSPRNG entropy + domain separation -> 32-byte SHA-256 database random seed
            byte[] rawEntropy = RandomBytes(64);
            byte[] domainTag = Encoding.UTF8.GetBytes("WSPC-INDEPENDENT-SHA256-DB-SEED|" + _dbDomain + "|" + Guid.NewGuid().ToString("N"));
            byte[] combined = Concat2(rawEntropy, domainTag);
            byte[] seed32;
            using (SHA256 sha = SHA256.Create())
            {
                seed32 = sha.ComputeHash(combined);
            }
            SecureMemoryVault.ZeroBytes(rawEntropy);
            SecureMemoryVault.ZeroBytes(combined);

            WrapAndPersistSeedEnvelopeUnlocked(seed32);
            return seed32;
        }

        private void WrapAndPersistSeedEnvelopeUnlocked(byte[] seed32)
        {
            byte[] ctPq = null;
            byte[] ssPq = null;
            byte[] ephEcPub = null;
            byte[] ssEcdh = null;
            byte[] dpapiPlain = RandomBytes(32);
            byte[] hkdfSalt = RandomBytes(32);
            byte[] ikm = null;
            byte[] kek = null;

            try
            {
                EncapsulateMlKem1024Unlocked(out ctPq, out ssPq);
                DeriveEphemeralP384SenderUnlocked(out ephEcPub, out ssEcdh);
                byte[] dpapiBlob = ProtectDpapiMachine(dpapiPlain);

                ikm = Concat3(ssEcdh, ssPq, dpapiPlain);
                string createdIso = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture);
                string fpHex = ComputeSha256Hex(seed32);
                byte[] info = Encoding.UTF8.GetBytes("wspc-pqc-seed-wrap-v1|" + _dbDomain + "|" + fpHex);
                kek = DeriveHkdfSha384(ikm, hkdfSalt, info, 32);

                string aadText = "WSPC-SEED-WRAP-V1|" + _dbDomain + "|" + fpHex + "|" + createdIso;
                byte[] nonce12;
                byte[] tag16;
                byte[] wrapped = CngAesGcm.Encrypt(kek, seed32, Encoding.UTF8.GetBytes(aadText), out nonce12, out tag16);

                PqcSeedWrapEnvelopeDto env = new PqcSeedWrapEnvelopeDto
                {
                    SchemaVersion = 1,
                    DatabaseDomain = _dbDomain,
                    CreatedUtcIso = createdIso,
                    SeedSha256FingerprintHex = fpHex,
                    MlKem1024CiphertextBase64 = Convert.ToBase64String(ctPq),
                    EphemeralP384PublicKeyBase64 = Convert.ToBase64String(ephEcPub),
                    DpapiEntropyBase64 = Convert.ToBase64String(dpapiBlob),
                    HkdfSaltBase64 = Convert.ToBase64String(hkdfSalt),
                    AesGcmNonceBase64 = Convert.ToBase64String(nonce12),
                    AesGcmTagBase64 = Convert.ToBase64String(tag16),
                    AadText = aadText,
                    WrappedSeedCiphertextBase64 = Convert.ToBase64String(wrapped),
                    MlDsa87SignatureBase64 = ""
                };

                byte[] transcript = Encoding.UTF8.GetBytes(
                    "SEED|" + env.DatabaseDomain + "|" + env.SeedSha256FingerprintHex + "|" +
                    env.MlKem1024CiphertextBase64 + "|" + env.EphemeralP384PublicKeyBase64 + "|" +
                    env.DpapiEntropyBase64 + "|" + env.HkdfSaltBase64 + "|" +
                    env.AesGcmNonceBase64 + "|" + env.AesGcmTagBase64 + "|" +
                    env.AadText + "|" + env.WrappedSeedCiphertextBase64);
                env.MlDsa87SignatureBase64 = Convert.ToBase64String(SignMlDsa87Unlocked(transcript));

                WriteAtomicWithBackupUnlocked(_seedEnvelopePath, _json.Serialize(env));
            }
            finally
            {
                SecureMemoryVault.ZeroBytes(dpapiPlain);
                if (ssPq != null) SecureMemoryVault.ZeroBytes(ssPq);
                if (ssEcdh != null) SecureMemoryVault.ZeroBytes(ssEcdh);
                if (ikm != null) SecureMemoryVault.ZeroBytes(ikm);
                if (kek != null) SecureMemoryVault.ZeroBytes(kek);
            }
        }

        private bool TryUnwrapSeedEnvelopeUnlocked(string path, out byte[] seed32)
        {
            seed32 = null;
            if (!File.Exists(path)) return false;

            byte[] ssPq = null;
            byte[] ssEcdh = null;
            byte[] dpapiPlain = null;
            byte[] ikm = null;
            byte[] kek = null;

            try
            {
                string raw = File.ReadAllText(path, Encoding.UTF8);
                if (string.IsNullOrWhiteSpace(raw)) return false;
                PqcSeedWrapEnvelopeDto env = _json.Deserialize<PqcSeedWrapEnvelopeDto>(raw);
                if (env == null || env.SchemaVersion != 1 || !string.Equals(env.DatabaseDomain, _dbDomain, StringComparison.Ordinal))
                    return false;

                byte[] transcript = Encoding.UTF8.GetBytes(
                    "SEED|" + env.DatabaseDomain + "|" + env.SeedSha256FingerprintHex + "|" +
                    env.MlKem1024CiphertextBase64 + "|" + env.EphemeralP384PublicKeyBase64 + "|" +
                    env.DpapiEntropyBase64 + "|" + env.HkdfSaltBase64 + "|" +
                    env.AesGcmNonceBase64 + "|" + env.AesGcmTagBase64 + "|" +
                    env.AadText + "|" + env.WrappedSeedCiphertextBase64);
                byte[] sig = Convert.FromBase64String(env.MlDsa87SignatureBase64 ?? "");
                if (!VerifyMlDsa87Unlocked(transcript, sig)) return false;

                ssPq = DecapsulateMlKem1024Unlocked(Convert.FromBase64String(env.MlKem1024CiphertextBase64));
                ssEcdh = DeriveP384ReceiverUnlocked(Convert.FromBase64String(env.EphemeralP384PublicKeyBase64));
                dpapiPlain = TryUnprotectDpapiMachine(Convert.FromBase64String(env.DpapiEntropyBase64));
                if (dpapiPlain == null || dpapiPlain.Length != 32) return false;

                ikm = Concat3(ssEcdh, ssPq, dpapiPlain);
                byte[] info = Encoding.UTF8.GetBytes("wspc-pqc-seed-wrap-v1|" + _dbDomain + "|" + env.SeedSha256FingerprintHex);
                kek = DeriveHkdfSha384(ikm, Convert.FromBase64String(env.HkdfSaltBase64), info, 32);

                byte[] unwrapped;
                if (!CngAesGcm.TryDecrypt(
                    kek,
                    Convert.FromBase64String(env.AesGcmNonceBase64),
                    Convert.FromBase64String(env.WrappedSeedCiphertextBase64),
                    Convert.FromBase64String(env.AesGcmTagBase64),
                    Encoding.UTF8.GetBytes(env.AadText ?? ""),
                    out unwrapped) ||
                    unwrapped == null || unwrapped.Length != 32)
                {
                    return false;
                }

                string actualFp = ComputeSha256Hex(unwrapped);
                if (!ConstantTimeAsciiEquals(actualFp, env.SeedSha256FingerprintHex ?? ""))
                {
                    SecureMemoryVault.ZeroBytes(unwrapped);
                    return false;
                }
                seed32 = unwrapped;
                return true;
            }
            catch
            {
                return false;
            }
            finally
            {
                if (ssPq != null) SecureMemoryVault.ZeroBytes(ssPq);
                if (ssEcdh != null) SecureMemoryVault.ZeroBytes(ssEcdh);
                if (dpapiPlain != null) SecureMemoryVault.ZeroBytes(dpapiPlain);
                if (ikm != null) SecureMemoryVault.ZeroBytes(ikm);
                if (kek != null) SecureMemoryVault.ZeroBytes(kek);
            }
        }

        private void EncapsulateMlKem1024Unlocked(out byte[] ciphertext, out byte[] sharedSecret)
        {
            MLKemPublicKeyParameters pub = MLKemPublicKeyParameters.FromEncoding(MLKemParameters.ml_kem_1024, _kemPubBytes);
            MLKemEncapsulator enc = new MLKemEncapsulator(MLKemParameters.ml_kem_1024);
            enc.Init(new ParametersWithRandom(pub, CreateCsprngSecureRandom()));
            ciphertext = new byte[enc.EncapsulationLength];
            sharedSecret = new byte[enc.SecretLength];
            enc.Encapsulate(ciphertext, 0, ciphertext.Length, sharedSecret, 0, sharedSecret.Length);
        }

        private byte[] DecapsulateMlKem1024Unlocked(byte[] ciphertext)
        {
            MLKemPrivateKeyParameters priv = MLKemPrivateKeyParameters.FromEncoding(MLKemParameters.ml_kem_1024, _kemPrivBytes);
            MLKemDecapsulator dec = new MLKemDecapsulator(MLKemParameters.ml_kem_1024);
            dec.Init(priv);
            if (ciphertext == null || ciphertext.Length != dec.EncapsulationLength)
            {
                throw new CryptographicException("Invalid ML-KEM-1024 ciphertext length.");
            }
            byte[] ss = new byte[dec.SecretLength];
            dec.Decapsulate(ciphertext, 0, ciphertext.Length, ss, 0, ss.Length);
            return ss;
        }

        private void DeriveEphemeralP384SenderUnlocked(out byte[] ephemeralPubEncoded, out byte[] sharedSecret48)
        {
            X9ECParameters curve = ECNamedCurveTable.GetByName("secp384r1");
            ECDomainParameters domain = new ECDomainParameters(curve.Curve, curve.G, curve.N, curve.H, curve.GetSeed());
            Org.BouncyCastle.Math.EC.ECPoint recipientQ = curve.Curve.DecodePoint(_ecPubBytes);
            ECPublicKeyParameters recipientPub = new ECPublicKeyParameters(recipientQ, domain);

            ECKeyPairGenerator gen = new ECKeyPairGenerator();
            gen.Init(new ECKeyGenerationParameters(domain, CreateCsprngSecureRandom()));
            AsymmetricCipherKeyPair eph = gen.GenerateKeyPair();

            ephemeralPubEncoded = ((ECPublicKeyParameters)eph.Public).Q.GetEncoded(true);
            ECDHBasicAgreement agree = new ECDHBasicAgreement();
            agree.Init(eph.Private);
            BigInteger z = agree.CalculateAgreement(recipientPub);
            sharedSecret48 = BigIntegersToFixedLength(z, 48);
        }

        private byte[] DeriveP384ReceiverUnlocked(byte[] ephemeralPubEncoded)
        {
            X9ECParameters curve = ECNamedCurveTable.GetByName("secp384r1");
            ECDomainParameters domain = new ECDomainParameters(curve.Curve, curve.G, curve.N, curve.H, curve.GetSeed());
            Org.BouncyCastle.Math.EC.ECPoint senderQ = curve.Curve.DecodePoint(ephemeralPubEncoded);
            ECPublicKeyParameters senderPub = new ECPublicKeyParameters(senderQ, domain);
            ECPrivateKeyParameters recPriv = new ECPrivateKeyParameters(_ecPrivD, domain);

            ECDHBasicAgreement agree = new ECDHBasicAgreement();
            agree.Init(recPriv);
            BigInteger z = agree.CalculateAgreement(senderPub);
            return BigIntegersToFixedLength(z, 48);
        }

        private byte[] SignMlDsa87Unlocked(byte[] transcript)
        {
            MLDsaPrivateKeyParameters priv = MLDsaPrivateKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_87, _mldsaPrivBytes);
            MLDsaSigner signer = new MLDsaSigner(MLDsaParameters.ml_dsa_87, true);
            signer.Init(true, priv);
            signer.BlockUpdate(transcript, 0, transcript.Length);
            return signer.GenerateSignature();
        }

        private bool VerifyMlDsa87Unlocked(byte[] transcript, byte[] signature)
        {
            if (transcript == null || signature == null || signature.Length == 0) return false;
            try
            {
                MLDsaPublicKeyParameters pub = MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_87, _mldsaPubBytes);
                MLDsaSigner verifier = new MLDsaSigner(MLDsaParameters.ml_dsa_87, true);
                verifier.Init(false, pub);
                verifier.BlockUpdate(transcript, 0, transcript.Length);
                return verifier.VerifySignature(signature);
            }
            catch
            {
                return false;
            }
        }

        private static byte[] BuildDatabaseEnvelopeTranscript(PqcHybridDatabaseEnvelopeDto env)
        {
            string canonical = string.Format(CultureInfo.InvariantCulture,
                "WSPC-PQC-SPLITDB-SIG-V1|{0}|{1}|{2}|{3}|{4}|{5}|{6}|{7}|{8}|{9}|{10}|{11}",
                env.SchemaVersion,
                env.DatabaseDomain ?? "",
                env.AlgorithmSuite ?? "",
                env.SignatureAlgorithm ?? "",
                env.SealedUtcIso ?? "",
                env.SeedFingerprintSha256Hex ?? "",
                env.MlKem1024CiphertextBase64 ?? "",
                env.EphemeralP384PublicKeyBase64 ?? "",
                env.HkdfSaltBase64 ?? "",
                env.AesGcmNonceBase64 ?? "",
                env.AesGcmTagBase64 ?? "",
                (env.AadText ?? "") + "|" + (env.CiphertextBase64 ?? ""));
            return Encoding.UTF8.GetBytes(canonical);
        }

        private static byte[] DeriveHkdfSha384(byte[] ikm, byte[] salt, byte[] info, int length)
        {
            HkdfBytesGenerator hkdf = new HkdfBytesGenerator(new Sha384Digest());
            hkdf.Init(new HkdfParameters(ikm, salt, info));
            byte[] okm = new byte[length];
            hkdf.GenerateBytes(okm, 0, length);
            return okm;
        }

        private byte[] ProtectDpapiMachine(byte[] plain)
        {
            byte[] entropy = Encoding.UTF8.GetBytes("WSPC-SPLIT-PQC-DPAPI|" + _dbDomain);
            return ProtectedData.Protect(plain, entropy, DataProtectionScope.LocalMachine);
        }

        private byte[] TryUnprotectDpapiMachine(byte[] blob)
        {
            if (blob == null || blob.Length == 0) return null;
            try
            {
                byte[] entropy = Encoding.UTF8.GetBytes("WSPC-SPLIT-PQC-DPAPI|" + _dbDomain);
                return ProtectedData.Unprotect(blob, entropy, DataProtectionScope.LocalMachine);
            }
            catch
            {
                return null;
            }
        }

        private byte[] PopulateDpapiUnprotectedIfWrapped(byte[] candidate)
        {
            byte[] unp = TryUnprotectDpapiMachine(candidate);
            return unp ?? candidate;
        }

        private static SecureRandom CreateCsprngSecureRandom()
        {
            byte[] seed = RandomBytes(48);
            SecureRandom sr = new SecureRandom();
            sr.SetSeed(seed);
            SecureMemoryVault.ZeroBytes(seed);
            return sr;
        }

        private static byte[] RandomBytes(int len)
        {
            byte[] b = new byte[len];
            using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
            {
                rng.GetBytes(b);
            }
            return b;
        }

        private static byte[] BigIntegersToFixedLength(BigInteger value, int length)
        {
            byte[] raw = value.ToByteArrayUnsigned();
            if (raw.Length == length) return raw;
            byte[] padded = new byte[length];
            if (raw.Length > length)
            {
                Buffer.BlockCopy(raw, raw.Length - length, padded, 0, length);
            }
            else
            {
                Buffer.BlockCopy(raw, 0, padded, length - raw.Length, raw.Length);
            }
            SecureMemoryVault.ZeroBytes(raw);
            return padded;
        }

        private static byte[] Concat2(byte[] a, byte[] b)
        {
            byte[] r = new byte[a.Length + b.Length];
            Buffer.BlockCopy(a, 0, r, 0, a.Length);
            Buffer.BlockCopy(b, 0, r, a.Length, b.Length);
            return r;
        }

        private static byte[] Concat3(byte[] a, byte[] b, byte[] c)
        {
            byte[] r = new byte[a.Length + b.Length + c.Length];
            Buffer.BlockCopy(a, 0, r, 0, a.Length);
            Buffer.BlockCopy(b, 0, r, a.Length, b.Length);
            Buffer.BlockCopy(c, 0, r, a.Length + b.Length, c.Length);
            return r;
        }

        private static string ComputeSha256Hex(byte[] data)
        {
            using (SHA256 sha = SHA256.Create())
            {
                byte[] h = sha.ComputeHash(data);
                StringBuilder sb = new StringBuilder(h.Length * 2);
                for (int i = 0; i < h.Length; i++) sb.Append(h[i].ToString("x2", CultureInfo.InvariantCulture));
                return sb.ToString();
            }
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

        private static bool ConstantTimeAsciiEquals(string a, string b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++) diff |= (a[i] ^ b[i]);
            return diff == 0;
        }

        private static string SanitizeToken(string raw)
        {
            StringBuilder sb = new StringBuilder(raw.Length);
            for (int i = 0; i < raw.Length; i++)
            {
                char c = raw[i];
                if (char.IsLetterOrDigit(c) || c == '-' || c == '_') sb.Append(char.ToLowerInvariant(c));
            }
            return sb.Length > 0 ? sb.ToString() : "db";
        }

        private static void EnsureLockedDirectory(string dirPath)
        {
            if (!Directory.Exists(dirPath))
            {
                Directory.CreateDirectory(dirPath);
            }
            try
            {
                if (AdminPrivilegeGuard.IsCurrentProcessElevated())
                {
                    DirectoryInfo di = new DirectoryInfo(dirPath);
                    DirectorySecurity ds = new DirectorySecurity();
                    ds.SetAccessRuleProtection(true, false);
                    InheritanceFlags inh = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
                    ds.AddAccessRule(new FileSystemAccessRule(
                        new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                        FileSystemRights.FullControl, inh, PropagationFlags.None, AccessControlType.Allow));
                    ds.AddAccessRule(new FileSystemAccessRule(
                        new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                        FileSystemRights.FullControl, inh, PropagationFlags.None, AccessControlType.Allow));
                    di.SetAccessControl(ds);
                }
            }
            catch { }
        }

        private static void WriteAtomicWithBackupUnlocked(string targetPath, string contentUtf8)
        {
            if (File.Exists(targetPath) && (File.GetAttributes(targetPath) & FileAttributes.ReparsePoint) != 0)
            {
                throw new IOException("Refused write to symlink/reparse point: " + targetPath);
            }
            string tmpPath = targetPath + ".tmp." + Guid.NewGuid().ToString("N").Substring(0, 8);
            string bakPath = targetPath + ".bak";
            File.WriteAllText(tmpPath, contentUtf8, new UTF8Encoding(false));
            if (File.Exists(targetPath))
            {
                try { File.Copy(targetPath, bakPath, true); } catch { }
                try { File.Delete(targetPath); } catch { }
            }
            File.Move(tmpPath, targetPath);
            try { File.Copy(targetPath, bakPath, true); } catch { }
        }

        private static void WriteBinaryAtomicWithBackup(string targetPath, byte[] bytes)
        {
            if (File.Exists(targetPath) && (File.GetAttributes(targetPath) & FileAttributes.ReparsePoint) != 0)
            {
                throw new IOException("Refused write to symlink/reparse point: " + targetPath);
            }
            string tmpPath = targetPath + ".tmp." + Guid.NewGuid().ToString("N").Substring(0, 8);
            string bakPath = targetPath + ".bak";
            File.WriteAllBytes(tmpPath, bytes);
            if (File.Exists(targetPath))
            {
                try { File.Copy(targetPath, bakPath, true); } catch { }
                try { File.Delete(targetPath); } catch { }
            }
            File.Move(tmpPath, targetPath);
            try { File.Copy(targetPath, bakPath, true); } catch { }
        }

        private static byte[] TryReadProtectedBinaryWithBackup(string targetPath)
        {
            try
            {
                if (File.Exists(targetPath) && (File.GetAttributes(targetPath) & FileAttributes.ReparsePoint) == 0)
                {
                    byte[] b = File.ReadAllBytes(targetPath);
                    if (b != null && b.Length > 0) return b;
                }
            }
            catch { }
            try
            {
                string bak = targetPath + ".bak";
                if (File.Exists(bak) && (File.GetAttributes(bak) & FileAttributes.ReparsePoint) == 0)
                {
                    byte[] b = File.ReadAllBytes(bak);
                    if (b != null && b.Length > 0) return b;
                }
            }
            catch { }
            return null;
        }
    }
}

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Text;
using System.Web.Script.Serialization;

namespace WinSecurePC.Core
{
    public sealed class IngestedWindowsEventRecord
    {
        public long RecordId { get; set; }
        public string Channel { get; set; }
        public int EventId { get; set; }
        public string LevelText { get; set; }
        public string ProviderName { get; set; }
        public string TimestampUtcIso { get; set; }
        public string Category { get; set; } // "Auth", "Process", "Service", "PowerShell", "Defender", "CodeIntegrity", "Sysmon", "AppCrash", "Firewall"
        public string ActorOrProcess { get; set; }
        public int Pid { get; set; }
        public string AccountName { get; set; }
        public string TargetOrCommand { get; set; }
        public string Summary { get; set; }

        [ScriptIgnore]
        public string DisplayDateTime
        {
            get { return UserDisplaySettings.Current.FormatRecordDateTime(TimestampUtcIso, null, null); }
        }
    }

    public sealed class PqcTelemetrySegmentDto
    {
        public int SchemaVersion { get; set; }
        public int SegmentSequence { get; set; }
        public string FirstEventUtcIso { get; set; }
        public string LastEventUtcIso { get; set; }
        public int EventCount { get; set; }
        public string PqcTier { get; set; }
        public string CipherSuite { get; set; }
        public string SaltBase64 { get; set; }
        public string NonceBase64 { get; set; }
        public string TagBase64 { get; set; }
        public string AadText { get; set; }
        public string CiphertextBase64 { get; set; }
        public string PlaintextSha512Hex { get; set; }
        public string PrevSegmentSha512Hex { get; set; }
        public string SegmentChainSha512Hex { get; set; }
        public string MlDsa87SigBase64 { get; set; }
        public string SlhDsa256fSigBase64 { get; set; }
    }

    public sealed class PqcTelemetryDbStatus
    {
        public int SealedSegmentsCount { get; set; }
        public int TotalPersistedEvents { get; set; }
        public int BufferedPendingEvents { get; set; }
        public string LatestSegmentChainShort { get; set; }
        public string LastFlushUtcIso { get; set; }
        public bool ChainVerified { get; set; }
        public string ActiveCipher { get; set; }

        public PqcTelemetryDbStatus()
        {
            LatestSegmentChainShort = "genesis";
            LastFlushUtcIso = "";
            ChainVerified = true;
            ActiveCipher = "CNG AES-256-GCM + HKDF-SHA512 + ML-DSA-87";
        }
    }

    /// <summary>
    /// CNSA 2.0 Post-Quantum Encrypted &amp; Hash-Chained Segmented Event Database.
    /// Compresses ingested Windows Event Log batches with GZip, encrypts at rest using Windows CNG AES-256-GCM
    /// with per-segment HKDF-SHA512 keys derived from the Master Vault DEK (held in SecureMemoryVault),
    /// links every segment via SHA-512 hash chain, and signs each segment with ML-DSA-87 (+ periodic SLH-DSA-SHA2-256f roots).
    /// </summary>
    public sealed class PqcSecureTelemetryDb
    {
        private const int DefaultBatchFlushThreshold = 64;
        private const int MaxInMemoryCacheRecords = 1500;
        private const int MaxRetainedSegments = 240;

        private readonly object _dbLock = new object();
        private readonly PqcVaultEngine _vault;
        private readonly string _segmentsDir;
        private readonly JavaScriptSerializer _json;
        private readonly List<IngestedWindowsEventRecord> _pendingBuffer = new List<IngestedWindowsEventRecord>();
        private readonly LinkedList<IngestedWindowsEventRecord> _recentHotCache = new LinkedList<IngestedWindowsEventRecord>();

        private int _lastSeq;
        private int _sealedSegmentsCount;
        private int _totalPersistedEvents;
        private string _latestChainSha512 = new string('0', 128);
        private string _lastFlushUtcIso = "";
        private bool _chainVerified = true;

        public PqcSecureTelemetryDb(string dataDir, PqcVaultEngine vault)
        {
            if (string.IsNullOrWhiteSpace(dataDir)) throw new ArgumentNullException("dataDir");
            if (vault == null) throw new ArgumentNullException("vault");

            _vault = vault;
            _segmentsDir = Path.Combine(dataDir, "pqc-telemetry");
            _json = new JavaScriptSerializer { MaxJsonLength = 32 * 1024 * 1024 };

            Directory.CreateDirectory(_segmentsDir);
            PqcVaultEngine.HardenDirectoryAclStatic(_segmentsDir);
            LoadExistingSegmentsMetadataAndTail();
        }

        public void AppendEvents(IList<IngestedWindowsEventRecord> records, bool forceFlush)
        {
            if ((records == null || records.Count == 0) && !forceFlush) return;

            lock (_dbLock)
            {
                if (records != null)
                {
                    for (int i = 0; i < records.Count; i++)
                    {
                        IngestedWindowsEventRecord rec = records[i];
                        if (rec == null) continue;
                        _pendingBuffer.Add(rec);
                        _recentHotCache.AddLast(rec);
                        while (_recentHotCache.Count > MaxInMemoryCacheRecords)
                        {
                            _recentHotCache.RemoveFirst();
                        }
                    }
                }

                if (_pendingBuffer.Count >= DefaultBatchFlushThreshold || (forceFlush && _pendingBuffer.Count > 0))
                {
                    FlushPendingSegmentLocked();
                }
            }
        }

        public bool FlushNow()
        {
            lock (_dbLock)
            {
                if (_pendingBuffer.Count == 0) return true;
                return FlushPendingSegmentLocked();
            }
        }

        public List<IngestedWindowsEventRecord> QueryRecentEvents(int maxResults, string categoryFilter, string searchFilter)
        {
            int cap = maxResults <= 0 ? 100 : (maxResults > 1500 ? 1500 : maxResults);
            string cat = (categoryFilter ?? "").Trim();
            string q = (searchFilter ?? "").Trim();

            List<IngestedWindowsEventRecord> results = new List<IngestedWindowsEventRecord>();
            lock (_dbLock)
            {
                LinkedListNode<IngestedWindowsEventRecord> node = _recentHotCache.Last;
                while (node != null && results.Count < cap)
                {
                    IngestedWindowsEventRecord r = node.Value;
                    node = node.Previous;
                    if (r == null) continue;
                    if (!string.IsNullOrEmpty(cat) && !string.Equals(cat, "ALL", StringComparison.OrdinalIgnoreCase) &&
                        !string.Equals(r.Category ?? "", cat, StringComparison.OrdinalIgnoreCase) &&
                        !string.Equals(r.Channel ?? "", cat, StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }
                    if (!string.IsNullOrEmpty(q))
                    {
                        bool hit =
                            ContainsIgnoreCase(r.Summary, q) ||
                            ContainsIgnoreCase(r.ActorOrProcess, q) ||
                            ContainsIgnoreCase(r.TargetOrCommand, q) ||
                            ContainsIgnoreCase(r.AccountName, q) ||
                            ContainsIgnoreCase(r.Channel, q) ||
                            r.EventId.ToString(CultureInfo.InvariantCulture) == q;
                        if (!hit) continue;
                    }
                    results.Add(r);
                }
            }
            return results;
        }

        public PqcTelemetryDbStatus GetStatus()
        {
            lock (_dbLock)
            {
                string shortHash = (_lastSeq > 0 && !string.IsNullOrEmpty(_latestChainSha512) && _latestChainSha512.Length >= 16)
                    ? (_latestChainSha512.Substring(0, 16) + "…")
                    : "genesis";
                return new PqcTelemetryDbStatus
                {
                    SealedSegmentsCount = _sealedSegmentsCount,
                    TotalPersistedEvents = _totalPersistedEvents,
                    BufferedPendingEvents = _pendingBuffer.Count,
                    LatestSegmentChainShort = shortHash,
                    LastFlushUtcIso = _lastFlushUtcIso,
                    ChainVerified = _chainVerified,
                    ActiveCipher = "CNG AES-256-GCM + HKDF-SHA512 + ML-DSA-87"
                };
            }
        }

        public bool VerifyAllSegmentsIntegrity(out string detail)
        {
            lock (_dbLock)
            {
                try
                {
                    string[] files = Directory.GetFiles(_segmentsDir, "seg-*.pqc.json");
                    Array.Sort(files, StringComparer.OrdinalIgnoreCase);

                    string expectedPrev = "";
                    int verifiedSegments = 0;
                    int verifiedEvents = 0;

                    for (int i = 0; i < files.Length; i++)
                    {
                        PqcTelemetrySegmentDto dto = _json.Deserialize<PqcTelemetrySegmentDto>(File.ReadAllText(files[i], Encoding.UTF8));
                        if (dto == null)
                        {
                            _chainVerified = false;
                            detail = "Corrupt segment JSON: " + Path.GetFileName(files[i]);
                            return false;
                        }

                        if (!string.IsNullOrEmpty(expectedPrev) &&
                            !PqcVaultEngine.FixedTimeEqualsHexStatic(dto.PrevSegmentSha512Hex, expectedPrev))
                        {
                            _chainVerified = false;
                            detail = "Telemetry segment hash chain broken at #" + dto.SegmentSequence;
                            return false;
                        }

                        List<IngestedWindowsEventRecord> unpacked;
                        if (!TryDecryptAndVerifySegmentLocked(dto, out unpacked))
                        {
                            _chainVerified = false;
                            detail = "PQC signature or AES-256-GCM tag verification FAILED on segment #" + dto.SegmentSequence;
                            return false;
                        }

                        expectedPrev = dto.SegmentChainSha512Hex;
                        verifiedSegments++;
                        verifiedEvents += unpacked != null ? unpacked.Count : 0;
                    }

                    _chainVerified = true;
                    detail = string.Format("Verified {0} PQC AES-256-GCM telemetry segment(s) ({1} ingested OS events intact).",
                        verifiedSegments, verifiedEvents);
                    return true;
                }
                catch (Exception ex)
                {
                    _chainVerified = false;
                    detail = "Telemetry DB verification error: " + ex.Message;
                    return false;
                }
            }
        }

        private bool FlushPendingSegmentLocked()
        {
            if (_pendingBuffer.Count == 0) return true;
            try
            {
                int nextSeq = _lastSeq + 1;
                string firstIso = _pendingBuffer[0].TimestampUtcIso ?? DateTime.UtcNow.ToString("o");
                string lastIso = _pendingBuffer[_pendingBuffer.Count - 1].TimestampUtcIso ?? DateTime.UtcNow.ToString("o");
                int count = _pendingBuffer.Count;

                string jsonPayload = _json.Serialize(_pendingBuffer);
                byte[] compressedPlain = CompressUtf8Gzip(jsonPayload);
                string plainSha = PqcVaultEngine.ComputeSha512HexStatic(compressedPlain);

                string aadText = string.Format(CultureInfo.InvariantCulture,
                    "WSPC-TELEM-SEG-V2|seq={0}|cnt={1}|first={2}|last={3}|prev={4}",
                    nextSeq, count, firstIso, lastIso, _latestChainSha512);
                byte[] aadBytes = Encoding.UTF8.GetBytes(aadText);

                byte[] salt;
                byte[] nonce;
                byte[] tag;
                byte[] ciphertext;
                if (!_vault.TryEncryptWithDerivedGcmKey("WSPC-TELEM-GCM-SEG:" + nextSeq, compressedPlain, aadBytes, out salt, out nonce, out tag, out ciphertext))
                {
                    return false;
                }

                string chainCanonical = string.Format(CultureInfo.InvariantCulture,
                    "WSPC-TELEM-CHAIN-V2|{0}|{1}|{2}|{3}|{4}|{5}",
                    nextSeq, plainSha, Convert.ToBase64String(nonce), Convert.ToBase64String(tag), aadText, _latestChainSha512);
                string chainSha = PqcVaultEngine.ComputeSha512HexStatic(Encoding.UTF8.GetBytes(chainCanonical));

                bool includeSlh = (nextSeq == 1) || (nextSeq % 10 == 0);
                string primarySig;
                string secondarySig;
                _vault.SignDetachedTranscript(Encoding.UTF8.GetBytes("WSPC-TELEM-SIG-V2|" + chainSha), includeSlh, out primarySig, out secondarySig);

                PqcTelemetrySegmentDto seg = new PqcTelemetrySegmentDto
                {
                    SchemaVersion = 2,
                    SegmentSequence = nextSeq,
                    FirstEventUtcIso = firstIso,
                    LastEventUtcIso = lastIso,
                    EventCount = count,
                    PqcTier = _vault.GetStatus().PqcTier,
                    CipherSuite = "AES-256-GCM+HKDF-SHA512",
                    SaltBase64 = Convert.ToBase64String(salt),
                    NonceBase64 = Convert.ToBase64String(nonce),
                    TagBase64 = Convert.ToBase64String(tag),
                    AadText = aadText,
                    CiphertextBase64 = Convert.ToBase64String(ciphertext),
                    PlaintextSha512Hex = plainSha,
                    PrevSegmentSha512Hex = _latestChainSha512,
                    SegmentChainSha512Hex = chainSha,
                    MlDsa87SigBase64 = primarySig,
                    SlhDsa256fSigBase64 = secondarySig
                };

                string fileName = string.Format(CultureInfo.InvariantCulture, "seg-{0:D6}.pqc.json", nextSeq);
                string finalPath = Path.Combine(_segmentsDir, fileName);
                string tmpPath = finalPath + ".tmp";
                File.WriteAllText(tmpPath, _json.Serialize(seg), new UTF8Encoding(false));
                PqcVaultEngine.HardenFileAclStatic(tmpPath);
                if (File.Exists(finalPath)) File.Delete(finalPath);
                File.Move(tmpPath, finalPath);

                _lastSeq = nextSeq;
                _latestChainSha512 = chainSha;
                _sealedSegmentsCount++;
                _totalPersistedEvents += count;
                _lastFlushUtcIso = DateTime.UtcNow.ToString("o");
                _pendingBuffer.Clear();

                PruneOldestSegmentsLocked();
                return true;
            }
            catch
            {
                return false;
            }
        }

        private bool TryDecryptAndVerifySegmentLocked(PqcTelemetrySegmentDto dto, out List<IngestedWindowsEventRecord> records)
        {
            records = null;
            if (dto == null || string.IsNullOrEmpty(dto.CiphertextBase64)) return false;
            try
            {
                string chainCanonical = string.Format(CultureInfo.InvariantCulture,
                    "WSPC-TELEM-CHAIN-V2|{0}|{1}|{2}|{3}|{4}|{5}",
                    dto.SegmentSequence, dto.PlaintextSha512Hex, dto.NonceBase64, dto.TagBase64, dto.AadText, dto.PrevSegmentSha512Hex);
                string recomputedChain = PqcVaultEngine.ComputeSha512HexStatic(Encoding.UTF8.GetBytes(chainCanonical));
                if (!PqcVaultEngine.FixedTimeEqualsHexStatic(recomputedChain, dto.SegmentChainSha512Hex))
                {
                    return false;
                }

                if (!_vault.VerifyDetachedTranscript(
                        Encoding.UTF8.GetBytes("WSPC-TELEM-SIG-V2|" + dto.SegmentChainSha512Hex),
                        dto.MlDsa87SigBase64,
                        dto.SlhDsa256fSigBase64))
                {
                    return false;
                }

                byte[] salt = Convert.FromBase64String(dto.SaltBase64);
                byte[] nonce = Convert.FromBase64String(dto.NonceBase64);
                byte[] tag = Convert.FromBase64String(dto.TagBase64);
                byte[] ct = Convert.FromBase64String(dto.CiphertextBase64);
                byte[] aad = Encoding.UTF8.GetBytes(dto.AadText ?? "");

                byte[] compressedPlain;
                if (!_vault.TryDecryptWithDerivedGcmKey("WSPC-TELEM-GCM-SEG:" + dto.SegmentSequence, salt, nonce, ct, tag, aad, out compressedPlain))
                {
                    return false;
                }

                string actualSha = PqcVaultEngine.ComputeSha512HexStatic(compressedPlain);
                if (!PqcVaultEngine.FixedTimeEqualsHexStatic(actualSha, dto.PlaintextSha512Hex))
                {
                    return false;
                }

                string jsonText = DecompressUtf8Gzip(compressedPlain);
                records = _json.Deserialize<List<IngestedWindowsEventRecord>>(jsonText) ?? new List<IngestedWindowsEventRecord>();
                return true;
            }
            catch
            {
                return false;
            }
        }

        private void LoadExistingSegmentsMetadataAndTail()
        {
            try
            {
                string[] files = Directory.GetFiles(_segmentsDir, "seg-*.pqc.json");
                Array.Sort(files, StringComparer.OrdinalIgnoreCase);
                _sealedSegmentsCount = files.Length;
                _totalPersistedEvents = 0;

                int tailStart = files.Length > 4 ? (files.Length - 4) : 0;
                for (int i = 0; i < files.Length; i++)
                {
                    PqcTelemetrySegmentDto dto = _json.Deserialize<PqcTelemetrySegmentDto>(File.ReadAllText(files[i], Encoding.UTF8));
                    if (dto == null) continue;
                    _lastSeq = dto.SegmentSequence;
                    _latestChainSha512 = dto.SegmentChainSha512Hex ?? _latestChainSha512;
                    _totalPersistedEvents += dto.EventCount;
                    _lastFlushUtcIso = dto.LastEventUtcIso ?? _lastFlushUtcIso;

                    if (i >= tailStart)
                    {
                        List<IngestedWindowsEventRecord> segRecs;
                        if (TryDecryptAndVerifySegmentLocked(dto, out segRecs) && segRecs != null)
                        {
                            for (int r = 0; r < segRecs.Count; r++)
                            {
                                _recentHotCache.AddLast(segRecs[r]);
                                while (_recentHotCache.Count > MaxInMemoryCacheRecords)
                                {
                                    _recentHotCache.RemoveFirst();
                                }
                            }
                        }
                    }
                }
            }
            catch { }
        }

        private void PruneOldestSegmentsLocked()
        {
            try
            {
                string[] files = Directory.GetFiles(_segmentsDir, "seg-*.pqc.json");
                if (files.Length <= MaxRetainedSegments) return;
                Array.Sort(files, StringComparer.OrdinalIgnoreCase);
                int toDelete = files.Length - MaxRetainedSegments;
                for (int i = 0; i < toDelete; i++)
                {
                    try { File.Delete(files[i]); } catch { }
                    _sealedSegmentsCount--;
                }
            }
            catch { }
        }

        private static byte[] CompressUtf8Gzip(string text)
        {
            byte[] raw = Encoding.UTF8.GetBytes(text ?? "");
            using (MemoryStream ms = new MemoryStream())
            {
                using (GZipStream gz = new GZipStream(ms, CompressionMode.Compress, true))
                {
                    gz.Write(raw, 0, raw.Length);
                }
                return ms.ToArray();
            }
        }

        private static string DecompressUtf8Gzip(byte[] gzBytes)
        {
            using (MemoryStream ms = new MemoryStream(gzBytes))
            using (GZipStream gz = new GZipStream(ms, CompressionMode.Decompress))
            using (StreamReader sr = new StreamReader(gz, Encoding.UTF8))
            {
                return sr.ReadToEnd();
            }
        }

        private static bool ContainsIgnoreCase(string hay, string needle)
        {
            if (string.IsNullOrEmpty(hay) || string.IsNullOrEmpty(needle)) return false;
            return hay.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0;
        }
    }
}

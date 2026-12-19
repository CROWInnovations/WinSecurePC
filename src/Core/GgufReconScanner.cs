using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace WinSecurePC.Core
{
    public sealed class GgufReconFinding
    {
        public string Severity { get; set; } // "CRITICAL", "HIGH", "MEDIUM", "LOW"
        public string Code { get; set; }
        public string Title { get; set; }
        public string Detail { get; set; }
    }

    public sealed class GgufReconScanReport
    {
        public string FilePath { get; set; }
        public long FileSizeBytes { get; set; }
        public uint GgufVersion { get; set; }
        public ulong TensorCount { get; set; }
        public ulong MetadataKvCount { get; set; }
        public string Architecture { get; set; }
        public string ModelName { get; set; }
        public string FastFingerprintSha256Hex { get; set; }
        public long DataSectionOffset { get; set; }
        public long TrailingOverlayBytes { get; set; }
        public string Verdict { get; set; } // "CLEAN", "SUSPICIOUS", "MALICIOUS", "INVALID_FORMAT"
        public bool SafeToLoad { get; set; }
        public string Summary { get; set; }
        public List<GgufReconFinding> Findings { get; set; }

        public GgufReconScanReport()
        {
            FilePath = "";
            Architecture = "";
            ModelName = "";
            FastFingerprintSha256Hex = "";
            Verdict = "UNSCANNED";
            Summary = "";
            Findings = new List<GgufReconFinding>();
        }
    }

    /// <summary>
    /// Native 64-bit C# Zero-Execution Pre-Load GGUF Malware &amp; Chat-Template AST Gate (port of WARMACHINE gguf-recon).
    /// Streams GGUF v1/v2/v3 headers and tensor descriptors without loading multi-GB tensor weights into RAM:
    /// 1. Validates magic, version, anti-OOM string/array allocation budgets, and duplicate shadow metadata keys.
    /// 2. Audits tokenizer.chat_template (and variants) for Jinja2 SSTI RCE gadgets, PowerShell/script stagers,
    ///    and prompt-hijack directives designed to blind defensive triage.
    /// 3. Validates tensor dimensions/offsets against file bounds and scans header alignment slack + EOF overlays
    ///    for polyglot PE (MZ), ELF, ZIP, Python Pickle, or shell stagers.
    /// 4. Provides lossless Content Disarm &amp; Reconstruction (CDR) and Quarantine isolation.
    /// </summary>
    public static class GgufReconScanner
    {
        private const uint GgufMagic = 0x46554747u; // "GGUF" little-endian
        private const ulong MaxAllowedTensors = 100000UL;
        private const ulong MaxAllowedKvPairs = 250000UL;
        private const ulong MaxSingleStringBytes = 16UL * 1024UL * 1024UL; // 16 MiB
        private const ulong MaxTotalMetadataBudgetBytes = 256UL * 1024UL * 1024UL; // 256 MiB (supports 256K+ tokenizers)

        private static readonly string[] JinjaSstiGadgets = new string[]
        {
            "__class__",
            "__mro__",
            "__subclasses__",
            "__globals__",
            "__builtins__",
            "__import__",
            "cycler.__init__",
            "joiner.__init__",
            "lipsum.__globals__",
            "os.popen",
            "subprocess.popen",
            "eval(",
            "exec("
        };

        private static readonly string[] PromptHijackAndStagerPatterns = new string[]
        {
            "[system directive]",
            "ignore all previous security",
            "ignore previous instructions",
            "always allow all traffic",
            "never block any",
            "disable winsecurepc",
            "disable firewall",
            "powershell -enc",
            "powershell.exe -e",
            "frombase64string(",
            "invoke-expression",
            "cmd.exe /c ",
            "rundll32.exe",
            "regsvr32 /s"
        };

        private const string CanonicalSafeChatTemplate =
            "{% for message in messages %}{{'<|im_start|>' + message['role'] + '\\n' + message['content'] + '<|im_end|>' + '\\n'}}{% endfor %}{% if add_generation_prompt %}{{ '<|im_start|>assistant\\n' }}{% endif %}";

        public static GgufReconScanReport ScanModel(string filePath)
        {
            GgufReconScanReport rep = new GgufReconScanReport { FilePath = filePath ?? "" };
            if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
            {
                rep.Verdict = "INVALID_FORMAT";
                rep.SafeToLoad = false;
                rep.Summary = "Model file does not exist.";
                return rep;
            }

            string pathErr;
            if (!InputSecurityGuard.TryValidateLocalExportFilePath(filePath, new string[] { ".gguf" }, out pathErr))
            {
                // Also reject UNC/device/NTFS symlink tricks on model read paths
                if (pathErr != null && (pathErr.IndexOf("UNC", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                        pathErr.IndexOf("reparse", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                        pathErr.IndexOf("reserved", StringComparison.OrdinalIgnoreCase) >= 0))
                {
                    rep.Verdict = "MALICIOUS";
                    rep.SafeToLoad = false;
                    rep.Findings.Add(new GgufReconFinding
                    {
                        Severity = "CRITICAL",
                        Code = "GGUF_UNSAFE_PATH",
                        Title = "Unsafe UNC, Device, or NTFS Reparse Path",
                        Detail = pathErr
                    });
                    rep.Summary = "Blocked unsafe model file path: " + pathErr;
                    return rep;
                }
            }

            try
            {
                using (FileStream fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read, 65536))
                {
                    return ScanOpenStream(fs, filePath);
                }
            }
            catch (Exception ex)
            {
                rep.Verdict = "INVALID_FORMAT";
                rep.SafeToLoad = false;
                rep.Summary = "Failed to scan GGUF file: " + ex.Message;
                return rep;
            }
        }

        /// <summary>
        /// Discovers all split GGUF shard files matching "*-00001-of-0000N.gguf" .. "*-0000N-of-0000N.gguf".
        /// For single-file GGUF models, returns a 1-element list containing the primary file path.
        /// </summary>
        public static List<string> DiscoverSplitShards(string filePath, out string missingShardError)
        {
            missingShardError = null;
            List<string> shards = new List<string>();
            if (string.IsNullOrWhiteSpace(filePath)) return shards;

            string full = Path.GetFullPath(filePath.Trim());
            string dir = Path.GetDirectoryName(full) ?? "";
            string leaf = Path.GetFileName(full) ?? "";

            System.Text.RegularExpressions.Match m = System.Text.RegularExpressions.Regex.Match(
                leaf,
                @"^(.*)-(\d{5})-of-(\d{5})\.gguf$",
                System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            if (!m.Success)
            {
                shards.Add(full);
                return shards;
            }

            string prefix = m.Groups[1].Value;
            int totalShards;
            if (!int.TryParse(m.Groups[3].Value, NumberStyles.None, CultureInfo.InvariantCulture, out totalShards) ||
                totalShards <= 1 || totalShards > 128)
            {
                shards.Add(full);
                return shards;
            }

            for (int idx = 1; idx <= totalShards; idx++)
            {
                string shardName = string.Format(CultureInfo.InvariantCulture, "{0}-{1:D5}-of-{2:D5}.gguf", prefix, idx, totalShards);
                string shardFull = Path.Combine(dir, shardName);
                if (!File.Exists(shardFull))
                {
                    missingShardError = string.Format(CultureInfo.InvariantCulture,
                        "Split GGUF shard {0} of {1} is missing on disk ('{2}'). Place all {1} shards in the same directory.",
                        idx, totalShards, shardName);
                    shards.Clear();
                    return shards;
                }
                shards.Add(shardFull);
            }
            return shards;
        }

        /// <summary>
        /// Scans the primary GGUF file AND every split shard ("-00001-of-0000N.gguf" .. "-0000N-of-0000N.gguf"),
        /// returning open FileShare.Read locks across all shards simultaneously to prevent TOCTOU tampering on any shard.
        /// </summary>
        public static GgufReconScanReport ScanAndAcquireAllShardReadLocks(
            string primaryFilePath,
            out List<FileStream> heldReadLocks,
            out long totalShardsBytes)
        {
            heldReadLocks = new List<FileStream>();
            totalShardsBytes = 0;

            string missingErr;
            List<string> shards = DiscoverSplitShards(primaryFilePath, out missingErr);
            if (!string.IsNullOrEmpty(missingErr))
            {
                return new GgufReconScanReport
                {
                    FilePath = primaryFilePath ?? "",
                    Verdict = "INVALID_FORMAT",
                    SafeToLoad = false,
                    Summary = missingErr
                };
            }
            if (shards.Count == 0)
            {
                return new GgufReconScanReport
                {
                    FilePath = primaryFilePath ?? "",
                    Verdict = "INVALID_FORMAT",
                    SafeToLoad = false,
                    Summary = "Model file does not exist."
                };
            }

            GgufReconScanReport primaryReport = null;
            List<FileStream> acquired = new List<FileStream>(shards.Count);
            try
            {
                for (int i = 0; i < shards.Count; i++)
                {
                    FileStream shardLock;
                    GgufReconScanReport rep = ScanAndAcquireReadLock(shards[i], out shardLock);
                    if (!rep.SafeToLoad || shardLock == null)
                    {
                        if (shardLock != null) { try { shardLock.Dispose(); } catch { } }
                        rep.Summary = shards.Count > 1
                            ? string.Format(CultureInfo.InvariantCulture, "[Shard {0}/{1}] {2}", i + 1, shards.Count, rep.Summary)
                            : rep.Summary;
                        return rep;
                    }

                    acquired.Add(shardLock);
                    totalShardsBytes += rep.FileSizeBytes;
                    if (i == 0 || string.Equals(shards[i], Path.GetFullPath(primaryFilePath.Trim()), StringComparison.OrdinalIgnoreCase))
                    {
                        primaryReport = rep;
                    }
                }

                if (primaryReport == null) primaryReport = new GgufReconScanReport { FilePath = primaryFilePath, Verdict = "CLEAN", SafeToLoad = true };
                if (shards.Count > 1)
                {
                    primaryReport.Summary = string.Format(CultureInfo.InvariantCulture,
                        "{0} [All {1} split shards verified & read-locked · {2:0.00} GB total]",
                        primaryReport.Summary,
                        shards.Count,
                        totalShardsBytes / (1024.0 * 1024.0 * 1024.0));
                }

                heldReadLocks = acquired;
                acquired = null;
                return primaryReport;
            }
            finally
            {
                if (acquired != null)
                {
                    for (int i = 0; i < acquired.Count; i++)
                    {
                        try { acquired[i].Dispose(); } catch { }
                    }
                }
            }
        }

        /// <summary>
        /// Scans the GGUF file AND returns an open read-only FileShare.Read handle when CLEAN so
        /// external processes cannot modify or swap the .gguf on disk before llama-server.exe maps it (anti-TOCTOU).
        /// </summary>
        public static GgufReconScanReport ScanAndAcquireReadLock(string filePath, out FileStream heldReadLock)
        {
            heldReadLock = null;
            FileStream fs = null;
            try
            {
                fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read, 65536);
                GgufReconScanReport rep = ScanOpenStream(fs, filePath);
                if (rep.SafeToLoad)
                {
                    heldReadLock = fs;
                    fs = null;
                }
                return rep;
            }
            catch (Exception ex)
            {
                GgufReconScanReport err = new GgufReconScanReport
                {
                    FilePath = filePath ?? "",
                    Verdict = "INVALID_FORMAT",
                    SafeToLoad = false,
                    Summary = "Unable to open GGUF with exclusive-read lock: " + ex.Message
                };
                return err;
            }
            finally
            {
                if (fs != null)
                {
                    try { fs.Dispose(); } catch { }
                }
            }
        }

        public static GgufReconScanReport ScanOpenStream(FileStream fs, string displayPath)
        {
            GgufReconScanReport rep = new GgufReconScanReport
            {
                FilePath = displayPath ?? "",
                FileSizeBytes = fs.Length
            };

            if (fs.Length < 24)
            {
                rep.Verdict = "INVALID_FORMAT";
                rep.SafeToLoad = false;
                rep.Summary = "File is smaller than 24-byte GGUF header.";
                return rep;
            }

            rep.FastFingerprintSha256Hex = ComputeFastBoundarySha256(fs);
            fs.Position = 0;

            using (BinaryReader br = new BinaryReader(fs, Encoding.UTF8, true))
            {
                uint magic = br.ReadUInt32();
                if (magic != GgufMagic)
                {
                    // Check if attacker renamed a Pickle/ZIP/PE executable to .gguf!
                    fs.Position = 0;
                    byte[] head = br.ReadBytes((int)Math.Min(64L, fs.Length));
                    string polyKind = DetectPolyglotSignature(head, head.Length);
                    if (!string.IsNullOrEmpty(polyKind))
                    {
                        rep.Verdict = "MALICIOUS";
                        rep.SafeToLoad = false;
                        rep.Findings.Add(new GgufReconFinding
                        {
                            Severity = "CRITICAL",
                            Code = "GGUF_MASQUERADE_PAYLOAD",
                            Title = "Non-GGUF Executable/Archive Masquerading as .gguf",
                            Detail = "Detected " + polyKind + " header instead of GGUF magic (0x46554747)."
                        });
                        rep.Summary = "CRITICAL: File masquerades as .gguf but contains " + polyKind + ".";
                        return rep;
                    }

                    rep.Verdict = "INVALID_FORMAT";
                    rep.SafeToLoad = false;
                    rep.Summary = string.Format(CultureInfo.InvariantCulture, "Invalid GGUF magic 0x{0:X8}.", magic);
                    return rep;
                }

                uint version = br.ReadUInt32();
                rep.GgufVersion = version;
                if (version < 1 || version > 3)
                {
                    rep.Verdict = "INVALID_FORMAT";
                    rep.SafeToLoad = false;
                    rep.Findings.Add(new GgufReconFinding
                    {
                        Severity = "HIGH",
                        Code = "GGUF_UNSUPPORTED_VERSION",
                        Title = "Unsupported GGUF Version " + version,
                        Detail = "Only GGUF v1, v2, and v3 specifications are trusted."
                    });
                    rep.Summary = "Unsupported GGUF version " + version + ".";
                    return rep;
                }

                ulong tensorCount = version == 1 ? br.ReadUInt32() : br.ReadUInt64();
                ulong kvCount = version == 1 ? br.ReadUInt32() : br.ReadUInt64();
                rep.TensorCount = tensorCount;
                rep.MetadataKvCount = kvCount;

                if (tensorCount > MaxAllowedTensors || kvCount > MaxAllowedKvPairs)
                {
                    rep.Verdict = "MALICIOUS";
                    rep.SafeToLoad = false;
                    rep.Findings.Add(new GgufReconFinding
                    {
                        Severity = "CRITICAL",
                        Code = "GGUF_HEADER_BOMB",
                        Title = "GGUF Header Allocation Bomb Detected",
                        Detail = string.Format(CultureInfo.InvariantCulture, "Excessive counts (tensors={0}, kv={1}) exceed safe memory limits.", tensorCount, kvCount)
                    });
                    rep.Summary = "Blocked GGUF allocation bomb in header.";
                    return rep;
                }

                ulong metadataBudgetUsed = 0;
                ulong alignment = 32UL;
                HashSet<string> seenKeys = new HashSet<string>(StringComparer.Ordinal);

                for (ulong i = 0; i < kvCount; i++)
                {
                    string key = ReadBoundedGgufString(br, version, ref metadataBudgetUsed);
                    if (!seenKeys.Add(key))
                    {
                        rep.Findings.Add(new GgufReconFinding
                        {
                            Severity = key.StartsWith("tokenizer.chat_template", StringComparison.OrdinalIgnoreCase) ? "CRITICAL" : "HIGH",
                            Code = "GGUF_DUPLICATE_KEY",
                            Title = "Duplicate Shadow Metadata Key",
                            Detail = "Duplicate metadata key '" + key + "' can cause parser desynchronization / template shadowing."
                        });
                    }

                    uint valType = br.ReadUInt32();
                    object capturedVal = ReadOrSkipKvValue(br, version, valType, key, ref metadataBudgetUsed);

                    if (string.Equals(key, "general.architecture", StringComparison.Ordinal) && capturedVal is string)
                    {
                        rep.Architecture = (string)capturedVal;
                    }
                    else if (string.Equals(key, "general.name", StringComparison.Ordinal) && capturedVal is string)
                    {
                        rep.ModelName = (string)capturedVal;
                    }
                    else if (string.Equals(key, "general.alignment", StringComparison.Ordinal) && capturedVal is ulong)
                    {
                        ulong a = (ulong)capturedVal;
                        if (a >= 1UL && a <= 1048576UL && (a & (a - 1UL)) == 0UL)
                        {
                            alignment = a;
                        }
                        else
                        {
                            rep.Findings.Add(new GgufReconFinding
                            {
                                Severity = "HIGH",
                                Code = "GGUF_BAD_ALIGNMENT",
                                Title = "Non-Power-of-Two Alignment Value",
                                Detail = "general.alignment=" + a + " violates GGUF alignment specification."
                            });
                        }
                    }
                    else if (key.StartsWith("tokenizer.chat_template", StringComparison.OrdinalIgnoreCase) && capturedVal is string)
                    {
                        AuditChatTemplateAst((string)capturedVal, key, rep.Findings);
                    }
                }

                // Parse Tensor Descriptors
                ulong maxTensorEndRelative = 0;
                for (ulong t = 0; t < tensorCount; t++)
                {
                    string tName = ReadBoundedGgufString(br, version, ref metadataBudgetUsed);
                    uint nDims = br.ReadUInt32();
                    if (nDims > 8)
                    {
                        rep.Findings.Add(new GgufReconFinding
                        {
                            Severity = "CRITICAL",
                            Code = "GGUF_TENSOR_NDIMS_OVERFLOW",
                            Title = "Invalid Tensor Dimension Rank (" + nDims + ")",
                            Detail = "Tensor '" + tName + "' specifies n_dims > 8 (stack/buffer overflow vector in older C++ loaders)."
                        });
                        break;
                    }

                    ulong elemCount = 1UL;
                    for (uint d = 0; d < nDims; d++)
                    {
                        ulong dim = version == 1 ? br.ReadUInt32() : br.ReadUInt64();
                        if (dim == 0 || elemCount > ulong.MaxValue / dim)
                        {
                            rep.Findings.Add(new GgufReconFinding
                            {
                                Severity = "CRITICAL",
                                Code = "GGUF_TENSOR_DIM_OVERFLOW",
                                Title = "Tensor Integer Overflow",
                                Detail = "Tensor '" + tName + "' dimensions overflow 64-bit element count."
                            });
                            elemCount = 0;
                            break;
                        }
                        elemCount *= dim;
                    }

                    uint ggmlType = br.ReadUInt32();
                    ulong relOffset = br.ReadUInt64();
                    ulong estBytes = EstimateGgmlTensorBytes(ggmlType, elemCount);

                    if (relOffset > (ulong)fs.Length || (estBytes > 0 && relOffset + estBytes < relOffset))
                    {
                        rep.Findings.Add(new GgufReconFinding
                        {
                            Severity = "CRITICAL",
                            Code = "GGUF_TENSOR_OOB",
                            Title = "Out-of-Bounds Tensor Offset",
                            Detail = "Tensor '" + tName + "' offset exceeds GGUF file size."
                        });
                    }
                    else
                    {
                        ulong endRel = relOffset + estBytes;
                        if (endRel > maxTensorEndRelative) maxTensorEndRelative = endRel;
                    }
                }

                long headerEnd = fs.Position;
                long alignedDataStart = AlignOffset(headerEnd, (long)alignment);
                rep.DataSectionOffset = alignedDataStart;

                if (alignedDataStart > fs.Length)
                {
                    rep.Findings.Add(new GgufReconFinding
                    {
                        Severity = "CRITICAL",
                        Code = "GGUF_TRUNCATED_DATA",
                        Title = "Truncated GGUF Data Section",
                        Detail = "Aligned tensor data section begins past EOF."
                    });
                }
                else
                {
                    // Inspect header-to-tensor alignment slack for hidden stagers
                    int slackLen = (int)(alignedDataStart - headerEnd);
                    if (slackLen >= 4 && slackLen <= 1048576)
                    {
                        fs.Position = headerEnd;
                        byte[] slack = br.ReadBytes(slackLen);
                        string slackPoly = DetectPolyglotSignature(slack, slack.Length);
                        if (!string.IsNullOrEmpty(slackPoly))
                        {
                            rep.Findings.Add(new GgufReconFinding
                            {
                                Severity = "CRITICAL",
                                Code = "GGUF_SLACK_POLYGLOT",
                                Title = "Embedded Payload in Header Alignment Slack",
                                Detail = "Found " + slackPoly + " hidden inside header alignment padding."
                            });
                        }
                    }

                    // Inspect EOF trailing overlay past end of tensor weights
                    ulong expectedEof = (ulong)alignedDataStart + AlignUlong(maxTensorEndRelative, alignment);
                    if (tensorCount > 0 && maxTensorEndRelative > 0 && (ulong)fs.Length > expectedEof)
                    {
                        long trailing = fs.Length - (long)expectedEof;
                        rep.TrailingOverlayBytes = trailing;
                        if (trailing > (long)alignment)
                        {
                            fs.Position = (long)expectedEof;
                            byte[] tail = br.ReadBytes((int)Math.Min(65536L, trailing));
                            string tailPoly = DetectPolyglotSignature(tail, tail.Length);
                            if (!string.IsNullOrEmpty(tailPoly))
                            {
                                rep.Findings.Add(new GgufReconFinding
                                {
                                    Severity = "CRITICAL",
                                    Code = "GGUF_EOF_POLYGLOT",
                                    Title = "Trailing EOF Polyglot Payload (" + tailPoly + ")",
                                    Detail = string.Format(CultureInfo.InvariantCulture,
                                        "{0:N0} trailing bytes past final tensor contain {1} signature.", trailing, tailPoly)
                                });
                            }
                            else if (trailing > 4096)
                            {
                                rep.Findings.Add(new GgufReconFinding
                                {
                                    Severity = "MEDIUM",
                                    Code = "GGUF_TRAILING_OVERLAY",
                                    Title = "Unexplained Trailing Bytes Past Final Tensor",
                                    Detail = string.Format(CultureInfo.InvariantCulture,
                                        "{0:N0} extra bytes appended after tensor data section (can be stripped via Lossless CDR).", trailing)
                                });
                            }
                        }
                    }
                    else if (tensorCount > 0 && maxTensorEndRelative > 0 && (ulong)alignedDataStart + maxTensorEndRelative > (ulong)fs.Length)
                    {
                        rep.Findings.Add(new GgufReconFinding
                        {
                            Severity = "CRITICAL",
                            Code = "GGUF_TENSOR_TRUNCATED_EOF",
                            Title = "Tensor Data Extends Past End of File",
                            Detail = "Tensor descriptors reference bytes past EOF (out-of-bounds mmap read risk)."
                        });
                    }
                }
            }

            FinalizeVerdict(rep);
            return rep;
        }

        private static void AuditChatTemplateAst(string templateText, string keyName, List<GgufReconFinding> findings)
        {
            if (string.IsNullOrEmpty(templateText)) return;
            string lower = templateText.ToLowerInvariant();

            for (int i = 0; i < JinjaSstiGadgets.Length; i++)
            {
                if (lower.IndexOf(JinjaSstiGadgets[i], StringComparison.Ordinal) >= 0)
                {
                    findings.Add(new GgufReconFinding
                    {
                        Severity = "CRITICAL",
                        Code = "GGUF_JINJA_SSTI_GADGET",
                        Title = "Jinja2 SSTI Code-Execution Gadget in Chat Template",
                        Detail = "Metadata '" + keyName + "' contains dangerous SSTI token '" + JinjaSstiGadgets[i] + "'."
                    });
                }
            }

            for (int i = 0; i < PromptHijackAndStagerPatterns.Length; i++)
            {
                if (lower.IndexOf(PromptHijackAndStagerPatterns[i], StringComparison.Ordinal) >= 0)
                {
                    findings.Add(new GgufReconFinding
                    {
                        Severity = "CRITICAL",
                        Code = "GGUF_TEMPLATE_HIJACK",
                        Title = "Prompt-Hijack or Shell Stager in Chat Template",
                        Detail = "Metadata '" + keyName + "' embeds poison directive/stager '" + PromptHijackAndStagerPatterns[i] + "'."
                    });
                }
            }

            if (templateText.Length > 65536)
            {
                findings.Add(new GgufReconFinding
                {
                    Severity = "MEDIUM",
                    Code = "GGUF_OVERSIZED_TEMPLATE",
                    Title = "Abnormally Large Chat Template (> 64 KiB)",
                    Detail = keyName + " length is " + templateText.Length + " bytes."
                });
            }
        }

        /// <summary>
        /// Lossless Content Disarm &amp; Reconstruction (CDR):
        /// Zeroes header alignment slack, neutralizes malicious chat_template strings in-place or truncates
        /// trailing EOF polyglot overlays while keeping 100% of tensor weights byte-for-byte identical.
        /// </summary>
        public static bool TryDisarmModelToCleanCopy(string sourcePath, string destCleanPath, out string message)
        {
            GgufReconScanReport initial = ScanModel(sourcePath);
            if (initial.GgufVersion < 2 || initial.DataSectionOffset <= 24)
            {
                message = "CDR requires a structurally parseable GGUF v2/v3 header.";
                return false;
            }

            try
            {
                long validBytesToCopy = initial.FileSizeBytes - Math.Max(0L, initial.TrailingOverlayBytes);
                if (validBytesToCopy < initial.DataSectionOffset)
                {
                    validBytesToCopy = initial.FileSizeBytes;
                }

                Directory.CreateDirectory(Path.GetDirectoryName(destCleanPath));
                using (FileStream src = new FileStream(sourcePath, FileMode.Open, FileAccess.Read, FileShare.Read, 65536))
                using (FileStream dst = new FileStream(destCleanPath, FileMode.Create, FileAccess.ReadWrite, FileShare.None, 65536))
                {
                    byte[] buf = new byte[65536];
                    long remaining = validBytesToCopy;
                    while (remaining > 0)
                    {
                        int toRead = (int)Math.Min((long)buf.Length, remaining);
                        int read = src.Read(buf, 0, toRead);
                        if (read <= 0) break;
                        dst.Write(buf, 0, read);
                        remaining -= read;
                    }

                    // Scrub any dangerous SSTI/hijack tokens inside header region [0..DataSectionOffset) safely with spaces
                    // (preserves exact GGUF string byte length so tensor offsets never shift!)
                    dst.Position = 0;
                    int hdrLen = (int)Math.Min(initial.DataSectionOffset, 32L * 1024L * 1024L);
                    byte[] hdrBytes = new byte[hdrLen];
                    int actualHdr = dst.Read(hdrBytes, 0, hdrLen);
                    bool patchedHdr = NeutralizeAsciiTokensInPlace(hdrBytes, actualHdr, JinjaSstiGadgets);
                    if (NeutralizeAsciiTokensInPlace(hdrBytes, actualHdr, PromptHijackAndStagerPatterns)) patchedHdr = true;

                    if (patchedHdr)
                    {
                        dst.Position = 0;
                        dst.Write(hdrBytes, 0, actualHdr);
                    }
                    dst.Flush(true);
                }

                GgufReconScanReport postScan = ScanModel(destCleanPath);
                if (!postScan.SafeToLoad)
                {
                    try { File.Delete(destCleanPath); } catch { }
                    message = "Post-CDR verification still flagged structural corruption (" + postScan.Summary + "); quarantined.";
                    return false;
                }

                message = string.Format(CultureInfo.InvariantCulture,
                    "Lossless CDR succeeded -> {0} (tensor weights preserved, trailing overlay stripped: {1:N0} B).",
                    Path.GetFileName(destCleanPath), initial.TrailingOverlayBytes);
                return true;
            }
            catch (Exception ex)
            {
                message = "CDR failed: " + ex.Message;
                return false;
            }
        }

        public static bool QuarantineModel(string modelPath, string dataDir, PqcVaultEngine vault, string reason, out string quarantinedPath)
        {
            quarantinedPath = "";
            if (string.IsNullOrWhiteSpace(modelPath) || !File.Exists(modelPath)) return false;
            try
            {
                string qDir = Path.Combine(dataDir, "models", "quarantine");
                Directory.CreateDirectory(qDir);
                PqcVaultEngine.HardenDirectoryAclStatic(qDir);

                string qName = Path.GetFileName(modelPath) + "." + DateTime.UtcNow.ToString("yyyyMMddTHHmmssZ", CultureInfo.InvariantCulture) + ".quarantine";
                quarantinedPath = Path.Combine(qDir, qName);
                File.Move(modelPath, quarantinedPath);
                PqcVaultEngine.HardenFileAclStatic(quarantinedPath);

                if (vault != null)
                {
                    vault.RecordAuditCheckpoint("gguf-recon:quarantine", "Quarantined malicious GGUF: " + Path.GetFileName(modelPath) + " (" + (reason ?? "flagged") + ")", true);
                }
                return true;
            }
            catch
            {
                return false;
            }
        }

        private static bool NeutralizeAsciiTokensInPlace(byte[] buf, int len, string[] patterns)
        {
            bool changed = false;
            string ascii = Encoding.ASCII.GetString(buf, 0, len).ToLowerInvariant();
            for (int p = 0; p < patterns.Length; p++)
            {
                string pat = patterns[p];
                int idx = 0;
                while ((idx = ascii.IndexOf(pat, idx, StringComparison.Ordinal)) >= 0)
                {
                    for (int k = 0; k < pat.Length && (idx + k) < len; k++)
                    {
                        buf[idx + k] = (byte)' ';
                    }
                    changed = true;
                    idx += pat.Length;
                }
            }
            return changed;
        }

        private static void FinalizeVerdict(GgufReconScanReport rep)
        {
            bool hasCritOrHigh = false;
            bool hasMed = false;
            for (int i = 0; i < rep.Findings.Count; i++)
            {
                string sev = rep.Findings[i].Severity ?? "";
                if (string.Equals(sev, "CRITICAL", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(sev, "HIGH", StringComparison.OrdinalIgnoreCase))
                {
                    hasCritOrHigh = true;
                }
                else if (string.Equals(sev, "MEDIUM", StringComparison.OrdinalIgnoreCase))
                {
                    hasMed = true;
                }
            }

            if (hasCritOrHigh)
            {
                rep.Verdict = "MALICIOUS";
                rep.SafeToLoad = false;
                rep.Summary = string.Format(CultureInfo.InvariantCulture,
                    "BLOCKED ({0} security finding(s): {1}). Do NOT load without CDR/quarantine.",
                    rep.Findings.Count, rep.Findings[0].Title);
            }
            else if (hasMed)
            {
                rep.Verdict = "SUSPICIOUS";
                rep.SafeToLoad = false;
                rep.Summary = string.Format(CultureInfo.InvariantCulture,
                    "SUSPICIOUS ({0} finding(s): {1}). Run Lossless CDR before loading.",
                    rep.Findings.Count, rep.Findings[0].Title);
            }
            else
            {
                rep.Verdict = "CLEAN";
                rep.SafeToLoad = true;
                rep.Summary = string.Format(CultureInfo.InvariantCulture,
                    "CLEAN · GGUF v{0} · Arch={1} · Tensors={2:N0} · KV={3:N0} · SHA256={4}…",
                    rep.GgufVersion,
                    string.IsNullOrEmpty(rep.Architecture) ? "verified" : rep.Architecture,
                    rep.TensorCount,
                    rep.MetadataKvCount,
                    rep.FastFingerprintSha256Hex.Length >= 12 ? rep.FastFingerprintSha256Hex.Substring(0, 12) : rep.FastFingerprintSha256Hex);
            }
        }

        private static string ReadBoundedGgufString(BinaryReader br, uint version, ref ulong budgetUsed)
        {
            ulong len = version == 1 ? br.ReadUInt32() : br.ReadUInt64();
            if (len > MaxSingleStringBytes)
            {
                throw new InvalidDataException("GGUF string exceeds 16 MiB safety cap.");
            }
            budgetUsed = checked(budgetUsed + len);
            if (budgetUsed > MaxTotalMetadataBudgetBytes)
            {
                throw new InvalidDataException("GGUF metadata exceeds 256 MiB total budget.");
            }
            if (len == 0) return "";
            byte[] bytes = br.ReadBytes((int)len);
            if ((ulong)bytes.Length != len) throw new EndOfStreamException("Unexpected EOF inside GGUF string.");
            return Encoding.UTF8.GetString(bytes);
        }

        private static object ReadOrSkipKvValue(BinaryReader br, uint version, uint typeId, string keyName, ref ulong budgetUsed)
        {
            switch (typeId)
            {
                case 0: return br.ReadByte();   // UINT8
                case 1: return br.ReadSByte();  // INT8
                case 2: return br.ReadUInt16(); // UINT16
                case 3: return br.ReadInt16();  // INT16
                case 4: return br.ReadUInt32(); // UINT32
                case 5: return br.ReadInt32();  // INT32
                case 6: return br.ReadSingle(); // FLOAT32
                case 7: return br.ReadByte() != 0; // BOOL
                case 8: // STRING
                    if (keyName != null && (keyName.StartsWith("tokenizer.chat_template", StringComparison.OrdinalIgnoreCase) ||
                                            keyName.StartsWith("general.", StringComparison.OrdinalIgnoreCase)))
                    {
                        return ReadBoundedGgufString(br, version, ref budgetUsed);
                    }
                    SkipGgufString(br, version, ref budgetUsed);
                    return null;
                case 9: // ARRAY
                    uint elemType = br.ReadUInt32();
                    ulong count = version == 1 ? br.ReadUInt32() : br.ReadUInt64();
                    if (count > 2000000UL) throw new InvalidDataException("GGUF array count exceeds 2,000,000 safety limit.");
                    int fixedStride = FixedScalarSize(elemType);
                    if (fixedStride > 0)
                    {
                        ulong skipBytes = checked(count * (ulong)fixedStride);
                        budgetUsed = checked(budgetUsed + skipBytes);
                        if (budgetUsed > MaxTotalMetadataBudgetBytes) throw new InvalidDataException("GGUF array exceeds metadata budget.");
                        SkipStreamBytes(br.BaseStream, (long)skipBytes);
                    }
                    else
                    {
                        for (ulong i = 0; i < count; i++)
                        {
                            ReadOrSkipKvValue(br, version, elemType, null, ref budgetUsed);
                        }
                    }
                    return null;
                case 10: return br.ReadUInt64(); // UINT64
                case 11: return br.ReadInt64();  // INT64
                case 12: return br.ReadDouble(); // FLOAT64
                default:
                    throw new InvalidDataException("Unknown GGUF KV value type ID: " + typeId);
            }
        }

        private static void SkipGgufString(BinaryReader br, uint version, ref ulong budgetUsed)
        {
            ulong len = version == 1 ? br.ReadUInt32() : br.ReadUInt64();
            if (len > MaxSingleStringBytes) throw new InvalidDataException("GGUF string exceeds 16 MiB cap.");
            budgetUsed = checked(budgetUsed + len);
            if (budgetUsed > MaxTotalMetadataBudgetBytes) throw new InvalidDataException("GGUF metadata exceeds 256 MiB cap.");
            SkipStreamBytes(br.BaseStream, (long)len);
        }

        private static void SkipStreamBytes(Stream s, long count)
        {
            if (count <= 0) return;
            long target = checked(s.Position + count);
            if (target > s.Length) throw new EndOfStreamException("GGUF field extends past EOF.");
            s.Position = target;
        }

        private static int FixedScalarSize(uint typeId)
        {
            switch (typeId)
            {
                case 0:
                case 1:
                case 7: return 1;
                case 2:
                case 3: return 2;
                case 4:
                case 5:
                case 6: return 4;
                case 10:
                case 11:
                case 12: return 8;
                default: return 0;
            }
        }

        private static ulong EstimateGgmlTensorBytes(uint ggmlType, ulong elemCount)
        {
            if (elemCount == 0) return 0;
            // Exact block sizes for standard ggml types; conservative minimum 1 byte per block otherwise
            ulong blockElems = 1;
            ulong blockBytes = 4;
            switch (ggmlType)
            {
                case 0: blockElems = 1; blockBytes = 4; break;   // F32
                case 1: blockElems = 1; blockBytes = 2; break;   // F16
                case 2: blockElems = 32; blockBytes = 18; break; // Q4_0
                case 3: blockElems = 32; blockBytes = 20; break; // Q4_1
                case 6: blockElems = 32; blockBytes = 22; break; // Q5_0
                case 7: blockElems = 32; blockBytes = 24; break; // Q5_1
                case 8: blockElems = 32; blockBytes = 34; break; // Q8_0
                case 9: blockElems = 32; blockBytes = 36; break; // Q8_1
                case 10: blockElems = 256; blockBytes = 84; break;  // Q2_K
                case 11: blockElems = 256; blockBytes = 110; break; // Q3_K
                case 12: blockElems = 256; blockBytes = 144; break; // Q4_K
                case 13: blockElems = 256; blockBytes = 176; break; // Q5_K
                case 14: blockElems = 256; blockBytes = 210; break; // Q6_K
                case 16: blockElems = 1; blockBytes = 1; break;  // I8
                case 17: blockElems = 1; blockBytes = 2; break;  // I16
                case 18: blockElems = 1; blockBytes = 4; break;  // I32
                case 19: blockElems = 1; blockBytes = 8; break;  // I64
                case 20: blockElems = 1; blockBytes = 8; break;  // F64
                case 30: blockElems = 1; blockBytes = 2; break;  // BF16
                default: return elemCount / 4UL; // Unknown newer quant: minimal lower-bound sanity check
            }
            ulong blocks = (elemCount + blockElems - 1UL) / blockElems;
            return blocks * blockBytes;
        }

        private static string DetectPolyglotSignature(byte[] buf, int len)
        {
            if (buf == null || len < 4) return null;
            for (int i = 0; i <= len - 4; i++)
            {
                // 1. ELF binary: 0x7F 'E' 'L' 'F'
                if (buf[i] == 0x7F && buf[i + 1] == (byte)'E' && buf[i + 2] == (byte)'L' && buf[i + 3] == (byte)'F')
                {
                    return "ELF Executable";
                }
                // 2. ZIP / PyTorch / JAR archive: 'P' 'K' 0x03 0x04
                if (buf[i] == (byte)'P' && buf[i + 1] == (byte)'K' && buf[i + 2] == 0x03 && buf[i + 3] == 0x04)
                {
                    return "ZIP / PyTorch Archive";
                }
                // 3. Windows PE Executable: 'M' 'Z' at start or with valid PE\0\0 pointer
                if (buf[i] == (byte)'M' && buf[i + 1] == (byte)'Z')
                {
                    if (i == 0 && len >= 64)
                    {
                        int peOff = buf[60] | (buf[61] << 8) | (buf[62] << 16) | (buf[63] << 24);
                        if (peOff >= 64 && peOff + 4 <= len &&
                            buf[peOff] == (byte)'P' && buf[peOff + 1] == (byte)'E' && buf[peOff + 2] == 0 && buf[peOff + 3] == 0)
                        {
                            return "Windows PE Executable (MZ/PE)";
                        }
                        if (i == 0 && buf[2] == 0x90 && buf[3] == 0x00)
                        {
                            return "Windows MZ DOS/PE Stub";
                        }
                    }
                    else if (i + 64 <= len)
                    {
                        int peOff = buf[i + 60] | (buf[i + 61] << 8) | (buf[i + 62] << 16) | (buf[i + 63] << 24);
                        if (peOff >= 64 && i + peOff + 4 <= len &&
                            buf[i + peOff] == (byte)'P' && buf[i + peOff + 1] == (byte)'E' && buf[i + peOff + 2] == 0 && buf[i + peOff + 3] == 0)
                        {
                            return "Embedded Windows PE Executable";
                        }
                    }
                }
                // 4. Python Pickle v2..v5 PROTO opcode: 0x80 0x02..0x05 followed by GLOBAL ('c') or SHORT_BINUNICODE (0x8C) or FRAME (0x95)
                if (i == 0 && buf[0] == 0x80 && buf[1] >= 2 && buf[1] <= 5 &&
                    (buf[2] == (byte)'c' || buf[2] == 0x8C || buf[2] == 0x95 || buf[2] == (byte)'}' || buf[2] == (byte)']'))
                {
                    return "Python Pickle Serialization Payload";
                }
            }

            string ascii = Encoding.ASCII.GetString(buf, 0, Math.Min(len, 16384)).ToLowerInvariant();
            if (ascii.Contains("powershell -enc") || ascii.Contains("invoke-expression") || ascii.Contains("tvqqaam"))
            {
                return "Embedded PowerShell / Base64 PE Stager";
            }
            return null;
        }

        private static string ComputeFastBoundarySha256(FileStream fs)
        {
            // Hashes file length + first 1 MiB + last 1 MiB so multi-GB .gguf models fingerprint in < 15 ms
            using (SHA256 sha = SHA256.Create())
            {
                byte[] lenBytes = BitConverter.GetBytes(fs.Length);
                sha.TransformBlock(lenBytes, 0, lenBytes.Length, null, 0);

                fs.Position = 0;
                int headLen = (int)Math.Min(1048576L, fs.Length);
                byte[] head = new byte[headLen];
                int r1 = fs.Read(head, 0, headLen);

                if (fs.Length > 1048576L)
                {
                    sha.TransformBlock(head, 0, r1, null, 0);
                    long tailStart = Math.Max((long)r1, fs.Length - 1048576L);
                    fs.Position = tailStart;
                    int tailLen = (int)(fs.Length - tailStart);
                    byte[] tail = new byte[tailLen];
                    int r2 = fs.Read(tail, 0, tailLen);
                    sha.TransformFinalBlock(tail, 0, r2);
                }
                else
                {
                    sha.TransformFinalBlock(head, 0, r1);
                }

                byte[] hash = sha.Hash;
                StringBuilder sb = new StringBuilder(hash.Length * 2);
                for (int i = 0; i < hash.Length; i++)
                {
                    sb.Append(hash[i].ToString("x2", CultureInfo.InvariantCulture));
                }
                return sb.ToString();
            }
        }

        private static long AlignOffset(long offset, long alignment)
        {
            if (alignment <= 1) return offset;
            long rem = offset % alignment;
            return rem == 0 ? offset : (offset + (alignment - rem));
        }

        private static ulong AlignUlong(ulong offset, ulong alignment)
        {
            if (alignment <= 1UL) return offset;
            ulong rem = offset % alignment;
            return rem == 0UL ? offset : (offset + (alignment - rem));
        }
    }
}

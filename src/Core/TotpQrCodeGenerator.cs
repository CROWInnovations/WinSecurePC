using System;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace WinSecurePC.Core
{
    /// <summary>
    /// Dependency-free RFC 4648 Base32, RFC 6238 / RFC 4226 TOTP (HMAC-SHA1, 6 digits, 30-second UTC window),
    /// otpauth:// URI builder, and ISO/IEC 18004 QR Code matrix generator (Versions 1..9, ECC Level L/M)
    /// compatible offline with Microsoft Authenticator and Google Authenticator.
    /// </summary>
    public static class TotpQrCodeGenerator
    {
        private const string Base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

        // ============================================================================================
        // 1. RFC 4648 BASE32 & RFC 6238 TOTP (MICROSOFT / GOOGLE AUTHENTICATOR INTEROPERABILITY)
        // ============================================================================================

        public static string ToBase32Unpadded(byte[] data)
        {
            if (data == null || data.Length == 0) return "";
            StringBuilder sb = new StringBuilder((data.Length * 8 + 4) / 5);
            int buffer = data[0];
            int next = 1;
            int bitsLeft = 8;
            while (bitsLeft > 0 || next < data.Length)
            {
                if (bitsLeft < 5)
                {
                    if (next < data.Length)
                    {
                        buffer <<= 8;
                        buffer |= (data[next++] & 0xFF);
                        bitsLeft += 8;
                    }
                    else
                    {
                        int pad = 5 - bitsLeft;
                        buffer <<= pad;
                        bitsLeft += pad;
                    }
                }
                int index = 0x1F & (buffer >> (bitsLeft - 5));
                bitsLeft -= 5;
                sb.Append(Base32Alphabet[index]);
            }
            return sb.ToString();
        }

        public static string FormatBase32ForManualEntry(string rawBase32)
        {
            if (string.IsNullOrWhiteSpace(rawBase32)) return "";
            StringBuilder clean = new StringBuilder(rawBase32.Length);
            for (int i = 0; i < rawBase32.Length; i++)
            {
                char c = char.ToUpperInvariant(rawBase32[i]);
                if ((c >= 'A' && c <= 'Z') || (c >= '2' && c <= '7'))
                {
                    clean.Append(c);
                }
            }
            StringBuilder grouped = new StringBuilder(clean.Length + (clean.Length / 4));
            for (int i = 0; i < clean.Length; i++)
            {
                if (i > 0 && (i % 4) == 0) grouped.Append(' ');
                grouped.Append(clean[i]);
            }
            return grouped.ToString();
        }

        public static bool TryFromBase32(string base32, out byte[] decoded)
        {
            decoded = null;
            if (string.IsNullOrWhiteSpace(base32)) return false;

            List<byte> outBytes = new List<byte>(32);
            int buffer = 0;
            int bitsLeft = 0;
            for (int i = 0; i < base32.Length; i++)
            {
                char c = base32[i];
                if (c == '=' || c == ' ' || c == '-' || c == '\t' || c == '\r' || c == '\n') continue;
                char up = char.ToUpperInvariant(c);
                int val = Base32Alphabet.IndexOf(up);
                if (val < 0) return false;

                buffer = (buffer << 5) | val;
                bitsLeft += 5;
                if (bitsLeft >= 8)
                {
                    bitsLeft -= 8;
                    outBytes.Add((byte)((buffer >> bitsLeft) & 0xFF));
                }
            }
            if (outBytes.Count == 0) return false;
            decoded = outBytes.ToArray();
            return true;
        }

        /// <summary>
        /// Computes standard 6-digit RFC 6238 TOTP (HMAC-SHA1, 30-second UTC time step) matching
        /// Google Authenticator and Microsoft Authenticator on iOS and Android.
        /// </summary>
        public static string ComputeTotpSha1SixDigits(byte[] secretBytes, DateTime utcTime)
        {
            if (secretBytes == null || secretBytes.Length == 0)
            {
                throw new ArgumentException("TOTP secret must not be empty.");
            }
            DateTime utc = utcTime.Kind == DateTimeKind.Utc ? utcTime : utcTime.ToUniversalTime();
            long unixSeconds = (long)Math.Floor((utc - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds);
            long timeStep = unixSeconds / 30L;
            return ComputeHotpSha1SixDigits(secretBytes, timeStep);
        }

        public static string ComputeHotpSha1SixDigits(byte[] secretBytes, long counterValue)
        {
            byte[] counter = new byte[8];
            long step = counterValue;
            for (int i = 7; i >= 0; i--)
            {
                counter[i] = (byte)(step & 0xFF);
                step >>= 8;
            }
            using (HMACSHA1 hmac = new HMACSHA1(secretBytes))
            {
                byte[] hash = hmac.ComputeHash(counter);
                int offset = hash[hash.Length - 1] & 0x0F;
                int binary = ((hash[offset] & 0x7F) << 24) |
                             ((hash[offset + 1] & 0xFF) << 16) |
                             ((hash[offset + 2] & 0xFF) << 8) |
                             (hash[offset + 3] & 0xFF);
                int otp = binary % 1000000;
                return otp.ToString("D6", CultureInfo.InvariantCulture);
            }
        }

        /// <summary>
        /// Builds a standard Key Uri Format otpauth://totp/... URI recognized natively by
        /// Microsoft Authenticator and Google Authenticator QR scanners.
        /// </summary>
        public static string BuildOtpAuthUri(string issuer, string accountName, byte[] secretBytes)
        {
            string cleanIssuer = string.IsNullOrWhiteSpace(issuer) ? "WinSecurePC" : issuer.Trim();
            string cleanAccount = string.IsNullOrWhiteSpace(accountName) ? "account" : accountName.Trim();
            // Strip control chars and colons inside label components per Google KeyUriFormat specification
            cleanIssuer = cleanIssuer.Replace(":", "");
            cleanAccount = cleanAccount.Replace(":", "_");
            string b32 = ToBase32Unpadded(secretBytes);

            return string.Format(
                CultureInfo.InvariantCulture,
                "otpauth://totp/{0}:{1}?secret={2}&issuer={3}&algorithm=SHA1&digits=6&period=30",
                PercentEncodeRfc3986(cleanIssuer),
                PercentEncodeRfc3986(cleanAccount),
                b32,
                PercentEncodeRfc3986(cleanIssuer));
        }

        private static string PercentEncodeRfc3986(string value)
        {
            if (string.IsNullOrEmpty(value)) return "";
            byte[] utf8 = Encoding.UTF8.GetBytes(value);
            StringBuilder sb = new StringBuilder(utf8.Length * 2);
            for (int i = 0; i < utf8.Length; i++)
            {
                byte b = utf8[i];
                bool unreserved =
                    (b >= (byte)'A' && b <= (byte)'Z') ||
                    (b >= (byte)'a' && b <= (byte)'z') ||
                    (b >= (byte)'0' && b <= (byte)'9') ||
                    b == (byte)'-' || b == (byte)'_' || b == (byte)'.' || b == (byte)'~' || b == (byte)'@';
                if (unreserved)
                {
                    sb.Append((char)b);
                }
                else
                {
                    sb.Append('%');
                    sb.Append(b.ToString("X2", CultureInfo.InvariantCulture));
                }
            }
            return sb.ToString();
        }

        // ============================================================================================
        // 2. ISO/IEC 18004 QR CODE MATRIX ENCODER (BYTE MODE, ECC LEVEL L, VERSIONS 1..9)
        // ============================================================================================

        private struct QrVersionSpec
        {
            public int Version;
            public int TotalDataCodewords;
            public int EcCodewordsPerBlock;
            public int NumBlocks;
            public int[] AlignmentCenters;
        }

        // Exact ISO/IEC 18004 Table 7 & Table 9 specifications for ECC Level L (Versions 1..9, up to 230 UTF-8 bytes)
        private static readonly QrVersionSpec[] LevelLSpecs = new QrVersionSpec[]
        {
            new QrVersionSpec { Version = 1, TotalDataCodewords = 19,  EcCodewordsPerBlock = 7,  NumBlocks = 1, AlignmentCenters = new int[0] },
            new QrVersionSpec { Version = 2, TotalDataCodewords = 34,  EcCodewordsPerBlock = 10, NumBlocks = 1, AlignmentCenters = new int[] { 6, 18 } },
            new QrVersionSpec { Version = 3, TotalDataCodewords = 55,  EcCodewordsPerBlock = 15, NumBlocks = 1, AlignmentCenters = new int[] { 6, 22 } },
            new QrVersionSpec { Version = 4, TotalDataCodewords = 80,  EcCodewordsPerBlock = 20, NumBlocks = 1, AlignmentCenters = new int[] { 6, 26 } },
            new QrVersionSpec { Version = 5, TotalDataCodewords = 108, EcCodewordsPerBlock = 26, NumBlocks = 1, AlignmentCenters = new int[] { 6, 30 } },
            new QrVersionSpec { Version = 6, TotalDataCodewords = 136, EcCodewordsPerBlock = 18, NumBlocks = 2, AlignmentCenters = new int[] { 6, 34 } },
            new QrVersionSpec { Version = 7, TotalDataCodewords = 156, EcCodewordsPerBlock = 20, NumBlocks = 2, AlignmentCenters = new int[] { 6, 22, 38 } },
            new QrVersionSpec { Version = 8, TotalDataCodewords = 194, EcCodewordsPerBlock = 24, NumBlocks = 2, AlignmentCenters = new int[] { 6, 24, 42 } },
            new QrVersionSpec { Version = 9, TotalDataCodewords = 232, EcCodewordsPerBlock = 30, NumBlocks = 2, AlignmentCenters = new int[] { 6, 26, 46 } }
        };

        /// <summary>
        /// Encodes an UTF-8 string (such as an otpauth:// URI up to 230 bytes) into a square bool[size, size]
        /// QR matrix (true = dark module, false = light module, without quiet zone border).
        /// </summary>
        public static bool[,] EncodeQrMatrix(string payloadText)
        {
            if (string.IsNullOrEmpty(payloadText))
            {
                throw new ArgumentException("QR payload text must not be empty.");
            }
            byte[] utf8 = Encoding.UTF8.GetBytes(payloadText);
            if (utf8.Length > 230)
            {
                throw new ArgumentOutOfRangeException("payloadText", "QR payload exceeds Version 9 Byte-mode limit (230 bytes).");
            }

            QrVersionSpec spec = SelectVersionSpec(utf8.Length);
            byte[] dataCodewords = BuildDataCodewordsByteModeV1To9(utf8, spec.TotalDataCodewords);
            byte[] interleavedCodewords = BuildReedSolomonAndInterleave(dataCodewords, spec);

            int size = 17 + (4 * spec.Version);
            bool[,] modules = new bool[size, size];
            bool[,] isFunction = new bool[size, size];

            DrawFunctionPatterns(spec, size, modules, isFunction);
            PlaceDataBitsZigzag(interleavedCodewords, size, modules, isFunction);

            int bestMask = SelectBestPenaltyMask(spec.Version, size, modules, isFunction);
            ApplyDataMask(bestMask, size, modules, isFunction);
            DrawFormatInformation(bestMask, size, modules, isFunction);

            return modules;
        }

        /// <summary>
        /// Self-test decoder that reads a generated QR matrix (Versions 1..9, ECC Level L, Byte Mode),
        /// verifies Format BCH + Reed-Solomon error-correction syndromes == 0, and recovers the exact UTF-8 string.
        /// </summary>
        public static bool TryVerifyAndDecodeQrMatrix(bool[,] modules, out string decodedText, out string error)
        {
            decodedText = "";
            error = "";
            if (modules == null)
            {
                error = "Null QR matrix.";
                return false;
            }
            int size = modules.GetLength(0);
            if (size != modules.GetLength(1) || size < 21 || ((size - 17) % 4) != 0)
            {
                error = "Invalid QR matrix dimension: " + size;
                return false;
            }
            int version = (size - 17) / 4;
            if (version < 1 || version > 9)
            {
                error = "Unsupported QR version: " + version;
                return false;
            }
            QrVersionSpec spec = LevelLSpecs[version - 1];

            // Read 15-bit format info from top-left copy (unxored with 0x5412)
            int fmtBits = 0;
            for (int i = 0; i <= 5; i++) if (modules[8, i]) fmtBits |= (1 << i);
            if (modules[8, 7]) fmtBits |= (1 << 6);
            if (modules[8, 8]) fmtBits |= (1 << 7);
            if (modules[7, 8]) fmtBits |= (1 << 8);
            for (int i = 9; i < 15; i++) if (modules[14 - i, 8]) fmtBits |= (1 << i);

            int rawFmt = fmtBits ^ 0x5412;
            int dataFive = (rawFmt >> 10) & 0x1F;
            int expectedFmt = ComputeFormatBits(dataFive >> 3, dataFive & 0x07);
            if (fmtBits != expectedFmt)
            {
                error = "QR format BCH mismatch.";
                return false;
            }
            int eccIndicator = (dataFive >> 3) & 0x03;
            if (eccIndicator != 0x01)
            {
                error = "Unexpected ECC indicator: " + eccIndicator;
                return false;
            }
            int mask = dataFive & 0x07;

            bool[,] dummyModules = new bool[size, size];
            bool[,] isFunction = new bool[size, size];
            DrawFunctionPatterns(spec, size, dummyModules, isFunction);

            bool[,] unmasked = (bool[,])modules.Clone();
            ApplyDataMask(mask, size, unmasked, isFunction);

            int totalCodewords = spec.TotalDataCodewords + (spec.EcCodewordsPerBlock * spec.NumBlocks);
            byte[] extracted = ExtractDataBitsZigzag(totalCodewords, size, unmasked, isFunction);

            // De-interleave blocks and verify Reed-Solomon syndromes == 0 on every block!
            int dataPerBlock = spec.TotalDataCodewords / spec.NumBlocks;
            int ecPerBlock = spec.EcCodewordsPerBlock;
            byte[][] dataBlocks = new byte[spec.NumBlocks][];
            byte[][] ecBlocks = new byte[spec.NumBlocks][];
            for (int b = 0; b < spec.NumBlocks; b++)
            {
                dataBlocks[b] = new byte[dataPerBlock];
                ecBlocks[b] = new byte[ecPerBlock];
            }

            int idx = 0;
            for (int i = 0; i < dataPerBlock; i++)
            {
                for (int b = 0; b < spec.NumBlocks; b++) dataBlocks[b][i] = extracted[idx++];
            }
            for (int i = 0; i < ecPerBlock; i++)
            {
                for (int b = 0; b < spec.NumBlocks; b++) ecBlocks[b][i] = extracted[idx++];
            }

            List<byte> allData = new List<byte>(spec.TotalDataCodewords);
            for (int b = 0; b < spec.NumBlocks; b++)
            {
                byte[] expectedEc = ComputeReedSolomonRemainder(dataBlocks[b], ecPerBlock);
                for (int j = 0; j < ecPerBlock; j++)
                {
                    if (expectedEc[j] != ecBlocks[b][j])
                    {
                        error = "Reed-Solomon parity mismatch on block " + b + " byte " + j;
                        return false;
                    }
                }
                allData.AddRange(dataBlocks[b]);
            }

            // Decode Byte Mode (4-bit mode 0100 + 8-bit length + N UTF-8 bytes)
            if (allData.Count < 2)
            {
                error = "Insufficient QR data codewords.";
                return false;
            }
            int mode = (allData[0] >> 4) & 0x0F;
            if (mode != 4)
            {
                error = "Expected QR Byte mode (4), got " + mode;
                return false;
            }
            int byteLen = ((allData[0] & 0x0F) << 4) | ((allData[1] >> 4) & 0x0F);
            if (byteLen < 0 || 2 + byteLen > allData.Count + 1)
            {
                error = "Invalid QR payload length: " + byteLen;
                return false;
            }
            byte[] payload = new byte[byteLen];
            for (int i = 0; i < byteLen; i++)
            {
                int hi = allData[1 + i] & 0x0F;
                int lo = (2 + i < allData.Count) ? ((allData[2 + i] >> 4) & 0x0F) : 0;
                payload[i] = (byte)((hi << 4) | lo);
            }
            decodedText = Encoding.UTF8.GetString(payload);
            return true;
        }

        private static QrVersionSpec SelectVersionSpec(int utf8ByteLen)
        {
            // Byte Mode in V1..V9 uses: 4-bit mode (0100) + 8-bit byte count + 8*len bits <= TotalDataCodewords * 8
            int requiredBits = 4 + 8 + (utf8ByteLen * 8);
            for (int i = 0; i < LevelLSpecs.Length; i++)
            {
                if (LevelLSpecs[i].TotalDataCodewords * 8 >= requiredBits)
                {
                    return LevelLSpecs[i];
                }
            }
            throw new ArgumentOutOfRangeException("utf8ByteLen", "Payload too large for QR Versions 1..9.");
        }

        private static byte[] BuildDataCodewordsByteModeV1To9(byte[] utf8, int capacityCodewords)
        {
            List<int> bits = new List<int>(capacityCodewords * 8);
            // 4-bit Byte Mode indicator: 0100 (4)
            AppendBits(bits, 0x04, 4);
            // 8-bit character count indicator (Versions 1..9 Byte Mode)
            AppendBits(bits, utf8.Length, 8);
            for (int i = 0; i < utf8.Length; i++)
            {
                AppendBits(bits, utf8[i], 8);
            }

            int maxBits = capacityCodewords * 8;
            int terminatorLen = Math.Min(4, maxBits - bits.Count);
            AppendBits(bits, 0, terminatorLen);

            while ((bits.Count % 8) != 0)
            {
                bits.Add(0);
            }

            byte[] codewords = new byte[capacityCodewords];
            int filledBytes = bits.Count / 8;
            for (int b = 0; b < filledBytes; b++)
            {
                int val = 0;
                for (int k = 0; k < 8; k++)
                {
                    val = (val << 1) | bits[b * 8 + k];
                }
                codewords[b] = (byte)val;
            }

            // Alternate ISO/IEC 18004 pad codewords 0xEC (11101100) and 0x11 (00010001)
            byte[] pads = new byte[] { 0xEC, 0x11 };
            for (int b = filledBytes; b < capacityCodewords; b++)
            {
                codewords[b] = pads[(b - filledBytes) & 1];
            }
            return codewords;
        }

        private static void AppendBits(List<int> dest, int val, int bitCount)
        {
            for (int i = bitCount - 1; i >= 0; i--)
            {
                dest.Add((val >> i) & 1);
            }
        }

        private static byte[] BuildReedSolomonAndInterleave(byte[] dataCodewords, QrVersionSpec spec)
        {
            int numBlocks = spec.NumBlocks;
            int dataPerBlock = spec.TotalDataCodewords / numBlocks;
            int ecPerBlock = spec.EcCodewordsPerBlock;

            byte[][] dataBlocks = new byte[numBlocks][];
            byte[][] ecBlocks = new byte[numBlocks][];
            int offset = 0;
            for (int b = 0; b < numBlocks; b++)
            {
                byte[] block = new byte[dataPerBlock];
                Buffer.BlockCopy(dataCodewords, offset, block, 0, dataPerBlock);
                offset += dataPerBlock;
                dataBlocks[b] = block;
                ecBlocks[b] = ComputeReedSolomonRemainder(block, ecPerBlock);
            }

            List<byte> result = new List<byte>(spec.TotalDataCodewords + (ecPerBlock * numBlocks));
            for (int i = 0; i < dataPerBlock; i++)
            {
                for (int b = 0; b < numBlocks; b++) result.Add(dataBlocks[b][i]);
            }
            for (int i = 0; i < ecPerBlock; i++)
            {
                for (int b = 0; b < numBlocks; b++) result.Add(ecBlocks[b][i]);
            }
            return result.ToArray();
        }

        // GF(256) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D)
        private static byte GfMultiply(byte x, byte y)
        {
            int z = 0;
            int a = x;
            int b = y;
            for (int i = 7; i >= 0; i--)
            {
                z = (z << 1) ^ ((z >> 7) * 0x11D);
                z ^= ((b >> i) & 1) * a;
            }
            return (byte)z;
        }

        private static byte[] ComputeReedSolomonDivisor(int degree)
        {
            byte[] result = new byte[degree];
            result[degree - 1] = 1;
            byte root = 1;
            for (int i = 0; i < degree; i++)
            {
                for (int j = 0; j < degree; j++)
                {
                    result[j] = GfMultiply(result[j], root);
                    if (j + 1 < degree)
                    {
                        result[j] ^= result[j + 1];
                    }
                }
                root = GfMultiply(root, 0x02);
            }
            return result;
        }

        private static byte[] ComputeReedSolomonRemainder(byte[] data, int degree)
        {
            byte[] divisor = ComputeReedSolomonDivisor(degree);
            byte[] remainder = new byte[degree];
            for (int i = 0; i < data.Length; i++)
            {
                byte factor = (byte)(data[i] ^ remainder[0]);
                Buffer.BlockCopy(remainder, 1, remainder, 0, degree - 1);
                remainder[degree - 1] = 0;
                for (int j = 0; j < degree; j++)
                {
                    remainder[j] ^= GfMultiply(divisor[j], factor);
                }
            }
            return remainder;
        }

        private static void DrawFunctionPatterns(QrVersionSpec spec, int size, bool[,] modules, bool[,] isFunction)
        {
            // Timing patterns along row 6 and column 6
            for (int i = 0; i < size; i++)
            {
                SetFunctionModule(6, i, (i % 2) == 0, size, modules, isFunction);
                SetFunctionModule(i, 6, (i % 2) == 0, size, modules, isFunction);
            }

            // 3 Finder patterns + light separators (top-left, top-right, bottom-left)
            DrawFinderPattern(3, 3, size, modules, isFunction);
            DrawFinderPattern(size - 4, 3, size, modules, isFunction);
            DrawFinderPattern(3, size - 4, size, modules, isFunction);

            // Alignment patterns (skipping the 3 finder corners)
            int[] align = spec.AlignmentCenters;
            for (int i = 0; i < align.Length; i++)
            {
                for (int j = 0; j < align.Length; j++)
                {
                    bool hitsFinder =
                        (i == 0 && j == 0) ||
                        (i == 0 && j == align.Length - 1) ||
                        (i == align.Length - 1 && j == 0);
                    if (!hitsFinder)
                    {
                        DrawAlignmentPattern(align[i], align[j], size, modules, isFunction);
                    }
                }
            }

            // Reserve format info slots (plus always-dark module at [size - 8, 8])
            DrawFormatInformation(0, size, modules, isFunction);

            // Version information blocks (Versions >= 7)
            if (spec.Version >= 7)
            {
                DrawVersionInformation(spec.Version, size, modules, isFunction);
            }
        }

        private static void SetFunctionModule(int x, int y, bool isDark, int size, bool[,] modules, bool[,] isFunction)
        {
            if (x < 0 || x >= size || y < 0 || y >= size) return;
            modules[y, x] = isDark;
            isFunction[y, x] = true;
        }

        private static void DrawFinderPattern(int cx, int cy, int size, bool[,] modules, bool[,] isFunction)
        {
            for (int dy = -4; dy <= 4; dy++)
            {
                for (int dx = -4; dx <= 4; dx++)
                {
                    int xx = cx + dx;
                    int yy = cy + dy;
                    if (xx >= 0 && xx < size && yy >= 0 && yy < size)
                    {
                        int dist = Math.Max(Math.Abs(dx), Math.Abs(dy));
                        bool dark = (dist != 2 && dist != 4);
                        SetFunctionModule(xx, yy, dark, size, modules, isFunction);
                    }
                }
            }
        }

        private static void DrawAlignmentPattern(int cx, int cy, int size, bool[,] modules, bool[,] isFunction)
        {
            for (int dy = -2; dy <= 2; dy++)
            {
                for (int dx = -2; dx <= 2; dx++)
                {
                    int dist = Math.Max(Math.Abs(dx), Math.Abs(dy));
                    SetFunctionModule(cx + dx, cy + dy, dist != 1, size, modules, isFunction);
                }
            }
        }

        private static int ComputeFormatBits(int eccFormatBits, int mask)
        {
            // ECC Level L = 01 (1), M = 00 (0), Q = 11 (3), H = 10 (2)
            int data = ((eccFormatBits & 0x03) << 3) | (mask & 0x07);
            int rem = data;
            for (int i = 0; i < 10; i++)
            {
                rem = (rem << 1) ^ (((rem >> 9) & 1) * 0x537);
            }
            return ((data << 10) | rem) ^ 0x5412;
        }

        private static void DrawFormatInformation(int mask, int size, bool[,] modules, bool[,] isFunction)
        {
            // ECC Level L uses 2-bit format indicator 01 (1)
            int bits = ComputeFormatBits(1, mask);

            // First copy (around top-left finder)
            for (int i = 0; i <= 5; i++) SetFunctionModule(i, 8, ((bits >> i) & 1) != 0, size, modules, isFunction);
            SetFunctionModule(7, 8, ((bits >> 6) & 1) != 0, size, modules, isFunction);
            SetFunctionModule(8, 8, ((bits >> 7) & 1) != 0, size, modules, isFunction);
            SetFunctionModule(8, 7, ((bits >> 8) & 1) != 0, size, modules, isFunction);
            for (int i = 9; i < 15; i++) SetFunctionModule(8, 14 - i, ((bits >> i) & 1) != 0, size, modules, isFunction);

            // Second copy (bottom-left vertical & top-right horizontal)
            for (int i = 0; i < 8; i++) SetFunctionModule(size - 1 - i, 8, ((bits >> i) & 1) != 0, size, modules, isFunction);
            for (int i = 8; i < 15; i++) SetFunctionModule(8, size - 15 + i, ((bits >> i) & 1) != 0, size, modules, isFunction);

            // Fixed dark module at (x=8, y=size-8)
            SetFunctionModule(8, size - 8, true, size, modules, isFunction);
        }

        private static void DrawVersionInformation(int version, int size, bool[,] modules, bool[,] isFunction)
        {
            int rem = version;
            for (int i = 0; i < 12; i++)
            {
                rem = (rem << 1) ^ (((rem >> 11) & 1) * 0x1F25);
            }
            int bits = (version << 12) | rem;
            for (int i = 0; i < 18; i++)
            {
                bool dark = ((bits >> i) & 1) != 0;
                int a = size - 11 + (i % 3);
                int b = i / 3;
                SetFunctionModule(a, b, dark, size, modules, isFunction);
                SetFunctionModule(b, a, dark, size, modules, isFunction);
            }
        }

        private static void PlaceDataBitsZigzag(byte[] codewords, int size, bool[,] modules, bool[,] isFunction)
        {
            int bitIdx = 0;
            int totalBits = codewords.Length * 8;

            for (int right = size - 1; right >= 1; right -= 2)
            {
                if (right == 6) right = 5;
                for (int vert = 0; vert < size; vert++)
                {
                    for (int j = 0; j < 2; j++)
                    {
                        int x = right - j;
                        bool upward = ((right + 1) & 2) == 0;
                        int y = upward ? (size - 1 - vert) : vert;
                        if (!isFunction[y, x] && bitIdx < totalBits)
                        {
                            bool dark = ((codewords[bitIdx >> 3] >> (7 - (bitIdx & 7))) & 1) != 0;
                            modules[y, x] = dark;
                            bitIdx++;
                        }
                    }
                }
            }
        }

        private static byte[] ExtractDataBitsZigzag(int totalCodewords, int size, bool[,] modules, bool[,] isFunction)
        {
            byte[] outBytes = new byte[totalCodewords];
            int bitIdx = 0;
            int totalBits = totalCodewords * 8;

            for (int right = size - 1; right >= 1; right -= 2)
            {
                if (right == 6) right = 5;
                for (int vert = 0; vert < size; vert++)
                {
                    for (int j = 0; j < 2; j++)
                    {
                        int x = right - j;
                        bool upward = ((right + 1) & 2) == 0;
                        int y = upward ? (size - 1 - vert) : vert;
                        if (!isFunction[y, x] && bitIdx < totalBits)
                        {
                            if (modules[y, x])
                            {
                                outBytes[bitIdx >> 3] |= (byte)(1 << (7 - (bitIdx & 7)));
                            }
                            bitIdx++;
                        }
                    }
                }
            }
            return outBytes;
        }

        private static bool EvaluateMaskBit(int mask, int x, int y)
        {
            switch (mask)
            {
                case 0: return ((x + y) % 2) == 0;
                case 1: return (y % 2) == 0;
                case 2: return (x % 3) == 0;
                case 3: return ((x + y) % 3) == 0;
                case 4: return (((y / 2) + (x / 3)) % 2) == 0;
                case 5: return (((x * y) % 2) + ((x * y) % 3)) == 0;
                case 6: return ((((x * y) % 2) + ((x * y) % 3)) % 2) == 0;
                case 7: return ((((x + y) % 2) + ((x * y) % 3)) % 2) == 0;
                default: return false;
            }
        }

        private static void ApplyDataMask(int mask, int size, bool[,] modules, bool[,] isFunction)
        {
            for (int y = 0; y < size; y++)
            {
                for (int x = 0; x < size; x++)
                {
                    if (!isFunction[y, x] && EvaluateMaskBit(mask, x, y))
                    {
                        modules[y, x] = !modules[y, x];
                    }
                }
            }
        }

        private static int SelectBestPenaltyMask(int version, int size, bool[,] baseModules, bool[,] isFunction)
        {
            int bestMask = 0;
            int minPenalty = int.MaxValue;

            for (int m = 0; m < 8; m++)
            {
                bool[,] trial = (bool[,])baseModules.Clone();
                ApplyDataMask(m, size, trial, isFunction);
                DrawFormatInformation(m, size, trial, isFunction);
                int penalty = ComputeMaskPenaltyScore(size, trial);
                if (penalty < minPenalty)
                {
                    minPenalty = penalty;
                    bestMask = m;
                }
            }
            return bestMask;
        }

        private static int ComputeMaskPenaltyScore(int size, bool[,] modules)
        {
            int score = 0;

            // Rule 1: 5+ consecutive same-color modules in rows and columns
            for (int y = 0; y < size; y++)
            {
                int runLen = 1;
                for (int x = 1; x < size; x++)
                {
                    if (modules[y, x] == modules[y, x - 1])
                    {
                        runLen++;
                        if (runLen == 5) score += 3;
                        else if (runLen > 5) score += 1;
                    }
                    else runLen = 1;
                }
            }
            for (int x = 0; x < size; x++)
            {
                int runLen = 1;
                for (int y = 1; y < size; y++)
                {
                    if (modules[y, x] == modules[y - 1, x])
                    {
                        runLen++;
                        if (runLen == 5) score += 3;
                        else if (runLen > 5) score += 1;
                    }
                    else runLen = 1;
                }
            }

            // Rule 2: 2x2 solid blocks
            for (int y = 0; y < size - 1; y++)
            {
                for (int x = 0; x < size - 1; x++)
                {
                    bool c = modules[y, x];
                    if (c == modules[y, x + 1] && c == modules[y + 1, x] && c == modules[y + 1, x + 1])
                    {
                        score += 3;
                    }
                }
            }

            // Rule 4: Dark/light balance deviation from 50%
            int dark = 0;
            for (int y = 0; y < size; y++)
            {
                for (int x = 0; x < size; x++)
                {
                    if (modules[y, x]) dark++;
                }
            }
            int total = size * size;
            int k = (Math.Abs(dark * 20 - total * 10) + total - 1) / total - 1;
            if (k > 0) score += k * 10;

            return score;
        }
    }
}

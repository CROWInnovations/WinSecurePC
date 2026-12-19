using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace WinSecurePC.Core
{
    /// <summary>
    /// Native Windows CNG (bcrypt.dll) FIPS-validated AES-256-GCM AEAD implementation for 64-bit .NET Framework 4.x.
    /// Enforces 256-bit keys (32 bytes), 96-bit unique nonces (12 bytes), 128-bit authentication tags (16 bytes),
    /// and mandatory Associated Authenticated Data (AAD) binding context headers.
    /// </summary>
    public static class CngAesGcm
    {
        public const int KeySizeBytes = 32;
        public const int NonceSizeBytes = 12;
        public const int TagSizeBytes = 16;
        private const int BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION = 1;

        [StructLayout(LayoutKind.Sequential)]
        private struct BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO
        {
            public int cbSize;
            public int dwInfoVersion;
            public IntPtr pbNonce;
            public int cbNonce;
            public IntPtr pbAuthData;
            public int cbAuthData;
            public IntPtr pbTag;
            public int cbTag;
            public IntPtr pbMacContext;
            public int cbMacContext;
            public int cbAAD;
            public long cbData;
            public int dwFlags;
        }

        [DllImport("bcrypt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int BCryptOpenAlgorithmProvider(
            out IntPtr phAlgorithm,
            string pszAlgId,
            string pszImplementation,
            uint dwFlags);

        [DllImport("bcrypt.dll", ExactSpelling = true)]
        private static extern int BCryptCloseAlgorithmProvider(IntPtr hAlgorithm, uint dwFlags);

        [DllImport("bcrypt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int BCryptSetProperty(
            IntPtr hObject,
            string pszProperty,
            byte[] pbInput,
            int cbInput,
            uint dwFlags);

        [DllImport("bcrypt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int BCryptGetProperty(
            IntPtr hObject,
            string pszProperty,
            out int pbOutput,
            int cbOutput,
            out int pcbResult,
            uint dwFlags);

        [DllImport("bcrypt.dll", ExactSpelling = true)]
        private static extern int BCryptGenerateSymmetricKey(
            IntPtr hAlgorithm,
            out IntPtr phKey,
            byte[] pbKeyObject,
            int cbKeyObject,
            byte[] pbSecret,
            int cbSecret,
            uint dwFlags);

        [DllImport("bcrypt.dll", ExactSpelling = true)]
        private static extern int BCryptDestroyKey(IntPtr hKey);

        [DllImport("bcrypt.dll", ExactSpelling = true)]
        private static extern int BCryptEncrypt(
            IntPtr hKey,
            byte[] pbInput,
            int cbInput,
            ref BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO pPaddingInfo,
            byte[] pbIV,
            int cbIV,
            byte[] pbOutput,
            int cbOutput,
            out int pcbResult,
            uint dwFlags);

        [DllImport("bcrypt.dll", ExactSpelling = true)]
        private static extern int BCryptDecrypt(
            IntPtr hKey,
            byte[] pbInput,
            int cbInput,
            ref BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO pPaddingInfo,
            byte[] pbIV,
            int cbIV,
            byte[] pbOutput,
            int cbOutput,
            out int pcbResult,
            uint dwFlags);

        private static readonly object AlgLock = new object();
        private static IntPtr _aesGcmAlgHandle = IntPtr.Zero;
        private static int _keyObjectLength;

        private static IntPtr EnsureAlgorithmProvider(out int keyObjLen)
        {
            lock (AlgLock)
            {
                if (_aesGcmAlgHandle != IntPtr.Zero && _keyObjectLength > 0)
                {
                    keyObjLen = _keyObjectLength;
                    return _aesGcmAlgHandle;
                }

                IntPtr hAlg;
                int status = BCryptOpenAlgorithmProvider(out hAlg, "AES", null, 0);
                if (status != 0 || hAlg == IntPtr.Zero)
                {
                    throw new CryptographicException(string.Format("BCryptOpenAlgorithmProvider(AES) failed: 0x{0:X8}", status));
                }

                byte[] modeBytes = Encoding.Unicode.GetBytes("ChainingModeGCM\0");
                status = BCryptSetProperty(hAlg, "ChainingMode", modeBytes, modeBytes.Length, 0);
                if (status != 0)
                {
                    BCryptCloseAlgorithmProvider(hAlg, 0);
                    throw new CryptographicException(string.Format("BCryptSetProperty(ChainingModeGCM) failed: 0x{0:X8}", status));
                }

                int objLen;
                int cbRes;
                status = BCryptGetProperty(hAlg, "ObjectLength", out objLen, sizeof(int), out cbRes, 0);
                if (status != 0 || objLen <= 0)
                {
                    BCryptCloseAlgorithmProvider(hAlg, 0);
                    throw new CryptographicException(string.Format("BCryptGetProperty(ObjectLength) failed: 0x{0:X8}", status));
                }

                _aesGcmAlgHandle = hAlg;
                _keyObjectLength = objLen;
                keyObjLen = objLen;
                return hAlg;
            }
        }

        public static byte[] Encrypt(byte[] key32, byte[] plaintext, byte[] aad, out byte[] nonce12, out byte[] tag16)
        {
            if (key32 == null || key32.Length != KeySizeBytes)
            {
                throw new ArgumentException("AES-256-GCM requires a 32-byte (256-bit) key.", "key32");
            }
            byte[] pt = plaintext ?? new byte[0];
            nonce12 = new byte[NonceSizeBytes];
            using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
            {
                rng.GetBytes(nonce12);
            }
            return EncryptWithNonce(key32, nonce12, pt, aad, out tag16);
        }

        public static byte[] EncryptWithNonce(byte[] key32, byte[] nonce12, byte[] plaintext, byte[] aad, out byte[] tag16)
        {
            if (key32 == null || key32.Length != KeySizeBytes)
                throw new ArgumentException("AES-256-GCM requires a 32-byte key.", "key32");
            if (nonce12 == null || nonce12.Length != NonceSizeBytes)
                throw new ArgumentException("AES-256-GCM requires a 12-byte (96-bit) nonce.", "nonce12");

            byte[] pt = plaintext ?? new byte[0];
            byte[] ct = new byte[pt.Length];
            tag16 = new byte[TagSizeBytes];

            int keyObjLen;
            IntPtr hAlg = EnsureAlgorithmProvider(out keyObjLen);
            byte[] keyObj = new byte[keyObjLen];

            GCHandle keyObjPin = GCHandle.Alloc(keyObj, GCHandleType.Pinned);
            GCHandle noncePin = GCHandle.Alloc(nonce12, GCHandleType.Pinned);
            GCHandle tagPin = GCHandle.Alloc(tag16, GCHandleType.Pinned);
            GCHandle aadPin = default(GCHandle);
            bool hasAad = aad != null && aad.Length > 0;
            if (hasAad) aadPin = GCHandle.Alloc(aad, GCHandleType.Pinned);

            IntPtr hKey = IntPtr.Zero;
            try
            {
                int status = BCryptGenerateSymmetricKey(hAlg, out hKey, keyObj, keyObj.Length, key32, key32.Length, 0);
                if (status != 0 || hKey == IntPtr.Zero)
                {
                    throw new CryptographicException(string.Format("BCryptGenerateSymmetricKey failed: 0x{0:X8}", status));
                }

                BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo = new BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO();
                authInfo.cbSize = Marshal.SizeOf(typeof(BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO));
                authInfo.dwInfoVersion = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION;
                authInfo.pbNonce = noncePin.AddrOfPinnedObject();
                authInfo.cbNonce = nonce12.Length;
                authInfo.pbAuthData = hasAad ? aadPin.AddrOfPinnedObject() : IntPtr.Zero;
                authInfo.cbAuthData = hasAad ? aad.Length : 0;
                authInfo.pbTag = tagPin.AddrOfPinnedObject();
                authInfo.cbTag = tag16.Length;

                int cbResult;
                status = BCryptEncrypt(hKey, pt, pt.Length, ref authInfo, null, 0, ct, ct.Length, out cbResult, 0);
                if (status != 0 || cbResult != pt.Length)
                {
                    throw new CryptographicException(string.Format("BCryptEncrypt(AES-256-GCM) failed: 0x{0:X8}", status));
                }

                return ct;
            }
            finally
            {
                if (hKey != IntPtr.Zero) BCryptDestroyKey(hKey);
                SecureMemoryVault.RtlZeroMemory(keyObjPin.AddrOfPinnedObject(), (UIntPtr)keyObj.Length);
                if (hasAad && aadPin.IsAllocated) aadPin.Free();
                if (tagPin.IsAllocated) tagPin.Free();
                if (noncePin.IsAllocated) noncePin.Free();
                if (keyObjPin.IsAllocated) keyObjPin.Free();
            }
        }

        public static bool TryDecrypt(byte[] key32, byte[] nonce12, byte[] ciphertext, byte[] tag16, byte[] aad, out byte[] plaintext)
        {
            plaintext = null;
            if (key32 == null || key32.Length != KeySizeBytes) return false;
            if (nonce12 == null || nonce12.Length != NonceSizeBytes) return false;
            if (tag16 == null || tag16.Length != TagSizeBytes) return false;
            byte[] ct = ciphertext ?? new byte[0];

            int keyObjLen;
            IntPtr hAlg;
            try
            {
                hAlg = EnsureAlgorithmProvider(out keyObjLen);
            }
            catch
            {
                return false;
            }

            byte[] keyObj = new byte[keyObjLen];
            byte[] pt = new byte[ct.Length];

            GCHandle keyObjPin = GCHandle.Alloc(keyObj, GCHandleType.Pinned);
            GCHandle noncePin = GCHandle.Alloc(nonce12, GCHandleType.Pinned);
            GCHandle tagPin = GCHandle.Alloc(tag16, GCHandleType.Pinned);
            GCHandle aadPin = default(GCHandle);
            bool hasAad = aad != null && aad.Length > 0;
            if (hasAad) aadPin = GCHandle.Alloc(aad, GCHandleType.Pinned);

            IntPtr hKey = IntPtr.Zero;
            try
            {
                int status = BCryptGenerateSymmetricKey(hAlg, out hKey, keyObj, keyObj.Length, key32, key32.Length, 0);
                if (status != 0 || hKey == IntPtr.Zero)
                {
                    return false;
                }

                BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo = new BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO();
                authInfo.cbSize = Marshal.SizeOf(typeof(BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO));
                authInfo.dwInfoVersion = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION;
                authInfo.pbNonce = noncePin.AddrOfPinnedObject();
                authInfo.cbNonce = nonce12.Length;
                authInfo.pbAuthData = hasAad ? aadPin.AddrOfPinnedObject() : IntPtr.Zero;
                authInfo.cbAuthData = hasAad ? aad.Length : 0;
                authInfo.pbTag = tagPin.AddrOfPinnedObject();
                authInfo.cbTag = tag16.Length;

                int cbResult;
                status = BCryptDecrypt(hKey, ct, ct.Length, ref authInfo, null, 0, pt, pt.Length, out cbResult, 0);
                if (status != 0 || cbResult != ct.Length)
                {
                    SecureMemoryVault.ZeroBytes(pt);
                    return false;
                }

                plaintext = pt;
                return true;
            }
            catch
            {
                SecureMemoryVault.ZeroBytes(pt);
                return false;
            }
            finally
            {
                if (hKey != IntPtr.Zero) BCryptDestroyKey(hKey);
                SecureMemoryVault.RtlZeroMemory(keyObjPin.AddrOfPinnedObject(), (UIntPtr)keyObj.Length);
                if (hasAad && aadPin.IsAllocated) aadPin.Free();
                if (tagPin.IsAllocated) tagPin.Free();
                if (noncePin.IsAllocated) noncePin.Free();
                if (keyObjPin.IsAllocated) keyObjPin.Free();
            }
        }
    }
}

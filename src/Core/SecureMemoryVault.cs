using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace WinSecurePC.Core
{
    /// <summary>
    /// Non-paged, CryptProtectMemory-sealed in-memory key &amp; token vault.
    /// Consolidates active cryptographic keys (Master DEK) and secret tokens (Gmail App Token,
    /// Discord Bot Token, SMS/Voice Auth Token, LLM API keys, ephemeral llama.cpp Bearer token)
    /// into a single 8 KiB VirtualAlloc + VirtualLock arena so secrets are never swapped to
    /// pagefile.sys and never remain in cleartext RAM between uses.
    /// </summary>
    public sealed class SecureMemoryVault : IDisposable
    {
        private const uint MEM_COMMIT = 0x1000;
        private const uint MEM_RESERVE = 0x2000;
        private const uint MEM_RELEASE = 0x8000;
        private const uint PAGE_READWRITE = 0x04;
        private const uint CRYPTPROTECTMEMORY_SAME_PROCESS = 0x00;

        // 544 bytes = 34 * 16 (strict multiple of CRYPTPROTECTMEMORY_BLOCK_SIZE = 16).
        // Layout before CryptProtectMemory: [0..3] payloadLen (int32), [4..15] 12B CSPRNG salt, [16..543] up to 528B secret + CSPRNG pad.
        public const int SlotStrideBytes = 544;
        public const int MaxSecretBytes = 528;
        public const int MaxSlots = 15; // 15 * 544 = 8,160 <= 8,192 (2 x 4 KiB pages)
        private const int ArenaSizeBytes = 8192;

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr VirtualAlloc(IntPtr lpAddress, UIntPtr dwSize, uint flAllocationType, uint flProtect);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool VirtualFree(IntPtr lpAddress, UIntPtr dwSize, uint dwFreeType);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool VirtualLock(IntPtr lpAddress, UIntPtr dwSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool VirtualUnlock(IntPtr lpAddress, UIntPtr dwSize);

        [DllImport("kernel32.dll", EntryPoint = "RtlZeroMemory", ExactSpelling = true)]
        public static extern void RtlZeroMemory(IntPtr destination, UIntPtr length);

        [DllImport("crypt32.dll", SetLastError = true)]
        private static extern bool CryptProtectMemory(IntPtr pData, uint cbData, uint dwFlags);

        [DllImport("crypt32.dll", SetLastError = true)]
        private static extern bool CryptUnprotectMemory(IntPtr pData, uint cbData, uint dwFlags);

        private static readonly SecureMemoryVault _shared = new SecureMemoryVault();
        public static SecureMemoryVault Shared { get { return _shared; } }

        private readonly object _sync = new object();
        private readonly Dictionary<string, int> _slotMap = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        private readonly bool[] _slotOccupied = new bool[MaxSlots];
        private IntPtr _arenaPtr;
        private bool _virtualLocked;
        private bool _disposed;

        public bool IsVirtualLocked
        {
            get { lock (_sync) { return _virtualLocked && _arenaPtr != IntPtr.Zero; } }
        }

        public int ActiveSecretCount
        {
            get
            {
                lock (_sync)
                {
                    int cnt = 0;
                    for (int i = 0; i < MaxSlots; i++)
                    {
                        if (_slotOccupied[i]) cnt++;
                    }
                    return cnt;
                }
            }
        }

        public SecureMemoryVault()
        {
            _arenaPtr = VirtualAlloc(IntPtr.Zero, (UIntPtr)ArenaSizeBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (_arenaPtr != IntPtr.Zero)
            {
                RtlZeroMemory(_arenaPtr, (UIntPtr)ArenaSizeBytes);
                _virtualLocked = VirtualLock(_arenaPtr, (UIntPtr)ArenaSizeBytes);
            }
        }

        public bool StoreSecretBytes(string slotKey, byte[] secretBytes)
        {
            if (string.IsNullOrWhiteSpace(slotKey)) return false;
            if (secretBytes == null || secretBytes.Length == 0)
            {
                RemoveSecret(slotKey);
                return true;
            }
            if (secretBytes.Length > MaxSecretBytes)
            {
                throw new ArgumentOutOfRangeException("secretBytes", "Secret exceeds 528-byte non-paged slot capacity.");
            }

            byte[] work = new byte[SlotStrideBytes];
            GCHandle pin = GCHandle.Alloc(work, GCHandleType.Pinned);
            try
            {
                using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
                {
                    rng.GetBytes(work);
                }

                int len = secretBytes.Length;
                work[0] = (byte)(len & 0xFF);
                work[1] = (byte)((len >> 8) & 0xFF);
                work[2] = (byte)((len >> 16) & 0xFF);
                work[3] = (byte)((len >> 24) & 0xFF);
                Buffer.BlockCopy(secretBytes, 0, work, 16, len);

                IntPtr workPtr = pin.AddrOfPinnedObject();
                if (!CryptProtectMemory(workPtr, (uint)SlotStrideBytes, CRYPTPROTECTMEMORY_SAME_PROCESS))
                {
                    return false;
                }

                lock (_sync)
                {
                    if (_disposed || _arenaPtr == IntPtr.Zero) return false;
                    int slotIdx;
                    if (!_slotMap.TryGetValue(slotKey, out slotIdx))
                    {
                        slotIdx = AllocateFreeSlotLocked();
                        if (slotIdx < 0) return false;
                        _slotMap[slotKey] = slotIdx;
                    }

                    IntPtr dest = IntPtr.Add(_arenaPtr, slotIdx * SlotStrideBytes);
                    Marshal.Copy(work, 0, dest, SlotStrideBytes);
                    _slotOccupied[slotIdx] = true;
                }
                return true;
            }
            finally
            {
                ZeroPinnedArray(work, pin);
            }
        }

        public bool StoreSecretString(string slotKey, string secret)
        {
            if (string.IsNullOrEmpty(secret))
            {
                RemoveSecret(slotKey);
                return true;
            }

            byte[] utf8 = Encoding.UTF8.GetBytes(secret);
            GCHandle pin = GCHandle.Alloc(utf8, GCHandleType.Pinned);
            try
            {
                return StoreSecretBytes(slotKey, utf8);
            }
            finally
            {
                ZeroPinnedArray(utf8, pin);
            }
        }

        /// <summary>
        /// Decrypts a slot into a caller-isolated pinned working buffer, executes callback,
        /// and immediately zeroes both buffers via RtlZeroMemory before returning.
        /// Never decrypts the shared VirtualLock arena in-place.
        /// </summary>
        public bool UseSecretBytes(string slotKey, Action<byte[]> action)
        {
            if (string.IsNullOrWhiteSpace(slotKey) || action == null) return false;

            byte[] work = new byte[SlotStrideBytes];
            GCHandle workPin = GCHandle.Alloc(work, GCHandleType.Pinned);
            byte[] plain = null;
            GCHandle plainPin = default(GCHandle);
            bool plainPinned = false;

            try
            {
                lock (_sync)
                {
                    if (_disposed || _arenaPtr == IntPtr.Zero) return false;
                    int slotIdx;
                    if (!_slotMap.TryGetValue(slotKey, out slotIdx) || !_slotOccupied[slotIdx])
                    {
                        return false;
                    }
                    IntPtr src = IntPtr.Add(_arenaPtr, slotIdx * SlotStrideBytes);
                    Marshal.Copy(src, work, 0, SlotStrideBytes);
                }

                IntPtr workPtr = workPin.AddrOfPinnedObject();
                if (!CryptUnprotectMemory(workPtr, (uint)SlotStrideBytes, CRYPTPROTECTMEMORY_SAME_PROCESS))
                {
                    return false;
                }

                int len = (work[0]) | (work[1] << 8) | (work[2] << 16) | (work[3] << 24);
                if (len <= 0 || len > MaxSecretBytes)
                {
                    return false;
                }

                plain = new byte[len];
                plainPin = GCHandle.Alloc(plain, GCHandleType.Pinned);
                plainPinned = true;
                Buffer.BlockCopy(work, 16, plain, 0, len);

                // Wipe working copy before invoking caller callback
                RtlZeroMemory(workPtr, (UIntPtr)SlotStrideBytes);

                action(plain);
                return true;
            }
            finally
            {
                if (plainPinned && plain != null)
                {
                    ZeroPinnedArray(plain, plainPin);
                }
                ZeroPinnedArray(work, workPin);
            }
        }

        public string ReadSecretStringOrEmpty(string slotKey)
        {
            string result = "";
            UseSecretBytes(slotKey, delegate(byte[] bytes)
            {
                result = Encoding.UTF8.GetString(bytes);
            });
            return result ?? "";
        }

        public bool HasSecret(string slotKey)
        {
            if (string.IsNullOrWhiteSpace(slotKey)) return false;
            lock (_sync)
            {
                if (_disposed || _arenaPtr == IntPtr.Zero) return false;
                int idx;
                return _slotMap.TryGetValue(slotKey, out idx) && _slotOccupied[idx];
            }
        }

        public void RemoveSecret(string slotKey)
        {
            if (string.IsNullOrWhiteSpace(slotKey)) return;
            lock (_sync)
            {
                if (_disposed || _arenaPtr == IntPtr.Zero) return;
                int idx;
                if (_slotMap.TryGetValue(slotKey, out idx))
                {
                    IntPtr dest = IntPtr.Add(_arenaPtr, idx * SlotStrideBytes);
                    RtlZeroMemory(dest, (UIntPtr)SlotStrideBytes);
                    _slotOccupied[idx] = false;
                    _slotMap.Remove(slotKey);
                }
            }
        }

        private int AllocateFreeSlotLocked()
        {
            for (int i = 0; i < MaxSlots; i++)
            {
                if (!_slotOccupied[i]) return i;
            }
            return -1;
        }

        public static void ZeroBytes(byte[] buffer)
        {
            if (buffer == null || buffer.Length == 0) return;
            GCHandle pin = GCHandle.Alloc(buffer, GCHandleType.Pinned);
            try
            {
                RtlZeroMemory(pin.AddrOfPinnedObject(), (UIntPtr)buffer.Length);
            }
            finally
            {
                pin.Free();
            }
        }

        private static void ZeroPinnedArray(byte[] arr, GCHandle pin)
        {
            try
            {
                if (arr != null && arr.Length > 0 && pin.IsAllocated)
                {
                    RtlZeroMemory(pin.AddrOfPinnedObject(), (UIntPtr)arr.Length);
                }
            }
            finally
            {
                if (pin.IsAllocated) pin.Free();
            }
        }

        public void Dispose()
        {
            lock (_sync)
            {
                if (_disposed) return;
                _disposed = true;
                _slotMap.Clear();
                for (int i = 0; i < MaxSlots; i++) _slotOccupied[i] = false;

                if (_arenaPtr != IntPtr.Zero)
                {
                    RtlZeroMemory(_arenaPtr, (UIntPtr)ArenaSizeBytes);
                    if (_virtualLocked)
                    {
                        try { VirtualUnlock(_arenaPtr, (UIntPtr)ArenaSizeBytes); } catch { }
                        _virtualLocked = false;
                    }
                    try { VirtualFree(_arenaPtr, UIntPtr.Zero, MEM_RELEASE); } catch { }
                    _arenaPtr = IntPtr.Zero;
                }
            }
        }
    }
}

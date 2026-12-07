using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace WinSecurePC.Core
{
    /// <summary>
    /// Enforces Windows Administrator password / Windows Hello PIN verification for all policy/data/log mutations
    /// and service removal, while allowing standard users full read-only access to telemetry and logs.
    /// </summary>
    public static class AdminPrivilegeGuard
    {
        private const int LOGON32_LOGON_INTERACTIVE = 2;
        private const int LOGON32_LOGON_NETWORK = 3;
        private const int LOGON32_PROVIDER_DEFAULT = 0;

        private const uint CREDUIWIN_ENUMERATE_ADMINS = 0x00000100;

        private const int SECPKG_CRED_INBOUND = 0x00000001;
        private const int SECPKG_CRED_OUTBOUND = 0x00000002;
        private const int SECURITY_NATIVE_DREP = 0x00000010;
        private const int ISC_REQ_CONNECTION = 0x00000800;
        private const int ASC_REQ_CONNECTION = 0x00000800;
        private const int SECBUFFER_VERSION = 0;
        private const int SECBUFFER_TOKEN = 2;
        private const int SEC_E_OK = 0x00000000;
        private const int SEC_I_CONTINUE_NEEDED = 0x00090312;

        [StructLayout(LayoutKind.Sequential)]
        private struct SecHandle
        {
            public IntPtr dwLower;
            public IntPtr dwUpper;

            public bool IsSet
            {
                get { return dwLower != IntPtr.Zero || dwUpper != IntPtr.Zero; }
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SecBuffer
        {
            public int cbBuffer;
            public int BufferType;
            public IntPtr pvBuffer;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SecBufferDesc
        {
            public int ulVersion;
            public int cBuffers;
            public IntPtr pBuffers;
        }

        private const int TokenElevationType = 18;
        private const int TokenLinkedToken = 19;
        private const int TokenElevationTypeLimited = 3;
        private const int SecurityInteractive = 2;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct CREDUI_INFO
        {
            public int cbSize;
            public IntPtr hwndParent;
            public string pszMessageText;
            public string pszCaptionText;
            public IntPtr hbmBanner;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct LSA_STRING
        {
            public ushort Length;
            public ushort MaximumLength;
            public IntPtr Buffer;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct LUID
        {
            public uint LowPart;
            public int HighPart;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct TOKEN_SOURCE
        {
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 8)]
            public byte[] SourceName;
            public LUID SourceIdentifier;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct QUOTA_LIMITS
        {
            public IntPtr PagedPoolLimit;
            public IntPtr NonPagedPoolLimit;
            public IntPtr MinimumWorkingSetSize;
            public IntPtr MaximumWorkingSetSize;
            public IntPtr PagefileLimit;
            public long TimeLimit;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct TOKEN_PRIVILEGES
        {
            public uint PrivilegeCount;
            public LUID Luid;
            public uint Attributes;
        }

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool LogonUser(
            string lpszUsername,
            string lpszDomain,
            string lpszPassword,
            int dwLogonType,
            int dwLogonProvider,
            out IntPtr phToken);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool LookupPrivilegeValue(string lpSystemName, string lpName, out LUID lpLuid);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool AdjustTokenPrivileges(IntPtr TokenHandle, bool DisableAllPrivileges, ref TOKEN_PRIVILEGES NewState, uint BufferLength, IntPtr PreviousState, IntPtr ReturnLength);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool AllocateLocallyUniqueId(out LUID Luid);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool GetTokenInformation(
            IntPtr TokenHandle,
            int TokenInformationClass,
            IntPtr TokenInformation,
            int TokenInformationLength,
            out int ReturnLength);

        [DllImport("secur32.dll", SetLastError = false)]
        private static extern int LsaRegisterLogonProcess(ref LSA_STRING LogonProcessName, out IntPtr LsaHandle, out ulong SecurityMode);

        [DllImport("secur32.dll", SetLastError = false)]
        private static extern int LsaConnectUntrusted(out IntPtr LsaHandle);

        [DllImport("secur32.dll", SetLastError = false)]
        private static extern int LsaLogonUser(
            IntPtr LsaHandle,
            ref LSA_STRING OriginName,
            int LogonType,
            uint AuthenticationPackage,
            IntPtr AuthenticationInformation,
            uint AuthenticationInformationLength,
            IntPtr LocalGroups,
            ref TOKEN_SOURCE SourceContext,
            out IntPtr ProfileBuffer,
            out uint ProfileBufferLength,
            out LUID LogonId,
            out IntPtr Token,
            out QUOTA_LIMITS Quotas,
            out int SubStatus);

        [DllImport("secur32.dll", SetLastError = false)]
        private static extern int LsaFreeReturnBuffer(IntPtr Buffer);

        [DllImport("secur32.dll", SetLastError = false)]
        private static extern int LsaDeregisterLogonProcess(IntPtr LsaHandle);

        [DllImport("sspicli.dll", ExactSpelling = true)]
        private static extern int SspiUnmarshalAuthIdentity(
            uint AuthIdentityLength,
            byte[] AuthIdentityByteArray,
            out IntPtr ppAuthIdentity);

        [DllImport("sspicli.dll", ExactSpelling = true)]
        private static extern void SspiFreeAuthIdentity(IntPtr AuthData);

        [DllImport("sspicli.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int AcquireCredentialsHandleW(
            string pszPrincipal,
            string pszPackage,
            int fCredentialUse,
            IntPtr pvLogonID,
            IntPtr pAuthData,
            IntPtr pGetKeyFn,
            IntPtr pvGetKeyArgument,
            out SecHandle phCredential,
            out long ptsExpiry);

        [DllImport("sspicli.dll", CharSet = CharSet.Unicode, ExactSpelling = true, EntryPoint = "InitializeSecurityContextW")]
        private static extern int InitializeSecurityContextFirst(
            ref SecHandle phCredential,
            IntPtr phContextZero,
            string pszTargetName,
            int fContextReq,
            int Reserved1,
            int TargetDataRep,
            IntPtr pInputZero,
            int Reserved2,
            out SecHandle phNewContext,
            ref SecBufferDesc pOutput,
            out uint pfContextAttr,
            out long ptsExpiry);

        [DllImport("sspicli.dll", CharSet = CharSet.Unicode, ExactSpelling = true, EntryPoint = "InitializeSecurityContextW")]
        private static extern int InitializeSecurityContextNext(
            ref SecHandle phCredential,
            ref SecHandle phContext,
            string pszTargetName,
            int fContextReq,
            int Reserved1,
            int TargetDataRep,
            ref SecBufferDesc pInput,
            int Reserved2,
            ref SecHandle phNewContext,
            ref SecBufferDesc pOutput,
            out uint pfContextAttr,
            out long ptsExpiry);

        [DllImport("sspicli.dll", ExactSpelling = true, EntryPoint = "AcceptSecurityContext")]
        private static extern int AcceptSecurityContextFirst(
            ref SecHandle phCredential,
            IntPtr phContextZero,
            ref SecBufferDesc pInput,
            int fContextReq,
            int TargetDataRep,
            out SecHandle phNewContext,
            ref SecBufferDesc pOutput,
            out uint pfContextAttr,
            out long ptsTimeStamp);

        [DllImport("sspicli.dll", ExactSpelling = true, EntryPoint = "AcceptSecurityContext")]
        private static extern int AcceptSecurityContextNext(
            ref SecHandle phCredential,
            ref SecHandle phContext,
            ref SecBufferDesc pInput,
            int fContextReq,
            int TargetDataRep,
            ref SecHandle phNewContext,
            ref SecBufferDesc pOutput,
            out uint pfContextAttr,
            out long ptsTimeStamp);

        [DllImport("sspicli.dll", ExactSpelling = true)]
        private static extern int QuerySecurityContextToken(ref SecHandle phContext, out IntPtr phToken);

        [DllImport("sspicli.dll", ExactSpelling = true)]
        private static extern int DeleteSecurityContext(ref SecHandle phContext);

        [DllImport("sspicli.dll", ExactSpelling = true)]
        private static extern int FreeCredentialsHandle(ref SecHandle phCredential);

        [DllImport("sspicli.dll", ExactSpelling = true)]
        private static extern int FreeContextBuffer(IntPtr pvContextBuffer);

        [DllImport("credui.dll", CharSet = CharSet.Unicode)]
        private static extern int CredUIPromptForWindowsCredentials(
            ref CREDUI_INFO notUsedHere,
            int authError,
            ref uint authPackage,
            IntPtr InAuthBuffer,
            uint InAuthBufferSize,
            out IntPtr refOutAuthBuffer,
            out uint refOutAuthBufferSize,
            ref bool fSave,
            uint flags);

        [DllImport("credui.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CredUnPackAuthenticationBuffer(
            uint dwFlags,
            IntPtr pAuthBuffer,
            uint cbAuthBuffer,
            StringBuilder pszUserName,
            ref int pcchMaxUserName,
            StringBuilder pszDomainName,
            ref int pcchMaxDomainName,
            StringBuilder pszPassword,
            ref int pcchMaxPassword);

        [DllImport("ole32.dll")]
        private static extern void CoTaskMemFree(IntPtr ptr);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        private static readonly byte[] SessionHmacKey = GenerateProcessKey();

        private static byte[] GenerateProcessKey()
        {
            byte[] key = new byte[32];
            using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
            {
                rng.GetBytes(key);
            }
            return key;
        }

        public static bool IsCurrentProcessElevated()
        {
            try
            {
                using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                {
                    WindowsPrincipal principal = new WindowsPrincipal(id);
                    return principal.IsInRole(WindowsBuiltInRole.Administrator);
                }
            }
            catch
            {
                return false;
            }
        }

        public static bool ValidateWindowsAdminCredentials(string rawUsername, string domain, string password, out string normalizedUser, out string errorMessage)
        {
            normalizedUser = "";
            errorMessage = null;

            string user = (rawUsername ?? "").Trim();
            string dom = (domain ?? "").Trim();
            if (string.IsNullOrEmpty(user))
            {
                errorMessage = "Administrator username is required.";
                return false;
            }

            if (user.Contains("\\"))
            {
                string[] parts = user.Split(new char[] { '\\' }, 2);
                dom = parts[0];
                user = parts[1];
            }
            else if (user.Contains("@"))
            {
                dom = "";
            }
            else if (string.IsNullOrEmpty(dom))
            {
                dom = ".";
            }

            IntPtr hToken = IntPtr.Zero;
            try
            {
                bool ok = LogonUser(user, string.IsNullOrEmpty(dom) ? null : dom, password ?? "", LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, out hToken);
                if (!ok || hToken == IntPtr.Zero)
                {
                    ok = LogonUser(user, string.IsNullOrEmpty(dom) ? null : dom, password ?? "", LOGON32_LOGON_NETWORK, LOGON32_PROVIDER_DEFAULT, out hToken);
                }

                if (!ok || hToken == IntPtr.Zero)
                {
                    errorMessage = "Invalid Windows password (if you sign in with a Windows Hello PIN, click 'Windows Security / PIN...' instead).";
                    return false;
                }

                if (!IsTokenAdministratorOrSplitAdmin(hToken))
                {
                    errorMessage = "The specified account does not have Administrator privileges.";
                    return false;
                }

                normalizedUser = (!string.IsNullOrEmpty(dom) && dom != ".") ? (dom + "\\" + user) : user;
                return true;
            }
            catch (Exception ex)
            {
                errorMessage = "Authentication failed: " + ex.Message;
                return false;
            }
            finally
            {
                if (hToken != IntPtr.Zero)
                {
                    CloseHandle(hToken);
                }
            }
        }

        /// <summary>
        /// Validates a packed CredUI authentication buffer (Windows Hello PIN, Biometrics, Microsoft Account, or Local Admin)
        /// via LsaLogonUser (supported natively when running inside WinSecurePCService as LocalSystem) with CredUnPack fallback.
        /// </summary>
        public static bool ValidatePackedCredUiBuffer(uint authPackage, string base64Buffer, out string normalizedUser, out string errorMessage)
        {
            normalizedUser = "";
            errorMessage = null;
            if (string.IsNullOrEmpty(base64Buffer))
            {
                errorMessage = "Empty Windows Security authentication buffer.";
                return false;
            }

            byte[] rawBytes;
            try
            {
                rawBytes = Convert.FromBase64String(base64Buffer);
            }
            catch
            {
                errorMessage = "Malformed authentication buffer.";
                return false;
            }
            if (rawBytes.Length == 0 || rawBytes.Length > 65536)
            {
                errorMessage = "Invalid authentication buffer size.";
                return false;
            }

            IntPtr authBuf = Marshal.AllocHGlobal(rawBytes.Length);
            try
            {
                Marshal.Copy(rawBytes, 0, authBuf, rawBytes.Length);

                // 1. Try LsaLogonUser first (validates Windows Hello PIN / CloudAP / Kerberos / NTLM directly in LSASS when running as SYSTEM)
                TryEnableSeTcbPrivilegeOnCurrentProcess();
                IntPtr lsaHandle = IntPtr.Zero;
                IntPtr procNameAnsi = Marshal.StringToHGlobalAnsi("WinSecurePC");
                IntPtr originAnsi = Marshal.StringToHGlobalAnsi("WinSecurePCAuth");
                try
                {
                    LSA_STRING logonProcName = new LSA_STRING { Length = 11, MaximumLength = 12, Buffer = procNameAnsi };
                    ulong secMode;
                    int regStatus = LsaRegisterLogonProcess(ref logonProcName, out lsaHandle, out secMode);
                    if (regStatus != 0 || lsaHandle == IntPtr.Zero)
                    {
                        LsaConnectUntrusted(out lsaHandle);
                    }

                    if (lsaHandle != IntPtr.Zero)
                    {
                        LSA_STRING originName = new LSA_STRING { Length = 15, MaximumLength = 16, Buffer = originAnsi };
                        TOKEN_SOURCE srcCtx = new TOKEN_SOURCE { SourceName = Encoding.ASCII.GetBytes("WSPCAuth") };
                        AllocateLocallyUniqueId(out srcCtx.SourceIdentifier);

                        IntPtr profileBuf = IntPtr.Zero;
                        uint profileLen = 0;
                        LUID logonId;
                        IntPtr hToken = IntPtr.Zero;
                        QUOTA_LIMITS quotas;
                        int subStatus;

                        int status = LsaLogonUser(
                            lsaHandle,
                            ref originName,
                            SecurityInteractive,
                            authPackage,
                            authBuf,
                            (uint)rawBytes.Length,
                            IntPtr.Zero,
                            ref srcCtx,
                            out profileBuf,
                            out profileLen,
                            out logonId,
                            out hToken,
                            out quotas,
                            out subStatus);

                        if (profileBuf != IntPtr.Zero) LsaFreeReturnBuffer(profileBuf);

                        if (status == 0 && hToken != IntPtr.Zero)
                        {
                            try
                            {
                                if (IsTokenAdministratorOrSplitAdmin(hToken))
                                {
                                    using (WindowsIdentity wid = new WindowsIdentity(hToken))
                                    {
                                        normalizedUser = wid.Name ?? "Administrator";
                                    }
                                    return true;
                                }
                                errorMessage = "The authenticated Windows account is not a member of Administrators.";
                                return false;
                            }
                            finally
                            {
                                CloseHandle(hToken);
                            }
                        }
                    }
                }
                finally
                {
                    if (lsaHandle != IntPtr.Zero) LsaDeregisterLogonProcess(lsaHandle);
                    Marshal.FreeHGlobal(procNameAnsi);
                    Marshal.FreeHGlobal(originAnsi);
                }

                // 2. SSPI Negotiate/PKU2U/CloudAP/NTLM Loopback (works WITHOUT SeTcbPrivilege for Windows Hello PIN, Biometrics, MSA, and Local Admin)
                string sspiErr;
                if (ValidateViaSspiLoopback(rawBytes, out normalizedUser, out sspiErr))
                {
                    return true;
                }
                if (!string.IsNullOrEmpty(sspiErr) && sspiErr.IndexOf("not a member of Administrators", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    errorMessage = sspiErr;
                    return false;
                }

                // 3. Fallback for generic packed password buffers: unpack username/domain/password and validate via LogonUser
                int uLen = 256, dLen = 256, pLen = 256;
                StringBuilder sbU = new StringBuilder(uLen);
                StringBuilder sbD = new StringBuilder(dLen);
                StringBuilder sbP = new StringBuilder(pLen);
                if (CredUnPackAuthenticationBuffer(1, authBuf, (uint)rawBytes.Length, sbU, ref uLen, sbD, ref dLen, sbP, ref pLen) ||
                    CredUnPackAuthenticationBuffer(0, authBuf, (uint)rawBytes.Length, sbU, ref uLen, sbD, ref dLen, sbP, ref pLen))
                {
                    if (!string.IsNullOrEmpty(sbP.ToString()))
                    {
                        return ValidateWindowsAdminCredentials(sbU.ToString(), sbD.ToString(), sbP.ToString(), out normalizedUser, out errorMessage);
                    }
                }

                errorMessage = !string.IsNullOrEmpty(sspiErr)
                    ? sspiErr
                    : "Windows PIN / Security verification failed.";
                return false;
            }
            finally
            {
                // Zero sensitive buffer memory before freeing
                for (int i = 0; i < rawBytes.Length; i++) Marshal.WriteByte(authBuf, i, 0);
                Marshal.FreeHGlobal(authBuf);
                Array.Clear(rawBytes, 0, rawBytes.Length);
            }
        }

        private static bool ValidateViaSspiLoopback(byte[] rawBytes, out string normalizedUser, out string errorMessage)
        {
            normalizedUser = "";
            errorMessage = null;

            IntPtr pAuthIdentity = IntPtr.Zero;
            int unmarshalRc = SspiUnmarshalAuthIdentity((uint)rawBytes.Length, rawBytes, out pAuthIdentity);
            if (unmarshalRc != 0 || pAuthIdentity == IntPtr.Zero)
            {
                return false;
            }

            try
            {
                string currentPrincipal = null;
                try { currentPrincipal = WindowsIdentity.GetCurrent().Name; } catch { }

                string[] targets = !string.IsNullOrEmpty(currentPrincipal)
                    ? new string[] { currentPrincipal, "localhost", "" }
                    : new string[] { "localhost", "" };

                for (int t = 0; t < targets.Length; t++)
                {
                    if (RunSingleSspiHandshake(pAuthIdentity, targets[t], out normalizedUser, out errorMessage))
                    {
                        return true;
                    }
                    if (!string.IsNullOrEmpty(errorMessage) && errorMessage.IndexOf("not a member of Administrators", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        return false;
                    }
                }
                return false;
            }
            finally
            {
                SspiFreeAuthIdentity(pAuthIdentity);
            }
        }

        private static bool RunSingleSspiHandshake(IntPtr pAuthIdentity, string targetName, out string normalizedUser, out string errorMessage)
        {
            normalizedUser = "";
            errorMessage = null;

            const int ISC_REQ_ALLOCATE_MEMORY = 0x00000100;
            const int ASC_REQ_ALLOCATE_MEMORY = 0x00000100;

            SecHandle hClientCred = new SecHandle();
            SecHandle hServerCred = new SecHandle();
            SecHandle hClientCtx = new SecHandle();
            SecHandle hServerCtx = new SecHandle();
            bool hasClientCred = false, hasServerCred = false, hasClientCtx = false, hasServerCtx = false;

            IntPtr clientTokStruct = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(SecBuffer)));
            IntPtr serverTokStruct = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(SecBuffer)));
            SecBuffer clientSecBuf = new SecBuffer();
            SecBuffer serverSecBuf = new SecBuffer();

            try
            {
                long exp1, exp2;
                if (AcquireCredentialsHandleW(null, "Negotiate", SECPKG_CRED_OUTBOUND, IntPtr.Zero, pAuthIdentity, IntPtr.Zero, IntPtr.Zero, out hClientCred, out exp1) != 0)
                    return false;
                hasClientCred = hClientCred.IsSet;

                if (AcquireCredentialsHandleW(null, "Negotiate", SECPKG_CRED_INBOUND, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out hServerCred, out exp2) != 0)
                    return false;
                hasServerCred = hServerCred.IsSet;

                bool clientDone = false;
                bool serverDone = false;

                for (int leg = 0; leg < 8 && (!clientDone || !serverDone); leg++)
                {
                    if (!clientDone)
                    {
                        if (clientSecBuf.pvBuffer != IntPtr.Zero)
                        {
                            FreeContextBuffer(clientSecBuf.pvBuffer);
                            clientSecBuf.pvBuffer = IntPtr.Zero;
                        }

                        clientSecBuf = new SecBuffer { cbBuffer = 0, BufferType = SECBUFFER_TOKEN, pvBuffer = IntPtr.Zero };
                        Marshal.StructureToPtr(clientSecBuf, clientTokStruct, false);
                        SecBufferDesc clientOutDesc = new SecBufferDesc { ulVersion = SECBUFFER_VERSION, cBuffers = 1, pBuffers = clientTokStruct };

                        uint cAttr;
                        long cExp;
                        int cStatus;
                        if (!hasClientCtx)
                        {
                            cStatus = InitializeSecurityContextFirst(
                                ref hClientCred,
                                IntPtr.Zero,
                                targetName,
                                ISC_REQ_CONNECTION | ISC_REQ_ALLOCATE_MEMORY,
                                0,
                                SECURITY_NATIVE_DREP,
                                IntPtr.Zero,
                                0,
                                out hClientCtx,
                                ref clientOutDesc,
                                out cAttr,
                                out cExp);
                            hasClientCtx = hClientCtx.IsSet;
                        }
                        else
                        {
                            Marshal.StructureToPtr(serverSecBuf, serverTokStruct, false);
                            SecBufferDesc serverInDesc = new SecBufferDesc { ulVersion = SECBUFFER_VERSION, cBuffers = 1, pBuffers = serverTokStruct };
                            cStatus = InitializeSecurityContextNext(
                                ref hClientCred,
                                ref hClientCtx,
                                targetName,
                                ISC_REQ_CONNECTION | ISC_REQ_ALLOCATE_MEMORY,
                                0,
                                SECURITY_NATIVE_DREP,
                                ref serverInDesc,
                                0,
                                ref hClientCtx,
                                ref clientOutDesc,
                                out cAttr,
                                out cExp);
                        }

                        clientSecBuf = (SecBuffer)Marshal.PtrToStructure(clientTokStruct, typeof(SecBuffer));
                        if (cStatus == SEC_E_OK)
                            clientDone = true;
                        else if (cStatus != SEC_I_CONTINUE_NEEDED)
                        {
                            errorMessage = "Incorrect PIN or Windows Security credentials.";
                            return false;
                        }
                    }

                    if (!serverDone && clientSecBuf.cbBuffer > 0 && clientSecBuf.pvBuffer != IntPtr.Zero)
                    {
                        if (serverSecBuf.pvBuffer != IntPtr.Zero)
                        {
                            FreeContextBuffer(serverSecBuf.pvBuffer);
                            serverSecBuf.pvBuffer = IntPtr.Zero;
                        }

                        Marshal.StructureToPtr(clientSecBuf, clientTokStruct, false);
                        SecBufferDesc clientInDesc = new SecBufferDesc { ulVersion = SECBUFFER_VERSION, cBuffers = 1, pBuffers = clientTokStruct };

                        serverSecBuf = new SecBuffer { cbBuffer = 0, BufferType = SECBUFFER_TOKEN, pvBuffer = IntPtr.Zero };
                        Marshal.StructureToPtr(serverSecBuf, serverTokStruct, false);
                        SecBufferDesc serverOutDesc = new SecBufferDesc { ulVersion = SECBUFFER_VERSION, cBuffers = 1, pBuffers = serverTokStruct };

                        uint sAttr;
                        long sExp;
                        int sStatus;
                        if (!hasServerCtx)
                        {
                            sStatus = AcceptSecurityContextFirst(
                                ref hServerCred,
                                IntPtr.Zero,
                                ref clientInDesc,
                                ASC_REQ_CONNECTION | ASC_REQ_ALLOCATE_MEMORY,
                                SECURITY_NATIVE_DREP,
                                out hServerCtx,
                                ref serverOutDesc,
                                out sAttr,
                                out sExp);
                            hasServerCtx = hServerCtx.IsSet;
                        }
                        else
                        {
                            sStatus = AcceptSecurityContextNext(
                                ref hServerCred,
                                ref hServerCtx,
                                ref clientInDesc,
                                ASC_REQ_CONNECTION | ASC_REQ_ALLOCATE_MEMORY,
                                SECURITY_NATIVE_DREP,
                                ref hServerCtx,
                                ref serverOutDesc,
                                out sAttr,
                                out sExp);
                        }

                        serverSecBuf = (SecBuffer)Marshal.PtrToStructure(serverTokStruct, typeof(SecBuffer));
                        if (sStatus == SEC_E_OK)
                            serverDone = true;
                        else if (sStatus != SEC_I_CONTINUE_NEEDED)
                        {
                            errorMessage = "Incorrect PIN or Windows Security credentials.";
                            return false;
                        }
                    }
                    else if (clientDone && clientSecBuf.cbBuffer == 0)
                    {
                        break;
                    }
                }

                if (!serverDone || !hasServerCtx) return false;

                IntPtr hTok;
                if (QuerySecurityContextToken(ref hServerCtx, out hTok) == 0 && hTok != IntPtr.Zero)
                {
                    try
                    {
                        if (IsTokenAdministratorOrSplitAdmin(hTok))
                        {
                            using (WindowsIdentity wid = new WindowsIdentity(hTok))
                            {
                                normalizedUser = wid.Name ?? "Administrator";
                            }
                            return true;
                        }
                        errorMessage = "The authenticated Windows account is not a member of Administrators.";
                        return false;
                    }
                    finally
                    {
                        CloseHandle(hTok);
                    }
                }
                return false;
            }
            finally
            {
                if (clientSecBuf.pvBuffer != IntPtr.Zero) FreeContextBuffer(clientSecBuf.pvBuffer);
                if (serverSecBuf.pvBuffer != IntPtr.Zero) FreeContextBuffer(serverSecBuf.pvBuffer);
                Marshal.FreeHGlobal(clientTokStruct);
                Marshal.FreeHGlobal(serverTokStruct);
                if (hasClientCtx) DeleteSecurityContext(ref hClientCtx);
                if (hasServerCtx) DeleteSecurityContext(ref hServerCtx);
                if (hasClientCred) FreeCredentialsHandle(ref hClientCred);
                if (hasServerCred) FreeCredentialsHandle(ref hServerCred);
            }
        }

        private static void TryEnableSeTcbPrivilegeOnCurrentProcess()
        {
            IntPtr hTok = IntPtr.Zero;
            try
            {
                if (!OpenProcessToken(Process.GetCurrentProcess().Handle, 0x0020 | 0x0008, out hTok)) return;
                LUID luid;
                if (!LookupPrivilegeValue(null, "SeTcbPrivilege", out luid)) return;
                TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES
                {
                    PrivilegeCount = 1,
                    Luid = luid,
                    Attributes = 0x00000002 // SE_PRIVILEGE_ENABLED
                };
                AdjustTokenPrivileges(hTok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
            }
            catch
            {
            }
            finally
            {
                if (hTok != IntPtr.Zero) CloseHandle(hTok);
            }
        }

        /// <summary>
        /// Opens the native Windows 10/11 Security Credential / Windows Hello PIN modal dialog on top of parentHwnd
        /// and returns the packed LSA authentication buffer + package ID for verification.
        /// </summary>
        public static bool PromptWindowsSecurityPinOrPassword(
            IntPtr parentHwnd,
            string actionDescription,
            out uint authPackage,
            out string base64AuthBuffer,
            out string unpackedUser,
            out string unpackedDomain,
            out string unpackedPassword,
            out string errorMessage)
        {
            authPackage = 0;
            base64AuthBuffer = null;
            unpackedUser = "";
            unpackedDomain = "";
            unpackedPassword = "";
            errorMessage = null;

            CREDUI_INFO info = new CREDUI_INFO
            {
                cbSize = Marshal.SizeOf(typeof(CREDUI_INFO)),
                hwndParent = parentHwnd,
                pszCaptionText = "WinSecurePC — Administrator Verification",
                pszMessageText = string.IsNullOrEmpty(actionDescription)
                    ? "Verify Administrator PIN or password to modify WinSecurePC."
                    : ("Administrator verification required: " + actionDescription)
            };

            IntPtr outBuf = IntPtr.Zero;
            uint outSize = 0;
            bool save = false;

            try
            {
                int rc = CredUIPromptForWindowsCredentials(
                    ref info,
                    0,
                    ref authPackage,
                    IntPtr.Zero,
                    0,
                    out outBuf,
                    out outSize,
                    ref save,
                    CREDUIWIN_ENUMERATE_ADMINS);

                if (rc == 1223) // ERROR_CANCELLED
                {
                    errorMessage = "Windows Security prompt cancelled.";
                    return false;
                }
                if (rc != 0 || outBuf == IntPtr.Zero || outSize == 0)
                {
                    errorMessage = string.Format("Windows Security prompt returned error {0}.", rc);
                    return false;
                }

                byte[] managed = new byte[outSize];
                Marshal.Copy(outBuf, managed, 0, (int)outSize);
                base64AuthBuffer = Convert.ToBase64String(managed);
                Array.Clear(managed, 0, managed.Length);

                int uLen = 256, dLen = 256, pLen = 256;
                StringBuilder sbU = new StringBuilder(uLen);
                StringBuilder sbD = new StringBuilder(dLen);
                StringBuilder sbP = new StringBuilder(pLen);
                if (CredUnPackAuthenticationBuffer(1, outBuf, outSize, sbU, ref uLen, sbD, ref dLen, sbP, ref pLen) ||
                    CredUnPackAuthenticationBuffer(0, outBuf, outSize, sbU, ref uLen, sbD, ref dLen, sbP, ref pLen))
                {
                    unpackedUser = sbU.ToString();
                    unpackedDomain = sbD.ToString();
                    unpackedPassword = sbP.ToString();
                }
                return true;
            }
            catch (Exception ex)
            {
                errorMessage = ex.Message;
                return false;
            }
            finally
            {
                if (outBuf != IntPtr.Zero)
                {
                    CoTaskMemFree(outBuf);
                }
            }
        }

        public static bool IsTokenAdministratorOrSplitAdmin(IntPtr hToken)
        {
            if (hToken == IntPtr.Zero) return false;
            try
            {
                using (WindowsIdentity wid = new WindowsIdentity(hToken))
                {
                    WindowsPrincipal wp = new WindowsPrincipal(wid);
                    if (wp.IsInRole(WindowsBuiltInRole.Administrator))
                    {
                        return true;
                    }
                }

                IntPtr elevTypeBuf = Marshal.AllocHGlobal(4);
                try
                {
                    int retLen;
                    if (GetTokenInformation(hToken, TokenElevationType, elevTypeBuf, 4, out retLen))
                    {
                        int elevType = Marshal.ReadInt32(elevTypeBuf);
                        if (elevType == TokenElevationTypeLimited)
                        {
                            IntPtr linkedBuf = Marshal.AllocHGlobal(IntPtr.Size);
                            try
                            {
                                if (GetTokenInformation(hToken, TokenLinkedToken, linkedBuf, IntPtr.Size, out retLen))
                                {
                                    IntPtr linkedToken = Marshal.ReadIntPtr(linkedBuf);
                                    if (linkedToken != IntPtr.Zero)
                                    {
                                        try
                                        {
                                            using (WindowsIdentity linkedId = new WindowsIdentity(linkedToken))
                                            {
                                                WindowsPrincipal linkedPrincipal = new WindowsPrincipal(linkedId);
                                                if (linkedPrincipal.IsInRole(WindowsBuiltInRole.Administrator))
                                                {
                                                    return true;
                                                }
                                            }
                                        }
                                        finally
                                        {
                                            CloseHandle(linkedToken);
                                        }
                                    }
                                }
                            }
                            finally
                            {
                                Marshal.FreeHGlobal(linkedBuf);
                            }
                        }
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(elevTypeBuf);
                }
            }
            catch
            {
            }
            return false;
        }

        public static string IssueAdminSessionTicket(string adminUser, TimeSpan ttl)
        {
            long expTicks = DateTime.UtcNow.Add(ttl).Ticks;
            string payload = (adminUser ?? "Admin") + "|" + expTicks.ToString();
            string sig = ComputeHmacHex(payload);
            return Convert.ToBase64String(Encoding.UTF8.GetBytes(payload + "|" + sig));
        }

        public static bool ValidateAdminSessionTicket(string ticket)
        {
            if (string.IsNullOrEmpty(ticket)) return false;
            try
            {
                string raw = Encoding.UTF8.GetString(Convert.FromBase64String(ticket));
                string[] parts = raw.Split('|');
                if (parts.Length != 3) return false;
                long expTicks;
                if (!long.TryParse(parts[1], out expTicks)) return false;
                if (DateTime.UtcNow.Ticks > expTicks) return false;

                string payload = parts[0] + "|" + parts[1];
                string expected = ComputeHmacHex(payload);
                return ConstantTimeEquals(expected, parts[2]);
            }
            catch
            {
                return false;
            }
        }

        private static string ComputeHmacHex(string payload)
        {
            using (HMACSHA256 hmac = new HMACSHA256(SessionHmacKey))
            {
                byte[] hash = hmac.ComputeHash(Encoding.UTF8.GetBytes(payload));
                StringBuilder sb = new StringBuilder(hash.Length * 2);
                for (int i = 0; i < hash.Length; i++)
                {
                    sb.Append(hash[i].ToString("x2"));
                }
                return sb.ToString();
            }
        }

        private static bool ConstantTimeEquals(string a, string b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++)
            {
                diff |= a[i] ^ b[i];
            }
            return diff == 0;
        }

        public static void EnforceReadOnlyForStandardUsers(string directoryPath)
        {
            if (string.IsNullOrEmpty(directoryPath) || !Directory.Exists(directoryPath)) return;
            if (!IsCurrentProcessElevated()) return;

            try
            {
                DirectoryInfo di = new DirectoryInfo(directoryPath);
                DirectorySecurity ds = new DirectorySecurity();
                ds.SetAccessRuleProtection(true, false);

                InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
                PropagationFlags prop = PropagationFlags.None;

                ds.AddAccessRule(new FileSystemAccessRule(
                    new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                    FileSystemRights.FullControl,
                    inherit,
                    prop,
                    AccessControlType.Allow));

                ds.AddAccessRule(new FileSystemAccessRule(
                    new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                    FileSystemRights.FullControl,
                    inherit,
                    prop,
                    AccessControlType.Allow));

                ds.AddAccessRule(new FileSystemAccessRule(
                    new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
                    FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize,
                    inherit,
                    prop,
                    AccessControlType.Allow));

                ds.AddAccessRule(new FileSystemAccessRule(
                    new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
                    FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize,
                    inherit,
                    prop,
                    AccessControlType.Allow));

                di.SetAccessControl(ds);
            }
            catch
            {
            }
        }
    }
}

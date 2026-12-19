using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;

namespace WinSecurePC.Core
{
    /// <summary>
    /// Modern Windows Vista/10/11 File Explorer Folder Picker via native COM IFileOpenDialog (FOS_PICKFOLDERS).
    /// Displays the full Windows File Explorer window (Quick Access, Desktop, Downloads, Documents, Pictures,
    /// This PC, all local drives C:\ / D:\, breadcrumb address bar, search bar, New Folder button, and folder contents)
    /// instead of the legacy 1995 SHBrowseForFolder / WinForms FolderBrowserDialog tree popup.
    /// </summary>
    public static class NativeExplorerFolderPicker
    {
        private const uint FOS_NOCHANGEDIR = 0x00000008u;
        private const uint FOS_PICKFOLDERS = 0x00000020u;
        private const uint FOS_FORCEFILESYSTEM = 0x00000040u;
        private const uint FOS_PATHMUSTEXIST = 0x00000800u;

        private const uint SIGDN_FILESYSPATH = 0x80058000u;
        private const int HR_ERROR_CANCELLED = unchecked((int)0x800704C7);

        private static readonly Guid ClsidFileOpenDialog = new Guid("DC1C5A9C-E88A-4dde-A5A1-60F82A20AEF7");
        private static readonly Guid IidIShellItem = new Guid("43826D1E-E718-42EE-BC55-A1E261C37BFE");

        // Exact Windows SDK ShObjIdl_core.h vtable layout: IModalWindow (1) + IFileDialog (23) + IFileOpenDialog (2)
        [ComImport]
        [Guid("d57c7288-d4ad-4768-be02-9d969532d960")]
        [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IFileOpenDialog
        {
            // IModalWindow
            [PreserveSig]
            int Show([In] IntPtr parent);

            // IFileDialog
            void SetFileTypes([In] uint cFileTypes, [In] IntPtr rgFilterSpec);
            void SetFileTypeIndex([In] uint iFileType);
            void GetFileTypeIndex(out uint piFileType);
            void Advise([In, MarshalAs(UnmanagedType.Interface)] object pfde, out uint pdwCookie);
            void Unadvise([In] uint dwCookie);
            void SetOptions([In] uint fos);
            void GetOptions(out uint pfos);
            void SetDefaultFolder([In, MarshalAs(UnmanagedType.Interface)] IShellItem psi);
            void SetFolder([In, MarshalAs(UnmanagedType.Interface)] IShellItem psi);
            void GetFolder([MarshalAs(UnmanagedType.Interface)] out IShellItem ppsi);
            void GetCurrentSelection([MarshalAs(UnmanagedType.Interface)] out IShellItem ppsi);
            void SetFileName([In, MarshalAs(UnmanagedType.LPWStr)] string pszName);
            void GetFileName([MarshalAs(UnmanagedType.LPWStr)] out string pszName);
            void SetTitle([In, MarshalAs(UnmanagedType.LPWStr)] string pszTitle);
            void SetOkButtonLabel([In, MarshalAs(UnmanagedType.LPWStr)] string pszText);
            void SetFileNameLabel([In, MarshalAs(UnmanagedType.LPWStr)] string pszLabel);
            void GetResult([MarshalAs(UnmanagedType.Interface)] out IShellItem ppsi);
            void AddPlace([In, MarshalAs(UnmanagedType.Interface)] IShellItem psi, int fdap);
            void SetDefaultExtension([In, MarshalAs(UnmanagedType.LPWStr)] string pszDefaultExtension);
            void Close([MarshalAs(UnmanagedType.Error)] int hr);
            void SetClientGuid([In] ref Guid guid);
            void ClearClientData();
            void SetFilter([In] IntPtr pFilter);

            // IFileOpenDialog
            void GetResults([MarshalAs(UnmanagedType.Interface)] out object ppenum);
            void GetSelectedItems([MarshalAs(UnmanagedType.Interface)] out object ppsai);
        }

        [ComImport]
        [Guid("43826D1E-E718-42EE-BC55-A1E261C37BFE")]
        [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IShellItem
        {
            void BindToHandler([In] IntPtr pbc, [In] ref Guid bhid, [In] ref Guid riid, out IntPtr ppv);
            void GetParent([MarshalAs(UnmanagedType.Interface)] out IShellItem ppsi);
            [PreserveSig]
            int GetDisplayName([In] uint sigdnName, [MarshalAs(UnmanagedType.LPWStr)] out string ppszName);
            void GetAttributes([In] uint sfgaoMask, out uint psfgaoAttribs);
            void Compare([In, MarshalAs(UnmanagedType.Interface)] IShellItem psi, [In] uint hint, out int piOrder);
        }

        [DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, PreserveSig = true)]
        private static extern int SHCreateItemFromParsingName(
            [In, MarshalAs(UnmanagedType.LPWStr)] string pszPath,
            [In] IntPtr pbc,
            [In] ref Guid riid,
            [MarshalAs(UnmanagedType.Interface)] out IShellItem ppv);

        public static string ResolveDefaultInitialDirectory(string preferredDirectory)
        {
            if (!string.IsNullOrWhiteSpace(preferredDirectory))
            {
                string trimmed = preferredDirectory.Trim();
                if (Directory.Exists(trimmed))
                {
                    return trimmed;
                }
            }

            Environment.SpecialFolder[] candidates = new Environment.SpecialFolder[]
            {
                Environment.SpecialFolder.MyPictures,
                Environment.SpecialFolder.DesktopDirectory,
                Environment.SpecialFolder.MyDocuments,
                Environment.SpecialFolder.UserProfile
            };

            for (int i = 0; i < candidates.Length; i++)
            {
                try
                {
                    string p = Environment.GetFolderPath(candidates[i]);
                    if (!string.IsNullOrWhiteSpace(p) && Directory.Exists(p))
                    {
                        return p;
                    }
                }
                catch
                {
                }
            }

            try
            {
                string sysRoot = Path.GetPathRoot(Environment.SystemDirectory);
                if (!string.IsNullOrEmpty(sysRoot) && Directory.Exists(sysRoot))
                {
                    return sysRoot;
                }
            }
            catch
            {
            }
            return @"C:\";
        }

        private static IShellItem TryCreateShellItem(string directoryPath)
        {
            if (string.IsNullOrWhiteSpace(directoryPath) || !Directory.Exists(directoryPath))
            {
                return null;
            }
            try
            {
                string full = Path.GetFullPath(directoryPath);
                Guid iid = IidIShellItem;
                IShellItem item;
                int hr = SHCreateItemFromParsingName(full, IntPtr.Zero, ref iid, out item);
                if (hr >= 0 && item != null)
                {
                    return item;
                }
            }
            catch
            {
            }
            return null;
        }

        /// <summary>
        /// Opens the native modern Windows 10/11 File Explorer folder selection window parented to ownerHwnd.
        /// Returns the chosen local folder path, or null if cancelled.
        /// </summary>
        public static string ShowSelectFolderDialog(IntPtr ownerHwnd, string title, string initialDirectory)
        {
            if (Thread.CurrentThread.GetApartmentState() != ApartmentState.STA)
            {
                string staResult = null;
                Thread staThread = new Thread(delegate()
                {
                    staResult = ShowSelectFolderDialogCore(ownerHwnd, title, initialDirectory);
                });
                staThread.IsBackground = true;
                staThread.SetApartmentState(ApartmentState.STA);
                staThread.Start();
                staThread.Join();
                return staResult;
            }
            return ShowSelectFolderDialogCore(ownerHwnd, title, initialDirectory);
        }

        private static string ShowSelectFolderDialogCore(IntPtr ownerHwnd, string title, string initialDirectory)
        {
            IFileOpenDialog dialog = null;
            IShellItem initialItem = null;
            IShellItem resultItem = null;

            try
            {
                Type comType = Type.GetTypeFromCLSID(ClsidFileOpenDialog, false);
                if (comType == null) return null;

                dialog = Activator.CreateInstance(comType) as IFileOpenDialog;
                if (dialog == null) return null;

                uint opts;
                dialog.GetOptions(out opts);
                opts |= (FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST | FOS_NOCHANGEDIR);
                dialog.SetOptions(opts);

                dialog.SetTitle(!string.IsNullOrWhiteSpace(title)
                    ? title.Trim()
                    : "Select Folder to Save WinSecurePC Screenshots (.png)");
                dialog.SetOkButtonLabel("Select Folder");
                dialog.SetFileNameLabel("Folder:");

                string startDir = ResolveDefaultInitialDirectory(initialDirectory);
                initialItem = TryCreateShellItem(startDir);
                if (initialItem != null)
                {
                    dialog.SetDefaultFolder(initialItem);
                    dialog.SetFolder(initialItem);
                }

                int hr = dialog.Show(ownerHwnd);
                if (hr == HR_ERROR_CANCELLED || hr < 0)
                {
                    return null;
                }

                dialog.GetResult(out resultItem);
                if (resultItem == null) return null;

                string chosenPath;
                int nameHr = resultItem.GetDisplayName(SIGDN_FILESYSPATH, out chosenPath);
                if (nameHr >= 0 && !string.IsNullOrWhiteSpace(chosenPath))
                {
                    return chosenPath.Trim();
                }
            }
            catch
            {
            }
            finally
            {
                if (resultItem != null)
                {
                    try { Marshal.FinalReleaseComObject(resultItem); } catch { }
                }
                if (initialItem != null)
                {
                    try { Marshal.FinalReleaseComObject(initialItem); } catch { }
                }
                if (dialog != null)
                {
                    try { Marshal.FinalReleaseComObject(dialog); } catch { }
                }
            }
            return null;
        }

        /// <summary>
        /// Non-blocking COM self-test probe verifying IFileOpenDialog vtable alignment, FOS_PICKFOLDERS flags,
        /// and SHCreateItemFromParsingName + SetFolder/GetFolder/GetDisplayName round-trip on the active OS.
        /// </summary>
        public static bool ProbeComFolderDialogReady(string sampleDirectory, out string roundTripPath, out string diagnostic)
        {
            if (Thread.CurrentThread.GetApartmentState() != ApartmentState.STA)
            {
                bool staOk = false;
                string staPath = null;
                string staDiag = null;
                Thread staThread = new Thread(delegate()
                {
                    staOk = ProbeComFolderDialogReadyCore(sampleDirectory, out staPath, out staDiag);
                });
                staThread.IsBackground = true;
                staThread.SetApartmentState(ApartmentState.STA);
                staThread.Start();
                staThread.Join();
                roundTripPath = staPath;
                diagnostic = staDiag;
                return staOk;
            }
            return ProbeComFolderDialogReadyCore(sampleDirectory, out roundTripPath, out diagnostic);
        }

        private static bool ProbeComFolderDialogReadyCore(string sampleDirectory, out string roundTripPath, out string diagnostic)
        {
            roundTripPath = null;
            diagnostic = null;
            IFileOpenDialog dialog = null;
            IShellItem folderItem = null;
            IShellItem readBackItem = null;

            try
            {
                Type comType = Type.GetTypeFromCLSID(ClsidFileOpenDialog, false);
                if (comType == null)
                {
                    diagnostic = "CLSID_FileOpenDialog not registered.";
                    return false;
                }
                dialog = Activator.CreateInstance(comType) as IFileOpenDialog;
                if (dialog == null)
                {
                    diagnostic = "Activator.CreateInstance(CLSID_FileOpenDialog) returned null.";
                    return false;
                }

                uint opts;
                dialog.GetOptions(out opts);
                uint expectedFlags = FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST | FOS_NOCHANGEDIR;
                dialog.SetOptions(opts | expectedFlags);
                uint verifyOpts;
                dialog.GetOptions(out verifyOpts);
                if ((verifyOpts & FOS_PICKFOLDERS) == 0 || (verifyOpts & FOS_FORCEFILESYSTEM) == 0)
                {
                    diagnostic = "IFileOpenDialog.GetOptions did not retain FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM.";
                    return false;
                }

                dialog.SetTitle("WinSecurePC Self-Test Folder Dialog Probe");
                dialog.SetOkButtonLabel("Select Folder");
                dialog.SetFileNameLabel("Folder:");

                string targetDir = ResolveDefaultInitialDirectory(sampleDirectory);
                folderItem = TryCreateShellItem(targetDir);
                if (folderItem == null)
                {
                    diagnostic = "SHCreateItemFromParsingName failed for " + targetDir;
                    return false;
                }

                dialog.SetFolder(folderItem);
                dialog.GetFolder(out readBackItem);
                if (readBackItem == null)
                {
                    diagnostic = "IFileOpenDialog.GetFolder returned null.";
                    return false;
                }

                int hr = readBackItem.GetDisplayName(SIGDN_FILESYSPATH, out roundTripPath);
                if (hr < 0 || string.IsNullOrWhiteSpace(roundTripPath))
                {
                    diagnostic = "IShellItem.GetDisplayName(SIGDN_FILESYSPATH) failed: 0x" + hr.ToString("X8");
                    return false;
                }

                diagnostic = "OK (" + roundTripPath + ")";
                return true;
            }
            catch (Exception ex)
            {
                diagnostic = ex.GetType().Name + ": " + ex.Message;
                return false;
            }
            finally
            {
                if (readBackItem != null)
                {
                    try { Marshal.FinalReleaseComObject(readBackItem); } catch { }
                }
                if (folderItem != null)
                {
                    try { Marshal.FinalReleaseComObject(folderItem); } catch { }
                }
                if (dialog != null)
                {
                    try { Marshal.FinalReleaseComObject(dialog); } catch { }
                }
            }
        }
    }
}

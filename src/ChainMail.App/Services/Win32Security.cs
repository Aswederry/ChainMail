using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace ChainMail.App.Services;

/// <summary>
/// Windows DLL search-order hardening, reparse-point checks, and Admin-only directory ACL enforcement.
/// </summary>
internal static partial class Win32Security
{
    private const uint LoadLibrarySearchDllLoadDir = 0x00000100;
    private const uint LoadLibrarySearchSystem32 = 0x00000800;
    private const uint SddlRevision1 = 1;
    private const int ErrorAlreadyExists = 183;
    private const int ErrorInsufficientBuffer = 122;
    private const int SeFileObject = 1;
    private const uint OwnerSecurityInformation = 0x00000001;
    private const uint DaclSecurityInformation = 0x00000004;
    private const uint ProtectedDaclSecurityInformation = 0x80000000;
    private const int WinLocalSystemSid = 22;
    private const int WinBuiltinAdministratorsSid = 26;
    private const uint TokenQuery = 0x0008;
    private const uint TokenUser = 1;

    // Protected DACL: Full Control for SYSTEM and Builtin Administrators only, inherited to files and subfolders.
    private const string AdminOnlySddl = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public int Length;
        public nint SecurityDescriptor;
        public int InheritHandle;
    }

    /// <summary>Restricts default Win32 DLL loading to System32 only.</summary>
    public static void HardenDllSearchOrder()
    {
        if (!SetDefaultDllDirectories(LoadLibrarySearchSystem32))
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError(), "Failed to harden DLL search order.");
        }
    }

    /// <summary>Loads a native library by explicit full path, searching only its own directory and System32.</summary>
    public static nint LoadLibraryIsolated(string fullPath, bool allowDllDir = true)
    {
        EnsureNoReparsePoints(fullPath, rejectUnc: Environment.IsPrivilegedProcess);
        uint flags = allowDllDir
            ? LoadLibrarySearchDllLoadDir | LoadLibrarySearchSystem32
            : LoadLibrarySearchSystem32;
        nint handle = LoadLibraryExW(fullPath, 0, flags);
        if (handle == 0)
        {
            int error = Marshal.GetLastPInvokeError();
            throw new DllNotFoundException($"Failed to load '{Path.GetFileName(fullPath)}' (Windows error {error}).");
        }

        return handle;
    }

    /// <summary>Returns the current process token user's SID string (e.g., S-1-5-21-...).</summary>
    public static string GetCurrentUserSid()
    {
        if (!OpenProcessToken(GetCurrentProcess(), TokenQuery, out nint token))
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError(), "Failed to open current process token.");
        }

        nint buffer = 0;
        nint sidStringPtr = 0;
        try
        {
            GetTokenInformation(token, TokenUser, 0, 0, out uint needed);
            int error = Marshal.GetLastPInvokeError();
            if (error != ErrorInsufficientBuffer || needed == 0)
            {
                throw new Win32Exception(error, "Failed to query process token user size.");
            }

            buffer = Marshal.AllocHGlobal((int)needed);
            if (!GetTokenInformation(token, TokenUser, buffer, needed, out _))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "Failed to read process token user.");
            }

            // TOKEN_USER starts with SID_AND_ATTRIBUTES { PSID Sid; DWORD Attributes; }.
            nint sid = Marshal.ReadIntPtr(buffer);
            if (!ConvertSidToStringSidW(sid, out sidStringPtr))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "Failed to format current user SID.");
            }

            return Marshal.PtrToStringUni(sidStringPtr)
                ?? throw new InvalidOperationException("Current user SID string was empty.");
        }
        finally
        {
            if (sidStringPtr != 0)
            {
                LocalFree(sidStringPtr);
            }

            if (buffer != 0)
            {
                Marshal.FreeHGlobal(buffer);
            }

            CloseHandle(token);
        }
    }

    /// <summary>
    /// Verifies that no existing component from the volume root down to <paramref name="path"/> is a reparse point.
    /// </summary>
    public static void EnsureNoReparsePoints(string path, bool rejectUnc = false)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            throw new ArgumentException("Path cannot be empty.", nameof(path));
        }

        string full = Path.GetFullPath(path);
        if (rejectUnc && full.StartsWith(@"\\", StringComparison.Ordinal))
        {
            throw new UnauthorizedAccessException($"Refusing to use network path '{full}' while elevated.");
        }

        string? root = Path.GetPathRoot(full);
        if (string.IsNullOrEmpty(root))
        {
            return;
        }

        string relative = full[root.Length..];
        string current = root;
        foreach (string part in relative.Split([Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar], StringSplitOptions.RemoveEmptyEntries))
        {
            current = Path.Combine(current, part);
            if (!Path.Exists(current))
            {
                break;
            }

            FileAttributes attrs = File.GetAttributes(current);
            if ((attrs & FileAttributes.ReparsePoint) != 0)
            {
                throw new UnauthorizedAccessException($"Refusing to follow reparse point at '{current}'.");
            }
        }
    }

    /// <summary>
    /// Creates or hardens each directory segment under <paramref name="trustedBaseParent"/> (e.g., %ProgramData%)
    /// with an atomic Admin-only DACL, rejecting reparse points and any existing folder not owned by SYSTEM/Administrators.
    /// Never modifies <paramref name="trustedBaseParent"/> itself.
    /// </summary>
    public static void EnsureAdminOnlyDirectory(string trustedBaseParent, params string[] subSegments)
    {
        string baseFull = Path.GetFullPath(trustedBaseParent);
        EnsureNoReparsePoints(baseFull, rejectUnc: true);
        if (!Directory.Exists(baseFull))
        {
            throw new DirectoryNotFoundException($"Base directory '{baseFull}' does not exist.");
        }

        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(AdminOnlySddl, SddlRevision1, out nint sd, out _))
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError(), "Failed to build administrator security descriptor.");
        }

        try
        {
            if (!GetSecurityDescriptorDacl(sd, out bool daclPresent, out nint dacl, out _) || !daclPresent || dacl == 0)
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "Failed to extract administrator DACL.");
            }

            var sa = new SecurityAttributes
            {
                Length = Unsafe.SizeOf<SecurityAttributes>(),
                SecurityDescriptor = sd,
                InheritHandle = 0,
            };

            string current = baseFull;
            foreach (string segment in subSegments)
            {
                if (string.IsNullOrWhiteSpace(segment) || segment.IndexOfAny([Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar]) >= 0)
                {
                    throw new ArgumentException($"Invalid directory segment '{segment}'.", nameof(subSegments));
                }

                current = Path.Combine(current, segment);
                EnsureNoReparsePoints(current, rejectUnc: true);

                if (CreateDirectoryW(current, in sa))
                {
                    continue;
                }

                int error = Marshal.GetLastPInvokeError();
                if (error != ErrorAlreadyExists)
                {
                    throw new Win32Exception(error, $"Failed to create protected directory '{current}'.");
                }

                EnsureNoReparsePoints(current, rejectUnc: true);
                if (!Directory.Exists(current))
                {
                    throw new UnauthorizedAccessException($"Path '{current}' exists and is not a directory.");
                }

                VerifyAdminOwner(current);

                uint setErr = SetNamedSecurityInfoW(
                    current,
                    SeFileObject,
                    DaclSecurityInformation | ProtectedDaclSecurityInformation,
                    0,
                    0,
                    dacl,
                    0);
                if (setErr != 0)
                {
                    throw new Win32Exception((int)setErr, $"Failed to apply administrator permissions to '{current}'.");
                }
            }
        }
        finally
        {
            LocalFree(sd);
        }
    }

    private static void VerifyAdminOwner(string path)
    {
        uint err = GetNamedSecurityInfoW(
            path,
            SeFileObject,
            OwnerSecurityInformation,
            out nint ownerSid,
            out _,
            out _,
            out _,
            out nint existingSd);
        if (err != 0)
        {
            throw new Win32Exception((int)err, $"Failed to read owner of '{path}'.");
        }

        try
        {
            if (ownerSid == 0 || (!IsWellKnownSid(ownerSid, WinLocalSystemSid) && !IsWellKnownSid(ownerSid, WinBuiltinAdministratorsSid)))
            {
                throw new UnauthorizedAccessException($"Refusing to trust '{path}' because it is not owned by Administrators or SYSTEM.");
            }
        }
        finally
        {
            if (existingSd != 0)
            {
                LocalFree(existingSd);
            }
        }
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetDefaultDllDirectories(uint directoryFlags);

    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint LoadLibraryExW(string fileName, nint file, uint flags);

    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CreateDirectoryW(string pathName, in SecurityAttributes securityAttributes);

    [LibraryImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint LocalFree(nint memory);

    [LibraryImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint GetCurrentProcess();

    [LibraryImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(nint handle);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenProcessToken(nint processHandle, uint desiredAccess, out nint tokenHandle);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetTokenInformation(nint tokenHandle, uint tokenInformationClass, nint tokenInformation, uint tokenInformationLength, out uint returnLength);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ConvertSidToStringSidW(nint sid, out nint stringSid);

    [LibraryImport("advapi32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string stringSecurityDescriptor,
        uint stringSdRevision,
        out nint securityDescriptor,
        out uint securityDescriptorSize);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetSecurityDescriptorDacl(
        nint securityDescriptor,
        [MarshalAs(UnmanagedType.Bool)] out bool daclPresent,
        out nint dacl,
        [MarshalAs(UnmanagedType.Bool)] out bool daclDefaulted);

    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint GetNamedSecurityInfoW(
        string objectName,
        int objectType,
        uint securityInfo,
        out nint sidOwner,
        out nint sidGroup,
        out nint dacl,
        out nint sacl,
        out nint securityDescriptor);

    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint SetNamedSecurityInfoW(
        string objectName,
        int objectType,
        uint securityInfo,
        nint sidOwner,
        nint sidGroup,
        nint dacl,
        nint sacl);

    [LibraryImport("advapi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IsWellKnownSid(nint sid, int wellKnownSidType);
}

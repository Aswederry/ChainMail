using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace ChainMail.Core.Config;

/// <summary>Windows Data Protection API (current-user scope) through direct P/Invoke.</summary>
internal static unsafe partial class Dpapi
{
    private const uint CryptProtectUiForbidden = 0x1;
    private static readonly byte[] Entropy = "ChainMail settings v1"u8.ToArray();

    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob
    {
        public uint Size;
        public byte* Data;
    }

    [LibraryImport("crypt32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptProtectData(DataBlob* input, char* description, DataBlob* entropy, nint reserved, nint prompt, uint flags, DataBlob* output);

    [LibraryImport("crypt32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptUnprotectData(DataBlob* input, char** description, DataBlob* entropy, nint reserved, nint prompt, uint flags, DataBlob* output);

    [LibraryImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint LocalFree(nint memory);

    public static byte[] Protect(ReadOnlySpan<byte> data) => Transform(data, protect: true);

    public static byte[] Unprotect(ReadOnlySpan<byte> data) => Transform(data, protect: false);

    /// <summary>Decrypts directly from unmanaged DPAPI memory into a base64 string without an intermediate plaintext byte[].</summary>
    public static string UnprotectToBase64(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            throw new CryptographicException("DPAPI input cannot be empty.");
        }

        fixed (byte* input = data)
        fixed (byte* entropy = Entropy)
        {
            var inBlob = new DataBlob { Size = (uint)data.Length, Data = input };
            var entropyBlob = new DataBlob { Size = (uint)Entropy.Length, Data = entropy };
            DataBlob outBlob = default;
            if (!CryptUnprotectData(&inBlob, null, &entropyBlob, 0, 0, CryptProtectUiForbidden, &outBlob))
            {
                throw new CryptographicException($"DPAPI failed (Windows error {Marshal.GetLastPInvokeError()}).");
            }

            try
            {
                if (outBlob.Data == null || outBlob.Size > int.MaxValue)
                {
                    throw new CryptographicException("DPAPI returned an invalid buffer.");
                }

                return Convert.ToBase64String(new ReadOnlySpan<byte>(outBlob.Data, (int)outBlob.Size));
            }
            finally
            {
                if (outBlob.Data != null)
                {
                    if (outBlob.Size > 0 && outBlob.Size <= int.MaxValue)
                    {
                        CryptographicOperations.ZeroMemory(new Span<byte>(outBlob.Data, (int)outBlob.Size));
                    }

                    LocalFree((nint)outBlob.Data);
                }
            }
        }
    }

    private static byte[] Transform(ReadOnlySpan<byte> data, bool protect)
    {
        if (data.IsEmpty)
        {
            throw new CryptographicException("DPAPI input cannot be empty.");
        }

        fixed (byte* input = data)
        fixed (byte* entropy = Entropy)
        {
            var inBlob = new DataBlob { Size = (uint)data.Length, Data = input };
            var entropyBlob = new DataBlob { Size = (uint)Entropy.Length, Data = entropy };
            DataBlob outBlob = default;
            bool ok = protect
                ? CryptProtectData(&inBlob, null, &entropyBlob, 0, 0, CryptProtectUiForbidden, &outBlob)
                : CryptUnprotectData(&inBlob, null, &entropyBlob, 0, 0, CryptProtectUiForbidden, &outBlob);
            if (!ok)
            {
                throw new CryptographicException($"DPAPI failed (Windows error {Marshal.GetLastPInvokeError()}).");
            }

            try
            {
                if (outBlob.Data == null || outBlob.Size > int.MaxValue)
                {
                    throw new CryptographicException("DPAPI returned an invalid buffer.");
                }

                return new ReadOnlySpan<byte>(outBlob.Data, (int)outBlob.Size).ToArray();
            }
            finally
            {
                if (outBlob.Data != null)
                {
                    if (!protect && outBlob.Size > 0 && outBlob.Size <= int.MaxValue)
                    {
                        CryptographicOperations.ZeroMemory(new Span<byte>(outBlob.Data, (int)outBlob.Size));
                    }

                    LocalFree((nint)outBlob.Data);
                }
            }
        }
    }
}

using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace KovertShield.Core.Native;

public enum TrustState
{
    Unknown, Signed, Unsigned,
    /// <summary>The file was changed after signing (bad digest) — a real red flag.</summary>
    Invalid,
    /// <summary>Signed with a certificate the issuer revoked — often a stolen code-signing cert.</summary>
    Revoked,
    /// <summary>Signed, but the chain can't be verified here (expired without timestamp, unknown root…) — weak signal.</summary>
    Untrusted,
}

public sealed record SignatureInfo(TrustState State, string? Signer, bool IsMicrosoft, bool ViaCatalog)
{
    /// <summary>Serial number and subject of the embedded signing certificate, read with the signer's name, so the
    /// blocked-certificate check doesn't open the file's signature a second time (it did, for every signed file on every
    /// scan, cached or not: 433 of the repeat scan's 760 thread-seconds in the Dec 15 benchmark).</summary>
    public string? CertSerial { get; init; }
    public string? CertSubject { get; init; }

    public bool IsTrusted => State == TrustState.Signed;
    public string Describe() => State switch
    {
        TrustState.Signed => $"Signed by {Signer ?? "a trusted publisher"}{(ViaCatalog ? " (Windows catalog)" : "")}",
        TrustState.Unsigned => "Not digitally signed",
        TrustState.Invalid => "Digital signature is INVALID — the file was changed after signing",
        TrustState.Revoked => $"Signed with a REVOKED certificate ({Signer ?? "unknown"})",
        TrustState.Untrusted => $"Signed by {Signer ?? "an unknown publisher"}, but the certificate can't be verified on this PC",
        _ => "Signature unknown",
    };
}

/// <summary>Authenticode verification via WinVerifyTrust, including catalog-signed Windows files.</summary>
public static class FileTrust
{
    private static Guid ActionGenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    private const uint WTD_UI_NONE = 2;
    private const uint WTD_REVOKE_NONE = 0;
    private const uint WTD_CHOICE_FILE = 1;
    private const uint WTD_CHOICE_CATALOG = 2;
    private const uint WTD_STATEACTION_VERIFY = 1;
    private const uint WTD_STATEACTION_CLOSE = 2;
    private const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x1000;
    private const uint WTD_REVOCATION_CHECK_NONE = 0x10;

    private const int TRUST_E_NOSIGNATURE = unchecked((int)0x800B0100);
    private const int TRUST_E_SUBJECT_FORM_UNKNOWN = unchecked((int)0x800B0003);
    private const int TRUST_E_PROVIDER_UNKNOWN = unchecked((int)0x800B0001);
    private const int CERT_E_EXPIRED = unchecked((int)0x800B0101);
    private const int TRUST_E_BAD_DIGEST = unchecked((int)0x80096010);
    private const int TRUST_E_CERT_SIGNATURE = unchecked((int)0x80096004);
    private const int CERT_E_REVOKED = unchecked((int)0x800B010C);

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        public IntPtr pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_CATALOG_INFO
    {
        public uint cbStruct;
        public uint dwCatalogVersion;
        public IntPtr pcwszCatalogFilePath;
        public IntPtr pcwszMemberTag;
        public IntPtr pcwszMemberFilePath;
        public IntPtr hMemberFile;
        public IntPtr pbCalculatedFileHash;
        public uint cbCalculatedFileHash;
        public IntPtr pcCatalogContext;
        public IntPtr hCatAdmin;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pInfo;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CATALOG_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string wszCatalogFile;
    }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false)]
    private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, IntPtr data);

    [DllImport("wintrust.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptCATAdminAcquireContext2(out IntPtr hCatAdmin, IntPtr subsystem, string? hashAlgorithm, IntPtr strongHashPolicy, uint flags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr hCatAdmin, IntPtr hFile, ref uint cbHash, [In, Out] byte[]? hash, uint flags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr hCatAdmin, byte[] hash, uint cbHash, uint flags, IntPtr prevCatInfo);

    [DllImport("wintrust.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptCATCatalogInfoFromContext(IntPtr hCatInfo, ref CATALOG_INFO info, uint flags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminReleaseCatalogContext(IntPtr hCatAdmin, IntPtr hCatInfo, uint flags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint flags);

    /// <summary>
    /// Checks the signature, reusing the last result while the file is unchanged. Results used to be remembered by
    /// path alone, so a signed file swapped for a different one at the same path kept its "trusted" result.
    /// </summary>
    public static SignatureInfo Check(string path) => Scanning.FileCache.Signature(path, CheckCore);

    public static SignatureInfo CheckUncached(string path) => CheckCore(path);

    public static void ClearCache() => Scanning.FileCache.ClearSignatures();

    private static SignatureInfo CheckCore(string path)
    {
        try
        {
            if (!File.Exists(path)) return new(TrustState.Unknown, null, false, false);
            int rc;
            using (Scanning.ScanProfile.Time(Scanning.ScanProfile.Stage.Embedded)) rc = VerifyEmbedded(path);
            (string? Name, string? Serial, string? Subject) cert = default;
            if (rc is 0 or CERT_E_EXPIRED)
            {
                cert = ReadSigner(path);
                // An expired certificate still counts when the signature was timestamped while it was valid.
                if (rc == 0 || cert.Name is not null)
                    return new(TrustState.Signed, cert.Name, IsMs(cert.Name), false) { CertSerial = cert.Serial, CertSubject = cert.Subject };
            }
            if (rc is TRUST_E_NOSIGNATURE or TRUST_E_SUBJECT_FORM_UNKNOWN or TRUST_E_PROVIDER_UNKNOWN)
            {
                string? cat;
                using (Scanning.ScanProfile.Time(Scanning.ScanProfile.Stage.Catalog)) cat = VerifyCatalog(path);
                if (cat is not null)
                {
                    var winCat = cat.Contains(@"\CatRoot\", StringComparison.OrdinalIgnoreCase);
                    return new(TrustState.Signed, winCat ? "Microsoft Windows" : Path.GetFileName(cat), winCat, true);
                }
                return new(TrustState.Unsigned, null, false, false);
            }
            if (rc != CERT_E_EXPIRED) cert = ReadSigner(path);
            var who = cert.Name;
            SignatureInfo result = rc switch
            {
                TRUST_E_BAD_DIGEST or TRUST_E_CERT_SIGNATURE => new(TrustState.Invalid, who, false, false),
                CERT_E_REVOKED => new(TrustState.Revoked, who, false, false),
                _ => new(TrustState.Untrusted, who, IsMs(who), false),
            };
            return result with { CertSerial = cert.Serial, CertSubject = cert.Subject };
        }
        catch
        {
            return new(TrustState.Unknown, null, false, false);
        }
    }

    private static bool IsMs(string? signer) =>
        signer is not null && signer.Contains("Microsoft", StringComparison.OrdinalIgnoreCase);

    /// <summary>The signing certificate's display name, serial number and subject, from one read of the signature.</summary>
    private static (string? Name, string? Serial, string? Subject) ReadSigner(string path)
    {
        using var _ = Scanning.ScanProfile.Time(Scanning.ScanProfile.Stage.Certificate);
        try
        {
#pragma warning disable SYSLIB0057
            using var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
#pragma warning restore SYSLIB0057
            return (cert.GetNameInfo(X509NameType.SimpleName, false), cert.SerialNumber, cert.Subject);
        }
        catch { return default; }
    }

    /// <summary>Serial number and subject of the certificate that signed the file (embedded signatures only).</summary>
    public static (string Serial, string Subject)? SignerCertificate(string path)
    {
        using var _ = Scanning.ScanProfile.Time(Scanning.ScanProfile.Stage.Certificate);
        try
        {
#pragma warning disable SYSLIB0057
            using var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
#pragma warning restore SYSLIB0057
            return (cert.SerialNumber, cert.Subject);
        }
        catch { return null; }
    }

    private static int VerifyEmbedded(string path)
    {
        var pathPtr = Marshal.StringToHGlobalUni(path);
        var fileInfo = new WINTRUST_FILE_INFO { cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(), pcwszFilePath = pathPtr };
        var filePtr = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
        Marshal.StructureToPtr(fileInfo, filePtr, false);
        try
        {
            return Verify(WTD_CHOICE_FILE, filePtr);
        }
        finally
        {
            Marshal.FreeHGlobal(filePtr);
            Marshal.FreeHGlobal(pathPtr);
        }
    }

    private static int Verify(uint choice, IntPtr info)
    {
        var data = new WINTRUST_DATA
        {
            cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
            dwUIChoice = WTD_UI_NONE,
            fdwRevocationChecks = WTD_REVOKE_NONE,
            dwUnionChoice = choice,
            pInfo = info,
            dwStateAction = WTD_STATEACTION_VERIFY,
            dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
        };
        var dataPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_DATA>());
        try
        {
            Marshal.StructureToPtr(data, dataPtr, false);
            int rc = WinVerifyTrust(IntPtr.Zero, ref ActionGenericVerifyV2, dataPtr);
            data = Marshal.PtrToStructure<WINTRUST_DATA>(dataPtr);
            data.dwStateAction = WTD_STATEACTION_CLOSE;
            Marshal.StructureToPtr(data, dataPtr, true);
            WinVerifyTrust(IntPtr.Zero, ref ActionGenericVerifyV2, dataPtr);
            return rc;
        }
        finally { Marshal.FreeHGlobal(dataPtr); }
    }

    private static readonly string?[] CatalogAlgorithms = ["SHA256", null];

    // Opening the catalog database costs more than most lookups, so each scan thread keeps its own handles (they
    // can't be shared between threads) and reopens them after a minute so newly installed catalogs are seen.
    [ThreadStatic] private static IntPtr[]? _catAdmins;
    [ThreadStatic] private static long _catAdminsOpened;
    private static readonly long CatAdminLifetime = System.Diagnostics.Stopwatch.Frequency * 60;

    private static IntPtr CatalogAdmin(int index)
    {
        var now = System.Diagnostics.Stopwatch.GetTimestamp();
        if (_catAdmins is { } open && now - _catAdminsOpened > CatAdminLifetime)
        {
            foreach (var h in open) if (h != IntPtr.Zero) CryptCATAdminReleaseContext(h, 0);
            _catAdmins = null;
        }
        if (_catAdmins is null) { _catAdmins = new IntPtr[CatalogAlgorithms.Length]; _catAdminsOpened = now; }
        if (_catAdmins[index] == IntPtr.Zero &&
            CryptCATAdminAcquireContext2(out var admin, IntPtr.Zero, CatalogAlgorithms[index], IntPtr.Zero, 0))
            _catAdmins[index] = admin;
        return _catAdmins[index];
    }

    /// <summary>Returns the catalog file path if the file is validly catalog-signed, else null.</summary>
    private static string? VerifyCatalog(string path)
    {
        for (int a = 0; a < CatalogAlgorithms.Length; a++)
        {
            var admin = CatalogAdmin(a);
            if (admin == IntPtr.Zero) continue;
            try
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                var hFile = fs.SafeFileHandle.DangerousGetHandle();
                uint size = 0;
                CryptCATAdminCalcHashFromFileHandle2(admin, hFile, ref size, null, 0);
                if (size == 0) continue;
                var hash = new byte[size];
                if (!CryptCATAdminCalcHashFromFileHandle2(admin, hFile, ref size, hash, 0)) continue;

                var catInfo = CryptCATAdminEnumCatalogFromHash(admin, hash, size, 0, IntPtr.Zero);
                if (catInfo == IntPtr.Zero) continue;
                try
                {
                    var ci = new CATALOG_INFO { cbStruct = (uint)Marshal.SizeOf<CATALOG_INFO>(), wszCatalogFile = "" };
                    if (!CryptCATCatalogInfoFromContext(catInfo, ref ci, 0)) continue;

                    var catPtr = Marshal.StringToHGlobalUni(ci.wszCatalogFile);
                    var tagPtr = Marshal.StringToHGlobalUni(Convert.ToHexString(hash));
                    var memberPtr = Marshal.StringToHGlobalUni(path);
                    var hashPtr = Marshal.AllocHGlobal(hash.Length);
                    Marshal.Copy(hash, 0, hashPtr, hash.Length);
                    var wci = new WINTRUST_CATALOG_INFO
                    {
                        cbStruct = (uint)Marshal.SizeOf<WINTRUST_CATALOG_INFO>(),
                        pcwszCatalogFilePath = catPtr,
                        pcwszMemberTag = tagPtr,
                        pcwszMemberFilePath = memberPtr,
                        hMemberFile = hFile,
                        pbCalculatedFileHash = hashPtr,
                        cbCalculatedFileHash = size,
                        hCatAdmin = admin,
                    };
                    var wciPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_CATALOG_INFO>());
                    try
                    {
                        Marshal.StructureToPtr(wci, wciPtr, false);
                        if (Verify(WTD_CHOICE_CATALOG, wciPtr) == 0) return ci.wszCatalogFile;
                    }
                    finally
                    {
                        Marshal.FreeHGlobal(wciPtr);
                        Marshal.FreeHGlobal(hashPtr);
                        Marshal.FreeHGlobal(memberPtr);
                        Marshal.FreeHGlobal(tagPtr);
                        Marshal.FreeHGlobal(catPtr);
                    }
                }
                finally { CryptCATAdminReleaseCatalogContext(admin, catInfo, 0); }
            }
            catch { }
        }
        return null;
    }
}

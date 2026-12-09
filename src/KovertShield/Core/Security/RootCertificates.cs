using System.Formats.Asn1;
using System.Security.Cryptography.X509Certificates;
using KovertShield.Core.Scanning;
using KovertShield.Core.Util;

namespace KovertShield.Core.Security;

/// <summary>
/// Root certificates trusted on this PC that aren't part of Microsoft's Trusted Root Program. A root added by
/// software lets that software (or whoever has its key) impersonate any website, read HTTPS traffic and sign code
/// Windows will trust: adware (Superfish, 2015), OEM tools (eDellRoot, 2015), "HTTPS scanning" proxies, and malware
/// that wants its fake update server trusted. Developer tools (Fiddler, Burp, mitmproxy, mkcert) add one on purpose.
/// </summary>
public static class RootCertificates
{
    /// <summary>Physical stores where trusted roots live (registry, so the user's own hive can be read from the service).</summary>
    public static readonly (string Key, string Store, bool User)[] Stores =
    {
        (@"HKLM\SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates", "this PC", false),
        (@"HKLM\SOFTWARE\Policies\Microsoft\SystemCertificates\Root\Certificates", "this PC (Group Policy)", false),
        (@"HKLM\SOFTWARE\Microsoft\EnterpriseCertificates\Root\Certificates", "this PC (organization)", false),
        (@"HKCU\Software\Microsoft\SystemCertificates\Root\Certificates", "your account", true),
        (@"HKCU\Software\Policies\Microsoft\SystemCertificates\Root\Certificates", "your account (Group Policy)", true),
    };

    public const string AuthRootCtlKey = @"HKLM\SOFTWARE\Microsoft\SystemCertificates\AuthRoot\AutoUpdate";
    public const string AuthRootStoreKey = @"HKLM\SOFTWARE\Microsoft\SystemCertificates\AuthRoot\Certificates";

    public enum Kind { ProgramRoot, LegacyWindows, KnownBad, DeveloperTool, SecuritySoftware, ThisPc, Unknown }

    /// <summary>This PC's name (tests set it).</summary>
    internal static string MachineName { get; set; } = Environment.MachineName;

    public sealed record RootCert(string Thumbprint, string Subject, string Issuer, DateTime NotBefore, DateTime NotAfter, string RegistryKey, string Store);

    private static readonly (string Pattern, string Name)[] KnownBad =
    {
        ("Superfish", "Superfish (Lenovo adware, 2015)"), ("eDellRoot", "eDellRoot (Dell, 2015 — private key public)"),
        ("DSDTestProvider", "DSDTestProvider (Dell, 2015 — private key public)"), ("Komodia", "Komodia SSL interception (adware)"),
        ("PrivDog", "PrivDog (adware)"), ("Sendori", "Sendori (adware)"), ("WiseTech", "WiseTech (adware)"),
    };

    private static readonly (string Pattern, string Name)[] DeveloperTools =
    {
        ("DO_NOT_TRUST_FiddlerRoot", "Fiddler"), ("Fiddler", "Fiddler"), ("PortSwigger", "Burp Suite"), ("mitmproxy", "mitmproxy"),
        ("mkcert", "mkcert"), ("Charles Proxy", "Charles Proxy"), ("HTTP Toolkit", "HTTP Toolkit"), ("Proxyman", "Proxyman"),
        ("ZAP Root CA", "OWASP ZAP"), ("Caddy Local Authority", "Caddy"), ("Telerik", "Fiddler"),
    };

    private static readonly (string Pattern, string Name)[] SecuritySoftware =
    {
        ("Avast", "Avast"), ("AVG", "AVG"), ("Kaspersky", "Kaspersky"), ("ESET SSL Filter", "ESET"), ("Bitdefender", "Bitdefender"),
        ("Norton", "Norton"), ("Sophos", "Sophos"), ("Zscaler", "Zscaler"), ("Netskope", "Netskope"), ("Fortinet", "Fortinet"),
        ("FortiGate", "Fortinet"), ("Cisco Umbrella", "Cisco Umbrella"), ("Palo Alto", "Palo Alto Networks"), ("Dr.Web", "Dr.Web"),
        ("Emsisoft", "Emsisoft"), ("Malwarebytes", "Malwarebytes"), ("Trend Micro", "Trend Micro"), ("McAfee", "McAfee"),
    };

    /// <summary>Roots Windows has carried since the 1990s–2000s outside the current program list.</summary>
    private static readonly string[] LegacyWindowsNames =
    {
        "Microsoft Root Authority", "Microsoft Root Certificate Authority", "Microsoft Authenticode(tm) Root Authority",
        "Copyright (c) 1997 Microsoft Corp.", "NO LIABILITY ACCEPTED, (c)97 VeriSign, Inc.", "Thawte Timestamping CA",
        "Symantec Enterprise Mobile Root for Microsoft", "Microsoft ECC Product Root Certificate Authority 2018",
        "Microsoft ECC TS Root Certificate Authority 2018", "Microsoft Identity Verification Root Certificate Authority 2020",
        "Microsoft Time Stamp Root Certificate Authority 2014",
    };

    /// <summary>The DER certificate inside a SystemCertificates "Blob" value (property 32 = CERT_CERT_PROP_ID).</summary>
    public static byte[]? CertFromBlob(byte[] blob)
    {
        int i = 0;
        while (i + 12 <= blob.Length)
        {
            var id = BitConverter.ToUInt32(blob, i);
            var len = BitConverter.ToInt32(blob, i + 8);
            if (len < 0 || i + 12 + len > blob.Length) return null;
            if (id == 32) return blob.AsSpan(i + 12, len).ToArray();
            i += 12 + len;
        }
        return null;
    }

    /// <summary>
    /// SHA-1 thumbprints listed in Microsoft's Trusted Root Program CTL (the EncodedCtl that Windows keeps up to date).
    /// Walks the PKCS#7 structure and collects every TrustedSubject identifier (a 20-byte OCTET STRING heading a SEQUENCE).
    /// </summary>
    public static HashSet<string> CtlThumbprints(byte[] encodedCtl)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try { Walk(new AsnReader(encodedCtl, AsnEncodingRules.BER), set, 0); } catch (AsnContentException) { }
        return set;
    }

    private static void Walk(AsnReader r, HashSet<string> set, int depth)
    {
        if (depth > 16) return;
        while (r.HasData)
        {
            var tag = r.PeekTag();
            if (tag.IsConstructed)
            {
                var inner = tag.HasSameClassAndValue(Asn1Tag.SetOf)
                    ? r.ReadSetOf(skipSortOrderValidation: true, expectedTag: tag)
                    : r.ReadSequence(tag);
                // TrustedSubject ::= SEQUENCE { subjectIdentifier OCTET STRING (SHA-1), subjectAttributes SET OF Attribute }
                if (tag.HasSameClassAndValue(Asn1Tag.Sequence) && inner.HasData && inner.PeekTag().HasSameClassAndValue(Asn1Tag.PrimitiveOctetString))
                {
                    var id = inner.Clone().ReadOctetString();
                    if (id.Length == 20) set.Add(Convert.ToHexString(id));
                }
                Walk(inner, set, depth + 1);
            }
            else if (tag.HasSameClassAndValue(Asn1Tag.PrimitiveOctetString))
            {
                // eContent may wrap the CTL in an OCTET STRING: look inside it too.
                var bytes = r.ReadOctetString();
                if (bytes.Length > 64)
                    try { Walk(new AsnReader(bytes, AsnEncodingRules.BER), set, depth + 1); } catch (AsnContentException) { }
            }
            else r.ReadEncodedValue();
        }
    }

    public static (Kind Kind, string? Name) Classify(RootCert c, ISet<string> programRoots)
    {
        if (programRoots.Contains(c.Thumbprint)) return (Kind.ProgramRoot, null);
        var text = c.Subject + " " + c.Issuer;
        foreach (var (p, n) in KnownBad) if (text.Contains(p, StringComparison.OrdinalIgnoreCase)) return (Kind.KnownBad, n);
        if (c.Subject == c.Issuer && c.NotBefore.Year <= 2020 && LegacyWindowsNames.Any(n => c.Subject.Contains(n, StringComparison.OrdinalIgnoreCase)))
            return (Kind.LegacyWindows, null);
        foreach (var (p, n) in DeveloperTools) if (text.Contains(p, StringComparison.OrdinalIgnoreCase)) return (Kind.DeveloperTool, n);
        if (c.Subject.Equals("CN=localhost", StringComparison.OrdinalIgnoreCase)) return (Kind.DeveloperTool, "ASP.NET Core / IIS Express development certificate");
        foreach (var (p, n) in SecuritySoftware) if (text.Contains(p, StringComparison.OrdinalIgnoreCase)) return (Kind.SecuritySoftware, n);
        if (c.Subject == c.Issuer && CommonName(c.Subject).Equals(MachineName, StringComparison.OrdinalIgnoreCase)) return (Kind.ThisPc, null);
        return (Kind.Unknown, null);
    }

    /// <summary>Every root in the physical stores, read from the registry (the user's own hive when the service scans for them).</summary>
    public static List<RootCert> Read()
    {
        var list = new List<RootCert>();
        foreach (var (key, store, _) in Stores)
        {
            using var k = Reg.Open(key);
            if (k is null) continue;
            foreach (var thumb in k.GetSubKeyNames())
            {
                try
                {
                    using var sk = k.OpenSubKey(thumb);
                    if (sk?.GetValue("Blob") is not byte[] blob || CertFromBlob(blob) is not { } der) continue;
                    using var cert = X509CertificateLoader.LoadCertificate(der);
                    list.Add(new RootCert(cert.Thumbprint, cert.Subject, cert.Issuer, cert.NotBefore.ToUniversalTime(), cert.NotAfter.ToUniversalTime(), $@"{key}\{thumb}", store));
                }
                catch { }
            }
        }
        return list;
    }

    [System.Runtime.InteropServices.DllImport("crypt32.dll", SetLastError = true)]
    private static extern IntPtr CertCreateCTLContext(uint encoding, byte[] encoded, int length);
    [System.Runtime.InteropServices.DllImport("crypt32.dll")]
    private static extern bool CertFreeCTLContext(IntPtr ctx);

    /// <summary>
    /// The CTL's subject identifiers, parsed by Windows itself (crypt32's CertCreateCTLContext): CTL_CONTEXT.pCtlInfo →
    /// CTL_INFO.cCTLEntry / rgCTLEntry → CTL_ENTRY.SubjectIdentifier (the SHA-1 thumbprint). 64-bit layout.
    /// </summary>
    public static HashSet<string> CtlThumbprintsNative(byte[] encodedCtl)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (IntPtr.Size != 8) return set;
        var ctx = CertCreateCTLContext(0x00010001 /* X509_ASN_ENCODING | PKCS_7_ASN_ENCODING */, encodedCtl, encodedCtl.Length);
        if (ctx == IntPtr.Zero) return set;
        try
        {
            var info = System.Runtime.InteropServices.Marshal.ReadIntPtr(ctx, 24);
            var count = System.Runtime.InteropServices.Marshal.ReadInt32(info, 96);
            var entries = System.Runtime.InteropServices.Marshal.ReadIntPtr(info, 104);
            for (int i = 0; i < count; i++)
            {
                var e = entries + i * 32;
                var cb = System.Runtime.InteropServices.Marshal.ReadInt32(e, 0);
                var pb = System.Runtime.InteropServices.Marshal.ReadIntPtr(e, 8);
                if (cb != 20 || pb == IntPtr.Zero) continue;
                var id = new byte[20];
                System.Runtime.InteropServices.Marshal.Copy(pb, id, 0, 20);
                set.Add(Convert.ToHexString(id));
            }
        }
        finally { CertFreeCTLContext(ctx); }
        return set;
    }

    /// <summary>What the last <see cref="ProgramRoots"/> call found, for the log and the self-test.</summary>
    public static string LastProgramRootsSource { get; private set; } = "";

    /// <summary>Thumbprints in Microsoft's program: the CTL Windows downloads, plus the roots it already installed from it.</summary>
    public static HashSet<string> ProgramRoots()
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int ctlBytes = 0, nativeCount = 0, managedCount = 0, authRootCount = 0;
        try
        {
            using var k = Reg.Open(AuthRootCtlKey);
            if (k?.GetValue("EncodedCtl") is byte[] ctl)
            {
                ctlBytes = ctl.Length;
                var native = CtlThumbprintsNative(ctl);
                nativeCount = native.Count;
                set.UnionWith(native);
                if (native.Count == 0)
                {
                    var managed = CtlThumbprints(ctl);
                    managedCount = managed.Count;
                    set.UnionWith(managed);
                }
            }
        }
        catch { }
        try
        {
            using var k = Reg.Open(AuthRootStoreKey);
            if (k is not null)
            {
                var names = k.GetSubKeyNames();
                authRootCount = names.Length;
                set.UnionWith(names);
            }
        }
        catch { }
        LastProgramRootsSource = ctlBytes == 0
            ? $"no root list from Windows Update on this PC; {authRootCount} roots Windows installed from the program"
            : $"Windows Update root list ({ctlBytes:N0} bytes): {nativeCount} entries (Windows parser){(managedCount > 0 ? $", {managedCount} (fallback parser)" : "")}; " +
              $"{authRootCount} roots Windows installed from the program";
        return set;
    }

    public static List<Finding> Check() => Check(Read(), ProgramRoots());

    public static List<Finding> Check(IEnumerable<RootCert> roots, ISet<string> programRoots)
    {
        var findings = new List<Finding>();
        var haveList = programRoots.Count > 100; // without Microsoft's list, unknowns are only worth a look
        foreach (var c in roots.GroupBy(r => r.Thumbprint + "|" + r.RegistryKey).Select(g => g.First()))
        {
            var (kind, name) = Classify(c, programRoots);
            if (kind is Kind.ProgramRoot or Kind.LegacyWindows) continue;
            // Without Microsoft's list there's nothing to compare with: report only roots recognised by name.
            if (kind == Kind.Unknown && !haveList) continue;
            var cn = CommonName(c.Subject);
            var reasons = new List<string>
            {
                $"Trusted root in {c.Store}: {c.Subject}",
                $"Valid {c.NotBefore:yyyy-MM-dd} to {c.NotAfter:yyyy-MM-dd}; SHA-1 {c.Thumbprint}",
                haveList ? "Not in Microsoft's Trusted Root Program list" : "Microsoft's root list isn't on this PC yet, so this couldn't be compared with it",
            };
            var (sev, score, title, detail) = kind switch
            {
                Kind.KnownBad => (Severity.Critical, 95, $"Known dangerous root certificate: {name}",
                    "This root certificate's private key is public or belongs to adware that intercepts HTTPS. Anyone can use it to fake any website " +
                    "(your bank included) on this PC. Remove it."),
                Kind.DeveloperTool => (Severity.Info, 10, $"{name} root certificate is trusted",
                    $"{name} adds this so it can inspect HTTPS traffic while you debug. Fine if you use {name}; while it's trusted, anything with its key can " +
                    "read and fake HTTPS sites here. Remove it when you stop using the tool."),
                Kind.ThisPc => (Severity.Low, 20, $"A certificate named after this PC is a trusted root: {cn}",
                    "Usually made by a service on this PC (remote desktop, a local web server or a dev tool) for its own HTTPS. It's still trusted for " +
                    "every website, so if you don't know what made it, remove it; the service makes a new one if it needs it."),
                Kind.SecuritySoftware => (Severity.Info, 5, $"{name} inspects HTTPS traffic",
                    $"{name} installed this root so it can scan encrypted web traffic. Expected if you use {name}; if you uninstalled it, remove the leftover root."),
                _ => (haveList ? Severity.Medium : Severity.Low, haveList ? 50 : 25, $"Unknown root certificate is trusted: {cn}",
                    "Something added this root certificate, which lets whoever holds its key fake any website and read HTTPS traffic on this PC, or sign " +
                    "programs Windows will trust. If you don't recognise it (a work VPN, a school network, a dev tool you use), remove it."),
            };
            if (kind is Kind.DeveloperTool or Kind.SecuritySoftware) reasons.Add($"Recognised as {name}");
            var key = c.RegistryKey;
            findings.Add(new Finding
            {
                Key = "cert:root:" + c.Thumbprint.ToLowerInvariant(), Area = ScanArea.Settings, Severity = sev, Score = score,
                ConfidenceOverride = kind == Kind.KnownBad ? Confidence.Confirmed : null,
                Title = title, Detail = detail, Location = key, Reasons = reasons,
                Fix = new FixAction("Remove certificate", ct => SafeOps.WithVaultAsync($"Root certificate {cn}", "Threat", "Untrusted root certificate", async tx =>
                {
                    var r = await SafeOps.DeleteRegistryKeyAsync(tx, key, ct);
                    return r.Success ? FixResult.Ok($"{cn} is no longer trusted (kept in the Recovery Vault). Restart your browser.") : r;
                })),
            });
        }
        return findings;
    }

    internal static string CommonName(string subject)
    {
        foreach (var part in subject.Split(','))
        {
            var p = part.Trim();
            if (p.StartsWith("CN=", StringComparison.OrdinalIgnoreCase)) return p[3..].Trim('"');
        }
        return subject;
    }
}

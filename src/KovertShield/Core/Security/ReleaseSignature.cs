using System.Security.Cryptography;

namespace KovertShield.Core.Security;

/// <summary>
/// Verifies the ECDSA P-256 signatures that CI puts on version.json (app updates) and intel/index.json (threat data).
/// The private key only exists as the UPDATE_SIGNING_KEY repository secret; this public key is compiled into the app,
/// so an attacker who can change a release file or the intel folder still can't make Kovert Shield accept it.
/// </summary>
public static class ReleaseSignature
{
    /// <summary>SubjectPublicKeyInfo (DER, base64). CI refuses to sign if the secret doesn't match this key.</summary>
    public const string PublicKey = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE3M17xYAXIDXUu/O/NnaPFbMC5+FOIvto7o9Q7IxEqwZuZk0htJL4eebL68jsnIaRvuj9y2gh2fUSYJnw01rETQ==";

    /// <summary><paramref name="signature"/> is the base64 text of a DER ECDSA signature (openssl dgst -sha256 -sign).</summary>
    public static bool Verify(byte[] data, string? signature)
    {
        if (string.IsNullOrWhiteSpace(signature)) return false;
        try
        {
            using var ec = ECDsa.Create();
            ec.ImportSubjectPublicKeyInfo(Convert.FromBase64String(PublicKey), out _);
            return ec.VerifyData(data, Convert.FromBase64String(signature.Trim()), HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        }
        catch (FormatException) { return false; }
        catch (CryptographicException) { return false; }
    }
}

using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace KovertShield.Core.Security;

/// <summary>
/// Authenticated encryption for the Recovery Vault (AES-256-GCM, chunked).
///
/// Layout of one protected item: "KVG1" | 8-byte random item nonce | chunks…
/// Each chunk: 1-byte final flag | 4-byte little-endian length | ciphertext | 16-byte tag.
/// Chunk nonce = item nonce ‖ big-endian chunk index. Additional data = item name ‖ chunk index ‖ final flag, so chunks
/// can't be reordered, swapped between items or cut off (the reader requires a final chunk).
///
/// The 256-bit master key is random, stored in the admin-only State folder and wrapped with Windows DPAPI (machine
/// scope). Separate keys for encryption and the index MAC are derived from it with HKDF-SHA256.
/// </summary>
public static class VaultCrypto
{
    public const string Format = "aesgcm-1";
    private static readonly byte[] Magic = "KVG1"u8.ToArray();
    private const int ChunkSize = 1 << 20;
    private const int TagSize = 16;

    private static readonly object KeyLock = new();
    private static byte[]? _master;

    public static string KeyPath => Path.Combine(AppPaths.State, "vault.key");

    private static byte[] Master
    {
        get
        {
            lock (KeyLock)
            {
                if (_master is not null) return _master;
                AppPaths.Ensure();
                if (File.Exists(KeyPath))
                {
                    _master = Unprotect(File.ReadAllBytes(KeyPath));
                    if (_master.Length != 32) throw new CryptographicException("Vault key file is damaged.");
                }
                else
                {
                    _master = RandomNumberGenerator.GetBytes(32);
                    var tmp = KeyPath + ".tmp";
                    File.WriteAllBytes(tmp, Protect(_master));
                    try { AppPaths.AdminOnly(new FileInfo(tmp)); } catch (Exception ex) { Log.Warn("Couldn't lock the vault key file: " + ex.Message); }
                    File.Move(tmp, KeyPath, false);
                    Log.Info("Recovery Vault: created a new encryption key.");
                }
                return _master;
            }
        }
    }

    /// <summary>Unit tests run without DPAPI: they supply their own key.</summary>
    internal static void UseKeyForTests(byte[] key) { lock (KeyLock) _master = key; }

    private static byte[] Derive(string purpose) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, Master, 32, salt: Array.Empty<byte>(), info: Encoding.UTF8.GetBytes("kovert-vault/" + purpose));

    private static byte[] Aad(byte[] name, uint index, bool final)
    {
        var aad = new byte[name.Length + 5];
        name.CopyTo(aad, 0);
        BinaryPrimitives.WriteUInt32BigEndian(aad.AsSpan(name.Length), index);
        aad[^1] = final ? (byte)1 : (byte)0;
        return aad;
    }

    private static byte[] Nonce(byte[] prefix, uint index)
    {
        var n = new byte[12];
        prefix.CopyTo(n, 0);
        BinaryPrimitives.WriteUInt32BigEndian(n.AsSpan(8), index);
        return n;
    }

    /// <summary>Encrypts <paramref name="src"/> into <paramref name="dst"/>. Returns plaintext length and SHA-256.</summary>
    public static async Task<(long Bytes, string Sha256)> EncryptAsync(Stream src, Stream dst, string itemName, CancellationToken ct)
    {
        using var aes = new AesGcm(Derive("data"), TagSize);
        var name = Encoding.UTF8.GetBytes(itemName);
        var prefix = RandomNumberGenerator.GetBytes(8);
        await dst.WriteAsync(Magic, ct);
        await dst.WriteAsync(prefix, ct);
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

        var cur = new byte[ChunkSize];
        var next = new byte[ChunkSize];
        int curLen = await FillAsync(src, cur, ct);
        long total = 0;
        uint index = 0;
        while (true)
        {
            int nextLen = curLen == ChunkSize ? await FillAsync(src, next, ct) : 0;
            var final = nextLen == 0;
            sha.AppendData(cur, 0, curLen);
            total += curLen;
            var cipher = new byte[curLen];
            var tag = new byte[TagSize];
            aes.Encrypt(Nonce(prefix, index), cur.AsSpan(0, curLen), cipher, tag, Aad(name, index, final));
            var head = new byte[5];
            head[0] = final ? (byte)1 : (byte)0;
            BinaryPrimitives.WriteInt32LittleEndian(head.AsSpan(1), curLen);
            await dst.WriteAsync(head, ct);
            await dst.WriteAsync(cipher, ct);
            await dst.WriteAsync(tag, ct);
            if (final) break;
            (cur, next) = (next, cur);
            curLen = nextLen;
            index++;
        }
        return (total, Convert.ToHexString(sha.GetHashAndReset()));
    }

    /// <summary>Decrypts and authenticates. Throws <see cref="CryptographicException"/> if anything was altered or cut off.</summary>
    public static async Task<string> DecryptAsync(Stream src, Stream dst, string itemName, CancellationToken ct)
    {
        using var aes = new AesGcm(Derive("data"), TagSize);
        var name = Encoding.UTF8.GetBytes(itemName);
        var magic = new byte[4];
        if (await FillAsync(src, magic, ct) != 4 || !magic.AsSpan().SequenceEqual(Magic)) throw new CryptographicException("Not a vault item.");
        var prefix = new byte[8];
        if (await FillAsync(src, prefix, ct) != 8) throw new CryptographicException("Vault item is truncated.");
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var head = new byte[5];
        var tag = new byte[TagSize];
        uint index = 0;
        while (true)
        {
            if (await FillAsync(src, head, ct) != 5) throw new CryptographicException("Vault item is truncated.");
            var final = head[0] == 1;
            var len = BinaryPrimitives.ReadInt32LittleEndian(head.AsSpan(1));
            if (len < 0 || len > ChunkSize) throw new CryptographicException("Vault item is damaged.");
            var cipher = new byte[len];
            if (await FillAsync(src, cipher, ct) != len || await FillAsync(src, tag, ct) != TagSize)
                throw new CryptographicException("Vault item is truncated.");
            var plain = new byte[len];
            aes.Decrypt(Nonce(prefix, index), cipher, tag, plain, Aad(name, index, final)); // throws on tampering
            sha.AppendData(plain);
            await dst.WriteAsync(plain, ct);
            if (final) break;
            index++;
        }
        return Convert.ToHexString(sha.GetHashAndReset());
    }

    /// <summary>HMAC-SHA256 over the vault index, so edits made outside Kovert Shield are noticed.</summary>
    public static string IndexMac(byte[] indexJson) => Convert.ToHexString(HMACSHA256.HashData(Derive("index"), indexJson));

    private static async Task<int> FillAsync(Stream s, byte[] buf, CancellationToken ct)
    {
        int read = 0, n;
        while (read < buf.Length && (n = await s.ReadAsync(buf.AsMemory(read), ct)) > 0) read += n;
        return read;
    }

    // ---------------------------------------------------------------- DPAPI (machine scope), no extra package

    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob { public int Size; public IntPtr Data; }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptProtectData(ref DataBlob input, string? desc, IntPtr entropy, IntPtr reserved, IntPtr prompt, int flags, ref DataBlob output);

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptUnprotectData(ref DataBlob input, IntPtr desc, IntPtr entropy, IntPtr reserved, IntPtr prompt, int flags, ref DataBlob output);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr mem);

    private const int CRYPTPROTECT_UI_FORBIDDEN = 0x1, CRYPTPROTECT_LOCAL_MACHINE = 0x4;

    private static byte[] Protect(byte[] data) => Dpapi(data, protect: true);
    private static byte[] Unprotect(byte[] data) => Dpapi(data, protect: false);

    private static byte[] Dpapi(byte[] data, bool protect)
    {
        var input = new DataBlob { Size = data.Length, Data = Marshal.AllocHGlobal(data.Length) };
        var output = new DataBlob();
        try
        {
            Marshal.Copy(data, 0, input.Data, data.Length);
            var ok = protect
                ? CryptProtectData(ref input, "Kovert Shield vault key", IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE, ref output)
                : CryptUnprotectData(ref input, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, CRYPTPROTECT_UI_FORBIDDEN, ref output);
            if (!ok) throw new CryptographicException($"Windows couldn't {(protect ? "protect" : "unlock")} the vault key (error {Marshal.GetLastWin32Error()}).");
            var result = new byte[output.Size];
            Marshal.Copy(output.Data, result, 0, output.Size);
            return result;
        }
        finally
        {
            Marshal.FreeHGlobal(input.Data);
            if (output.Data != IntPtr.Zero) LocalFree(output.Data);
        }
    }
}

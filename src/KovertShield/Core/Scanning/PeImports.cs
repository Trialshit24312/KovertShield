using System.Reflection.PortableExecutable;
using System.Text;

namespace KovertShield.Core.Scanning;

/// <summary>Names a PE file imports from other modules (the import directory, by name; ordinals are skipped).</summary>
public static class PeImports
{
    public static HashSet<string> Read(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return Read(fs);
        }
        catch { return new HashSet<string>(StringComparer.OrdinalIgnoreCase); }
    }

    public static HashSet<string> Read(Stream stream)
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            using var pe = new PEReader(stream, PEStreamOptions.LeaveOpen);
            var h = pe.PEHeaders;
            if (h.PEHeader is null) return names;
            var dir = h.PEHeader.ImportTableDirectory;
            if (dir.RelativeVirtualAddress == 0 || dir.Size == 0) return names;
            bool pe64 = h.PEHeader.Magic == PEMagic.PE32Plus;

            byte[]? Bytes(int rva, int len)
            {
                var block = pe.GetSectionData(rva);
                if (block.Length <= 0) return null;
                var r = block.GetReader();
                var n = Math.Min(len, r.Length);
                return r.ReadBytes(n);
            }
            string? Name(int rva)
            {
                var b = Bytes(rva, 256);
                if (b is null) return null;
                var end = Array.IndexOf(b, (byte)0);
                return Encoding.ASCII.GetString(b, 0, end < 0 ? b.Length : end);
            }

            for (int i = 0; i < 512; i++)
            {
                var desc = Bytes(dir.RelativeVirtualAddress + i * 20, 20);
                if (desc is null || desc.Length < 20) break;
                int lookup = BitConverter.ToInt32(desc, 0), nameRva = BitConverter.ToInt32(desc, 12), iat = BitConverter.ToInt32(desc, 16);
                if (lookup == 0 && nameRva == 0 && iat == 0) break;
                int table = lookup != 0 ? lookup : iat;
                int step = pe64 ? 8 : 4;
                for (int k = 0; k < 4096; k++)
                {
                    var entry = Bytes(table + k * step, step);
                    if (entry is null || entry.Length < step) break;
                    ulong v = pe64 ? BitConverter.ToUInt64(entry, 0) : BitConverter.ToUInt32(entry, 0);
                    if (v == 0) break;
                    bool byOrdinal = pe64 ? (v & 0x8000000000000000UL) != 0 : (v & 0x80000000UL) != 0;
                    if (byOrdinal) continue;
                    var fn = Name((int)(v & 0x7FFFFFFF) + 2); // skip the 2-byte hint
                    if (!string.IsNullOrEmpty(fn)) names.Add(fn);
                }
            }
        }
        catch { }
        return names;
    }
}

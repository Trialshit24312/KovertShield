using System.Reflection.PortableExecutable;
using System.Text;
using KovertShield.Core.Security;

namespace KovertShield.Core.Scanning;

/// <summary>
/// Structural facts about a Windows program that don't depend on what it says it is: how many functions it imports,
/// whether it carries version details and an icon, data appended after its last section, a section that is both
/// writable and runnable, and so on. Packed loaders and stealers hide their code, but they can't hide their shape.
/// </summary>
public sealed record PeTraits(
    bool Dll, bool DotNet, int Sections, int ImportDlls, int ImportFunctions, bool Tls, bool VersionInfo, bool CompanyName,
    bool Icon, bool Manifest, long Overlay, double OverlayEntropy, bool WritableCode, string EntrySection, double EntryEntropy,
    bool EntryInLastSection, int Year, bool Rich, bool ChecksumSet, string Subsystem, string? Language, string? NetProtector,
    bool CertificateTable, long Length)
{
    public static PeTraits? Read(byte[] data, long fileLength)
    {
        try
        {
            using var pe = new PEReader(new MemoryStream(data, false));
            var h = pe.PEHeaders;
            if (h.PEHeader is null) return null;
            var ph = h.PEHeader;
            var sections = h.SectionHeaders;

            // Imports: how many libraries and named functions. Packers import a handful (LoadLibrary, GetProcAddress…).
            int dlls = 0, funcs = 0;
            var dir = ph.ImportTableDirectory;
            if (dir.RelativeVirtualAddress != 0 && dir.Size != 0)
            {
                bool pe64 = ph.Magic == PEMagic.PE32Plus;
                int step = pe64 ? 8 : 4;
                for (int i = 0; i < 512; i++)
                {
                    var desc = Bytes(pe, dir.RelativeVirtualAddress + i * 20, 20);
                    if (desc is null || desc.Length < 20) break;
                    int lookup = BitConverter.ToInt32(desc, 0), nameRva = BitConverter.ToInt32(desc, 12), iat = BitConverter.ToInt32(desc, 16);
                    if (lookup == 0 && nameRva == 0 && iat == 0) break;
                    dlls++;
                    int table = lookup != 0 ? lookup : iat;
                    for (int k = 0; k < 4096; k++)
                    {
                        var entry = Bytes(pe, table + k * step, step);
                        if (entry is null || entry.Length < step) break;
                        ulong v = pe64 ? BitConverter.ToUInt64(entry, 0) : BitConverter.ToUInt32(entry, 0);
                        if (v == 0) break;
                        funcs++;
                    }
                }
            }

            // Resource types at the top of the resource tree: 3/14 icons, 16 version details, 24 manifest.
            var types = ResourceTypes(pe, ph.ResourceTableDirectory);

            // Data after the last section (installers, self-extractors and droppers keep their payload there).
            long end = 0;
            foreach (var s in sections) end = Math.Max(end, (long)s.PointerToRawData + s.SizeOfRawData);
            var cert = ph.CertificateTableDirectory; // a signature sits after the sections too, and isn't a payload
            long overlay = Math.Max(0, fileLength - end - (cert.Size > 0 && cert.RelativeVirtualAddress >= end ? cert.Size : 0));
            double overlayEntropy = 0;
            if (overlay > 4096 && fileLength == data.Length && end < data.Length)
                overlayEntropy = PeAnalyzer.Entropy(data.AsSpan((int)end, (int)Math.Min(overlay, Math.Min(data.Length - end, 4L << 20))));

            // The section the program starts in, and whether code can rewrite itself (unpackers need that).
            string entryName = "";
            double entryEntropy = 0;
            bool entryLast = false, writableCode = false;
            for (int i = 0; i < sections.Length; i++)
            {
                var s = sections[i];
                var c = s.SectionCharacteristics;
                if (c.HasFlag(SectionCharacteristics.MemExecute) && c.HasFlag(SectionCharacteristics.MemWrite)) writableCode = true;
                var ep = ph.AddressOfEntryPoint;
                if (ep >= s.VirtualAddress && ep < s.VirtualAddress + Math.Max(s.VirtualSize, s.SizeOfRawData))
                {
                    entryName = s.Name;
                    entryLast = i == sections.Length - 1 && sections.Length > 1;
                    long off = s.PointerToRawData, size = s.SizeOfRawData;
                    if (size > 1024 && off >= 0 && off + size <= data.Length) entryEntropy = PeAnalyzer.Entropy(data.AsSpan((int)off, (int)size));
                }
            }

            var stamp = h.CoffHeader.TimeDateStamp;
            int year = stamp == 0 ? 0 : DateTimeOffset.FromUnixTimeSeconds((uint)stamp).Year;
            // The "Rich" block between the DOS stub and the PE header: left by Microsoft's linker, stripped by many crypters.
            int peOffset = Math.Min(h.PEHeaderStartOffset, Math.Min(data.Length, 4096));
            bool rich = peOffset > 0x80 && data.AsSpan(0x80, peOffset - 0x80).IndexOf("Rich"u8) >= 0;
            var head = data.AsSpan(0, Math.Min(data.Length, 2 << 20));
            bool company = head.IndexOf(Encoding.Unicode.GetBytes("CompanyName\0")) >= 0;

            return new PeTraits(h.IsDll, h.CorHeader is not null, sections.Length, dlls, funcs, ph.ThreadLocalStorageTableDirectory.Size > 0,
                types.Contains(16), company, types.Contains(3) || types.Contains(14), types.Contains(24), overlay, Math.Round(overlayEntropy, 2),
                writableCode, entryName, Math.Round(entryEntropy, 2), entryLast, year, rich, ph.CheckSum != 0, ph.Subsystem.ToString(),
                DetectLanguage(data), h.CorHeader is not null ? DetectProtector(data) : null, cert.Size > 0, fileLength);
        }
        catch (BadImageFormatException) { return null; }
        catch (InvalidOperationException) { return null; }
        catch (ArgumentException) { return null; }
    }

    private static byte[]? Bytes(PEReader pe, int rva, int len)
    {
        var block = pe.GetSectionData(rva);
        if (block.Length <= 0) return null;
        var r = block.GetReader();
        return r.ReadBytes(Math.Min(len, r.Length));
    }

    private static HashSet<int> ResourceTypes(PEReader pe, DirectoryEntry dir)
    {
        var types = new HashSet<int>();
        if (dir.RelativeVirtualAddress == 0 || dir.Size < 16) return types;
        var head = Bytes(pe, dir.RelativeVirtualAddress, 16);
        if (head is null || head.Length < 16) return types;
        int named = BitConverter.ToUInt16(head, 12), ids = BitConverter.ToUInt16(head, 14);
        if (named + ids > 512) return types;
        var entries = Bytes(pe, dir.RelativeVirtualAddress + 16, (named + ids) * 8);
        if (entries is null) return types;
        for (int i = named; i < named + ids && (i + 1) * 8 <= entries.Length; i++)
        {
            var name = BitConverter.ToUInt32(entries, i * 8);
            if ((name & 0x80000000) == 0) types.Add((int)(name & 0xFFFF));
        }
        return types;
    }

    private static readonly (string Name, byte[] Marker)[] Languages =
    {
        ("Go", "Go build ID:"u8.ToArray()),
        ("Rust", "/rustc/"u8.ToArray()),
        ("Nim", "NimMain"u8.ToArray()),
        ("Delphi", "Embarcadero"u8.ToArray()),
        ("Delphi", "Borland"u8.ToArray()),
        ("AutoIt", "AU3!EA06"u8.ToArray()),
        ("NSIS", "Nullsoft"u8.ToArray()),
        ("Inno Setup", "Inno Setup"u8.ToArray()),
        ("PyInstaller", "_MEIPASS"u8.ToArray()),
        ("Electron", "electron.asar"u8.ToArray()),
        ("Qt", "QtCore"u8.ToArray()),
    };

    private static string? DetectLanguage(byte[] data)
    {
        foreach (var (name, marker) in Languages)
            if (data.AsSpan().IndexOf(marker) >= 0) return name;
        return null;
    }

    private static readonly (string Name, byte[] Marker)[] Protectors =
    {
        ("ConfuserEx", "ConfusedByAttribute"u8.ToArray()),
        (".NET Reactor", "Eziriz"u8.ToArray()),
        ("SmartAssembly", "SmartAssembly"u8.ToArray()),
        ("Babel", "BabelObfuscatorAttribute"u8.ToArray()),
        ("Dotfuscator", "DotfuscatorAttribute"u8.ToArray()),
        ("Agile.NET", "SecureTeam"u8.ToArray()),
        ("Costura", "costura."u8.ToArray()),
    };

    private static string? DetectProtector(byte[] data)
    {
        foreach (var (name, marker) in Protectors)
            if (data.AsSpan().IndexOf(marker) >= 0) return name;
        return null;
    }
}

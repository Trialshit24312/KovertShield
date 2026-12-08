using System.IO;
using System.Text;
using KovertShield.Core.Scanning;
using KovertShield.Core.Security;
using Xunit;

namespace KovertShield.Tests;

public class YaraLiteTests
{
    private static YaraLite Load(string json) => YaraLite.Load(new MemoryStream(Encoding.UTF8.GetBytes(json)));

    private const string MarkerRule = """
        {"rules":[{"name":"T","desc":"","author":"","lic":"","score":80,"z":false,
          "strings":[{"t":"s","v":"kovertunittestmarker","w":true,"a":true,"i":true,"f":true},
                     {"t":"h","rx":"\\x4b\\x6f[\\x00-\\xff]\\x65\\x72\\x74","atom":"6572","pmin":3,"pmax":3,"min":6,"max":6}],
          "cond":["and",["cmp","==",["u",16,false,false,["n",0]],["n",23117]],["of",1,[0,1]]]}]}
        """;

    [Theory]
    [InlineData("MZ......KovertUnitTestMarker......", 1)]
    [InlineData("ZM......KovertUnitTestMarker......", 0)]   // uint16(0) must be "MZ"
    [InlineData("MZ......xkovertunittestmarkerx...", 0)]    // fullword, and the hex string needs a capital K
    [InlineData("MZ......Ko?ert...", 1)]                    // hex wildcard
    public void TextHexAndHeaderConditions(string data, int hits) =>
        Assert.Equal(hits, Load(MarkerRule).Scan(Encoding.ASCII.GetBytes(data)).Count);

    [Fact]
    public void WideStringsMatch()
    {
        var data = Encoding.ASCII.GetBytes("MZ..").Concat(Encoding.Unicode.GetBytes(" KOVERTUNITTESTMARKER ")).ToArray();
        Assert.Single(Load(MarkerRule).Scan(data));
    }

    [Fact]
    public void CountsOffsetsAndAt()
    {
        // #a >= 2 and $b at @a[1] + 4
        const string rule = """
            {"rules":[{"name":"C","desc":"","author":"","lic":"","score":70,"z":false,
              "strings":[{"t":"s","v":"abcd","w":false,"a":true,"i":false,"f":false},{"t":"s","v":"wxyz","w":false,"a":true,"i":false,"f":false}],
              "cond":["and",["cmp",">=",["cnt",0],["n",2]],["at",1,["ar","+",["off",0,["n",1]],["n",4]]]]}]}
            """;
        var y = Load(rule);
        Assert.Single(y.Scan(Encoding.ASCII.GetBytes("..abcdwxyz..abcd")));
        Assert.Empty(y.Scan(Encoding.ASCII.GetBytes("..abcd.wxyz.abcd")));
        Assert.Empty(y.Scan(Encoding.ASCII.GetBytes("..abcdwxyz......")));
    }
}

public class SigmaLiteTests
{
    private const string Rule = """
        {"rules":[{"id":"t","title":"T","level":"high","ls":{"category":"process_creation"},"fields":["Image","CommandLine"],
          "det":{"sel":{"maps":[[{"f":"Image","v":[{"o":"ew","v":"\\tool.exe"}]},{"f":"CommandLine","all":true,"v":[{"o":"con","v":"-a"},{"o":"con","v":"-b"}]}]]},
                 "filter":{"maps":[[{"f":"CommandLine","v":[{"o":"glob","v":"*-safe?mode*"}]}]]}},
          "cond":["and",["id","sel"],["not",["id","filter"]]]}]}
        """;

    private static Dictionary<string, string?> Ev(string image, string cmd) =>
        new(StringComparer.OrdinalIgnoreCase) { ["Image"] = image, ["CommandLine"] = cmd };

    [Theory]
    [InlineData(@"C:\x\TOOL.exe", "tool -a -b", 1)]
    [InlineData(@"C:\x\tool.exe", "tool -a", 0)]               // |all needs both values
    [InlineData(@"C:\x\tool.exe", "tool -a -b -safe_mode", 0)] // filter glob: ? is one character
    [InlineData(@"C:\x\mytool.exe.bak", "tool -a -b", 0)]
    public void ModifiersWildcardsAndFilters(string image, string cmd, int hits)
    {
        var s = SigmaLite.Load(new MemoryStream(Encoding.UTF8.GetBytes(Rule)));
        Assert.Equal(hits, SigmaLite.Match(Ev(image, cmd), s.ForCategory("process_creation")).Count);
    }

    [Fact]
    public void RulesNeedingUnavailableFieldsAreSkipped()
    {
        var s = SigmaLite.Load(new MemoryStream(Encoding.UTF8.GetBytes(Rule)));
        var onlyImage = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "Image" };
        Assert.Empty(SigmaLite.Match(Ev(@"C:\x\tool.exe", "tool -a -b"), s.ForCategory("process_creation"), onlyImage));
    }

    [Fact]
    public void ParsesWevtutilXml()
    {
        const string xml = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Service Control Manager'/>" +
                           "<EventID Qualifiers='16384'>7045</EventID><TimeCreated SystemTime='2026-12-01T10:00:00.000Z'/><Channel>System</Channel></System>" +
                           "<EventData><Data Name='ServiceName'>upd</Data><Data Name='ImagePath'>C:\\x\\upd.exe</Data></EventData></Event>";
        var (ev, when) = EventLogHunt.ParseEvents(xml + xml, "System").First();
        Assert.Equal("7045", ev["EventID"]);
        Assert.Equal("Service Control Manager", ev["Provider_Name"]);
        Assert.Equal(@"C:\x\upd.exe", ev["ImagePath"]);
        Assert.Equal(2026, when.Year);
        Assert.Equal(2, EventLogHunt.ParseEvents(xml + xml, "System").Count());
    }
}

public class EventLogParseTests
{
    [Fact]
    public void UserDataNeverOverwritesSystemFieldsAndKeepsPrefixedNames()
    {
        // Eventlog 104 ("log cleared") carries its own <Channel> inside UserData; the System channel must win.
        const string xml = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Eventlog'/>" +
                           "<EventID>104</EventID><TimeCreated SystemTime='2026-12-01T10:00:00.000Z'/><Channel>System</Channel></System>" +
                           "<UserData><LogFileCleared xmlns='http://manifests.microsoft.com/win/2004/08/windows/eventlog'><SubjectUserName>kovert</SubjectUserName>" +
                           "<Channel>Microsoft-Windows-Sysmon/Operational</Channel></LogFileCleared></UserData></Event>";
        var (ev, _) = EventLogHunt.ParseEvents(xml, "System").Single();
        Assert.Equal("System", ev["Channel"]);
        Assert.Equal("Microsoft-Windows-Sysmon/Operational", ev["LogFileClearedChannel"]);
        Assert.Equal("kovert", ev["UserDataSubjectUserName"]);
        Assert.Equal("kovert", ev["SubjectUserName"]);
    }
}

public class BigIntelTests
{
    [Fact]
    public void KeysAreStableAndLinesParse()
    {
        Assert.Equal(BigIntel.DomainKey("Evil.Example.com"), BigIntel.DomainKey("evil.example.com"));
        Assert.Equal(0x01020304UL, BigIntel.IpKey("1.2.3.4"));
        var text = "# comment\nevil.example\tm\tAgentTesla\nphish.example\tp\nbad line\n";
        Assert.Equal(2, BigIntel.ParseCount(new StringReader(text), ip: false));
    }
}

// Kovert Shield elevation helper (KovertShield.Elevate.exe), made by kovert7554.
// Its manifest asks Windows for administrator rights, so starting it shows the normal UAC prompt. It then starts the
// KovertShield.exe in its own folder, in one of two modes only, and passes back that program's exit code. It starts
// nothing else.
using System;
using System.Diagnostics;
using System.IO;
using System.Linq;

static class Elevate
{
    static int Main(string[] args)
    {
        if (args.Length < 1) return 2;
        var exe = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "KovertShield.exe");
        if (!File.Exists(exe)) return 2;
        string arguments;
        bool wait;
        if (args[0] == "call" && args.Length == 3)
        {
            arguments = "--elevated-call " + Safe(args[1]) + " " + Safe(args[2]);
            wait = true;
        }
        else if (args[0] == "restart")
        {
            arguments = string.Join(" ", args.Skip(1).Select(a => "\"" + a.Replace("\"", "") + "\"")) + " --elevated-restart";
            wait = false;
        }
        else return 2;
        var p = Process.Start(new ProcessStartInfo(exe, arguments) { UseShellExecute = false, WorkingDirectory = Path.GetDirectoryName(exe) });
        if (p == null) return 3;
        if (!wait) return 0;
        p.WaitForExit();
        return p.ExitCode;
    }

    // Command names and tokens are plain words: letters, digits, dots.
    static string Safe(string s)
    {
        return new string(s.Where(c => char.IsLetterOrDigit(c) || c == '.').ToArray());
    }
}

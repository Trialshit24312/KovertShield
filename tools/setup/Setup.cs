// Kovert Shield Setup (KovertShieldSetup.exe), made by kovert7554.
// A small installer people download from the GitHub release page. Its manifest asks for administrator rights once.
// It downloads the newest KovertShield.exe from the "latest" release, checks the ECDSA P-256 signature on version.json
// (the same public key the app's updater trusts) and the exe's SHA-256 and size, then runs
// "KovertShield.exe --install", which installs into C:\Program Files\Kovert Shield with shortcuts and opens the app.
// Nothing is run if a check fails.
//
// Built in CI with the .NET Framework 4.x compiler that ships with Windows (C# 5: no string interpolation).
// Command line (for CI and scripts): KovertShieldSetup.exe [--verify-only] [--quiet] [--no-desktop-shortcut] [--no-launch]
using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows.Forms;

static class Setup
{
    const string Base = "https://github.com/Trialshit24312/KovertShield/releases/download/latest/";
    // Must match ReleaseSignature.PublicKey in src/KovertShield/Core/Security/ReleaseSignature.cs (CI checks this).
    const string PublicKey = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE3M17xYAXIDXUu/O/NnaPFbMC5+FOIvto7o9Q7IxEqwZuZk0htJL4eebL68jsnIaRvuj9y2gh2fUSYJnw01rETQ==";

    [STAThread]
    static int Main(string[] args)
    {
        try { ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12; } catch { }
        bool verifyOnly = Has(args, "--verify-only"), quiet = Has(args, "--quiet") || verifyOnly;
        bool desktop = !Has(args, "--no-desktop-shortcut"), launch = !Has(args, "--no-launch");

        if (quiet)
        {
            // Headless: print progress to the console (when there is one) and return an exit code.
            try
            {
                string lastLine = null;
                string msg = Run(verifyOnly, desktop, launch, delegate(string s, int p) { if (s != lastLine) { lastLine = s; Console.WriteLine(s); } });
                Console.WriteLine(msg);
                return 0;
            }
            catch (Exception ex) { Console.WriteLine("Kovert Shield was not installed: " + ex.Message); return 1; }
        }

        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        var form = new SetupForm();
        Application.Run(form);
        return form.ExitCode;
    }

    static bool Has(string[] args, string name)
    {
        return args.Any(a => string.Equals(a, name, StringComparison.OrdinalIgnoreCase));
    }

    public delegate void Progress(string status, int percent);

    /// <summary>Downloads, verifies and installs. Throws with a plain-language message if anything is wrong.</summary>
    public static string Run(bool verifyOnly, bool desktop, bool launch, Progress progress)
    {
        progress("Checking for the newest version...", 2);
        byte[] manifest = Download(Base + "version.json", null, 0);
        string signature = Encoding.ASCII.GetString(Download(Base + "version.json.sig", null, 0));
        if (!VerifySignature(manifest, signature))
            throw new Exception("The release signature is wrong, so the download may have been tampered with.");

        string json = Encoding.UTF8.GetString(manifest);
        string version = Field(json, "version");
        string sha256 = Field(json, "sha256");
        long size = long.Parse(Regex.Match(json, "\"size\"\\s*:\\s*(\\d+)").Groups[1].Value);
        if (string.IsNullOrEmpty(version) || string.IsNullOrEmpty(sha256) || size <= 0)
            throw new Exception("The release information is incomplete.");

        string label = "Downloading Kovert Shield " + version + " (" + (size / (1024 * 1024)) + " MB)...";
        progress(label, 5);
        byte[] exe = Download(Base + "KovertShield.exe", delegate(string s, int p) { progress(label, 5 + p * 85 / 100); }, size);

        progress("Checking the download...", 91);
        string actual;
        using (var sha = SHA256.Create()) actual = BitConverter.ToString(sha.ComputeHash(exe)).Replace("-", "");
        if (exe.LongLength != size || !string.Equals(actual, sha256, StringComparison.OrdinalIgnoreCase))
            throw new Exception("The downloaded file doesn't match the signed release.");

        if (verifyOnly) return "Verified Kovert Shield " + version + ": signature, size and SHA-256 all match. Not installed (--verify-only).";

        progress("Installing...", 94);
        // The verified bytes go into a fresh folder only administrators and SYSTEM can write, so nothing running as the
        // user can swap the file between the check and the start.
        string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "KovertShield-Setup-" + Guid.NewGuid().ToString("N").Substring(0, 8));
        Directory.CreateDirectory(dir, AdminOnly());
        string path = Path.Combine(dir, "KovertShield.exe");
        try
        {
            File.WriteAllBytes(path, exe);
            var psi = new ProcessStartInfo(path, "--install" + (desktop ? "" : " --no-desktop-shortcut") + (launch ? "" : " --no-launch"))
            {
                UseShellExecute = false,
                WorkingDirectory = dir,
                CreateNoWindow = true
            };
            using (var p = Process.Start(psi))
            {
                p.WaitForExit();
                if (p.ExitCode != 0)
                {
                    string result = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"KovertShield\install-result.txt");
                    string why = File.Exists(result) ? File.ReadAllText(result).Trim() : "Setup stopped with code " + p.ExitCode + ".";
                    throw new Exception(why);
                }
            }
        }
        finally
        {
            // The installed copy lives in Program Files now; this one is no longer needed (it may still be closing).
            for (int i = 0; i < 10; i++)
            {
                try { Directory.Delete(dir, true); break; } catch { Thread.Sleep(500); }
            }
        }
        progress("Done", 100);
        return "Kovert Shield " + version + " is installed. You'll find it in the Start menu" + (desktop ? " and on your desktop." : ".");
    }

    static DirectorySecurity AdminOnly()
    {
        var sec = new DirectorySecurity();
        sec.SetAccessRuleProtection(true, false);
        var all = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl, all, PropagationFlags.None, AccessControlType.Allow));
        sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl, all, PropagationFlags.None, AccessControlType.Allow));
        return sec;
    }

    static string Field(string json, string name)
    {
        return Regex.Match(json, "\"" + name + "\"\\s*:\\s*\"([^\"]*)\"").Groups[1].Value;
    }

    static byte[] Download(string url, Progress progress, long expected)
    {
        var req = (HttpWebRequest)WebRequest.Create(url);
        req.UserAgent = "KovertShield-Setup";
        req.Timeout = 60000;
        req.ReadWriteTimeout = 120000;
        req.AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate;
        try
        {
            using (var resp = (HttpWebResponse)req.GetResponse())
            using (var s = resp.GetResponseStream())
            using (var ms = new MemoryStream(expected > 0 ? (int)Math.Min(expected, int.MaxValue) : 4096))
            {
                var buf = new byte[81920];
                int n, last = -1;
                long total = expected > 0 ? expected : resp.ContentLength;
                while ((n = s.Read(buf, 0, buf.Length)) > 0)
                {
                    ms.Write(buf, 0, n);
                    if (expected > 0 && ms.Length > expected) throw new Exception("The download is bigger than the signed release says.");
                    if (progress != null && total > 0)
                    {
                        int pct = (int)(ms.Length * 100 / total);
                        if (pct != last) { last = pct; progress(null, pct); }
                    }
                }
                return ms.ToArray();
            }
        }
        catch (WebException ex)
        {
            throw new Exception("Couldn't download from GitHub (" + ex.Message + "). Check your internet connection and try again.");
        }
    }

    // ------------------------------------------------------------------ ECDSA P-256 (CNG, works on .NET Framework 4.6+)

    static bool VerifySignature(byte[] data, string signatureBase64)
    {
        try
        {
            byte[] spki = Convert.FromBase64String(PublicKey);
            byte[] der = Convert.FromBase64String(signatureBase64.Trim());
            // The last 65 bytes of a P-256 SubjectPublicKeyInfo are the uncompressed point 0x04 || X || Y.
            if (spki[spki.Length - 65] != 4) return false;
            // BCRYPT_ECCPUBLIC_BLOB: magic "ECS1" (BCRYPT_ECDSA_PUBLIC_P256_MAGIC), key length 32, X, Y.
            var blob = new byte[8 + 64];
            new byte[] { 0x45, 0x43, 0x53, 0x31, 0x20, 0, 0, 0 }.CopyTo(blob, 0);
            Array.Copy(spki, spki.Length - 64, blob, 8, 64);
            using (var key = CngKey.Import(blob, CngKeyBlobFormat.EccPublicBlob))
            using (var ec = new ECDsaCng(key))
            using (var sha = SHA256.Create())
                return ec.VerifyHash(sha.ComputeHash(data), DerToP1363(der));
        }
        catch { return false; }
    }

    // DER SEQUENCE { INTEGER r, INTEGER s } -> r||s, 32 bytes each (the form CNG verifies).
    static byte[] DerToP1363(byte[] der)
    {
        int i = 0;
        if (der[i++] != 0x30) throw new FormatException();
        int len = der[i++];
        if ((len & 0x80) != 0) i += len & 0x7F;
        var output = new byte[64];
        for (int slot = 0; slot < 2; slot++)
        {
            if (der[i++] != 0x02) throw new FormatException();
            int n = der[i++];
            int start = i;
            i += n;
            while (n > 32 && der[start] == 0) { start++; n--; }
            if (n > 32) throw new FormatException();
            Array.Copy(der, start, output, slot * 32 + (32 - n), n);
        }
        return output;
    }
}

/// <summary>The setup window: one Install button, two options, a progress bar.</summary>
sealed class SetupForm : Form
{
    public int ExitCode = 1;
    readonly Label _title = new Label(), _status = new Label();
    readonly ProgressBar _bar = new ProgressBar();
    readonly CheckBox _desktop = new CheckBox(), _launch = new CheckBox();
    readonly Button _install = new Button(), _close = new Button();
    bool _busy, _done;

    public SetupForm()
    {
        Text = "Kovert Shield Setup";
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = true;
        StartPosition = FormStartPosition.CenterScreen;
        AutoScaleMode = AutoScaleMode.Dpi;
        AutoScaleDimensions = new SizeF(96F, 96F);
        ClientSize = new Size(480, 250);
        BackColor = Color.FromArgb(7, 8, 23);
        ForeColor = Color.FromArgb(230, 232, 245);
        Font = new Font("Segoe UI", 9.5F);
        try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }

        _title.Text = "Install Kovert Shield";
        _title.Font = new Font("Segoe UI Semibold", 16F);
        _title.SetBounds(24, 20, 432, 36);

        _status.Text = "Setup downloads the newest version from GitHub, checks it's genuine, and installs it in Program Files.";
        _status.SetBounds(24, 62, 432, 44);

        _desktop.Text = "Add a desktop shortcut";
        _desktop.Checked = true;
        _desktop.SetBounds(24, 112, 300, 24);
        _launch.Text = "Open Kovert Shield when setup finishes";
        _launch.Checked = true;
        _launch.SetBounds(24, 138, 300, 24);

        _bar.SetBounds(24, 172, 432, 10);
        _bar.Visible = false;

        _install.Text = "Install";
        _install.SetBounds(270, 200, 90, 32);
        _install.FlatStyle = FlatStyle.Flat;
        _install.FlatAppearance.BorderSize = 0;
        _install.BackColor = Color.FromArgb(124, 92, 255);
        _install.ForeColor = Color.White;
        _install.Click += delegate { Start(); };

        _close.Text = "Cancel";
        _close.SetBounds(366, 200, 90, 32);
        _close.FlatStyle = FlatStyle.Flat;
        _close.FlatAppearance.BorderColor = Color.FromArgb(60, 64, 100);
        _close.Click += delegate { Close(); };

        Controls.AddRange(new Control[] { _title, _status, _desktop, _launch, _bar, _install, _close });
        AcceptButton = _install;
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (_busy && e.CloseReason == CloseReason.UserClosing) e.Cancel = true; // don't stop halfway through installing
        base.OnFormClosing(e);
    }

    void Start()
    {
        if (_done) { Close(); return; }
        _busy = true;
        _install.Enabled = _close.Enabled = _desktop.Enabled = _launch.Enabled = false;
        _bar.Visible = true;
        bool desktop = _desktop.Checked, launch = _launch.Checked;
        var t = new Thread(delegate()
        {
            string msg; bool ok;
            try
            {
                msg = Setup.Run(false, desktop, launch, delegate(string s, int p)
                {
                    BeginInvoke((MethodInvoker)delegate
                    {
                        if (s != null) _status.Text = s;
                        _bar.Value = Math.Max(0, Math.Min(100, p));
                    });
                });
                ok = true;
            }
            catch (Exception ex) { msg = "Kovert Shield was not installed. " + ex.Message; ok = false; }
            BeginInvoke((MethodInvoker)delegate { Finish(ok, msg); });
        });
        t.IsBackground = true;
        t.Start();
    }

    void Finish(bool ok, string msg)
    {
        _busy = false;
        _status.Text = msg;
        _bar.Visible = ok;
        if (ok) _bar.Value = 100;
        ExitCode = ok ? 0 : 1;
        if (ok)
        {
            _done = true;
            _title.Text = "Kovert Shield is installed";
            _install.Text = "Finish";
            _install.Enabled = true;
            _close.Visible = false;
        }
        else
        {
            _title.Text = "Setup didn't finish";
            _install.Text = "Try again";
            _install.Enabled = _close.Enabled = _desktop.Enabled = _launch.Enabled = true;
            _close.Text = "Close";
        }
    }
}

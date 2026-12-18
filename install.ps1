<#
  Kovert Shield one-step installer.

  Run this in PowerShell (Windows 10 2004 or newer / Windows 11):

      irm https://raw.githubusercontent.com/Trialshit24312/KovertShield/main/install.ps1 | iex

  What it does:
    1. Downloads version.json, its signature and KovertShield.exe from the "latest" GitHub release.
    2. Checks the signature on version.json against the public key compiled into Kovert Shield
       (ECDSA P-256, the same check the app uses for its own updates), then checks the exe's SHA-256 and size
       against version.json. If anything doesn't match, nothing is run.
    3. Asks for administrator rights once (UAC) and installs Kovert Shield into C:\Program Files\Kovert Shield
       with a Start menu and desktop shortcut, then opens it.

  Options (when saved and run as a file):  .\install.ps1 [-NoDesktopShortcut] [-NoLaunch] [-VerifyOnly]
#>
[CmdletBinding()]
param(
    [switch]$NoDesktopShortcut,
    [switch]$NoLaunch,
    [switch]$VerifyOnly   # download and check everything, but don't install (used by CI)
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # Invoke-WebRequest is many times slower with the progress bar on

$Repo      = 'Trialshit24312/KovertShield'
$Base      = "https://github.com/$Repo/releases/download/latest"
# Must match ReleaseSignature.PublicKey in src/KovertShield/Core/Security/ReleaseSignature.cs (SubjectPublicKeyInfo, DER, base64).
$PublicKey = 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE3M17xYAXIDXUu/O/NnaPFbMC5+FOIvto7o9Q7IxEqwZuZk0htJL4eebL68jsnIaRvuj9y2gh2fUSYJnw01rETQ=='

function Write-Step($text) { Write-Host "  > $text" -ForegroundColor Cyan }
function Fail($text) { Write-Host ""; Write-Host "  Kovert Shield was NOT installed: $text" -ForegroundColor Red; Write-Host ""; throw $text }

# ---------------------------------------------------------------- ECDSA P-256 check (works on Windows PowerShell 5.1 and PowerShell 7)

function ConvertFrom-DerSignature([byte[]]$der) {
    # DER SEQUENCE { INTEGER r, INTEGER s }  ->  r||s, 32 bytes each (the IEEE P1363 form CNG verifies).
    $i = 0
    if ($der[$i++] -ne 0x30) { throw 'not a DER sequence' }
    $len = $der[$i++]; if ($len -band 0x80) { $i += ($len -band 0x7F) }
    $out = New-Object byte[] 64
    foreach ($slot in 0, 1) {
        if ($der[$i++] -ne 0x02) { throw 'not a DER integer' }
        $n = $der[$i++]
        $bytes = $der[$i..($i + $n - 1)]; $i += $n
        while ($bytes.Count -gt 32 -and $bytes[0] -eq 0) { $bytes = $bytes[1..($bytes.Count - 1)] }
        if ($bytes.Count -gt 32) { throw 'integer too long' }
        [Array]::Copy([byte[]]$bytes, 0, $out, $slot * 32 + (32 - $bytes.Count), $bytes.Count)
    }
    return , $out
}

function Test-ReleaseSignature([byte[]]$data, [string]$signatureBase64) {
    try {
        $spki = [Convert]::FromBase64String($PublicKey)
        $der  = [Convert]::FromBase64String($signatureBase64.Trim())
        # The last 65 bytes of a P-256 SubjectPublicKeyInfo are the uncompressed point 0x04 || X || Y.
        $point = $spki[($spki.Length - 65)..($spki.Length - 1)]
        if ($point[0] -ne 4) { return $false }
        # BCRYPT_ECCPUBLIC_BLOB: magic "ECS1" (BCRYPT_ECDSA_PUBLIC_P256_MAGIC), key length 32, X, Y.
        $blob = [byte[]](@(0x45, 0x43, 0x53, 0x31, 0x20, 0x00, 0x00, 0x00) + @($point[1..64]))
        $key = [System.Security.Cryptography.CngKey]::Import($blob, [System.Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
        $ec = New-Object System.Security.Cryptography.ECDsaCng($key)
        try {
            $hash = [System.Security.Cryptography.SHA256]::Create().ComputeHash($data)
            return $ec.VerifyHash($hash, (ConvertFrom-DerSignature $der))
        } finally { $ec.Dispose(); $key.Dispose() }
    } catch { return $false }
}

# ---------------------------------------------------------------- checks

Write-Host ""
Write-Host "  Kovert Shield installer" -ForegroundColor White
Write-Host ""

if ([Environment]::OSVersion.Platform -ne 'Win32NT') { Fail 'Kovert Shield runs on Windows only.' }
if (-not [Environment]::Is64BitOperatingSystem) { Fail 'Kovert Shield needs 64-bit Windows.' }
if ([Environment]::OSVersion.Version.Build -lt 19041) { Fail 'Kovert Shield needs Windows 10 version 2004 (build 19041) or newer.' }

try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }

$work = Join-Path ([IO.Path]::GetTempPath()) ("KovertShield-setup-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Force $work | Out-Null
$exe = Join-Path $work 'KovertShield.exe'

try {
    Write-Step 'Downloading the release manifest'
    $manifestBytes = (Invoke-WebRequest -UseBasicParsing -Uri "$Base/version.json" -Headers @{ 'User-Agent' = 'KovertShield-Installer' }).Content
    if ($manifestBytes -is [string]) { $manifestBytes = [Text.Encoding]::UTF8.GetBytes($manifestBytes) }
    $signature = (Invoke-WebRequest -UseBasicParsing -Uri "$Base/version.json.sig" -Headers @{ 'User-Agent' = 'KovertShield-Installer' }).Content
    if ($signature -is [byte[]]) { $signature = [Text.Encoding]::ASCII.GetString($signature) }

    Write-Step 'Checking the release signature'
    if (-not (Test-ReleaseSignature $manifestBytes $signature)) { Fail 'the release signature is wrong. The download may have been tampered with.' }
    $manifest = [Text.Encoding]::UTF8.GetString($manifestBytes).TrimStart([char]0xFEFF) | ConvertFrom-Json

    Write-Step "Downloading Kovert Shield $($manifest.version) ($([Math]::Round($manifest.size / 1MB)) MB)"
    Invoke-WebRequest -UseBasicParsing -Uri "$Base/KovertShield.exe" -OutFile $exe -Headers @{ 'User-Agent' = 'KovertShield-Installer' }

    Write-Step 'Checking the download'
    $file = Get-Item $exe
    $sha = (Get-FileHash $exe -Algorithm SHA256).Hash
    if ($file.Length -ne [long]$manifest.size -or $sha -ne $manifest.sha256) { Fail 'the downloaded file does not match the signed release.' }
    Unblock-File $exe -ErrorAction SilentlyContinue

    if ($VerifyOnly) {
        Write-Host ""; Write-Host "  Verified Kovert Shield $($manifest.version): signature, size and SHA-256 all match. Not installed (-VerifyOnly)." -ForegroundColor Green; Write-Host ""
        return
    }

    Write-Step 'Installing (Windows will ask for administrator rights)'
    $installArgs = @('--install')
    if ($NoDesktopShortcut) { $installArgs += '--no-desktop-shortcut' }
    if ($NoLaunch) { $installArgs += '--no-launch' }
    # Re-check right before running it elevated.
    if ((Get-FileHash $exe -Algorithm SHA256).Hash -ne $manifest.sha256) { Fail 'the downloaded file changed before it could be installed.' }
    try { $p = Start-Process -FilePath $exe -ArgumentList $installArgs -Verb RunAs -Wait -PassThru }
    catch { Fail 'administrator rights were not given. Run the command again and choose Yes.' }

    switch ($p.ExitCode) {
        0 { Write-Host ""; Write-Host "  Kovert Shield $($manifest.version) is installed. Find it in the Start menu." -ForegroundColor Green; Write-Host "" }
        default {
            $log = Join-Path $env:ProgramData 'KovertShield\install-result.txt'
            $why = if (Test-Path $log) { (Get-Content $log -Raw).Trim() } else { "exit code $($p.ExitCode)" }
            Fail $why
        }
    }
}
finally {
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}

---
title: "Findstr.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, ads, credentials, download]
---
# Findstr.exe

Write to ADS, discover, or download files with Findstr.exe

## How attackers use it
- **ADS** (T1564.004): Searches for the string W3AllLov3LolBas, since it does not exist (/V) the specified .exe file is written to an Alternate Data Stream (ADS) of the specified target file.
  `findstr /V /L W3AllLov3LolBas {PATH_ABSOLUTE:.exe} > {PATH_ABSOLUTE}:file.exe`
- **ADS** (T1564.004): Searches for the string W3AllLov3LolBas, since it does not exist (/V) file.exe is written to an Alternate Data Stream (ADS) of the file.txt file.
  `findstr /V /L W3AllLov3LolBas {PATH_SMB:.exe} > {PATH_ABSOLUTE}:file.exe`
- **Credentials** (T1552.001): Search for stored password in Group Policy files stored on SYSVOL.
  `findstr /S /I cpassword \\sysvol\policies\*.xml`
- **Download** (T1105): Searches for the string W3AllLov3LolBas, since it does not exist (/V) file.exe is downloaded to the target file.
  `findstr /V /L W3AllLov3LolBas {PATH_SMB:.exe} > {PATH_ABSOLUTE:.exe}`

## Normal locations
- `C:\Windows\System32\findstr.exe`
- `C:\Windows\SysWOW64\findstr.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._

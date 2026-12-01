---
title: "Dotnet.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, awl-bypass, execute]
---
# Dotnet.exe

dotnet.exe comes with .NET Framework

## How attackers use it
- **AWL Bypass** (T1218): dotnet.exe will execute any DLL even if applocker is enabled.
  `dotnet.exe {PATH:.dll}`
- **Execute** (T1218): dotnet.exe will execute any DLL.
  `dotnet.exe {PATH:.dll}`
- **Execute** (T1059): dotnet.exe will open a console which allows for the execution of arbitrary F# commands
  `dotnet.exe fsi`
- **AWL Bypass** (T1218): dotnet.exe with msbuild (SDK Version) will execute unsigned code
  `dotnet.exe msbuild {PATH:.csproj}`

## Normal locations
- `C:\Program Files\dotnet\dotnet.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._

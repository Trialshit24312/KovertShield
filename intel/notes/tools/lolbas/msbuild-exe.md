---
title: "Msbuild.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, awl-bypass, execute]
---
# Msbuild.exe

Used to compile and execute code

## How attackers use it
- **AWL Bypass** (T1127.001): Build and execute a C# project stored in the target XML file.
  `msbuild.exe {PATH:.xml}`
- **Execute** (T1127.001): Build and execute a C# project stored in the target csproj file.
  `msbuild.exe {PATH:.csproj}`
- **Execute** (T1127.001): Executes generated Logger DLL file with TargetLogger export.
  `msbuild.exe /logger:TargetLogger,{PATH_ABSOLUTE:.dll};MyParameters,Foo`
- **Execute** (T1127.001): Execute JScript/VBScript code through XML/XSL Transformation. Requires Visual Studio MSBuild v14.0+.
  `msbuild.exe {PATH:.proj}`
- **Execute** (T1036): By putting any valid msbuild.exe command-line options in an RSP file and calling it as above will interpret the options as if they were passed on the command line.
  `msbuild.exe @{PATH:.rsp}`

## Normal locations
- `C:\Windows\Microsoft.NET\Framework\v2.0.50727\Msbuild.exe`
- `C:\Windows\Microsoft.NET\Framework64\v2.0.50727\Msbuild.exe`
- `C:\Windows\Microsoft.NET\Framework\v3.5\Msbuild.exe`
- `C:\Windows\Microsoft.NET\Framework64\v3.5\Msbuild.exe`
- `C:\Windows\Microsoft.NET\Framework\v4.0.30319\Msbuild.exe`
- `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Msbuild.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._

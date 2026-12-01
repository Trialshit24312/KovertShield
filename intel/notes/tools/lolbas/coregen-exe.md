---
title: "coregen.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, awl-bypass, execute]
---
# coregen.exe

Binary coregen.exe (Microsoft CoreCLR Native Image Generator) loads exported function GetCLRRuntimeHost from coreclr.dll or from .DLL in arbitrary path. Coregen is located within "C:\Program Files (x86)\Microsoft Silverlight\5.1.50918.0\" or another version of Silverlight. Coregen is signed by Microsoft and bundled with Microsoft Silverlight.

## How attackers use it
- **Execute** (T1055): Loads the target .DLL in arbitrary path specified with /L.
  `coregen.exe /L {PATH_ABSOLUTE:.dll} dummy_assembly_name`
- **Execute** (T1055): Loads the coreclr.dll in the corgen.exe directory (e.g. C:\Program Files\Microsoft Silverlight\5.1.50918.0).
  `coregen.exe dummy_assembly_name`
- **AWL Bypass** (T1218): Loads the target .DLL in arbitrary path specified with /L. Since binary is signed it can also be used to bypass application whitelisting solutions.
  `coregen.exe /L {PATH_ABSOLUTE:.dll} dummy_assembly_name`

## Normal locations
- `C:\Program Files\Microsoft Silverlight\5.1.50918.0\coregen.exe`
- `C:\Program Files (x86)\Microsoft Silverlight\5.1.50918.0\coregen.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._

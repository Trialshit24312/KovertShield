---
title: "VcxprojReader.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# VcxprojReader.exe

Microsoft Visual Studio C++ design-time project reader used to evaluate project data and design-time build targets.

## How attackers use it
- **Execute** (T1127): Loads caller-controlled MSBuild XML and executes a redefined design-time target, such as GetProjectDirectories. CodeTaskFactory can compile and execute inline C# inside VcxprojReader.exe, while an Exec task can launch a child process. No payload DLL, signing, or host relocation is required; the input extension is not enforced and MOTW on the tested XML was ignored on this CLI path.
  `VcxprojReader.exe /DataBase:x /WriteProjectData /WriteDynamicConfigData "/p:Configuration=Debug;Platform=x64" "{PATH_ABSOLUTE:.csproj}"`

## Normal locations
- `C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\IDE\VcxprojReader.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._

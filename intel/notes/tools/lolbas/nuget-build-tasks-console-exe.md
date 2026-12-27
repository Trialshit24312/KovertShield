---
title: "NuGet.Build.Tasks.Console.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# NuGet.Build.Tasks.Console.exe

Microsoft NuGet static-graph restore console used to evaluate project dependency graphs during restore; included with Visual Studio.

## How attackers use it
- **Execute** (T1127): The caller-controlled project defines `_CollectRestoreInputs`, or attaches a target with `BeforeTargets="_CollectRestoreInputs"`, and uses` RoslynCodeTaskFactory` or `CodeTaskFactory` to compile and execute inline C# inside `NuGet.Build.Tasks.Console.exe`.
  `NuGet.Build.Tasks.Console.exe "RestoreRecursive=false" "C:\Program Files\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe" "{PATH_ABSOLUTE:.csproj}" "TargetFramework=net472"`

## Normal locations
- `C:\Program Files\Microsoft Visual Studio\<version>\Community\Common7\IDE\CommonExtensions\Microsoft\NuGet\NuGet.Build.Tasks.Console.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._

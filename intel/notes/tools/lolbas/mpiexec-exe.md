---
title: "Mpiexec.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Mpiexec.exe

Command-line tool for running Message Passing Interface (MPI) applications.

## How attackers use it
- **Execute** (T1127): Executes a command via MPI command-line tool.
  `mpiexec.exe {CMD}`

## Normal locations
- `C:\Program Files\Microsoft MPI\Bin\mpiexec.exe`
- `C:\Program Files (x86)\Microsoft MPI\Bin\mpiexec.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._

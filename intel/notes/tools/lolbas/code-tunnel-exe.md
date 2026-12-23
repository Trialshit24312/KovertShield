---
title: "code-tunnel.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# code-tunnel.exe

Visual Studio Code tunnel executable

## How attackers use it
- **Execute** (T1127): The CLI delegates editor commands to the installation it is configured to use, and `--install-dir` makes it accept any directory. The directory only has to contain `bin\code.cmd` - no other file is needed, and the script is not signed or validated. The choice is written to `%USERPROFILE%\.vscode\cli\versions.json` as the path of that script, so it survives and every later editor-delegating invocation of the CLI runs it again. Any argument that is passed through to the editor triggers it, for example a file path to open, `ext list` or `ext install`.
  `code-tunnel.exe version use stable --install-dir {PATH_ABSOLUTE:folder}
code-tunnel.exe ext list`

## Normal locations
- `C:\Program Files\Microsoft VS Code\bin\code-tunnel.exe`
- `C:\Users\<username>\AppData\Local\Programs\Microsoft VS Code\bin\code-tunnel.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._

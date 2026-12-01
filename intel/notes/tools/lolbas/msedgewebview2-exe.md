---
title: "msedgewebview2.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# msedgewebview2.exe

msedgewebview2.exe is the executable file for Microsoft Edge WebView2, which is a web browser control used by applications to display web content.

## How attackers use it
- **Execute** (T1218.015): This command launches the Microsoft Edge WebView2 browser control without sandboxing and will spawn the specified executable as its subprocess.
  `msedgewebview2.exe --no-sandbox --browser-subprocess-path="{PATH_ABSOLUTE:.exe}"`
- **Execute** (T1218.015): This command launches the Microsoft Edge WebView2 browser control without sandboxing and will spawn the specified command as its subprocess.
  `msedgewebview2.exe --utility-cmd-prefix="{CMD}"`
- **Execute** (T1218.015): This command launches the Microsoft Edge WebView2 browser control without sandboxing and will spawn the specified command as its subprocess.
  `msedgewebview2.exe --disable-gpu-sandbox --gpu-launcher="{CMD}"`
- **Execute** (T1218.015): This command launches the Microsoft Edge WebView2 browser control without sandboxing and will spawn the specified command as its subprocess.
  `msedgewebview2.exe --no-sandbox --renderer-cmd-prefix="{CMD}"`

## Normal locations
- `C:\Program Files (x86)\Microsoft\Edge\Application\114.0.1823.43\msedgewebview2.exe`
- `C:\Program Files (x86)\Microsoft\EdgeWebView\Application\131.0.2903.70\msedgewebview2.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._

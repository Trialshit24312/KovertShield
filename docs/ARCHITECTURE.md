# Architecture

## Today (v1.0.x)

```
KovertShield.exe  (one process, runs as administrator)
├─ UI: App, MainWindow, Views/*, ViewModels/*, Controls, Themes        (WPF, MVVM, ObservableBase/RelayCommand)
├─ Core/Scanning: ScanEngine → 13 IScanModule phases → Finding (+ FixAction)
│    FileAnalyzer / ArchiveInspector → FileEvidence → Signals → Score (Analysis.cs: KnownLocations, damping)
├─ Core/Guard: KovertGuard (watchers + polling loops → GuardEvent), WebShield (hosts file)
├─ Core/Security: KovertIntel + DataIntel (rules, notes, hashes, drivers, extensions, C2), SafeOps (every destructive
│    action) → RecoveryVault (zip per transaction, XOR-scrambled, undo), Defender, AppFirewall, FileTrust (Authenticode)
├─ Core/Native: P/Invoke (process, SecureFile handle-based delete/move, TCP table)
├─ Core/Tuning: tweaks, optimizer/cleanup
├─ Core/AppUpdater: GitHub "latest" release → SHA-256 → swap exe
└─ Core/SelfTest: --selftest / --fp-audit / --update-test / --screenshots (run by CI)

Data: C:\ProgramData\KovertShield\{Vault,Logs,Intel,State,Temp}   — locked to SYSTEM/Administrators at startup
Intel source: this repo's intel/ folder, rebuilt every 6 h by .github/workflows/intel.yml
```

Strengths: every destructive action goes through `SafeOps` and is undoable. Detection results carry human explanations.
The CI exercises the real binary on Windows: self-tests, Defender scan of our own build, false-positive audit, update test.

Weaknesses: everything is elevated. There is no separation between UI and privileged work. All tests live inside the product
binary. `KovertGuard` is a large class mixing concerns.

## Target (2.0)

```
Kovert UI (unelevated WPF)  ──named pipe, typed requests, caller check──▶  Kovert Service (LocalSystem)
                                                                          ├─ Kovert Guard   (monitoring loops, one scheduler, bounded queues)
                                                                          ├─ Kovert Detect  (scan orchestration, scoring, FP handling)
                                                                          ├─ Kovert Analyze (static file analysis; low-privilege worker process)
                                                                          ├─ Kovert Intel   (signed datasets, freshness, expiry)
                                                                          ├─ Kovert Vault   (AES-256-GCM, verified restore, retention)
                                                                          ├─ Kovert Network (connections v4/v6, firewall audit, history)
                                                                          └─ Kovert Health  (Defender, firewall, updates, protection coverage)
Shared library: Kovert.Core (config, logging/audit events, result types)    Tests: tests/Kovert.*.Tests (xUnit)
```

Migration is incremental. First, extract `Core/*` into class libraries without behaviour changes, and add xUnit around them.
Then introduce the service host and move privileged operations behind IPC one feature at a time. The UI drops elevation last.

# Technical debt

| Item | Where | Impact | Plan |
|---|---|---|---|
| No unit/integration test project; tests live in the product (`Core/SelfTest.cs`, 33 checks) | `Core/SelfTest.cs` | Slow feedback (Windows CI only), test code ships to users | `tests/` xUnit project for Detect/Intel/Vault logic that runs anywhere; keep self-tests for Windows-only behaviour |
| Single elevated process | whole app | Security (F-10) and testability | Service + UI split (milestone 2) |
| `KovertGuard.cs` is 920+ lines | `Core/Guard` | Hard to reason about health/lifecycle | Split into watchers, scheduler, evaluator, actions |
| Independent polling loops | `KovertGuard.WatchLoopAsync`, `StartupLoopAsync` | No shared backpressure or health | One scheduler with per-task intervals and health |
| `Finding` vs `GuardEvent` overlap | `Core/Scanning/ScanModel.cs`, `Core/Guard` | Duplicate mapping code | `Detection` exists (milestone 3) and both map to it for the log and IPC; the UI still binds to the two view types |
| 79 empty `catch { }` | many | Silent failures | Classify and log |
| XOR vault scrambling, unverified restore | `RecoveryVault.cs` | Integrity (F-09) | AES-GCM + verify |
| ~~No hash/result cache~~ | `FileCache` | — | Done (milestone 3): hash + signature keyed on a USN-backed file stamp; scores are recomputed because they depend on intel |
| ~~IPv4-only TCP table~~ | `DataIntel.cs`, `NativeMethods.cs` | — | Done (milestone 3) |
| Old dependency `NvAPIWrapper.Net 0.8.1.101` | csproj | Unmaintained native wrapper | Confirm use; replace or isolate |
| Python `tools/__pycache__` committed | repo | Noise in diffs | `.gitignore` it |

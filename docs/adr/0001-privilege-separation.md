# ADR 0001 — Privilege separation: Kovert Service + unelevated UI

Status: accepted (2026-12-02). Implemented in stages; stage 2.1 landed first.

## Problem
Everything (UI, parsing untrusted files, monitoring, remediation, updates) runs in one elevated process (AUDIT F-10).
A bug anywhere becomes administrator code execution. Real-time protection also dies with the window, and any program
running as the user can simply kill it.

## Decision
- **One executable, two roles.** `KovertShield.exe --service` runs as the Windows service **KovertShield** (LocalSystem, automatic start,
  restart on failure) from `C:\Program Files\Kovert Shield`. Without that flag the same exe is the desktop UI.
  Reason: a single signed artifact, one updater, one test pipeline.
- **IPC.** Named pipe `\\.\pipe\KovertShield`, newline-delimited JSON, 64 KB message cap, 15 s idle timeout.
- **Pipe DACL.** SYSTEM and Administrators get full control. Interactive users get read/write. NETWORK is denied, so no remote access.
- **Caller check on every connection.**
  - The client's process image must have the same SHA-256 as the service's own exe, so other programs are refused.
  - The caller's user SID is read via pipe impersonation and logged.
- **Allow-listed commands only, never paths.**
  - The UI can't say "delete C:\…". It can only say "act on event 42", and event 42 is something the service itself detected,
    with its fix decided inside the service.
  - Scans and fixes follow the same rule (by finding ID) once they move.
- **Audit log.** Every accepted or rejected connection and every privileged action is written to
  `ProgramData\KovertShield\Logs\audit-*.jsonl` (admin-only folder).
- **No new packages.** The service host uses `System.ServiceProcess.ServiceController` (Microsoft) for `ServiceBase`.

## Trade-offs
- **Hash check vs. code signing.** Same-hash client verification is simpler than code-signing checks, but a newer UI build must
  first install itself into Program Files (which restarts the service) before it can talk to the service. Older or other builds
  fall back to the current in-process mode.
- **Same-user malware.** Malware running as the user can still inject into the UI process and send allowed commands. It
  can't send arbitrary ones, because the service validates everything and only acts on its own findings.
- **Session 0.** The service runs in session 0, so per-user work (clipboard, each user's Downloads, HKCU) has to be done per
  profile or by the UI agent. That is why the monitors move in stages.

## Stages
- **2.1** (done 2026-12-02, verified in CI: install, run as SYSTEM, pipe refuses other programs and unknown commands, audit log):
  - Service host, install/uninstall/restart, secure pipe, caller verification, audit log.
  - System-wide monitors in the service: C2 connections, new kernel drivers, Defender real-time off, Defender exclusions.
    Their events are relayed to the UI and acted on by ID.
  - The UI's Guard skips those checks while the service runs. Updates restart the service.
- **2.2** (done 2026-12-02, verified in CI: the SYSTEM service caught and quarantined a dangerous file dropped into the user's Downloads):
  - The service watches every profile's Downloads, Desktop, Startup and AppData, plus HKLM and each loaded HKU hive's Run keys.
  - Process-start monitoring moves to the service.
  - The UI keeps only the paste/Run-box agent and forwards events.
- **2.3** (done 2026-12-02, verified in CI: a scan in the service found the planted file, fixed it by finding ID and restored it through the service):
  - Scans run in the service for the calling user. The UI requests scans and fixes by finding ID. Vault restore, delete and purge go through the service.
  - Callers are identified from the client process's token, not by impersonation (impersonation tokens leaked onto thread-pool threads).
- **2.4** (done 2026-12-02):
  - Web Shield, firewall blocks, junk cleanup, machine-wide tweaks and updates are service commands, named by ID.
  - Per-user/session work stays in the app: mouse, display, NVIDIA and HKCU tweaks, Store app and program removal.
  - Command tiers: Read (any verified copy), Change (installed copy), Reduce (installed copy running as administrator).
  - Restores write with the caller's token.
- **2.5** (done 2026-12-03, verified in CI with a basic-user token):
  - The UI manifest is `asInvoker`. With the service installed the app runs as the user; without it, it asks for administrator rights at startup.
  - Protection-lowering commands from a non-elevated caller go through a manifest-elevated helper (`KovertShield.Elevate.exe`).
  - Session-bound features that still need administrator offer to restart elevated.

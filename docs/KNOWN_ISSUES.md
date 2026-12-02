# Known issues

- **Open security findings:** F-10 (privilege separation, milestone 2), F-13 (IPv6) and F-14 (empty catches). See `AUDIT_REPORT.md`.
- **New releases need the `UPDATE_SIGNING_KEY` secret.** Without it CI refuses to publish, and the app ignores unsigned updates and unsigned intel.
- **Vault commit timing:** a quarantined file is deleted once its encrypted copy is written into the backup zip. The zip itself is finalised when the action finishes, so a crash in between could lose that backup. Writing each item as a standalone verified file is planned (milestone 3).
- **Program Files copy stays after turning "Start with Windows" off.** It's harmless, and it updates itself while it runs.
- **Vault key:** if `C:\ProgramData\KovertShield\State\vault.key` is deleted, encrypted backups can't be restored. Backups made before this version are unaffected.
- **Builds about v1.0.22 – v1.0.29** crashed on launch (update-banner binding). Users on those builds must download the latest release once by hand.
- **"Block and remove" on a malicious extension** writes a browser policy. The browser then shows "Managed by your organization".
- **Vulnerable-driver findings** (e.g. MSI Afterburner's RTCore64.sys) are real risks, but they come from legitimate apps. Updating the app is usually the right fix, not disabling the driver.
- **Kovert Guard**'s file-watcher overflow under heavy disk activity is logged but not shown in the UI (F-11).

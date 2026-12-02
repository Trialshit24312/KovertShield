# Known issues

- **Open security findings** F-04, F-05, F-08, F-09, F-10, F-11, F-13 and F-14 (see `AUDIT_REPORT.md`).
- **Builds about v1.0.22 – v1.0.29** crashed on launch (update-banner binding). Users on those builds must download the latest release once by hand.
- **"Block and remove" on a malicious extension** writes a browser policy. The browser then shows "Managed by your organization".
- **Vulnerable-driver findings** (e.g. MSI Afterburner's RTCore64.sys) are real risks, but they come from legitimate apps. Updating the app is usually the right fix, not disabling the driver.
- **Kovert Guard**'s file-watcher overflow under heavy disk activity is logged but not shown in the UI (F-11).

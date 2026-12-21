# IR-000: Suspicious svchost.exe (Rule 61618) – False Positive

| Field | Value |
|---|---|
| Report ID | IR-000 |
| Date | 7 Dec 2026 |
| Host | WIN-ENDPOINT (Windows 10) |
| Alert | Rule 61618, level 12, MITRE T1055 (Process Injection) |
| Verdict | False positive |

## 1. Summary
Shortly after Sysmon was installed, Wazuh raised a level-12 alert for a "suspicious" `svchost.exe`. Investigation showed it was the genuine Windows process, flagged only because its parent process was unknown to Sysmon.

## 2. Evidence
- Image: `C:\Windows\System32\svchost.exe` (correct location)
- OriginalFileName: `svchost.exe`, Product: Microsoft Windows Operating System
- Integrity level: System
- Parent process GUID unknown (all zeros), parent PID 608

## 3. Verification
- PID 608 is `services.exe`, the normal parent of `svchost.exe`.
- `svchost.exe` Authenticode signature: Valid.

## 4. Root cause
`services.exe` started before Sysmon was installed, so Sysmon had no record of the parent process. The rule fired because the parent was unknown.

## 5. Verdict and lesson
False positive – no action needed. Alerts right after installing Sysmon can be noisy: always check the process path, signature and parent before escalating.

## 6. Evidence
| Screenshot | Shows |
|---|---|
| `05_ir000_alert_evidence.png` | Alert details |
| `06_ir000_alert_mitre.png` | MITRE mapping |
| `07_ir000_alert_verification.png` | Parent process and signature check |

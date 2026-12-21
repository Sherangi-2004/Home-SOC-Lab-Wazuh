# IR-002: Base64-Encoded PowerShell Execution

| Field | Value |
|---|---|
| Report ID | IR-002 |
| Date | 20 Dec 2026 |
| Severity | High (by rule level) |
| Verdict | True positive (simulated, harmless payload) |
| MITRE ATT&CK | T1059.001 PowerShell (Execution) |
| Detected by | Wazuh rule 92057 (built-in), from Sysmon Event ID 1 |

## 1. Summary
A PowerShell session on the Windows endpoint started a second PowerShell process with a Base64-encoded command. Wazuh raised rule 92057 (level 12). The decoded command only printed a test message.

## 2. Environment
| Host | Role | IP |
|---|---|---|
| WIN-ENDPOINT | Windows 10 Pro endpoint with Sysmon and the Wazuh agent | 10.10.10.4 |
| ubuntu-os | Wazuh server | 10.10.10.10 |

## 3. Attack simulation
Run as standard user `labuser01` (not administrator):
```powershell
$cmd = "Write-Output 'SOC lab test'"
$bytes = [Text.Encoding]::Unicode.GetBytes($cmd)
$enc = [Convert]::ToBase64String($bytes)
powershell.exe -EncodedCommand $enc
```
Output: `SOC lab test`. Attackers use the same technique to hide what a command does, such as downloading malware.

## 4. Timeline (UTC)
| Time | Event |
|---|---|
| 20 Dec 2026 21:23:45 | `powershell.exe -EncodedCommand VwByAGkA...` started by `powershell.exe` |
| 21:23:45 | Rule 92057 fires (level 12) |

## 5. Detection
| Rule ID | Level | Description |
|---|---|---|
| 92057 | 12 | Powershell.exe spawned a powershell process which executed a base64 encoded command |

Key fields:
- `commandLine`: `powershell.exe -EncodedCommand VwByAGkAdABlAC0A...`
- `parentCommandLine`: `powershell.exe`
- `user`: `labuser01`, `integrityLevel`: Medium (not elevated)
- `hashes`: genuine Microsoft `powershell.exe` (Living off the Land)
- MITRE: T1059.001, tactic Execution

## 6. Analysis
- Decoding the Base64 string gives `Write-Output 'SOC lab test'`, so the payload is harmless.
- In a real incident the analyst should always decode the string, then check what the process did next (network connections, files written, child processes).
- A level-15 alert (rule 92213) fired in the same second. It was investigated separately and found to be a false positive (see FP-001).

## 7. Response and recommendations
- Decode and review every encoded PowerShell command.
- Enable PowerShell Script Block Logging (Event ID 4104) to record the decoded script.
- Consider Constrained Language Mode or application control for standard users.

## 8. Evidence
| Screenshot | Shows |
|---|---|
| `17_attack_encoded_ps.png` | Encoded string and its output |
| `18_alert_92057.png` | The 92057 alert among endpoint alerts |
| `19_alert_92057_details.png` | Command line, parent process, user, hashes |
| `20_alert_92057_mitre.png` | MITRE mapping (T1059.001) |

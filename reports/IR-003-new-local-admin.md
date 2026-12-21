# IR-003: New Local User Added to the Administrators Group

| Field | Value |
|---|---|
| Report ID | IR-003 |
| Date | 20 Dec 2026 |
| Severity | High |
| Verdict | True positive (simulated; account removed afterwards) |
| MITRE ATT&CK | T1136.001 Create Account: Local Account; T1098 Account Manipulation |
| Detected by | Wazuh rules 60109, 60170, 60154, 60111 (built-in) |

## 1. Summary
A new local account (`soctest`) was created on the Windows endpoint and added to the local Administrators group. Wazuh detected the account creation (rule 60109) and the Administrators group change (rule 60154, level 12). The account was deleted afterwards, which was also detected (rule 60111).

## 2. Attack simulation
From an elevated PowerShell on WIN-ENDPOINT:
```powershell
net user soctest * /add                       # password typed at a hidden prompt
net localgroup Administrators soctest /add
net localgroup Administrators                 # check membership
```
The first attempt to add the user to the group failed because of a typing error (`soctest/add`). Only the corrected command changed the group, and only that change was alerted.

Clean-up:
```powershell
net user soctest /delete
```

## 3. Timeline (UTC)
| Time | Rule | Event |
|---|---|---|
| 20 Dec 2026 21:40:58 | 60109 | User account `soctest` created (Event ID 4720) |
| 21:40:58 | 60170 | `soctest` added to the default Users group (automatic) |
| 21:44:48 | 60154 | `soctest` added to Administrators (Event ID 4732) |
| 21:50:46 | 60111 | `soctest` deleted (Event ID 4726) |
| ~21:51:00 | 92031 / 92033 | Discovery: `net localgroup Administrators` run from PowerShell |

## 4. Detection
| Rule ID | Level | Description |
|---|---|---|
| 60109 | 8 | User account enabled or created |
| 60170 | 5 | Users Group Changed |
| 60154 | 12 | Administrators Group Changed |
| 60111 | 8 | User account disabled or deleted |

## 5. Analysis
- Creating an account and making it an administrator within minutes is a common persistence and privilege-escalation pattern.
- The creating account was `labuser01`. In a real case, check how that account was used and whether it was compromised.
- Deleting the account did not hide the activity: create, promote and delete are all recorded in the SIEM.

## 6. Response and recommendations
- Treat any unexpected addition to Administrators as high priority and confirm it with the system owner.
- Disable or remove unauthorised accounts and review what they did while active.
- Limit who can create local accounts; consider Windows LAPS for local admin passwords.

## 7. Evidence
| Screenshot | Shows |
|---|---|
| `21_attack_new_admin.png` | Commands and Administrators membership |
| `22_alerts_new_admin.png` | Alerts 60109, 60170, 60154 |
| `23_alert_user_deleted.png` | Account deletion detected after clean-up |

# IR-004: Scheduled Task Persistence, Detection Gap and Custom Rule

| Field | Value |
|---|---|
| Report ID | IR-004 |
| Date | 20 Dec 2026 |
| Severity | Medium |
| Verdict | Detection gap found and closed with custom rule 100100 |
| MITRE ATT&CK | T1053.005 Scheduled Task/Job: Scheduled Task (Persistence) |
| Detected by | Custom Wazuh rule 100100 (after the fix) |

## 1. Summary
A scheduled task was created on the Windows endpoint to simulate persistence. Wazuh's default rules raised no alert for it, so this was a detection gap. A custom rule was written, tested and deployed. When the attack was repeated, the new rule fired at level 10.

## 2. Attack simulation
From an elevated PowerShell on WIN-ENDPOINT (harmless task, set for 23:59 and deleted before it ran):
```powershell
schtasks /create /tn "SOCLabTest" /tr "cmd.exe /c echo SOC lab test" /sc daily /st 23:59
schtasks /query  /tn "SOCLabTest"
schtasks /delete /tn "SOCLabTest" /f
```

## 3. First run: no detection
- Created at about 21:55 UTC on 20 Dec 2026.
- Alerts from WIN-ENDPOINT at that time contained nothing about the scheduled task.
- The only high-level alert at that moment (rule 92213, level 15) turned out to be an unrelated false positive (see FP-001).

## 4. Custom rule
Added to `/var/ossec/etc/rules/local_rules.xml` on the Wazuh server (backup kept as `local_rules.xml.bak`):
```xml
<group name="local,sysmon,persistence,">
  <rule id="100100" level="10">
    <if_group>sysmon_event1</if_group>
    <field name="win.eventdata.originalFileName" type="pcre2">(?i)^schtasks\.exe$</field>
    <field name="win.eventdata.commandLine" type="pcre2">(?i)/create</field>
    <description>Scheduled task created with schtasks.exe - possible persistence</description>
    <mitre>
      <id>T1053.005</id>
    </mitre>
  </rule>
</group>
```
How it works:
- Only looks at Sysmon Event ID 1 (process creation).
- Matches on `OriginalFileName`, which still identifies `schtasks.exe` if the file is renamed.
- Requires `/create`, so querying or deleting tasks does not alert.

Deployment:
```bash
sudo /var/ossec/bin/wazuh-analysisd -t && echo "RULES OK"
sudo systemctl restart wazuh-manager
```

## 5. Validation: second run
| Time (UTC) | Event |
|---|---|
| 20 Dec 2026 22:46:48 | Task created again; rule 100100 fires (level 10, T1053.005) |

Key fields:
- `commandLine`: `schtasks.exe /create /tn SOCLABTEST /tr "cmd.exe /c echo soc lab test" /sc daily /st 23:59`
- `originalFileName`: `schtasks.exe`; `parentCommandLine`: `powershell.exe`
- `integrityLevel`: High (elevated)

## 6. Limitations
- Tasks created another way (Task Scheduler GUI, PowerShell `Register-ScheduledTask`, COM/WMI) do not start `schtasks.exe` and are not caught by this rule.
- Administrators and software installers create tasks legitimately, so tuning would be needed in a real environment.
- Next improvements: Windows Event ID 4698 (requires "Audit Other Object Access Events") and Sysmon registry events under `...\Schedule\TaskCache\Tree`.

## 7. Evidence
| Screenshot | Shows |
|---|---|
| `24_attack_schtask.png` | Task creation and query (add if available) |
| `26_custom_rule.png` | Rule 100100 in `local_rules.xml` |
| `27_alert_100100.png` | The new alert firing |
| `28_alert_100100_details.png` | Command line and process details |

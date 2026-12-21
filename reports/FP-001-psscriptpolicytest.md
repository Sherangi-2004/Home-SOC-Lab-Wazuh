# FP-001: "Executable File Dropped in Malware Folder" (Rule 92213) – False Positive

| Field | Value |
|---|---|
| Report ID | FP-001 |
| Date | 20 Dec 2026 |
| Alert | Rule 92213, level 15: Executable file dropped in folder commonly used by malware |
| Verdict | False positive (normal PowerShell behaviour) |

## 1. Summary
Rule 92213 fired several times on WIN-ENDPOINT, including at the exact moments PowerShell was started for IR-002 and IR-004. Investigation showed the file was a temporary test script that PowerShell itself writes every time it starts.

## 2. Evidence
| Field | Value |
|---|---|
| Sysmon Event ID | 11 (FileCreate) |
| `image` (process) | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| `targetFilename` | `C:\Users\labuser01\AppData\Local\Temp\__PSScriptPolicyTest_<random>.ps1` |
| `user` | `labuser01` |
| `utcTime` | 2026-12-20 21:55:33 (also seen at 21:23:45) |

## 3. Analysis
- When PowerShell starts, it writes a small `__PSScriptPolicyTest_*.ps1` file to the user's Temp folder to check the script execution policy, then deletes it.
- The file is created by the genuine Microsoft `powershell.exe`, has no harmful content and appears every time PowerShell launches.
- Rule 92213 matches any `.ps1` created in Temp, which is why this normal behaviour looks like malware.

## 4. Verdict
False positive. No action needed on the endpoint.

## 5. Tuning recommendation
Add a child rule that lowers the alert only for this exact file pattern created by `powershell.exe`, so real script drops in Temp are still caught. Example (not deployed in this lab):
```xml
<group name="local,sysmon,">
  <rule id="100101" level="0">
    <if_sid>92213</if_sid>
    <field name="win.eventdata.image" type="pcre2">(?i)\\WindowsPowerShell\\v1\.0\\powershell\.exe$</field>
    <field name="win.eventdata.targetFilename" type="pcre2">(?i)\\__PSScriptPolicyTest_[a-z0-9]+\.[a-z0-9]+\.ps1$</field>
    <description>Suppressed: PowerShell execution-policy test file (known false positive)</description>
  </rule>
</group>
```

## 6. Evidence
| Screenshot | Shows |
|---|---|
| `25_fp_92213_details.png` | Alert details with process, file path and time |

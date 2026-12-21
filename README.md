# 🛡️ Home SOC Lab: Wazuh SIEM, Sysmon and Attack Detection

A home Security Operations Center (SOC) lab built with **Wazuh SIEM**, a **Windows 10 endpoint with Sysmon** and a **Kali Linux attacker**, all in an isolated VirtualBox network. I simulated four common attacks, investigated the alerts like a SOC analyst, found and closed a detection gap with a **custom Wazuh rule**, and documented every case as an incident report.

> ⚠️ Every attack was run only inside this isolated lab, against machines I own, with harmless payloads. Nothing here should be run against systems you are not authorised to test.

---

## 📊 Results at a glance

| # | Attack simulated | MITRE ATT&CK | Detected by | Level | Report |
|---|---|---|---|---|---|
| 1 | SSH brute force (Hydra) | T1110 Brute Force | Rules 5710 ×16, **5712** | 10 | [IR-001](reports/IR-001-ssh-brute-force.md) |
| 2 | Base64-encoded PowerShell | T1059.001 PowerShell | Rule **92057** | 12 | [IR-002](reports/IR-002-encoded-powershell.md) |
| 3 | New local user added to Administrators | T1136.001, T1098 | Rules 60109, **60154**, 60111 | 12 | [IR-003](reports/IR-003-new-local-admin.md) |
| 4 | Scheduled task persistence | T1053.005 Scheduled Task | ❌ No default alert → ✅ **custom rule 100100** | 10 | [IR-004](reports/IR-004-scheduled-task-and-custom-rule.md) |

**Alert triage:** two high-severity alerts were investigated and closed as **false positives** with evidence: [IR-000](reports/IR-000-svchost-false-positive.md) (rule 61618, level 12) and [FP-001](reports/FP-001-psscriptpolicytest.md) (rule 92213, level 15).

---

## 🏗️ Lab architecture

```mermaid
flowchart LR
    subgraph SOCLAB["Isolated VirtualBox NAT Network: SOCLAB 10.10.10.0/24"]
        K["🐉 Kali Linux<br/>Attacker<br/>10.10.10.5"]
        W["🪟 Windows 10 Pro<br/>Sysmon + Wazuh agent<br/>WIN-ENDPOINT 10.10.10.4"]
        S["🛡️ Ubuntu Server<br/>Wazuh 4.14 all-in-one<br/>(manager, indexer, dashboard)<br/>10.10.10.10"]
    end
    K -- "SSH brute force (attack 1)" --> S
    W -- "Logs: Security, System, Sysmon<br/>TCP 1514 / 1515" --> S
    A["👩‍💻 Analyst<br/>Wazuh dashboard (HTTPS 443)"] --> S
```

| Component | Details |
|---|---|
| Hypervisor | VirtualBox 7.2 on a Windows 11 laptop (16 GB RAM) |
| SIEM | Wazuh 4.14 all-in-one on Ubuntu Server, static IP 10.10.10.10 |
| Endpoint | Windows 10 Pro, Sysmon v15 with the SwiftOnSecurity config, Wazuh agent `WIN-ENDPOINT` |
| Attacker | Kali Linux (Hydra) |
| Network | VirtualBox NAT Network `SOCLAB` (10.10.10.0/24), isolated from the home network |

---

## 🔧 What I did

1. **Built the lab**: installed Wazuh, enrolled the Windows agent, installed Sysmon and added the Sysmon event channel to the agent's `ossec.conf`.
2. **Triaged the first alerts**: investigated a level-12 "suspicious svchost.exe" alert and proved it was a false positive (IR-000).
3. **Hardened the SIEM server** with UFW: default-deny inbound, allowing only SSH (22), dashboard (443) and agent ports (1514/1515) from the lab subnet, then confirmed the agent and dashboard still worked.
4. **Simulated four attacks** mapped to MITRE ATT&CK and checked how Wazuh detected each one.
5. **Found a detection gap**: Wazuh raised no alert for scheduled task creation.
6. **Wrote, tested and deployed a custom rule** (100100) and re-ran the attack to prove it fires.
7. **Wrote incident reports** for every case: timeline, evidence, analysis, verdict and recommendations.

---

## 🧪 Custom detection rule (rule 100100)

```xml
<rule id="100100" level="10">
  <if_group>sysmon_event1</if_group>
  <field name="win.eventdata.originalFileName" type="pcre2">(?i)^schtasks\.exe$</field>
  <field name="win.eventdata.commandLine" type="pcre2">(?i)/create</field>
  <description>Scheduled task created with schtasks.exe - possible persistence</description>
  <mitre><id>T1053.005</id></mitre>
</rule>
```

- Uses Sysmon process-creation events (Event ID 1).
- Matches `OriginalFileName`, so a renamed `schtasks.exe` is still caught.
- Requires `/create`, so listing or deleting tasks does not alert.
- Validated with `wazuh-analysisd -t` before restarting the manager, then by repeating the attack.

Full file: [`rules/local_rules.xml`](rules/local_rules.xml) · Write-up: [IR-004](reports/IR-004-scheduled-task-and-custom-rule.md)

---

## 📸 Screenshots

**Windows endpoint connected to Wazuh (agent active, after firewall hardening)**
![Agent active](screenshots/16_agent_active_after_firewall.png)

**Attack 1: brute-force alert (rule 5712, level 10)**
![Brute force alert](screenshots/13_alert_5712_bruteforce.png)

**Attack 2: encoded PowerShell command line captured**
![Encoded PowerShell details](screenshots/19_alert_92057_details.png)

**Attack 3: user created and added to Administrators**
![New admin alerts](screenshots/22_alerts_new_admin.png)

**Attack 4: custom rule 100100 firing**
![Custom rule alert](screenshots/27_alert_100100.png)

All 24 screenshots are in [`screenshots/`](screenshots/).

---

## 📁 Repository structure

```
01-SOC-Lab/
├── README.md
├── reports/        # IR-000 … IR-004 and FP-001
├── rules/          # custom Wazuh rule (local_rules.xml)
└── screenshots/    # numbered evidence screenshots
```

---

## 💡 What I learned

- **Investigate before escalating.** Two of the highest-level alerts (levels 12 and 15) were normal Windows behaviour. Checking the process path, parent, signature and file name avoided false escalations.
- **Default rules have gaps.** Scheduled task persistence was not alerted until I wrote a rule for it.
- **Validate detections.** A rule is only trusted after the attack is repeated and the alert actually fires.
- **Attackers live off the land.** PowerShell and `schtasks.exe` are genuine Microsoft tools, so detection has to look at how they are used (command line, parent process), not just what they are.
- **Time zones matter.** Each VM had a different clock; reports use UTC for a consistent timeline.

## ⚠️ Limitations

- Small lab with one endpoint and one attacker; results do not show performance at real network scale.
- Attacks were simple simulations with harmless payloads.
- Rule 100100 only catches tasks created with `schtasks.exe`, not the Task Scheduler GUI or PowerShell `Register-ScheduledTask`.
- The FP-001 tuning rule is proposed but not deployed.

## 🔮 Next steps

- Detect scheduled tasks through Event ID 4698 and Sysmon registry events as well.
- Enable PowerShell Script Block Logging (Event ID 4104).
- Configure Wazuh active response to block brute-force sources automatically.
- Add Sigma-based rules and more ATT&CK techniques.

---

**Tools:** Wazuh · Sysmon · Windows Event Logs · Kali Linux · Hydra · VirtualBox · UFW · MITRE ATT&CK

# IR-001: SSH Brute-Force Attempt Against the Wazuh Server

| Field | Value |
|---|---|
| Report ID | IR-001 |
| Date | 20 Dec 2026 |
| Severity | Medium (attempt failed) |
| Verdict | True positive (simulated attack in an isolated lab) |
| MITRE ATT&CK | T1110 Brute Force (Credential Access) |
| Detected by | Wazuh rules 5710 and 5712 (built-in) |

## 1. Summary
A burst of failed SSH logins was made against the Wazuh server (`ubuntu-os`, 10.10.10.10) from the attacker VM (10.10.10.5) using a non-existent username. Wazuh raised 16 alerts for invalid-user logins (rule 5710) and one brute-force alert (rule 5712, level 10). No password was guessed and no access was gained.

## 2. Environment
| Host | Role | IP |
|---|---|---|
| ubuntu-os | Wazuh 4.14 all-in-one server (target) | 10.10.10.10 |
| kalilin | Attacker (Kali Linux) | 10.10.10.5 |

All machines are VirtualBox VMs on an isolated NAT network (`SOCLAB`, 10.10.10.0/24).

## 3. Attack simulation
1. Confirmed the target's SSH port was reachable: `nc -zv 10.10.10.10 22`
2. Created a 10-entry list of common weak passwords (`mini-list.txt`).
3. Ran Hydra against a user that does not exist on the server:
   ```bash
   hydra -l testadmin -P ~/mini-list.txt -t 1 ssh://10.10.10.10
   ```
4. Result: `0 valid password found`.

## 4. Timeline (UTC)
| Time | Event |
|---|---|
| 20 Dec 2026 19:41 | First failed SSH logins for invalid user `testadmin` from 10.10.10.5 |
| 19:42:12 | Rule 5712 fires: brute force with a non-existent user |
| 19:42:34 | Last 5710 alert; Hydra finishes with no valid password |

## 5. Detection
| Rule ID | Level | Description | Count |
|---|---|---|---|
| 5710 | 5 | sshd: Attempt to login using a non-existent user | 16 |
| 5712 | 10 | sshd: brute force trying to get access to the system. Non existent user. | 1 |

Rule 5712 is a frequency rule: it fires after 8 matching 5710 events from the same source in a short time window.

Key fields in the 5712 alert:
- Source IP: `10.10.10.5`
- Username tried: `testadmin`
- Raw log: `Failed password for invalid user testadmin from 10.10.10.5 port 52220 ssh2`
- MITRE: T1110, tactic Credential Access

## 6. Analysis
- Many failures in under a minute from one IP, against a username that does not exist, is typical of automated password guessing.
- No `Accepted password` / successful login followed the failures, so the attempt did not succeed.

## 7. Response and recommendations
- In production: block the source IP and check for any successful login from it.
- Restrict SSH to trusted networks. Done in this lab: UFW now allows port 22 only from 10.10.10.0/24 (`15_firewall_rules.png`), and the agent stayed connected afterwards (`16_agent_active_after_firewall.png`).
- Use key-based SSH authentication and disable password login.
- Consider Wazuh active response to block IPs that trigger rule 5712 automatically.

## 8. Evidence
| Screenshot | Shows |
|---|---|
| `11_attack_hydra.png` | Hydra command running against the server |
| `12_alerts_5710.png` | 16 alerts and the attack timeline |
| `13_alert_5712_bruteforce.png` | Brute-force alert (level 10) |
| `14_alert_details.png` | Alert details: raw log with source IP, username, MITRE mapping |

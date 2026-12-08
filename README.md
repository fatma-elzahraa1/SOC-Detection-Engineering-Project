<h1 align="center">🛡️ SOC Detection Engineering Project</h1>

<p align="center">
<b>Graduation Project — Digital Egypt Pioneers Initiative (Rowad Masr Al-Raqmeya)</b><br>
Splunk · Sysmon · Sigma · Shuffle SOAR · Telegram · Streamlit · Ollama (local AI)
</p>

<p align="center">
<img src="https://img.shields.io/badge/Detection%20Rules-10-blue" alt="rules">
<img src="https://img.shields.io/badge/MITRE%20ATT%26CK-mapped-red" alt="mitre">
<img src="https://img.shields.io/badge/SIEM-Splunk-black" alt="splunk">
<img src="https://img.shields.io/badge/SOAR-Shuffle-orange" alt="shuffle">
<img src="https://img.shields.io/badge/AI-Ollama%20llama3.2-green" alt="ollama">
</p>

---

## 📌 Overview

This project is a hands-on **Security Operations Center (SOC)** detection engineering project that covers the **full detection lifecycle**:

1. **Generate** real attack telemetry in a lab environment.
2. **Write and tune** detection rules (Sigma → Splunk SPL) against that telemetry.
3. **Automate** the response: every alert is sent to Telegram and creates a tracked case.
4. **Track** cases and SOC metrics (MTTD / MTTR / SLA) in a live dashboard.
5. **Triage** alerts with a local AI assistant and written incident reports.

## 🗺️ Architecture

```
 Windows 10 VM (Sysmon)  ──logs──►  Splunk (SIEM)  ──alert webhook──►  Shuffle (SOAR)
        ▲                               │                                   │
        │ attacks                       │ saved searches                    ├──► Telegram notification
   Kali Linux VM                        ▼                                   └──► Case creation (Datastore)
                                 AI Triage Assistant                                   │
                                 (Streamlit + Ollama)                                  ▼
                                                                         Case Management Dashboard
                                                                         (MTTD / MTTR / SLA)
```

## 🧪 Lab Infrastructure

| Component | Role |
|---|---|
| **Splunk** | SIEM: log ingestion, SPL search, alerting |
| **Sysmon** | Endpoint telemetry (process creation, etc.) on the Windows host |
| **Windows 10 VM** (`DESKTOP-DI2GMCC`) | Monitored endpoint where most attacks were simulated |
| **Kali Linux VM** | Attacker host for the cross-host lateral movement test (Rule 4) |
| **Shuffle** | SOAR platform: Telegram notifications + case creation |
| **Ollama (llama3.2:1b)** | Local LLM used by the AI triage assistant |

## 🎯 Detection Rules

All 10 rules come from the official [SigmaHQ](https://github.com/SigmaHQ/sigma) repository and were translated to Splunk SPL. Each rule was validated with a **real attack simulation**, a **working Splunk detection**, and a **false-positive tuning pass**.

| # | Rule | MITRE ATT&CK | Tactic | Severity | Details |
|---|------|--------------|--------|----------|---------|
| 1 | Encoded PowerShell Execution | `T1059.001` | Execution | Medium | [Docs](01-Detection-Rules/Rule1-EncodedPowerShell/Rule1-EncodedPowerShell.md) |
| 2 | New User Created via net.exe | `T1136.001` | Persistence | High | [Docs](01-Detection-Rules/Rule2-CreateAccount-Persistence/Rule2-CreateAccount-Persistence.md) |
| 3 | Eventlog Clearing / Config Tampering | `T1070.001` | Defense Evasion | High | [Docs](01-Detection-Rules/Rule3-EventLogClear-DefenseEvasion/Rule3-EventLogClear-DefenseEvasion.md) |
| 4 | PsExec Service Start | `T1569.002` | Lateral Movement | High | [Docs](01-Detection-Rules/Rule4-PsExec-LateralMovement/Rule4-PsExec-LateralMovement.md) |
| 5 | Account/Group Discovery via net.exe | `T1087.001 / .002` | Discovery | Low | [Docs](01-Detection-Rules/Rule5-AccountDiscovery/Rule5-AccountDiscovery.md) |
| 6 | Suspicious Certutil Download | `T1105 / T1027` | Command & Control | Medium | [Docs](01-Detection-Rules/Rule6-Certutil-IngressToolTransfer/Rule6-Certutil-IngressToolTransfer.md) |
| 7 | Suspicious SYSTEM Process Creation | `T1003 / T1134` | Credential Access | High | [Docs](01-Detection-Rules/Rule7-SYSTEM-ProcessAnomaly/Rule7-SYSTEM-ProcessAnomaly.md) |
| 8 | NTFS Alternate Data Stream Execution | `T1564.004` | Defense Evasion | Medium | [Docs](01-Detection-Rules/Rule8-NTFS-AlternateDataStreams/Rule8-NTFS-AlternateDataStreams.md) |
| 9 | Hydra Brute Force Execution | `T1110 / T1110.001` | Credential Access | High | [Docs](01-Detection-Rules/Rule9-Hydra-BruteForce/Rule9-Hydra-BruteForce.md) |
| 10 | Data Staged via Compress-Archive | `T1074.001` | Collection | Low / High | [Docs](01-Detection-Rules/Rule10-DataStaged-CompressArchive/Rule10-DataStaged-CompressArchive.md) |

### 🔍 Rule evidence (click a rule to expand)

Each rule folder contains the Sigma YAML, the final SPL query, the attack simulation, tuning evidence and all screenshots.

<details>
<summary><b>Rule 1 — Encoded PowerShell Execution</b> (T1059.001)</summary>

Detects PowerShell launched with a Base64-encoded command (`-enc`), a common obfuscation trick.

- **Tactic:** Execution · **Severity:** Medium
- **Sigma source:** [proc_creation_win_powershell_encode.yml](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_powershell_encode.yml)
- **Full write-up:** [Rule1-EncodedPowerShell.md](01-Detection-Rules/Rule1-EncodedPowerShell/Rule1-EncodedPowerShell.md)

<table><tr><td align="center" valign="top"><a href="01-Detection-Rules/Rule1-EncodedPowerShell/Screenshots/06-rule1-attack-run-vm.png"><img src="01-Detection-Rules/Rule1-EncodedPowerShell/Screenshots/06-rule1-attack-run-vm.png" width="300" alt="Attack on the Windows VM"></a><br><sub>Attack on the Windows VM</sub></td><td align="center" valign="top"><a href="01-Detection-Rules/Rule1-EncodedPowerShell/Screenshots/07-rule1-splunk-detection.png"><img src="01-Detection-Rules/Rule1-EncodedPowerShell/Screenshots/07-rule1-splunk-detection.png" width="300" alt="Splunk detection"></a><br><sub>Splunk detection</sub></td><td align="center" valign="top"><a href="01-Detection-Rules/Rule1-EncodedPowerShell/Screenshots/End-to-End-SOAR-Test/04-rule1-telegram-notification.png"><img src="01-Detection-Rules/Rule1-EncodedPowerShell/Screenshots/End-to-End-SOAR-Test/04-rule1-telegram-notification.png" width="300" alt="Telegram alert"></a><br><sub>Telegram alert</sub></td></tr></table>

</details>

<details>
<summary><b>Rule 2 — New User Created via net.exe</b> (T1136.001)</summary>

Detects creation of a local backdoor account with `net user ... /add`.

- **Tactic:** Persistence · **Severity:** High
- **Sigma source:** [proc_creation_win_net_user_add.yml](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_net_user_add.yml)
- **Full write-up:** [Rule2-CreateAccount-Persistence.md](01-Detection-Rules/Rule2-CreateAccount-Persistence/Rule2-CreateAccount-Persistence.md)

<table><tr><td align="center" valign="top"><a href="01-Detection-Rules/Rule2-CreateAccount-Persistence/Screenshots/05-rule2-alert-config.png"><img src="01-Detection-Rules/Rule2-CreateAccount-Persistence/Screenshots/05-rule2-alert-config.png" width="300" alt="Alert configuration"></a><br><sub>Alert configuration</sub></td><td align="center" valign="top"><a href="01-Detection-Rules/Rule2-CreateAccount-Persistence/Screenshots/06-rule2-triggered-alert.png"><img src="01-Detection-Rules/Rule2-CreateAccount-Persistence/Screenshots/06-rule2-triggered-alert.png" width="300" alt="Triggered alert"></a><br><sub>Triggered alert</sub></td><td align="center" valign="top"><a href="01-Detection-Rules/Rule2-CreateAccount-Persistence/Screenshots/End-to-End-SOAR-Test/03-rule2-telegram-notification.png"><img src="01-Detection-Rules/Rule2-CreateAccount-Persistence/Screenshots/End-to-End-SOAR-Test/03-rule2-telegram-notification.png" width="300" alt="Telegram alert"></a><br><sub>Telegram alert</sub></td></tr></table>

</details>

<details>
<summary><b>Rule 3 — Eventlog Clearing / Config Tampering</b> (T1070.001)</summary>

Detects attackers clearing Windows event logs with `wevtutil cl` to hide their tracks.

- **Tactic:** Defense Evasion · **Severity:** High
- **Sigma source:** [proc_creation_win_susp_eventlog_clear.yml](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_eventlog_clear.yml)
- **Full write-up:** [Rule3-EventLogClear-DefenseEvasion.md](01-Detection-Rules/Rule3-EventLogClear-DefenseEvasion/Rule3-EventLogClear-DefenseEvasion.md)

<table><tr><td align="center" valign="top"><a href="01-Detection-Rules/Rule3-EventLogClear-DefenseEvasion/Screenshots/03-rule3-attack-vm.png"><img src="01-Detection-Rules/Rule3-EventLogClear-DefenseEvasion/Screenshots/03-rule3-attack-vm.png" width="300" alt="Attack on the Windows VM"></a><br><sub>Attack on the Windows VM</sub></td><td align="center" valign="top"><a href="01-Detection-Rules/Rule3-EventLogClear-DefenseEvasion/Screenshots/04-rule3-splunk-detection.png"><img src="01-Detection-Rules/Rule3-EventLogClear-DefenseEvasion/Screenshots/04-rule3-splunk-detection.png" width="300" alt="Splunk detection"></a><br><sub>Splunk detection</sub></td><td align="center" valign="top"><a href="01-Detection-Rules/Rule3-EventLogClear-DefenseEvasion/Screenshots/End-to-End-SOAR-Test/03-rule3-telegram-notification.png"><img src="01-Detection-Rules/Rule3-EventLogClear-DefenseEvasion/Screenshots/End-to-End-SOAR-Test/03-rule3-telegram-notification.png" width="300" alt="Telegram alert"></a><br><sub>Telegram alert</sub></td></tr></table>

</details>

<details>
<summary><b>Rule 4 — PsExec Service Start</b> (T1569.002)</summary>

Detects the PSEXESVC service installed on a host, as done by PsExec / Impacket during lateral movement from the Kali VM.

- **Tactic:** Lateral Movement · **Severity:** High
- **Sigma source:** [win_system_service_install_sysinternals_psexec.yml](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/service_control_manager/win_system_service_install_sysinternals_psexec.yml)
- **Full write-up:** [Rule4-PsExec-LateralMovement.md](01-Detection-Rules/Rule4-PsExec-LateralMovement/Rule4-PsExec-LateralMovement.md)

<table><tr><td align="center" valign="top"><a href="01-Detection-Rules/Rule4-PsExec-LateralMovement/Screenshots/07-rule4-splunk-detection.png"><img src="01-Detection-Rules/Rule4-PsExec-LateralMovement/Screenshots/07-rule4-splunk-detection.png" width="300" alt="Splunk detection"></a><br><sub>Splunk detection</sub></td><td align="center" valign="top"><a href="01-Detection-Rules/Rule4-PsExec-LateralMovement/Screenshots/10-rule4-triggered-alert.png"><img src="01-Detection-Rules/Rule4-PsExec-LateralMovement/Screenshots/10-rule4-triggered-alert.png" width="300" alt="Triggered alert"></a><br><sub>Triggered alert</sub></td><td align="center" valign="top"><a href="01-Detection-Rules/Rule4-PsExec-LateralMovement/Screenshots/End-to-End-SOAR-Test/03-telegram-alert-received-real.png"><img src="01-Detection-Rules/Rule4-PsExec-LateralMovement/Screenshots/End-to-End-SOAR-Test/03-telegram-alert-received-real.png" width="300" alt="Telegram alert"></a><br><sub>Telegram alert</sub></td></tr></table>

</details>

<details>
<summary><b>Rule 5 — Account/Group Discovery via net.exe</b> (T1087.001 / .002)</summary>

Detects reconnaissance of users and groups using `net group` / `net localgroup`.

- **Tactic:** Discovery · **Severity:** Low
- **Sigma source:** [proc_creation_win_net_groups_and_accounts_recon.yml](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_net_groups_and_accounts_recon.yml)
- **Full write-up:** [Rule5-AccountDiscovery.md](01-Detection-Rules/Rule5-AccountDiscovery/Rule5-AccountDiscovery.md)

<table><tr><td align="center" valign="top"><a href="01-Detection-Rules/Rule5-AccountDiscovery/Screenshots/03-rule5-attack-vm-commands.png"><img src="01-Detection-Rules/Rule5-AccountDiscovery/Screenshots/03-rule5-attack-vm-commands.png" width="300" alt="Attack on the Windows VM"></a><br><sub>Attack on the Windows VM</sub></td><td align="center" valign="top"><a href="01-Detection-Rules/Rule5-AccountDiscovery/Screenshots/04-rule5-splunk-detection.png"><img src="01-Detection-Rules/Rule5-AccountDiscovery/Screenshots/04-rule5-splunk-detection.png" width="300" alt="Splunk detection"></a><br><sub>Splunk detection</sub></td><td align="center" valign="top"><a href="01-Detection-Rules/Rule5-AccountDiscovery/Screenshots/End-to-End-SOAR-Test/03-rule5-telegram-notification.png"><img src="01-Detection-Rules/Rule5-AccountDiscovery/Screenshots/End-to-End-SOAR-Test/03-rule5-telegram-notification.png" width="300" alt="Telegram alert"></a><br><sub>Telegram alert</sub></td></tr></table>

</details>

<details>
<summary><b>Rule 6 — Suspicious Certutil Download</b> (T1105 / T1027)</summary>

Detects `certutil.exe` abused to download files from the internet.

- **Tactic:** Command & Control · **Severity:** Medium
- **Sigma source:** [proc_creation_win_certutil_download.yml](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_certutil_download.yml)
- **Full write-up:** [Rule6-Certutil-IngressToolTransfer.md](01-Detection-Rules/Rule6-Certutil-IngressToolTransfer/Rule6-Certutil-IngressToolTransfer.md)

<table><tr><td align="center" valign="top"><a href="01-Detection-Rules/Rule6-Certutil-IngressToolTransfer/Screenshots/02-rule6-certutil-url-tool.png"><img src="01-Detection-Rules/Rule6-Certutil-IngressToolTransfer/Screenshots/02-rule6-certutil-url-tool.png" width="300" alt="Attack on the Windows VM"></a><br><sub>Attack on the Windows VM</sub></td><td align="center" valign="top"><a href="01-Detection-Rules/Rule6-Certutil-IngressToolTransfer/Screenshots/04-rule6-splunk-detection.png"><img src="01-Detection-Rules/Rule6-Certutil-IngressToolTransfer/Screenshots/04-rule6-splunk-detection.png" width="300" alt="Splunk detection"></a><br><sub>Splunk detection</sub></td><td align="center" valign="top"><a href="01-Detection-Rules/Rule6-Certutil-IngressToolTransfer/Screenshots/End-to-End-SOAR-Test/03-rule6-telegram-notification.png"><img src="01-Detection-Rules/Rule6-Certutil-IngressToolTransfer/Screenshots/End-to-End-SOAR-Test/03-rule6-telegram-notification.png" width="300" alt="Telegram alert"></a><br><sub>Telegram alert</sub></td></tr></table>

</details>

<details>
<summary><b>Rule 7 — Suspicious SYSTEM Process Creation</b> (T1003 / T1134)</summary>

Detects suspicious commands run as `NT AUTHORITY\SYSTEM`, for example through a scheduled task.

- **Tactic:** Credential Access · **Severity:** High
- **Sigma source:** [proc_creation_win_susp_system_user_anomaly.yml](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_system_user_anomaly.yml)
- **Full write-up:** [Rule7-SYSTEM-ProcessAnomaly.md](01-Detection-Rules/Rule7-SYSTEM-ProcessAnomaly/Rule7-SYSTEM-ProcessAnomaly.md)

<table><tr><td align="center" valign="top"><a href="01-Detection-Rules/Rule7-SYSTEM-ProcessAnomaly/Screenshots/04-rule7-schtasks-create.png"><img src="01-Detection-Rules/Rule7-SYSTEM-ProcessAnomaly/Screenshots/04-rule7-schtasks-create.png" width="300" alt="Attack: scheduled task"></a><br><sub>Attack: scheduled task</sub></td><td align="center" valign="top"><a href="01-Detection-Rules/Rule7-SYSTEM-ProcessAnomaly/Screenshots/06-rule7-splunk-detection.png"><img src="01-Detection-Rules/Rule7-SYSTEM-ProcessAnomaly/Screenshots/06-rule7-splunk-detection.png" width="300" alt="Splunk detection"></a><br><sub>Splunk detection</sub></td><td align="center" valign="top"><a href="01-Detection-Rules/Rule7-SYSTEM-ProcessAnomaly/Screenshots/End-to-End-SOAR-Test/03-rule7-telegram-notification.png"><img src="01-Detection-Rules/Rule7-SYSTEM-ProcessAnomaly/Screenshots/End-to-End-SOAR-Test/03-rule7-telegram-notification.png" width="300" alt="Telegram alert"></a><br><sub>Telegram alert</sub></td></tr></table>

</details>

<details>
<summary><b>Rule 8 — NTFS Alternate Data Stream Execution</b> (T1564.004)</summary>

Detects data hidden or executed from NTFS Alternate Data Streams.

- **Tactic:** Defense Evasion · **Severity:** Medium
- **Sigma source:** [proc_creation_win_susp_alternate_data_streams.yml](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_alternate_data_streams.yml)
- **Full write-up:** [Rule8-NTFS-AlternateDataStreams.md](01-Detection-Rules/Rule8-NTFS-AlternateDataStreams/Rule8-NTFS-AlternateDataStreams.md)

<table><tr><td align="center" valign="top"><a href="01-Detection-Rules/Rule8-NTFS-AlternateDataStreams/Screenshots/04-rule8-attack-vm-type-command.png"><img src="01-Detection-Rules/Rule8-NTFS-AlternateDataStreams/Screenshots/04-rule8-attack-vm-type-command.png" width="300" alt="Attack on the Windows VM"></a><br><sub>Attack on the Windows VM</sub></td><td align="center" valign="top"><a href="01-Detection-Rules/Rule8-NTFS-AlternateDataStreams/Screenshots/05-rule8-splunk-detection.png"><img src="01-Detection-Rules/Rule8-NTFS-AlternateDataStreams/Screenshots/05-rule8-splunk-detection.png" width="300" alt="Splunk detection"></a><br><sub>Splunk detection</sub></td><td align="center" valign="top"><a href="01-Detection-Rules/Rule8-NTFS-AlternateDataStreams/Screenshots/End-to-End-SOAR-Test/03-rule8-telegram-notification.png"><img src="01-Detection-Rules/Rule8-NTFS-AlternateDataStreams/Screenshots/End-to-End-SOAR-Test/03-rule8-telegram-notification.png" width="300" alt="Telegram alert"></a><br><sub>Telegram alert</sub></td></tr></table>

</details>

<details>
<summary><b>Rule 9 — Hydra Brute Force Execution</b> (T1110 / T1110.001)</summary>

Detects command lines that use the Hydra brute-force tool (`-u`, `-p`, login/password lists).

- **Tactic:** Credential Access · **Severity:** High
- **Sigma source:** [proc_creation_win_hktl_hydra.yml](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_hktl_hydra.yml)
- **Full write-up:** [Rule9-Hydra-BruteForce.md](01-Detection-Rules/Rule9-Hydra-BruteForce/Rule9-Hydra-BruteForce.md)

<table><tr><td align="center" valign="top"><a href="01-Detection-Rules/Rule9-Hydra-BruteForce/Screenshots/02-rule9-attack-vm.png"><img src="01-Detection-Rules/Rule9-Hydra-BruteForce/Screenshots/02-rule9-attack-vm.png" width="300" alt="Attack on the Windows VM"></a><br><sub>Attack on the Windows VM</sub></td><td align="center" valign="top"><a href="01-Detection-Rules/Rule9-Hydra-BruteForce/Screenshots/03-rule9-splunk-detection-alltime.png"><img src="01-Detection-Rules/Rule9-Hydra-BruteForce/Screenshots/03-rule9-splunk-detection-alltime.png" width="300" alt="Splunk detection"></a><br><sub>Splunk detection</sub></td><td align="center" valign="top"><a href="01-Detection-Rules/Rule9-Hydra-BruteForce/Screenshots/08-rule9-triggered-alert.png"><img src="01-Detection-Rules/Rule9-Hydra-BruteForce/Screenshots/08-rule9-triggered-alert.png" width="300" alt="Triggered alert"></a><br><sub>Triggered alert</sub></td></tr></table>

</details>

<details>
<summary><b>Rule 10 — Data Staged via Compress-Archive</b> (T1074.001)</summary>

Detects PowerShell `Compress-Archive` used to stage data in the TEMP folder before exfiltration.

- **Tactic:** Collection · **Severity:** Low / High
- **Sigma source:** [posh_ps_susp_zip_compress.yml](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/powershell/powershell_script/posh_ps_susp_zip_compress.yml)
- **Full write-up:** [Rule10-DataStaged-CompressArchive.md](01-Detection-Rules/Rule10-DataStaged-CompressArchive/Rule10-DataStaged-CompressArchive.md)

<table><tr><td align="center" valign="top"><a href="01-Detection-Rules/Rule10-DataStaged-CompressArchive/Screenshots/01-rule10-attack-vm.png"><img src="01-Detection-Rules/Rule10-DataStaged-CompressArchive/Screenshots/01-rule10-attack-vm.png" width="300" alt="Attack on the Windows VM"></a><br><sub>Attack on the Windows VM</sub></td><td align="center" valign="top"><a href="01-Detection-Rules/Rule10-DataStaged-CompressArchive/Screenshots/03-rule10-splunk-detection.png"><img src="01-Detection-Rules/Rule10-DataStaged-CompressArchive/Screenshots/03-rule10-splunk-detection.png" width="300" alt="Splunk detection"></a><br><sub>Splunk detection</sub></td><td align="center" valign="top"><a href="01-Detection-Rules/Rule10-DataStaged-CompressArchive/Screenshots/End-to-End-SOAR-Test/03-rule10-telegram-notification.png"><img src="01-Detection-Rules/Rule10-DataStaged-CompressArchive/Screenshots/End-to-End-SOAR-Test/03-rule10-telegram-notification.png" width="300" alt="Telegram alert"></a><br><sub>Telegram alert</sub></td></tr></table>

</details>

## 🤖 SOAR Automation (Shuffle)

A single Shuffle workflow, **SOC-Alert-Notification**, receives every Splunk alert through a webhook and automatically:

1. Sends a formatted alert to the SOC team's **Telegram** channel (rule, host, time).
2. Creates a tracked **case** in Shuffle's Datastore.

Full design and lessons learned: [SOAR-Workflow-SOC-Alert-Notification.md](02-SOAR-Shuffle/SOAR-Workflow-SOC-Alert-Notification.md)

<p align="center"><img src="02-SOAR-Shuffle/Screenshots/01-shuffle-workflow-full-canvas.png" width="800" alt="Shuffle workflow canvas"><br><sub><i>Shuffle workflow canvas</i></sub></p>
<table><tr><td align="center" valign="top"><a href="02-SOAR-Shuffle/Screenshots/02-shuffle-telegram-config.png"><img src="02-SOAR-Shuffle/Screenshots/02-shuffle-telegram-config.png" width="300" alt="Telegram app configuration"></a><br><sub>Telegram app configuration</sub></td><td align="center" valign="top"><a href="02-SOAR-Shuffle/Screenshots/03-telegram-message-received.png"><img src="02-SOAR-Shuffle/Screenshots/03-telegram-message-received.png" width="300" alt="Telegram alert received"></a><br><sub>Telegram alert received</sub></td></tr></table>
<table><tr><td align="center" valign="top"><a href="02-SOAR-Shuffle/Screenshots/06-telegram-alerts-dec2.png"><img src="02-SOAR-Shuffle/Screenshots/06-telegram-alerts-dec2.png" width="300" alt="Alert history (Dec 2)"></a><br><sub>Alert history (Dec 2)</sub></td><td align="center" valign="top"><a href="02-SOAR-Shuffle/Screenshots/08-telegram-alerts-dec4-dec5.png"><img src="02-SOAR-Shuffle/Screenshots/08-telegram-alerts-dec4-dec5.png" width="300" alt="Alert history (Dec 4–5)"></a><br><sub>Alert history (Dec 4–5)</sub></td></tr></table>

## 📊 Splunk Dashboard & Metrics

Panels for alert volume, severity distribution, alert timeline, MITRE coverage and MTTD.

<p align="center"><img src="03-Dashboard-Metrics/Screenshots/07-dashboard-full-overview.png" width="850" alt="Splunk dashboard — full overview"><br><sub><i>Splunk dashboard — full overview</i></sub></p>
<table><tr><td align="center" valign="top"><a href="03-Dashboard-Metrics/Screenshots/03-dashboard-panel2-severity-pie.png"><img src="03-Dashboard-Metrics/Screenshots/03-dashboard-panel2-severity-pie.png" width="300" alt="Severity distribution"></a><br><sub>Severity distribution</sub></td><td align="center" valign="top"><a href="03-Dashboard-Metrics/Screenshots/05-dashboard-panel4-mitre-coverage.png"><img src="03-Dashboard-Metrics/Screenshots/05-dashboard-panel4-mitre-coverage.png" width="300" alt="MITRE coverage"></a><br><sub>MITRE coverage</sub></td><td align="center" valign="top"><a href="03-Dashboard-Metrics/Screenshots/06-dashboard-panel5-mttd.png"><img src="03-Dashboard-Metrics/Screenshots/06-dashboard-panel5-mttd.png" width="300" alt="MTTD panel"></a><br><sub>MTTD panel</sub></td></tr></table>

## 📁 Case Management Dashboard

A Streamlit dashboard that reads cases from Shuffle and shows **MTTD, MTTR, false-positive rate and SLA compliance**, with case assignment to analysts.

- [`dashboard_app.py`](04-Case-Management/dashboard_app.py) — live Streamlit dashboard
- [`metrics_report.py`](04-Case-Management/metrics_report.py) — command-line metrics report

<p align="center"><img src="04-Case-Management/Screenshots/03-case-management-dashboard.png" width="850" alt="SOC Case Management Dashboard"><br><sub><i>SOC Case Management Dashboard</i></sub></p>
<table><tr><td align="center" valign="top"><a href="04-Case-Management/Screenshots/01-case-record-datastore.png"><img src="04-Case-Management/Screenshots/01-case-record-datastore.png" width="300" alt="Case record in the Shuffle Datastore"></a><br><sub>Case record in the Shuffle Datastore</sub></td><td align="center" valign="top"><a href="04-Case-Management/Screenshots/02-metrics-dashboard.png"><img src="04-Case-Management/Screenshots/02-metrics-dashboard.png" width="300" alt="Metrics dashboard"></a><br><sub>Metrics dashboard</sub></td></tr></table>

## 🧠 AI Triage Assistant

A local, privacy-friendly assistant (**Streamlit + Ollama `llama3.2:1b`**) that checks Splunk every 15 seconds, picks up new alerts, and produces an **AI analysis**: severity assessment and a recommended next action for the analyst.

- [`app.py`](05-AI-Triage-Assistant/app.py) — live Streamlit UI
- [`ai_triage_auto.py`](05-AI-Triage-Assistant/ai_triage_auto.py) — automatic triage from the command line

<p align="center"><img src="05-AI-Triage-Assistant/Screenshots/06-ai-triage-assistant-ui.png" width="850" alt="AI SOC Triage Assistant"><br><sub><i>AI SOC Triage Assistant</i></sub></p>
<table><tr><td align="center" valign="top"><a href="05-AI-Triage-Assistant/Screenshots/02-ollama-pull-model-success.png"><img src="05-AI-Triage-Assistant/Screenshots/02-ollama-pull-model-success.png" width="300" alt="Model download"></a><br><sub>Model download</sub></td><td align="center" valign="top"><a href="05-AI-Triage-Assistant/Screenshots/03-ollama-serve-running.png"><img src="05-AI-Triage-Assistant/Screenshots/03-ollama-serve-running.png" width="300" alt="Ollama server running"></a><br><sub>Ollama server running</sub></td><td align="center" valign="top"><a href="05-AI-Triage-Assistant/Screenshots/05-ai-triage-auto-menu.png"><img src="05-AI-Triage-Assistant/Screenshots/05-ai-triage-auto-menu.png" width="300" alt="Auto-triage menu"></a><br><sub>Auto-triage menu</sub></td></tr></table>

## 📝 Incident Triage Reports

Three worked reports covering the full process: alert → investigation → root cause → closure.

| Report | Rule | Severity |
|---|---|---|
| [Alert #1](06-Triage-Reports/Triage-Report-Alert1-Rule7-SYSTEM-Process.md) | Rule 7 — Suspicious SYSTEM process | Critical |
| [Alert #2](06-Triage-Reports/Triage-Report-Alert2-Rule4-PsExec.md) | Rule 4 — PsExec lateral movement | Critical |
| [Alert #3](06-Triage-Reports/Triage-Report-Alert3-Rule10-DataStaging.md) | Rule 10 — Data staging | High |

## 🧭 MITRE ATT&CK Coverage

The rules are mapped to MITRE ATT&CK techniques across Execution, Persistence, Defense Evasion, Lateral Movement, Discovery, Command & Control, Credential Access and Collection. The Navigator layer is in [`07-Threat-Intel-MITRE`](07-Threat-Intel-MITRE/).

<p align="center"><img src="07-Threat-Intel-MITRE/layer-v2.svg" width="850" alt="MITRE ATT&CK Navigator layer"><br><sub><i>MITRE ATT&CK Navigator layer</i></sub></p>

## 🚀 How to Run the Tools

Credentials are **never hardcoded**; they are read from environment variables. Copy `.env.example` (in `04-Case-Management/` and `05-AI-Triage-Assistant/`) and fill in your own values.

```powershell
# Case Management dashboard
$env:SHUFFLE_ORG_ID="your-org-id"
$env:SHUFFLE_API_KEY="your-api-key"
python -m streamlit run 04-Case-Management/dashboard_app.py --server.port 8502

# AI Triage Assistant (needs Ollama running with llama3.2:1b)
$env:SPLUNK_USER="admin"
$env:SPLUNK_PASS="your-splunk-password"
streamlit run 05-AI-Triage-Assistant/app.py
```

## 📂 Repository Structure

```
├── 01-Detection-Rules/        10 rules: Sigma, SPL, attack simulation, tuning, screenshots
├── 02-SOAR-Shuffle/           Workflow write-up + screenshots
├── 03-Dashboard-Metrics/      Splunk dashboard screenshots
├── 04-Case-Management/        Streamlit dashboard + metrics script
├── 05-AI-Triage-Assistant/    AI triage scripts + Ollama setup screenshots
├── 06-Triage-Reports/         3 incident triage reports
├── 07-Threat-Intel-MITRE/     MITRE ATT&CK Navigator layer
├── 08-Sigma-Rule-Sources/     Original SigmaHQ links for every rule
├── Detection-Rules-Queries.txt
└── INDEX.md
```

## 🔭 Future Work

- Rebuild automated **VirusTotal URL enrichment** in a separate workflow and reintroduce it safely.
- Full end-to-end re-test of all 10 rules in one pass.
- Final project report and live demonstration.

## 🙏 Credits

All detection rules are sourced from the official [SigmaHQ](https://github.com/SigmaHQ/sigma) project (see [`08-Sigma-Rule-Sources`](08-Sigma-Rule-Sources/sigma-rule-sources.txt)), adapted to Splunk SPL.

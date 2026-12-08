SOC Detection Engineering Project - Graduation Project
Digital Egypt Pioneers Initiative (Rowad Masr Al-Raqmeya)

Overview
--------
This project is a hands-on Security Operations Center (SOC) detection engineering lab, built to
demonstrate the full detection lifecycle: generating real attack telemetry, writing and tuning
detection rules against that telemetry, automating alert response, and tracking/triaging the
resulting cases.

Project Infrastructure
-------------------
- Splunk (SIEM): central log ingestion, search (SPL), and alerting.
- Sysmon: endpoint telemetry source (process creation, etc.) on the Windows victim host.
- Windows 10 VM ("SOC-WIN10" / hostname DESKTOP-DI2GMCC): the monitored endpoint where most
  attack simulations were executed.
- Kali Linux VM: attacker-perspective host, used for the cross-host lateral movement
  simulation (Rule 4 / PsExec).
- Shuffle (SOAR): automation platform connecting Splunk alerts to team notifications
  (Telegram) and case creation.

Detection Rules
----------------
10 detection rules were built, all sourced from the official SigmaHQ Sigma rule repository
(github.com/SigmaHQ/sigma) and translated into Splunk SPL searches/alerts. Full documentation,
including the exact Sigma rule YAML, the attack simulation performed, the final SPL query, and
false-positive tuning evidence, is in Sigma-Rules/.

| # | Rule                                              | MITRE ATT&CK      | Tactic               | Severity |
|---|----------------------------------------------------|--------------------|-----------------------|----------|
| 1 | Encoded PowerShell Execution                       | T1059.001          | Execution             | Medium   |
| 2 | New User Created via net.exe                       | T1136.001          | Persistence           | High     |
| 3 | Eventlog Clearing / Config Tampering               | T1070.001          | Defense Evasion       | High     |
| 4 | PsExec Service Start                               | T1569.002          | Lateral Movement      | High     |
| 5 | Account/Group Discovery via net.exe                | T1087.001/.002     | Discovery             | Low      |
| 6 | Suspicious Certutil Command                        | T1105 / T1027      | C2 / Defense Evasion  | Medium   |
| 7 | Suspicious SYSTEM User Process Creation            | T1003 / T1134      | Credential Access     | High     |
| 8 | NTFS Alternate Data Stream Creation                | T1564.004          | Defense Evasion       | Medium   |
| 9 | Hydra Brute Force Tool Usage                       | T1110 / T1110.001  | Credential Access     | High     |
| 10| Data Staged via Compress-Archive                   | T1074.001          | Collection            | Low/High |

Every rule was validated with a real attack simulation, a working Splunk detection query, and a
documented false-positive tuning pass (a benign comparison command tested against the same
query to confirm the rule is specific, not just noisy pattern-matching).

SOAR Automation
-----------------
A single Shuffle workflow ("SOC-Alert-Notification") receives every triggered Splunk alert via
webhook and automatically:
1. Sends a formatted alert notification to the SOC team's Telegram channel.
2. Creates a tracked case/incident record.

See SOAR-Playbook/ for the full workflow design and lessons learned.

Case Management & Metrics
----------------------------
Two Python tools support case tracking and SOC performance metrics:
- metrics_report.py - pulls case data and generates SOC performance metrics
  (e.g. Mean Time To Detect / Mean Time To Respond).
- dashboard_app.py - a Streamlit-based live dashboard visualizing case status and metrics.

See Case-Management/ for both scripts and setup notes.

Triage Reports
----------------
Three fully worked triage reports document the end-to-end incident response process (alert
received -> investigation -> root cause -> closure) for three of the detected alerts. See
Triage-Reports/.

Remaining / Future Work
--------------------------
- Rebuild and safely reintroduce automated VirusTotal URL enrichment into the SOAR workflow
  (prototyped and functionally validated in isolation; deferred due to an unrelated workflow
  configuration issue - see SOAR-Playbook/ for details).
- Full end-to-end re-test of all 10 rules in one pass, for final demo rehearsal.
- Final project report and live demonstration.

Credit / Sourcing
-------------------
All Sigma detection rules are sourced verbatim (with documented adaptation to Splunk SPL) from
the official SigmaHQ project: https://github.com/SigmaHQ/sigma


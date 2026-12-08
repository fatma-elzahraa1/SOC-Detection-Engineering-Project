Triage Report - Alert #3

Rule: Rule10 - Data Staged via PowerShell Compress-Archive (T1074.001)
Severity: High
Analyst: SOC Analyst
MTTR (Mean Time To Respond): ~5 minutes (estimated)

Summary
-------
A PowerShell Compress-Archive command was executed on DESKTOP-DI2GMCC, compressing a local
file into an archive placed under the user's TEMP directory - a pattern consistent with an
attacker staging collected data locally before exfiltration.

Investigation
-------------
- Confirmed the triggering PowerShell Script Block Logging event (EventCode 4104): script
  block text showed the exact Compress-Archive command, source file, and the TEMP-directory
  destination path.
- Verified no new process-creation event existed for this action in Sysmon logs, which was
  initially mistaken for a detection miss. Confirmed this is expected: PowerShell cmdlets
  execute inside the existing powershell.exe process rather than spawning a new child process,
  so this activity is only visible via Script Block Logging (EventID 4104), not Sysmon Process
  Creation (EventID 1).
- Confirmed the staged content itself (a test file containing a benign marker string) and the
  destination path were consistent with the simulated test scenario, not real sensitive data.

Root Cause / Classification
----------------------------
Simulated data-staging activity, run as part of planned detection-rule validation for Rule10.
Classified as a true positive detection of the intended simulated behavior.

Closure Notes
-------------
Key lesson reinforced for the SOC playbook: not every suspicious action produces a new
process-creation event. The correct log source must match how a given technique actually
executes - here, PowerShell Script Block Logging rather than Sysmon Process Creation. This
distinction should be kept in mind when designing or troubleshooting future detections for
PowerShell-native techniques.

Also noted for labeling consistency: this technique is Collection (T1074.001, "Data Staged" -
local staging/compression of data), which is a distinct MITRE tactic from true Exfiltration,
and case/evidence naming should reflect "Data Staging" rather than "Data Exfiltration".

Case closed as a successful validation of Rule10's detection logic.

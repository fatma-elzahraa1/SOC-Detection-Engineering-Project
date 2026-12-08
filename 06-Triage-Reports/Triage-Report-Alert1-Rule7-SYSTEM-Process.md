Triage Report - Alert #1

Rule: Rule7 - Suspicious SYSTEM User Process Creation (T1003 / T1134 / T1027)
Severity: Critical
Analyst: SOC Analyst
MTTR (Mean Time To Respond): ~7 minutes (estimated)

Summary
-------
A scheduled task executed a command line matching the Rule7 detection logic under
NT AUTHORITY\SYSTEM integrity level, consistent with a credential-access/privilege-escalation
attempt (SAM hive export / syskey extraction pattern: "reg SAVE HKLM").

Investigation
-------------
- Confirmed the triggering event in Splunk: host DESKTOP-DI2GMCC, IntegrityLevel=System,
  User=NT AUTHORITY\SYSTEM, parent cmd.exe spawned via a Scheduled Task named "SystemTest".
- Checked for any other SYSTEM-level process creation activity on the host in the same window
  to rule out a broader compromise; no other suspicious SYSTEM-level activity was found besides
  the single triggering event.
- During test preparation, the first attempted attack command (a real Mimikatz-style command:
  sekurlsa::logonpasswords & privilege::debug) was blocked outright by Windows Defender's
  script-content protection before it could even run, which independently confirmed endpoint
  defenses were active and functioning on this host.
- Verified the scheduled task itself ("SystemTest") as the vector, and that it executed once
  under SYSTEM context as configured.

Root Cause / Classification
----------------------------
Simulated detection test reproducing a real-world credential-access technique (SAM hive
export via reg SAVE HKLM) under SYSTEM integrity, run as part of planned detection-rule
validation for Rule7. Classified as a true positive detection of the intended simulated
behavior.

Closure Notes
-------------
Rule7 correctly distinguished the single suspicious SYSTEM-level command from ~26 other
legitimate SYSTEM-level background events observed on the host in the same window
(Splunk Universal Forwarder checks, VMware Tools scripts, etc.), confirming the rule's
command-line keyword filtering is doing meaningful noise reduction rather than just alerting
on SYSTEM integrity level alone.

Case closed as a successful validation of Rule7's detection logic.

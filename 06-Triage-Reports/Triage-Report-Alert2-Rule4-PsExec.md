Triage Report - Alert #2

Rule: Rule4 - PsExec Service Start (T1569.002)
Severity: Critical
Analyst: SOC Analyst
MTTR (Mean Time To Respond): ~10 minutes (estimated)

Summary
-------
A Windows service named "PSEXESVC" was installed and started on DESKTOP-DI2GMCC, matching the
default service name used by PsExec and Impacket-compatible lateral-movement tooling. The
triggering activity originated from a remote host (Kali Linux VM, 192.168.209.136) using
Impacket's PsExec-equivalent tool against valid credentials.

Investigation
-------------
- Confirmed the triggering Windows System event (EventCode 7045): Service Name PSEXESVC,
  Service File Name %systemroot%\DqaCnrRk.exe, Service Type user mode service, Service Account
  LocalSystem.
- Cross-referenced with the source tool's own console output, which showed the full attack
  chain: share enumeration (ADMIN$), payload upload (DqaCnrRk.exe), service creation, and
  service start.
- The tool itself reported "Error performing the uninstallation, cleaning up" after execution,
  which could have been mistaken for a failed/incomplete attack. Checked the target filesystem
  directly rather than trusting the tool's own status message, and confirmed the uploaded
  payload (DqaCnrRk.exe) had in fact been written to disk and subsequently removed by the
  service's own cleanup routine - proof the attack executed successfully end-to-end despite the
  misleading error text.
- Confirmed the source IP (192.168.209.136) as the known Kali Linux lab VM used for authorized
  attack simulation, not an external/unknown host.

Root Cause / Classification
----------------------------
Simulated lateral-movement attack (PsExec-style remote service execution) run from the Kali
Linux VM against the Windows 10 lab VM, as part of planned detection-rule validation for Rule4.
Classified as a true positive detection of the intended simulated behavior.

Closure Notes
-------------
Key lesson for the SOC playbook: a security tool's own status/error output ("uninstallation
failed") is not authoritative evidence of outcome. Always confirm against independent evidence
(here, the filesystem state) before concluding an attack attempt failed or was incomplete.

Case closed as a successful validation of Rule4's detection logic.

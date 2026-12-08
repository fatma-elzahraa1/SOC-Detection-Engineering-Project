Rule 4 - PsExec Service Execution (Lateral Movement)

MITRE ATT&CK: T1569.002 (Execution/Lateral Movement - System Services: Service Execution)
Tactic: Lateral Movement
Log source: Windows System Event Log, index=wineventlog, EventCode 7045 (New Service Installed)

Sigma Rule
----------
Found on github.com/SigmaHQ/sigma. The first candidate we found was sitting in the
unsupported/ folder, so we followed its "related" rule id to find the actively supported
replacement, confirmed through GitHub code search (search?q=repo:SigmaHQ/sigma+PSEXESVC).

title: PsExec Service Start
status: stable
description: Detects known PsExec service installations and executions through their
  default service name / image path, as left by Sysinternals PsExec and compatible tools
  such as Impacket's psexec.py when configured to match.
logsource:
  category: system
  product: windows
  service: system
detection:
  selection:
    EventID: 7045
    ServiceName: 'PSEXESVC'
  condition: selection
falsepositives:
  - Legitimate administrative use of PsExec
level: medium
tags:
  - attack.lateral_movement
  - attack.execution
  - attack.t1569.002

Attack Executed
---------------
Run from the Kali Linux VM against the Windows 10 lab VM, using Impacket's PsExec
equivalent. The -service-name flag was used on purpose to force the Windows service name
to match the exact value this Sigma rule expects (PSEXESVC):

impacket-psexec -service-name PSEXESVC SOC:'Passw0rd123'@192.168.209.136 whoami

Impacket's own output:
[*] Requesting shares on 192.168.209.136...
[*] Found writable share ADMIN$
[*] Uploading file DqaCnrRk.exe
[*] Opening SVCManager on 192.168.209.136...
[*] Creating service PSEXESVC on 192.168.209.136...
[*] Starting service PSEXESVC...
[*] Opening SVCManager on 192.168.209.136...
[-] Error performing the uninstallation, cleaning up

Splunk Detection Query (SPL)
-----------------------------
index=wineventlog host=DESKTOP-DI2GMCC EventCode=7045 Message="*PSEXESVC*"
| table _time, host, Message

Detected: 2026-10-28 03:27:47.800. Windows System event text:

A service was installed in the system.
Service Name:  PSEXESVC
Service File Name:  %systemroot%\DqaCnrRk.exe
Service Type:  user mode service
Service Start Type:  demand start
Service Account:  LocalSystem

False Positive Tuning
----------------------
Benign comparison: normal administrative service installs on the lab VM (not named PSEXESVC).

Without the Message="*PSEXESVC*" filter, EventCode=7045 alone returns every service
installation event on the host - Windows updates, legitimate software installs, etc. (noisy).
With the full filter, only the PsExec-style event matched - zero unrelated service installs
included.

Independent finding worth highlighting in the defense: Impacket reported "Error performing
the uninstallation, cleaning up" after execution. Instead of assuming the attack failed, we
checked the target filesystem directly and confirmed the uploaded PsExec payload (DqaCnrRk.exe)
had in fact been written and then cleaned up by the service - proof the detection fired on
real PsExec-pattern activity and not a false artifact of the tool's own error message.

Alert Configuration
--------------------
Alert type: Scheduled, Cron * * * * *, Time range: Last 15 minutes
Trigger condition: Number of results > 0, Trigger: Once
Throttle: Suppress by host, 15 minutes
Trigger action: Add to Triggered Alerts, Severity: High (lateral movement / remote code
execution)

Notes
-----
This rule gave a real cross-host lateral movement simulation, attacking from Kali into the
Windows VM, rather than a single-host simulation.

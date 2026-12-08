Rule 10 - Data Staged via PowerShell Compress-Archive

MITRE ATT&CK: T1074.001 (Collection - Data Staged: Local Data Staging)
Tactic: Collection
Log source: PowerShell Script Block Logging, Event ID 4104, index=wineventlog - not Sysmon
Process Creation, see notes below for why.

Sigma Rule
----------
Found on github.com/SigmaHQ/sigma through keyword search for "Compress-Archive".

title: Data Staging Via Compress-Archive Cmdlet
status: stable
description: Detects use of the PowerShell Compress-Archive cmdlet targeting a temp-style
  destination path, which can indicate an attacker staging/compressing collected data before
  exfiltration.
logsource:
  category: ps_script
  product: windows
detection:
  selection_cmdlet:
    ScriptBlockText|contains: 'Compress-Archive'
  selection_temp_dest:
    ScriptBlockText|contains:
      - '-DestinationPath $env:TEMP'
      - '\AppData\Local\Temp\'
      - ':\Windows\Temp\'
  condition: selection_cmdlet and selection_temp_dest
falsepositives:
  - Legitimate administrative or backup scripts using Compress-Archive
level: low
tags:
  - attack.collection
  - attack.t1074.001

Attack Executed
---------------
On the Windows 10 lab VM, PowerShell:

echo "SOC-TEST-COLLECTION-DATA" > C:\Users\SOC\test-document.txt
Compress-Archive -Path C:\Users\SOC\test-document.txt -DestinationPath $env:TEMP\archive-test.zip -Force

Splunk Detection Query (SPL)
-----------------------------
index=wineventlog host=DESKTOP-DI2GMCC EventCode=4104 Message="*Compress-Archive*"
(Message="*-DestinationPath $env:TEMP*" OR Message="*\\AppData\\Local\\Temp\\*" OR Message="*:\\Windows\\Temp\\*")
| table _time, host, Message

Detected: 2026-11-01 23:26:37.126, host DESKTOP-DI2GMCC. Logged script block text:

Creating Scriptblock text (1 of 1):
echo "SOC-TEST-COLLECTION-DATA" > C:\Users\SOC\test-document.txt
Compress-Archive -Path C:\Users\SOC\test-document.txt -DestinationPath $env:TEMP\archive-test.zip -Force
ScriptBlock ID: a528462f-be89-42e4-83bd-e3fbc7b4c0c8

False Positive Tuning
----------------------
Benign comparison: ran a different, unrelated PowerShell cmdlet in the same session to confirm
the filter is specific to Compress-Archive and not matching broadly on every PowerShell script
block logging event.

Without the Message="*Compress-Archive*" filter, EventCode=4104 alone returns every logged
PowerShell script block on the host - every cmdlet, every script (very noisy). With the
Compress-Archive filter but without the temp-destination condition, a Compress-Archive run
targeting a normal, non-temp destination would also match - so the temp-path condition was
added specifically to narrow the rule to the "staging to a throwaway/temp location" pattern
rather than any Compress-Archive use at all, which cut the result from 2 broader matches down
to 1 precise match on the actual staging-style command.

Alert Configuration
--------------------
Title: Rule10 - Suspicious Compress-Archive to Temp Folder (T1074.001)
Alert type: Scheduled, Cron * * * * *, Time range: Last 15 minutes
Trigger condition: Number of results > 0, Trigger: Once
Throttle: Suppress by host, 15 minutes
Trigger action: Add to Triggered Alerts, Severity: High

Notes - what went wrong first and why
-----------------------------------------
We first tried detecting this the same way as every other rule, through Sysmon Event Code 1
(Process Creation), and got zero results even though Compress-Archive had executed
successfully. The reason: PowerShell cmdlets run inside the existing powershell.exe process
rather than spawning a new child process, so Sysmon Process Creation logging, which only
captures new process launches, never sees them. The fix was switching the whole detection
approach to PowerShell Script Block Logging (Event ID 4104), which logs the actual
script/command text executed inside the PowerShell engine itself, regardless of whether a new
process was spawned. Worth being ready to explain in the defense: not every suspicious action
shows up as a new process, and the right log source depends on how the technique actually
executes.

Labeling note: this tactic is Collection (T1074.001, "Data Staged") - compressing/staging data
locally - which is a different MITRE tactic from true Exfiltration. Screenshot/folder naming
for this rule's evidence should say "Data Staging", not "Data Exfiltration".

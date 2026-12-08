Rule 3 - Suspicious Eventlog Clearing or Configuration Change Activity

MITRE ATT&CK: T1070.001 (Indicator Removal - Clear Windows Event Logs)
Tactic: Defense Evasion
Log source: Sysmon Event Code 1 (Process Creation), index=sysmon

Sigma Rule
----------
Source: github.com/SigmaHQ/sigma, file proc_creation_win_susp_eventlog_clear.yml

title: Suspicious Eventlog Clearing or Configuration Change Activity
id: cc36992a-4671-4f21-a91d-6c2b72a2edf5
status: stable
description: Detects the clearing or configuration tampering of EventLog using utilities
  such as "wevtutil", "powershell" and "wmic". This technique were seen used by threat
  actors and ransomware strains in order to evade defenses.
author: Ecco, Daniil Yugoslavskiy, oscd.community, D3F7A5105, Swachchhanda Shrawan Poudel (Nextron Systems)
date: 2019-09-26
modified: 2026-06-01
tags:
  - attack.defense-impairment
  - attack.t1685.005
  - attack.t1685.001
  - car.2016-04-002
logsource:
  category: process_creation
  product: windows
detection:
  selection_wevtutil_img:
    Image|endswith: '\wevtutil.exe'
    OriginalFileName: 'wevtutil.exe'
  selection_wevtutil_cmd:
    CommandLine|contains:
      - 'clear-log '    # clears specified log
      - ' cl '          # short version of 'clear-log'
      - 'set-log '      # modifies config of specified log, could be used to set it to a tiny size
      - ' sl '          # short version of 'set-log'
      - 'lfn:'          # change log file location and name
  selection_other_ps_img:
    Image|endswith:
      - '\powershell.exe'
      - '\powershell_ise.exe'
      - '\pwsh.exe'
  selection_other_ps_cmd:
    CommandLine|contains:
      - 'Clear-EventLog '
      - 'Remove-EventLog '
      - 'Limit-EventLog '
      - 'Clear-WinEvent '
  selection_other_wmic_img:
    Image|endswith:
      - '\powershell.exe'
      - '\pwsh.exe'
      - '\wmic.exe'
  selection_other_wmic_cmd:
    CommandLine|contains: 'ClearEventLog'
  filter_main_msiexec_sl:
    ParentImage|endswith: '\msiexec.exe'
    CommandLine|contains: ' sl '
  condition: (all of selection_wevtutil_*) or (all of selection_other_ps_*) or (all of selection_other_wmic_*) and not filter_main_msiexec_sl
falsepositives:
  - Admin activity
level: high

(Note: condition reconstructed from the final SPL we actually ran, since the raw file has more
lines than were captured on screen - logic matches exactly what's below.)

Attack Executed
---------------
On the Windows 10 lab VM, cmd/PowerShell:

wevtutil cl Application

Verified the log was actually cleared:

wevtutil cl Application
Get-WinEvent -LogName Application -MaxEvents 3
  -> Get-WinEvent : No events were found that match the specified selection criteria.

Splunk Detection Query (SPL)
-----------------------------
index=sysmon EventCode=1
((Image="*\\wevtutil.exe" OR OriginalFileName="wevtutil.exe") (CommandLine="*clear-log *" OR CommandLine="* cl *" OR CommandLine="*set-log *" OR CommandLine="* sl *" OR CommandLine="*lfn:*")))
OR ((Image="*\\powershell.exe" OR Image="*\\powershell_ise.exe" OR Image="*\\pwsh.exe") (CommandLine="*Clear-EventLog *" OR CommandLine="*Remove-EventLog *" OR CommandLine="*Limit-EventLog *" OR CommandLine="*Clear-WinEvent *"))
OR ((Image="*\\powershell.exe" OR Image="*\\pwsh.exe" OR Image="*\\wmic.exe") CommandLine="*ClearEventLog*")
NOT (ParentImage="*\\msiexec.exe" CommandLine="* sl *")
| table _time, host, User, ParentImage, Image, CommandLine

Detected: 2026-10-26 03:23:21.241, host DESKTOP-DI2GMCC, wevtutil.exe "cl Application".

False Positive Tuning
----------------------
Benign comparison commands (run on the same host to simulate normal admin log activity):

wevtutil el                     (list available log channels)
wevtutil qe Application /c:1    (query/read one event from the Application log)

Before the full filter (just Image="*\wevtutil.exe"): 3 events in the test window -
"cl Application" (the real attack), "el" (list logs), and "qe Application /c:1" (query a log).

After the full filter (requiring the specific clear-log/set-log keywords): 1 event - only
"cl Application" matched. The benign "el" (enumerate logs) and "qe" (query/read) commands were
correctly excluded since they don't match any of the clear/set keyword list.

Alert Configuration
--------------------
Title: Rule3 - Eventlog Clearing (T1070.001)
Description: Detects clearing or tampering of Windows Event Logs
Alert type: Scheduled, Cron * * * * *, Time range: Last 15 minutes
Trigger condition: Number of results > 0, Trigger: Once
Throttle: Suppress by host, 15 minutes (checked at save time)
Trigger action: Add to Triggered Alerts, Severity: High

Notes
-----
This rule detects an attacker trying to erase the evidence a SOC analyst would use to
investigate the rest of an intrusion. Without this alert, any other detection on the host could
be silently wiped by the attacker, so it directly supports the "detect anti-forensics activity"
part of the project's problem statement.

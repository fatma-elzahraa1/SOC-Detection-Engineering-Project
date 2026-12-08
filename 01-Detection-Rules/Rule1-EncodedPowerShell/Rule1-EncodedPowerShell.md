Rule 1 - Suspicious Execution of PowerShell with Base64 Encoded Command

MITRE ATT&CK: T1059.001 (Execution - Command and Scripting Interpreter: PowerShell)
Tactic: Execution
Log source: Sysmon Event Code 1 (Process Creation), index=sysmon

Sigma Rule
----------
Source: github.com/SigmaHQ/sigma, file proc_creation_win_powershell_encode.yml

title: Suspicious Execution of Powershell with Base64
id: fb843269-508c-4b76-8b8d-88679db22ce7
status: test
description: Commandline to launch powershell with a base64 payload
references:
  - https://github.com/redcanaryco/atomic-red-team/blob/f339e7da7d05f6057fdfcdd3742bfcf365fee2a9/atomics/T1059.001/T1059.001.md#atomic-test-20---powershell-invoke-known-malicious-cmdlets
  - https://unit42.paloaltonetworks.com/unit42-pulling-back-the-curtains-on-encodedcommand-powershell-attacks/
  - https://mikefrobbins.com/2017/06/15/simple-obfuscation-with-powershell-using-base64-encoding/
author: frack113
date: 2022-01-02
modified: 2023-01-05
tags:
  - attack.execution
  - attack.t1059.001
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith:
      - \powershell.exe
      - \pwsh.exe
    CommandLine|contains:
      - ' -e '
      - ' -en '
      - ' -enc '
      - ' -enco'
      - ' -ec '
  filter_encoding:
    CommandLine|contains: ' -Encoding '
  filter_azure:
    ParentImage|contains:
      - 'C:\Packages\Plugins\Microsoft.GuestConfiguration.ConfigurationForWindows\'
      - '\gc_worker.exe'
  condition: selection and not 1 of filter_*
falsepositives:
  - Unknown
level: medium

Attack Executed
---------------
On the Windows 10 lab VM, PowerShell:

$cmd = "Write-Output 'SOC-TEST-ENCODED'"
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
powershell.exe -enc $enc

Output: SOC-TEST-ENCODED

Splunk Detection Query (SPL)
-----------------------------
index=sysmon EventCode=1 (Image="*\\powershell.exe" OR Image="*\\pwsh.exe")
(CommandLine="* -e *" OR CommandLine="* -en *" OR CommandLine="* -enc *" OR CommandLine="* -enco*" OR CommandLine="* -ec *")
NOT CommandLine="* -Encoding *"
| table _time, host, User, ParentImage, CommandLine

Detected: 2026-10-23 02:54:38.649, host DESKTOP-DI2GMCC, user SOC.

False Positive Tuning
----------------------
Benign comparison command (run to resemble normal admin use of -Encoding):

mkdir C:\SOC-Attacks
"test" | Out-File C:\SOC-Attacks\fp-test.txt -Encoding utf8
powershell.exe -Command "Get-Content C:\SOC-Attacks\fp-test.txt -Encoding utf8"

Before the NOT -Encoding filter (just Image + the -e/-enc flags): 4 events in the test window -
3 of them were the benign -Encoding command run three times, 1 was the real encoded-command
attack.

After adding NOT CommandLine="* -Encoding *": 1 event - only the real attack. All 3 benign
matches correctly excluded.

Alert Configuration
--------------------
Title: Rule1 - Encoded PowerShell (T1059.001)
Description: Detects PowerShell executed with Base64 encoded command
Alert type: Scheduled, Cron * * * * *, Time range: Last 15 minutes
Trigger condition: Number of results > 0, Trigger: Once
Throttle: suppress by host, 15 minutes
Trigger action: Add to Triggered Alerts, Severity: Medium
Triggered example: 2026-10-23 03:23:02 Egypt Daylight Time

Notes
-----
Rule 1 was one of the first two rules built, originally saved without a throttle. We later
found Rules 1 and 2 were firing repeated duplicate alerts for the same single attack event
(same event kept re-matching inside the 15-minute scheduled search window), so Throttle
(suppress by host, 15 minutes) was added to this rule and to every rule after it.

Rule 8 - NTFS Alternate Data Stream (ADS) Creation via Type Command

MITRE ATT&CK: T1564.004 (Defense Evasion - Hide Artifacts: NTFS File Attributes /
Alternate Data Streams)
Tactic: Defense Evasion
Log source: Sysmon Event Code 1 (Process Creation), index=sysmon

Sigma Rule
----------
Found on github.com/SigmaHQ/sigma through code search for "type" plus ADS-related keywords.

title: NTFS Alternate Data Stream Creation via Type Command
status: stable
description: Detects use of the built-in "type" command (and related makecab/reg export
  patterns) to write content into an NTFS Alternate Data Stream (filename:streamname), a
  technique used to hide data or payloads from normal directory listings and most
  file-based scanning.
logsource:
  category: process_creation
  product: windows
detection:
  selection_ads_marker:
    CommandLine|contains: 'txt:'
  selection_type_redirect:
    CommandLine|contains: 'type '
    CommandLine|contains: ' > '
  selection_makecab:
    CommandLine|contains: 'makecab '
    CommandLine|contains: '.cab'
  selection_reg_export:
    CommandLine|contains: 'reg '
    CommandLine|contains: ' export '
  condition: selection_ads_marker and (selection_type_redirect or selection_makecab or selection_reg_export)
falsepositives:
  - Rare legitimate scripted use of ADS for metadata (e.g. Zone.Identifier handling)
level: medium
tags:
  - attack.defense_evasion
  - attack.t1564.004

Attack Executed
---------------
Two issues came up before a correct detection happened, both worth explaining in the defense:

Issue 1 - PowerShell misreads the colon. PowerShell's > redirection treats
filename:stream as a drive reference ("Cannot find drive"), because PowerShell's provider
syntax uses ":" for drives. Fixed by wrapping the command inside cmd.exe /c "...", where the
colon is correctly read as the NTFS ADS separator.

Issue 2 - echo doesn't match the rule. The rule looks for the "type" command, not "echo", in
the command line. Using echo produced zero detections even though the ADS was technically
created. Fixed by re-running with the "type" command the rule requires.

Final attack command, on the Windows 10 lab VM:

cmd.exe /c "type source.txt > normal-document2.txt:hidden.txt"

This hides content inside an Alternate Data Stream named "hidden.txt" attached to an otherwise
normal-looking file ("normal-document2.txt"), which would not show up in a regular directory
listing or file size check.

Splunk Detection Query (SPL)
-----------------------------
index=sysmon EventCode=1
CommandLine="*txt:*"
(CommandLine="*type *" CommandLine="* > *")
OR ((CommandLine="*makecab *" CommandLine="*.cab*") OR (CommandLine="*reg *" CommandLine="* export *"))
| table _time, host, User, ParentImage, Image, CommandLine

Detected: 2026-10-31 23:00:56.478, host DESKTOP-DI2GMCC, cmd.exe "type source.txt >
normal-document2.txt:hidden.txt".

False Positive Tuning
----------------------
Benign comparison: normal cmd.exe "type" usage to just display a file's contents on screen,
with no colon-based ADS target in the command line:

cmd.exe /c "type source.txt"

Before the full filter (just CommandLine="*type *source.txt*"): 2 events in the test window -
the real ADS-creation command and the benign plain "type source.txt" display command.

With the full filter (requiring the "txt:" ADS marker as well), only 1 event matched - the
real ADS-creation command. The benign plain "type" command was correctly excluded since it has
no colon-based stream target.

Alert Configuration
--------------------
Alert type: Scheduled, Cron * * * * *, Time range: Last 15 minutes
Trigger condition: Number of results > 0, Trigger: Once
Throttle: Suppress by host, 15 minutes
Trigger action: Add to Triggered Alerts, Severity: Medium

Notes
-----
This rule shows why the exact command syntax in a Sigma rule matters: echo and type both end
up writing into an Alternate Data Stream, but the rule's logic is built around the specific
command string attackers are commonly observed using (type), so only that exact pattern
triggers the alert.

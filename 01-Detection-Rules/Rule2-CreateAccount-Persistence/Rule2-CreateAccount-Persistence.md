Rule 2 - New User Created Via Net.EXE (Persistence)

MITRE ATT&CK: T1136.001 (Persistence - Create Account: Local Account)
Tactic: Persistence
Log source: Sysmon Event Code 1 (Process Creation), index=sysmon

Sigma Rule
----------
Source: github.com/SigmaHQ/sigma, file proc_creation_win_net_user_add.yml

title: New User Created Via Net.EXE
id: cd219ff3-fa99-45d4-8380-a7d15116c6dc
related:
  - id: b9f0e6f5-09b4-4358-bae4-08408705bd5c
    type: similar
status: test
description: Identifies the creation of local users via the net.exe command.
references:
  - https://eqllib.readthedocs.io/en/latest/analytics/014c3f51-89c6-40f1-ac9c-5688f26090ab.html
  - https://github.com/redcanaryco/atomic-red-team/blob/f339e7da7d05f6057fdfcdd3742bfcf365fee2a9/atomics/T1136.001/T1136.001.md
author: Endgame, JHasenbusch (adapted to Sigma for oscd.community)
date: 2018-10-30
modified: 2023-02-21
tags:
  - attack.persistence
  - attack.t1136.001
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    Image|endswith:
      - '\net.exe'
      - '\net1.exe'
    OriginalFileName:
      - 'net.exe'
      - 'net1.exe'
  selection_cli:
    CommandLine|contains|all:
      - 'user'
      - 'add'
  condition: all of selection_*
falsepositives:
  - Legitimate user creation.
  - Better use event IDs for user creation rather than command line rules.
level: medium

Attack Executed
---------------
On the Windows 10 lab VM, PowerShell:

net user socbackdoor P@ssw0rd123! /add
net user

Output confirmed the new account "socbackdoor" was created under \\DESKTOP-DI2GMCC.

Splunk Detection Query (SPL)
-----------------------------
index=sysmon EventCode=1 (Image="*\\net.exe" OR Image="*\\net1.exe" OR OriginalFileName="net.exe" OR OriginalFileName="net1.exe")
CommandLine="*user*" CommandLine="*add*"
| table _time, host, User, ParentImage, Image, CommandLine

Result: 2 events for the one attack, both true positive, not false positives -

2026-10-24 02:12:44.607 - powershell.exe -> net.exe "net.exe" user socbackdoor P@ssw0rd123! /add
2026-10-24 02:12:45.018 - net.exe -> net1.exe  "net1 user socbackdoor P@ssw0rd123! /add"

The 2 events are not a false positive - net.exe is actually just a wrapper that internally
calls net1.exe to do the real work, so one typed command legitimately produces two
process-creation events (parent net.exe, child net1.exe). This is worth explaining clearly in
the defense since it looks at first like duplication but is actually expected Windows behavior.

False Positive Tuning
----------------------
Both matched events above are genuine true positives from the one attack command (parent +
child process pair). No unrelated/benign net.exe "user ... add" activity was found in the test
window, so there was nothing to filter out for this rule - precision was already clean between
the parent/child pair.

Alert Configuration
--------------------
Title: Rule2 - New User Created via net.exe (T1136.001)
Description: Detects local user creation via net.exe
Alert type: Scheduled, Cron * * * * *, Time range: Last 15 minutes
Trigger condition: Number of results > 0, Trigger: Once
Throttle: suppress by host, 15 minutes
Trigger action: Add to Triggered Alerts, Severity: High

Notes
-----
Rule 2 was one of the first two rules built, originally saved without a throttle. Without it,
the Triggered Alerts page showed this alert firing repeatedly every minute for the same single
attack (over a dozen duplicate entries) because the scheduled search kept re-matching the same
event inside its 15-minute lookback window. Throttle (suppress by host, 15 minutes) was added
afterward.

A later candidate rule idea (Scheduled Task Persistence) was rejected specifically because it
would have duplicated this rule's tactic coverage (Persistence).

Tip for the defense: be ready to explain net.exe vs net1.exe (net.exe is a thin wrapper, net1.exe
does the actual work) since it's the reason this rule's selection checks both binaries.

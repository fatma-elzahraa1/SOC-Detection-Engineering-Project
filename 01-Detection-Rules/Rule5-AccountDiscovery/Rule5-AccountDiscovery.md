Rule 5 - Account/Group Discovery via net.exe

MITRE ATT&CK: T1087.001 (Local Account) / T1087.002 (Domain Account) - Discovery
Tactic: Discovery
Log source: Sysmon Event Code 1 (Process Creation), index=sysmon

Sigma Rule
----------
Rule found on github.com/SigmaHQ/sigma (process_creation, product windows, net.exe/net1.exe
based discovery rule). The exact rule title/id screenshot was corrupted when saved, so the
logic below is reconstructed from the exact SPL we built and ran, which maps directly to the
rule's selection fields - confirm the literal title/id against your own GitHub history before
the defense if you want to quote it exactly.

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
  selection_cmd:
    CommandLine|contains:
      - ' group '
      - ' localgroup '
  selection_target:
    CommandLine|contains:
      - 'domain admins'
      - ' administrator'
      - 'enterprise admins'
      - 'Remote Desktop Users'
      - ' /do'
  filter_add:
    CommandLine|contains: '/add'
  filter_parent_net:
    ParentImage|endswith: '\net.exe'
  condition: selection_img and selection_cmd and selection_target and not filter_add and not filter_parent_net
tags:
  - attack.discovery
  - attack.t1087.001
  - attack.t1087.002
level: low

Attack Executed
---------------
On the Windows 10 lab VM, PowerShell:

net group "domain admins" /domain
net localgroup administrators

The first command returned "System error 1355" (the lab VM is in a WORKGROUP, not a domain,
so there is no domain controller to answer this query) - still a valid detection target since
the command itself is what matters, not whether it succeeds. The second command succeeded and
listed Administrator and SOC as members.

Splunk Detection Query (SPL)
-----------------------------
index=sysmon EventCode=1 (Image="*\\net.exe" OR Image="*\\net1.exe" OR OriginalFileName="net.exe" OR OriginalFileName="net1.exe")
((CommandLine="* group *" OR CommandLine="* localgroup *") (CommandLine="*domain admins*" OR CommandLine="* administrator*" OR CommandLine="*enterprise admins*" OR CommandLine="*Remote Desktop Users*" OR CommandLine="* /do*") NOT CommandLine="*/add*")
OR (CommandLine="* accounts *" CommandLine="* /do*")
NOT ParentImage="*\\net.exe"
| table _time, host, User, ParentImage, Image, CommandLine

Detected: 2 events -
2026-10-30 00:48:17.036 - net.exe "group \"domain admins\" /domain"
2026-10-30 00:48:46.070 - net.exe "localgroup administrators"

False Positive Tuning
----------------------
Without the NOT ParentImage="*\net.exe" condition, the search returned 4 events instead of 2 -
net.exe internally calls net1.exe to do the actual work, so each typed command produced both a
net.exe event and a child net1.exe event (same duplication behavior documented in Rule 2).
Adding NOT ParentImage="*\net.exe" keeps only the parent-level event and removes the duplicate
child event, bringing the count down from 4 to the correct 2 (one per command actually typed).

Alert Configuration
--------------------
Title: Rule5 - Account Discovery via net.exe (T1087.001)
Description: Detects reconnaissance of privileged groups/accounts using net.exe
Alert type: Scheduled, Cron * * * * *, Time range: Last 15 minutes
Trigger condition: Number of results > 0, Trigger: Once
Throttle: Suppress by host, 15 minutes (checked at save time)
Trigger action: Add to Triggered Alerts, Severity: Low

Notes
-----
Account Discovery is usually one of the first things an attacker does after gaining initial
access, to understand what accounts and privileges exist on a host before trying privilege
escalation or lateral movement - worth mentioning why this still matters even at low severity.

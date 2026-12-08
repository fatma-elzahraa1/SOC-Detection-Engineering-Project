Rule 7 - Suspicious SYSTEM User Process Creation

MITRE ATT&CK: T1003 (OS Credential Dumping) / T1134 (Access Token Manipulation) / T1027
(Obfuscated Files or Information)
Tactic: Credential Access / Privilege Escalation
Log source: Sysmon Event Code 1 (Process Creation), index=sysmon

Sigma Rule (full, confirmed from source)
-------------------------------------------
Source: github.com/SigmaHQ/sigma, file proc_creation_win_susp_system_user_anomaly.yml

title: Suspicious SYSTEM User Process Creation
id: 2617e7ed-adb7-40ba-b0f3-8f9945fe6c09
status: test
description: Detects a suspicious process creation as SYSTEM user (suspicious program or
  command line parameter)
references:
  - Internal Research
  - https://tools.thehacker.recipes/mimikatz/modules
author: Florian Roth (Nextron Systems), David ANDRE (additional keywords)
date: 2021-12-20
modified: 2025-10-19
tags:
  - attack.credential-access
  - attack.privilege-escalation
  - attack.stealth
  - attack.t1134
  - attack.t1003
  - attack.t1027
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    IntegrityLevel:
      - 'System'
      - 'S-1-16-16384'
    User|contains:            # covers many language settings
      - 'AUTHORI'
      - 'AUTORI'
  selection_special:
    Image|endswith:
      - '\calc.exe'
      - '\cscript.exe'
      - '\forfiles.exe'
      - '\hh.exe'
      - '\mshta.exe'
      - '\ping.exe'
      - '\wscript.exe'
    CommandLine|re: 'net\s+user\s+'
    CommandLine|contains:
      - ' -NoP '             # Often used in malicious PowerShell commands
      - ' -W Hidden '        # Often used in malicious PowerShell commands
      - ' -decode '          # Used with certutil
      - ' /decode '          # Used with certutil
      - ' /urlcache '        # Used with certutil
      - ' -urlcache '        # Used with certutil
      - ' -e* JAB'           # PowerShell encoded commands
      - ' -e* SUVYI'         # PowerShell encoded commands
      - ' -e* SQBFAFgA'      # PowerShell encoded commands
      - ' -e* aWV4I'         # PowerShell encoded commands
      - ' -e* IAB'           # PowerShell encoded commands
      - ' -e* PAA'           # PowerShell encoded commands
      - ' -e* aQB1AHgA'      # PowerShell encoded commands
      - 'vssadmin delete shadows'      # Ransomware
      - 'reg SAVE HKLM'                # save registry SAM - syskey extraction
      - 'Microsoft\Windows\CurrentVersion\Run'  # Run key - often combined with REG ADD
      - '.downloadstring('   # PowerShell download command
      - '.downloadfile('     # PowerShell download command
      - ' /ticket:'          # Rubeus
      - 'dpapi::'            # Mimikatz
      - 'event::clear'       # Mimikatz
      - 'event::drop'        # Mimikatz
      - 'id::modify'         # Mimikatz
      - 'kerberos::'         # Mimikatz
      - 'lsadump::'          # Mimikatz
      - 'misc::'             # Mimikatz
      - 'privilege::'        # Mimikatz
      - 'rpc::'              # Mimikatz
      - 'sekurlsa::'         # Mimikatz
      - 'sid::'              # Mimikatz
      - 'token::'            # Mimikatz
      - 'vault::cred'        # Mimikatz
      - 'vault::list'        # Mimikatz
      - ' p::d '             # Mimikatz
      - ';iex('              # PowerShell IEX
      - 'MiniDump'           # Process dumping method apart from procdump
  filter_main_ping:
    CommandLine|contains|all:
      - 'ping'
      - '127.0.0.1'
      - ' -n '
  filter_vs:
    Image|endswith: '\PING.EXE'
    ParentCommandLine|contains: '\DismFoDInstall.cmd'
  filter_config_mgr:
    ParentImage|contains: ':\Packages\Plugins\Microsoft.GuestConfiguration.ConfigurationForWindows\'
  filter_java:
    ParentImage|contains:
      - ':\Program Files (x86)\Java\'
      - ':\Program Files\Java\'
    ParentImage|endswith: '\bin\javaws.exe'
    Image|contains:
      - ':\Program Files (x86)\Java\'
      - ':\Program Files\Java\'
    Image|endswith: '\bin\jp2launcher.exe'
    CommandLine|contains: ' -ma '
  condition: all of selection* and not 1 of filter_*
falsepositives:
  - Administrative activity
  - Scripts and administrative tools used in the monitored environment
  - Monitoring activity
level: high

Attack Executed
---------------
Goal: simulate a process running with NT AUTHORITY\SYSTEM integrity performing a
credential-access-style action, without running a real malicious tool.

Step 1 - get a process to run as SYSTEM, via a Scheduled Task. The first attempt used a real
Mimikatz-style command and was blocked outright:

schtasks /create /tn "SystemTest" /tr "cmd.exe /c sekurlsa::logonpasswords & privilege::debug" /sc once /st 00:00 /ru SYSTEM /f
-> This script contains malicious content and has been blocked by your antivirus software.
   FullyQualifiedErrorId: ScriptContainedMaliciousContent

Step 2 - switched to a safe textual simulation that reproduces the exact command-line string a
real credential-dumping attempt (reg SAVE HKLM - used to export the SAM hive for offline syskey
extraction) would show in process-creation logs, without touching any real credential material:

schtasks /create /tn "SystemTest" /tr "cmd.exe /c echo reg SAVE HKLM test-backup" /sc once /st 00:00 /ru SYSTEM /f
schtasks /run /tn "SystemTest"
-> SUCCESS: The scheduled task "SystemTest" has successfully been created.

Splunk Detection Query (SPL)
-----------------------------
index=sysmon EventCode=1 (IntegrityLevel="System" OR IntegrityLevel="S-1-16-16384") (User="*AUTHORI*" OR User="*AUTORI*")
((Image="*\\calc.exe") OR (Image="*\\cscript.exe") OR (Image="*\\forfiles.exe") OR (Image="*\\hh.exe") OR (Image="*\\mshta.exe") OR (Image="*\\ping.exe") OR (Image="*\\wscript.exe")
OR (CommandLine="*net user *") OR (CommandLine="* -NoP *") OR (CommandLine="* -W Hidden *") OR (CommandLine="*vssadmin delete shadows*") OR (CommandLine="*reg SAVE HKLM*")
OR (CommandLine="*sekurlsa::*") OR (CommandLine="*privilege::*") OR (CommandLine="*lsadump::*") OR (CommandLine="*kerberos::*") OR (CommandLine="*mimikatz*"))
NOT (CommandLine="*ping*127.0.0.1*-n*")
| table _time, host, User, IntegrityLevel, ParentImage, Image, CommandLine

Detected: 2026-10-31 02:00:10.652, host DESKTOP-DI2GMCC, IntegrityLevel System, NT
AUTHORITY\SYSTEM, cmd.exe "cmd.exe" /c echo reg SAVE HKLM test-backup.

False Positive Tuning
----------------------
Benign baseline: all SYSTEM-integrity cmd.exe activity in a 15-minute window (no suspicious
keyword filter), just to show how much legitimate background noise exists at SYSTEM level:

index=sysmon EventCode=1 (IntegrityLevel="System" OR IntegrityLevel="S-1-16-16384") (User="*AUTHORI*" OR User="*AUTORI*") Image="*\\cmd.exe" | table _time, CommandLine

Result: 26 events - all legitimate SYSTEM-level background activity: Splunk Universal
Forwarder internal checks (btool server list ..., _internal pre-flight-checks, WinPrintMon.cmd,
WinNetMon.cmd, WinHostMon.cmd, WinEventLog.cmd, MonitorNoHandle.cmd), and VMware Tools' own
poweron-vm-default.bat script.

With the full rule filter (the specific suspicious-command list above), only 1 event matched -
the simulated "reg SAVE HKLM" command. This is a strong, concrete example for the defense: raw
SYSTEM-level process activity alone is far too noisy to alert on (26 legitimate events just from
normal background services), so the rule's value comes entirely from the specific command-line
keyword list, not from the SYSTEM integrity condition by itself.

Alert Configuration
--------------------
Title: Rule7 - Suspicious SYSTEM Process Creation (T1003/T1134)
Description: Detects suspicious process creation under SYSTEM integrity level
(credential access/privilege escalation indicators)
Alert type: Scheduled, Cron * * * * *, Time range: Last 15 minutes
Trigger condition: Number of results > 0, Trigger: Once
Throttle: Suppress by host, 15 minutes (checked at save time)
Trigger action: Add to Triggered Alerts, Severity: High

Notes - why simulation instead of real Mimikatz
--------------------------------------------------
Detection Engineering testing is about validating that a detection rule correctly recognizes
the textual/behavioral pattern it is designed to catch - the command-line signature, the
process context - not about compromising a live environment. Running real attack tooling like
Mimikatz belongs to Red Team / Penetration Testing engagements, and in our case it was also
directly blocked by Windows Defender's script-content protection when we tried it (see the
sekurlsa::/privilege:: attempt above). Since this is a Detection Engineering / SOC project,
reproducing the exact command-line strings safely (Detection Simulation) is both the correct
methodology and, in practice, the only one that worked on this VM.

Rule 6 - Suspicious Certutil Command (Ingress Tool Transfer)

MITRE ATT&CK: T1105 (Ingress Tool Transfer) / T1027 (Obfuscated Files or Information)
Tactic: Command and Control / Defense Evasion
Log source: Sysmon Event Code 1 (Process Creation), index=sysmon

Sigma Rule
----------
Found on github.com/SigmaHQ/sigma through code search for "certutil".

title: Suspicious Certutil Command
status: stable
description: Detects usage of certutil.exe, a legitimate Windows binary, being abused to
  download remote files or decode encoded payloads - a common Living-off-the-Land Binary
  (LOLBin) technique for ingress tool transfer and defense evasion.
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\certutil.exe'
    OriginalFileName: 'CertUtil.exe'
  selection_flags:
    CommandLine|contains:
      - 'urlcache '
      - 'verifyctl '
      - 'URL '
  selection_proto:
    CommandLine|contains: 'http'
  condition: selection and selection_flags and selection_proto
falsepositives:
  - Administrators or scripts legitimately using certutil for certificate management
level: medium
tags:
  - attack.command_and_control
  - attack.defense_evasion
  - attack.t1105
  - attack.t1027

Attack Executed
---------------
On the Windows 10 lab VM, cmd/PowerShell. The -urlcache flag was tried first and blocked by
Windows Defender ("Access is denied"). We confirmed this was not caused by Attack Surface
Reduction rules (Get-MpPreference | Select-Object AttackSurfaceReductionRules_Ids came back
empty). We then used the alternate -URL flag, which is also a valid match in the same Sigma
rule's selection_flags list:

certutil.exe -URL http://example.com
certutil.exe -URL http://testsafebrowsing.appspot.com/s/malware.html

Only safe, non-malicious test URLs were used - no real malicious payload was ever downloaded.

Splunk Detection Query (SPL)
-----------------------------
index=sysmon EventCode=1 (Image="*\\certutil.exe" OR OriginalFileName="CertUtil.exe")
(CommandLine="*urlcache *" OR CommandLine="*verifyctl *" OR CommandLine="*URL *")
CommandLine="*http*"
| table _time, host, User, ParentImage, Image, CommandLine

Detected: 2 events -
2026-10-30 01:15:39.989 - certutil.exe -URL http://example.com
2026-10-30 01:22:45.050 - certutil.exe -URL http://testsafebrowsing.appspot.com/s/malware.html

False Positive Tuning
----------------------
Benign comparison: certutil run with no URL-fetch flag at all.

certutil.exe -?

Without the flag/http filters (just matching certutil.exe execution), the test window returned
3 events: the 2 real -URL downloads above, plus the benign "-?" help invocation. With the full
filter (requiring urlcache/verifyctl/URL AND the literal string "http"), only the 2 real
downloads matched - the benign help command was correctly excluded.

Alert Configuration
--------------------
Alert type: Scheduled, Cron * * * * *, Time range: Last 15 minutes
Trigger condition: Number of results > 0, Trigger: Once
Throttle: Suppress by host, 15 minutes
Trigger action: Add to Triggered Alerts, Severity: Medium

Notes
-----
LOLBin abuse means using a legitimate, digitally-signed Windows binary for a malicious
purpose. The binary itself is trusted by most security tools, so detection has to rely on
behavioral/command-line context (the specific flags used) rather than flagging the binary's
execution on its own - good point to be ready to explain in the defense.

Threat Intelligence Enrichment (bonus)
----------------------------------------
As an extension of this rule's playbook, the destination URL was checked against VirusTotal's
URL analysis API (v3). The test URL used above was confirmed malicious by multiple reputable
engines, including Google Safe Browsing, Kaspersky, BitDefender, and Sophos, with a detected
threat family of "Mal/HTMLGen-A" - demonstrating how automated threat-intelligence enrichment
can confirm a SOC analyst's initial detection with an independent, authoritative source.

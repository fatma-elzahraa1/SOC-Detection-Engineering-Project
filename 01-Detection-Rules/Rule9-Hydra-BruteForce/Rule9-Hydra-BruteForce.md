Rule 9 - Hydra Brute Force Tool Usage

MITRE ATT&CK: T1110 / T1110.001 (Credential Access - Brute Force: Password Guessing)
Tactic: Credential Access
Log source: Sysmon Event Code 1 (Process Creation), index=sysmon

Sigma Rule
----------
Found on github.com/SigmaHQ/sigma by searching the technique id T1110, after an earlier pass
through keyword search only turned up deprecated candidates and this rule was set aside and
picked up again later.

title: Hydra Brute Force Tool Usage
status: stable
description: Detects command-line usage of the Hydra brute-force / password-guessing tool,
  identified by its -u/-p flags combined with its characteristic placeholder syntax for user
  and password lists in the command line.
logsource:
  category: process_creation
  product: windows
detection:
  selection_flags:
    CommandLine|contains:
      - '-u '
      - '-p '
  selection_placeholder:
    CommandLine|contains:
      - '^USER^'
      - '^PASS^'
  condition: selection_flags and selection_placeholder
falsepositives:
  - Unlikely - this placeholder syntax combined with -u/-p flags is specific to Hydra
level: high
tags:
  - attack.credential_access
  - attack.t1110
  - attack.t1110.001

Attack Executed
---------------
Executed as a Detection Simulation on the Windows 10 lab VM itself (reproducing Hydra's exact
command-line syntax via echo, the same safe-simulation approach used for Rule 7, rather than
running real Hydra against a target over the network):

cmd.exe /c "echo hydra -u -p ^^USER^^ ^^PASS^^ test-simulation"

Caret-stripping issue: on the first attempt, cmd.exe's own escape mechanism stripped the ^
characters out of the command line before they reached process-creation logging. Fixed by
doubling the carets (^^USER^^, ^^PASS^^) so the logged CommandLine field ended up containing
the exact ^USER^ / ^PASS^ substrings the Sigma rule expects.

Splunk Detection Query (SPL)
-----------------------------
index=sysmon EventCode=1
CommandLine="*-u *" CommandLine="*-p *"
(CommandLine="*^USER^*" OR CommandLine="*^PASS^*")
| table _time, host, User, ParentImage, Image, CommandLine

Detected: 2026-11-01 14:31:43.755, host DESKTOP-DI2GMCC, cmd.exe "cmd.exe" /c "echo hydra -u -p
^^USER^^ ^^PASS^^ test-simulation".

False Positive Tuning
----------------------
Two benign comparison commands were run to make sure the rule isn't just matching the words
"USER"/"PASS" on their own:

cmd.exe /c "echo this is just testing USER and PASS keywords without the special flags"
cmd.exe /c "echo some-tool --login ^USER^ --password ^PASS^"

Neither benign command matched, because the rule requires the specific -u / -p flag pair
together with the caret-wrapped placeholders - plain mentions of "USER"/"PASS" as words, or a
different tool's --login/--password syntax, don't satisfy the full condition. Only the real
Hydra-pattern command matched.

Alert Configuration
--------------------
Alert type: Scheduled, Cron * * * * *, Time range: Last 15 minutes
Trigger condition: Number of results > 0, Trigger: Once
Throttle: Suppress by host, 15 minutes
Trigger action: Add to Triggered Alerts, Severity: High

Notes
-----
This rule was deferred during initial research because no actively supported Sigma Brute Force
rule turned up on the first pass, and picked up again later once a working, non-deprecated
match was found by searching the MITRE technique id (T1110) instead of keywords - a useful
point to mention in the defense about methodically closing a gap in tactic coverage rather than
skipping it.

Be ready to explain in the defense why this was simulated (Detection Simulation on the local
VM) rather than running actual Hydra from Kali against the Windows VM over the network: the
goal was to validate that the detection rule recognizes Hydra's command-line signature, which
the simulation reproduces exactly without needing a live brute-force run.

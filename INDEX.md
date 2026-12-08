Project Folder Index - SOC-Project-Final
===========================================

01-Detection-Rules/ - One folder per rule (Rule1 ... Rule10). Each contains:
  - The rule's .md file: the real Sigma rule, the SPL detection query, the attack simulation,
    and the false-positive tuning evidence.
  - Screenshots/ - all screenshots for that rule (Sigma research, attack execution, Splunk
    detection, tuning before/after, alert configuration, triggered alert).
  - Screenshots/End-to-End-SOAR-Test/ - screenshots showing that specific rule's alert flowing
    through the full pipeline (attack -> Splunk alert -> Telegram notification).

02-SOAR-Shuffle/ - The Shuffle workflow write-up + screenshots of the workflow canvas, the
  Telegram app config, and a received Telegram message (05-08: full history of Telegram alerts from the SOC Triage Alert Bot, Dec 1-5).

03-Dashboard-Metrics/ - Screenshots of the MTTD/MTTR/severity/MITRE-coverage dashboard panels.

04-Case-Management/ - metrics_report.py and dashboard_app.py (credentials have been moved to
  environment variables - see .env.example in this folder before running them), plus
  screenshots of the case record in the Datastore and the metrics dashboard
  (03-case-management-dashboard.png shows the full Case Management dashboard; analyst name redacted).

05-AI-Triage-Assistant/ - The AI triage scripts (ai_triage.py, ai_triage_auto.py, app.py),
  the local run command (poweshell.txt), and screenshots of Ollama setup and the tool running
  (06-ai-triage-assistant-ui.png shows the live Streamlit triage UI; sensitive value redacted).
  (Splunk password moved to an environment variable - see .env.example in this folder.)

06-Triage-Reports/ - The 3 written incident triage reports (analyst name removed before
  sharing/GitHub, per standing privacy preference).

07-Threat-Intel-MITRE/ - The MITRE ATT&CK Navigator layer files (two versions kept, from
  different points in the project).

08-Sigma-Rule-Sources/ - A reference list of the exact SigmaHQ GitHub URL and rule id for
  every one of the 10 rules, for citing the original source.

README.md - The project overview (goal, infrastructure, rules table, SOAR, dashboard, triage,
  remaining work).

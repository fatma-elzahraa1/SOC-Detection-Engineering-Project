SOAR Playbook - "SOC-Alert-Notification" Workflow (Shuffle)

Platform: Shuffle (shuffler.io)
Purpose: Automated notification and case-creation pipeline triggered by Splunk alerts

Overview
--------
Every one of the 10 Splunk detection rules is configured to send its triggered alert, via a
webhook action, to a single shared Shuffle workflow named "SOC-Alert-Notification". This
workflow is the automation layer connecting Detection (Splunk) to Response (notifying the team
and opening a case), without requiring an analyst to manually check Splunk for each rule.

Trigger
-------
- Node: Webhook (receives the Splunk alert payload as JSON when any of the 10 rules fires).
- Each Splunk alert action is configured to POST its alert payload to this workflow's unique
  Webhook URL.

Core Actions
------------
1. Telegram notification - sends a formatted alert message to the SOC team's Telegram channel,
   including:
   - Rule name (search_name)
   - Affected host
   - Alert time
   - A pointer to Splunk / the Case Management system for full details

2. Case creation (Shuffle Incidents) - automatically creates a case/incident record in
   Shuffle's built-in case management (Datastore-backed), so every triggered alert has a
   corresponding tracked case without manual entry.

Design decisions and lessons learned
---------------------------------------
- Centralizing all 10 rules on one shared workflow (rather than one workflow per rule) keeps
  Splunk-side configuration simple: every alert action points to the same Webhook URL, and all
  notification/case-creation logic lives in one place.
- A planned extension (automated VirusTotal URL enrichment: extracting a URL from the alert's
  CommandLine field, checking it against VirusTotal's API, and reporting the verdict back to
  the team via a second Telegram message) was prototyped successfully in isolation (correct
  base64url encoding of the target URL, correct VirusTotal v3 "Get a URL analysis report" call,
  correct result parsing of last_analysis_stats). During integration testing, a workflow-level
  configuration fault was discovered (the workflow's internal start-node setting had become
  corrupted, pointing to the wrong action), which caused the entire notification pipeline to be
  skipped during live execution. Root-caused via direct inspection of the workflow's exported
  JSON definition. Given the cost/risk of migrating to a new workflow (which would require
  re-pointing all 10 Splunk alert actions to a new Webhook URL), the VirusTotal enrichment nodes
  were removed from this production workflow to restore the core Telegram+Case pipeline, and
  are planned to be rebuilt in a separate, non-production workflow before being reintroduced
  here safely.
- Lesson for future workflow maintenance: Shuffle's "Test Action" button validates a single
  node in isolation and does not catch workflow-level graph/start-node problems - always
  validate the full pipeline with a real end-to-end trigger (not just Test Action) before
  relying on a workflow in production.

Status
------
Core pipeline (Webhook -> Telegram notification -> Case creation) confirmed working end-to-end
via live Splunk-triggered tests. VirusTotal enrichment is a planned follow-on enhancement, to be
rebuilt and validated separately before being added back into this workflow.

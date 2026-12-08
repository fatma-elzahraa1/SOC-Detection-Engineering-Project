import os
import requests

requests.packages.urllib3.disable_warnings()

# Credentials are read from environment variables instead of being hardcoded,
# so this script is safe to publish on a public GitHub repo.
# Set these before running (see .env.example in this folder):
#   export SPLUNK_USER="admin"
#   export SPLUNK_PASS="your-real-splunk-password"
SPLUNK_HOST = "https://localhost:8089"
SPLUNK_USER = os.environ.get("SPLUNK_USER", "admin")
SPLUNK_PASS = os.environ["SPLUNK_PASS"]
OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL_NAME = "llama3.2:1b"

AUTH = (SPLUNK_USER, SPLUNK_PASS)


def get_rules_list():
    """Fetch all Saved Searches whose name starts with 'Rule'."""
    url = f"{SPLUNK_HOST}/services/saved/searches"
    params = {"output_mode": "json", "count": 0}
    resp = requests.get(url, auth=AUTH, verify=False, params=params)
    resp.raise_for_status()
    data = resp.json()
    names = [e["name"] for e in data["entry"] if e["name"].startswith("Rule")]
    names.sort()
    return names


def run_savedsearch(rule_name):
    """Run the saved search itself and get the most recent result it returns."""
    url = f"{SPLUNK_HOST}/services/search/jobs"
    payload = {
        "search": f'| savedsearch "{rule_name}"',
        "exec_mode": "oneshot",
        "output_mode": "json"
    }
    resp = requests.post(url, auth=AUTH, verify=False, data=payload)
    resp.raise_for_status()
    data = resp.json()
    results = data.get("results", [])
    if not results:
        return None
    return results[0]  # most recent result


def extract_fields(row):
    host = row.get("host", "unknown")
    alert_time = row.get("alert_time") or row.get("_time", "unknown")
    details = (
        row.get("details")
        or row.get("Message")
        or row.get("CommandLine")
        or "No additional details available"
    )
    return host, alert_time, details


def analyze_alert(rule_name, host, alert_time, details):
    prompt = f"""You are a SOC (Security Operations Center) analyst assistant.
Analyze the following security alert and provide a brief assessment.

Alert Details:
- Rule: {rule_name}
- Host: {host}
- Time: {alert_time}
- Details: {details}

Please provide:
1. Classification: True Positive or False Positive (and why)
2. Severity assessment (Low/Medium/High/Critical)
3. A one-sentence summary of what likely happened
4. A recommended next action for the analyst

Keep your response concise (max 120 words)."""

    payload = {"model": MODEL_NAME, "prompt": prompt, "stream": False}
    response = requests.post(OLLAMA_URL, json=payload)
    response.raise_for_status()
    return response.json()["response"]


def main():
    print("Fetching the list of Rules from Splunk...\n")
    rules = get_rules_list()

    if not rules:
        print("No rules found. Make sure your alert names in Splunk start with 'Rule'.")
        return

    print("Select the Rule you want to analyze:\n")
    for i, name in enumerate(rules, 1):
        print(f"{i}. {name}")

    choice = input("\nEnter the Rule number: ").strip()
    try:
        rule_name = rules[int(choice) - 1]
    except (ValueError, IndexError):
        print("Invalid number.")
        return

    print(f"\nRunning search '{rule_name}' on Splunk and fetching the latest result...")
    row = run_savedsearch(rule_name)

    if row is None:
        print("No results found for this rule (it may not have been triggered yet).")
        return

    host, alert_time, details = extract_fields(row)

    print(f"\nHost: {host}")
    print(f"Time: {alert_time}")
    print(f"Details: {details}")

    print("\nSending the data to Ollama for analysis...\n")
    analysis = analyze_alert(rule_name, host, alert_time, details)

    print("=== AI Triage Analysis ===")
    print(analysis)


if __name__ == "__main__":
    main()

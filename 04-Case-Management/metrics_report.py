import os
import requests
import json
from datetime import datetime

# Credentials are read from environment variables instead of being hardcoded,
# so this script is safe to publish on a public GitHub repo.
# Set these before running (see .env.example in this folder):
#   export SHUFFLE_ORG_ID="your-org-id"
#   export SHUFFLE_API_KEY="your-api-key"
ORG_ID = os.environ["SHUFFLE_ORG_ID"]
API_KEY = os.environ["SHUFFLE_API_KEY"]
URL = f"https://shuffler.io/api/v1/orgs/{ORG_ID}/list_cache?category=incidents"

headers = {"Authorization": f"Bearer {API_KEY}"}

resp = requests.get(URL, headers=headers)
resp.raise_for_status()
data = resp.json()

mttd_list = []
mttr_list = []
classifications = {}
total_cases = len(data.get("keys", []))

for item in data.get("keys", []):
    case = json.loads(item["value"])
    created = item["created"]
    edited = item["edited"]
    status = case.get("status", "OPEN")
    classification = case.get("classification", "Pending Review")
    alert_time_str = case.get("alert_time")

    classifications[classification] = classifications.get(classification, 0) + 1

    if alert_time_str:
        try:
            alert_dt = datetime.strptime(alert_time_str, "%Y-%m-%d %H:%M:%S")
            mttd_list.append(created - alert_dt.timestamp())
        except ValueError:
            pass

    if status == "CLOSED":
        mttr_list.append(edited - created)

print("=== SOC Case Management Metrics Report ===\n")
print(f"Total Cases: {total_cases}")

if mttd_list:
    avg_mttd = sum(mttd_list) / len(mttd_list)
    print(f"Average MTTD: {avg_mttd:.1f} seconds ({avg_mttd/60:.1f} minutes)")
else:
    print("No MTTD data available.")

if mttr_list:
    avg_mttr = sum(mttr_list) / len(mttr_list)
    print(f"Average MTTR: {avg_mttr:.1f} seconds ({avg_mttr/60:.1f} minutes)")
else:
    print("No closed cases yet - MTTR cannot be calculated.")

print("\nClassification Breakdown:")
for cls, count in classifications.items():
    pct = (count / total_cases) * 100 if total_cases else 0
    print(f"  {cls}: {count} ({pct:.1f}%)")

fp_count = classifications.get("False Positive", 0)
if total_cases:
    print(f"\nFalse Positive Rate: {(fp_count / total_cases) * 100:.1f}%")

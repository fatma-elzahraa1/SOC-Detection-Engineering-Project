import os
import streamlit as st
import requests
import json
import pandas as pd
from datetime import datetime

# Credentials are read from environment variables instead of being hardcoded,
# so this script is safe to publish on a public GitHub repo.
# Set these before running (see .env.example in this folder):
#   export SHUFFLE_ORG_ID="your-org-id"
#   export SHUFFLE_API_KEY="your-api-key"
ORG_ID = os.environ["SHUFFLE_ORG_ID"]
API_KEY = os.environ["SHUFFLE_API_KEY"]
URL = f"https://shuffler.io/api/v1/orgs/{ORG_ID}/list_cache?category=incidents"

st.set_page_config(page_title="SOC Case Management Dashboard", page_icon="📊", layout="wide")

st.title("📊 SOC Case Management Dashboard")
st.caption("Shuffle SOAR — Automated Incident Metrics (MTTD / MTTR / False Positive Rate)")

if st.button("🔄 Refresh Data"):
    st.rerun()

headers = {"Authorization": f"Bearer {API_KEY}"}
resp = requests.get(URL, headers=headers)
resp.raise_for_status()
data = resp.json()

rows = []
mttd_list = []
mttr_list = []

for item in data.get("keys", []):
    case = json.loads(item["value"])
    created = item["created"]
    edited = item["edited"]
    status = case.get("status", "OPEN")
    classification = case.get("classification", "Pending Review")
    alert_time_str = case.get("alert_time")

    mttd_sec = None
    if alert_time_str:
        try:
            alert_dt = datetime.strptime(alert_time_str, "%Y-%m-%d %H:%M:%S")
            mttd_sec = created - alert_dt.timestamp()
            mttd_list.append(mttd_sec)
        except ValueError:
            pass

    mttr_sec = None
    if status == "CLOSED":
        mttr_sec = edited - created
        mttr_list.append(mttr_sec)

    rows.append({
        "Case Name": case.get("name", "N/A"),
        "Host": case.get("host", "N/A"),
        "Severity": case.get("severity", "N/A"),
        "Status": status,
        "Classification": classification,
        "Created": datetime.fromtimestamp(created).strftime("%Y-%m-%d %H:%M:%S"),
        "MTTD (min)": round(mttd_sec / 60, 1) if mttd_sec is not None else None,
        "MTTR (min)": round(mttr_sec / 60, 1) if mttr_sec is not None else None,
    })

df = pd.DataFrame(rows)
total_cases = len(df)

col1, col2, col3, col4 = st.columns(4)
col1.metric("Total Cases", total_cases)

avg_mttd = (sum(mttd_list) / len(mttd_list) / 60) if mttd_list else None
col2.metric("Avg MTTD (min)", f"{avg_mttd:.1f}" if avg_mttd is not None else "N/A")

avg_mttr = (sum(mttr_list) / len(mttr_list) / 60) if mttr_list else None
col3.metric("Avg MTTR (min)", f"{avg_mttr:.1f}" if avg_mttr is not None else "N/A")

fp_count = len(df[df["Classification"] == "False Positive"]) if total_cases else 0
fp_rate = (fp_count / total_cases * 100) if total_cases else 0
col4.metric("False Positive Rate", f"{fp_rate:.1f}%")

st.subheader("Classification Breakdown")
if total_cases:
    st.bar_chart(df["Classification"].value_counts())

st.subheader("All Cases")
st.dataframe(df, use_container_width=True)

import os
import streamlit as st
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


@st.cache_data(ttl=10)
def get_rules_list():
    url = f"{SPLUNK_HOST}/services/saved/searches"
    params = {"output_mode": "json", "count": 0}
    resp = requests.get(url, auth=AUTH, verify=False, params=params)
    resp.raise_for_status()
    data = resp.json()
    names = [e["name"] for e in data["entry"] if e["name"].startswith("Rule")]
    names.sort()
    return names


def run_savedsearch(rule_name):
    url = f"{SPLUNK_HOST}/servicesNS/admin/search/search/jobs"
    payload = {
        "search": f'| savedsearch "{rule_name}"',
        "exec_mode": "oneshot",
        "output_mode": "json"
    }
    resp = requests.post(url, auth=AUTH, verify=False, data=payload)
    if resp.status_code != 200:
        raise RuntimeError(f"Splunk error ({resp.status_code}): {resp.text}")
    data = resp.json()
    results = data.get("results", [])
    if not results:
        return None
    return results[0]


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


st.set_page_config(page_title="AI SOC Triage Assistant", page_icon="🛡️", layout="wide")

st.title("🛡️ AI-Assisted SOC Triage Assistant")
st.caption("Splunk + Sysmon + Sigma Rules + Ollama (llama3.2:1b) — Local AI Threat Analysis")

if "chat_history" not in st.session_state:
    st.session_state.chat_history = []

with st.sidebar:
    st.header("Detection Rules")
    try:
        rules = get_rules_list()
    except Exception as e:
        st.error(f"Could not connect to Splunk: {e}")
        rules = []

    selected_rule = st.selectbox("Select a rule to investigate:", rules) if rules else None
    analyze_clicked = st.button("🔍 Analyze Latest Alert", use_container_width=True)

for msg in st.session_state.chat_history:
    with st.chat_message(msg["role"]):
        st.markdown(msg["content"])

if analyze_clicked and selected_rule:
    user_msg = f"Analyze the latest alert for **{selected_rule}**"
    st.session_state.chat_history.append({"role": "user", "content": user_msg})
    with st.chat_message("user"):
        st.markdown(user_msg)

    with st.chat_message("assistant"):
        with st.spinner("Fetching data from Splunk and running AI analysis..."):
            try:
                row = run_savedsearch(selected_rule)
                if row is None:
                    response_text = "No results found for this rule. It may not have fired yet."
                else:
                    host, alert_time, details = extract_fields(row)
                    analysis = analyze_alert(selected_rule, host, alert_time, details)
                    response_text = (
                        f"**Host:** {host}  \n"
                        f"**Time:** {alert_time}  \n"
                        f"**Details:** {details}\n\n---\n\n{analysis}"
                    )
            except Exception as e:
                response_text = f"⚠️ Error: {e}"

            st.markdown(response_text)

    st.session_state.chat_history.append({"role": "assistant", "content": response_text})

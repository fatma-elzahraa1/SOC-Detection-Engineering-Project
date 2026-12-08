import requests

OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL_NAME = "llama3.2:1b"


def analyze_alert(rule_name, host, time, details):
    prompt = f"""You are a SOC (Security Operations Center) analyst assistant.
Analyze the following security alert and provide a brief assessment.

Alert Details:
- Rule: {rule_name}
- Host: {host}
- Time: {time}
- Details: {details}

Please provide:
1. Severity assessment (Low/Medium/High/Critical)
2. A one-sentence summary of what likely happened
3. A recommended next action for the analyst

Keep your response concise (max 100 words)."""

    payload = {
        "model": MODEL_NAME,
        "prompt": prompt,
        "stream": False
    }

    response = requests.post(OLLAMA_URL, json=payload)
    result = response.json()
    return result["response"]


if __name__ == "__main__":
    rule_name = "Rule4 - PsExec Lateral Movement (T1569.002)"
    host = "DESKTOP-DI2GMCC"
    time = "2026-11-18 23:00:00"
    details = "A service was installed in the system. Service Name: PSEXESVC Service File Name: %systemroot%GooRTJkV.exe Service Type: user mode service"

    print("Sending alert to Ollama for analysis...\n")
    analysis = analyze_alert(rule_name, host, time, details)
    print("=== AI Triage Analysis ===")
    print(analysis)
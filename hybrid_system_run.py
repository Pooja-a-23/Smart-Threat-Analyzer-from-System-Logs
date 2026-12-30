
import re
import pandas as pd
import streamlit as st
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from pathlib import Path
from sklearn.ensemble import IsolationForest
import numpy as np
import os

# ---------------- CONFIG ----------------
LOG_FILE = r"D:\MyProjects\Major_Proj\threat_analyzer\system_logs_100"

# Rule-based patterns
PATTERNS = {
    "Failed login": r"failed password|authentication failure|invalid user",
    "Sudo misuse": r"sudo:",
    "Windows failed logon": r"4625",
    "Web 404 error": r" 404 ",
}

# Email settings
SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 587
EMAIL_FROM = "projectproject1705@gmail.com"

# ⚠ Use environment variable for password for security
EMAIL_PASSWORD = os.getenv("EMAIL_PASSWORD", "flhc nhua xnrr xjuc")
EMAIL_TO = "projectproject1705@gmail.com"

# ---------------- LOG ANALYSIS ----------------
def analyze_logs():
    results = []

    log_path = Path(LOG_FILE)
    if not log_path.exists():
        # Auto-create sample log file
        sample_logs = [
            "Failed password for invalid user admin",
            "sudo: user not in sudoers",
            "GET /index.html 404",
            "User login succeeded",
            "Unexpected error code 503",
            "AAAAABBBBCCCCDDDD"
        ]
        with open(LOG_FILE, "w") as f:
            f.write("\n".join(sample_logs))
        st.info(f"📝 Sample log file '{LOG_FILE}' created for testing.")

    with open(LOG_FILE, "r", errors="ignore") as f:
        lines = f.readlines()

    # ---------------- RULE-BASED DETECTION ----------------
    for i, line in enumerate(lines, start=1):
        for rule, pattern in PATTERNS.items():
            if re.search(pattern, line, re.IGNORECASE):
                results.append({"Line": i, "Rule": rule, "Log": line.strip()})

    df_rules = pd.DataFrame(results)

    # ---------------- FEATURE EXTRACTION FOR ML ----------------
    feature_list = []
    for line in lines:
        num_numbers = sum(c.isdigit() for c in line)
        num_special = sum(not c.isalnum() and not c.isspace() for c in line)
        feature_list.append([len(line), num_numbers, num_special])

    X = np.array(feature_list)

    # ---------------- ML-BASED ANOMALY DETECTION ----------------
    clf = IsolationForest(contamination=0.2, random_state=42)
    clf.fit(X)
    preds = clf.predict(X)  # -1 = anomaly, 1 = normal

    df_ml = pd.DataFrame({
        "Line": np.arange(1, len(lines)+1),
        "ML_Anomaly": preds,
        "Log": [line.strip() for line in lines]
    })

    df_ml_anomalies = df_ml[df_ml["ML_Anomaly"] == -1]

    return df_rules, df_ml_anomalies

# ---------------- STREAMLIT DASHBOARD ----------------
st.title("🔎 Hybrid Threat Analyzer Dashboard")

df_rules, df_ml_anomalies = analyze_logs()

has_rule_alerts = not df_rules.empty
has_ml_alerts = not df_ml_anomalies.empty

# ---------------- DISPLAY ----------------
st.header("✅ Rule-Based Detection")
if has_rule_alerts:
    st.warning("Suspicious activity found by rules!")
    st.dataframe(df_rules)
    st.bar_chart(df_rules["Rule"].value_counts())
else:
    st.success("No suspicious activity detected by rules.")

st.header("⚠ ML-Based Anomaly Detection")
if has_ml_alerts:
    st.warning("Potential anomalies detected by ML!")
    st.dataframe(df_ml_anomalies)
else:
    st.success("No anomalies detected by ML.")

# ---------------- AUTOMATIC SINGLE EMAIL ALERT ----------------
if has_rule_alerts or has_ml_alerts:
    # Combine results into one email
    body = ""
    if has_rule_alerts:
        body += "Rule-Based Suspicious Activity:\n"
        body += df_rules.to_string(index=False)
        body += "\n\n"
    if has_ml_alerts:
        body += "ML-Based Anomalies:\n"
        body += df_ml_anomalies.to_string(index=False)

    msg = MIMEMultipart()
    msg["From"] = EMAIL_FROM
    msg["To"] = EMAIL_TO
    msg["Subject"] = "⚠️ Hybrid Log Analyzer: Suspicious Activity Detected"
    msg.attach(MIMEText(body, "plain"))

    try:
        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT) as server:
            server.starttls()
            server.login(EMAIL_FROM, EMAIL_PASSWORD)
            server.sendmail(EMAIL_FROM, EMAIL_TO, msg.as_string())
        st.success(f"📧 Consolidated alert email sent to {EMAIL_TO}")
    except Exception as e:
        st.error(f"❌ Failed to send email: {e}")
# .\.venv\Scripts\activate
# pip install streamlit
# python -m streamlit run hysys.py



#Suspicious Logs: 60,
"""Failed passwords,Invalid users,Unauthorized access,Sudo misuse,Privilege escalation,Windows Event ID 4625,404 scans on admin/login pages
,Disk failure / high CPU / abnormal system behavior,Suspicious processes,Unauthorized SSH keys,Unexpected service restarts
,New admin accounts,Outbound suspicious connections"""
#Non-Suspicious Logs: 29
"""Normal logins,System backups,Regular cron jobs,Normal 404s for favicon/robots,Successful service starts,Normal HTTP 200 responses"""
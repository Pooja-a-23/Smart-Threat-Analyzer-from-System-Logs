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
LOG_FILE = "system_logs_100"
# Rule-based patterns
PATTERNS = {
    "Failed login": r"failed password|authentication failure|invalid user",
    "Sudo misuse": r"sudo:",
    "Windows failed logon": r"4625",
    "Web 404 error": r" 404 ",
}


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

# ---------------- AUTOMATIC EMAIL ALERT ----------------

# TODO: Implement automated email notifications.
# Future integration:
# 1. Configure SMTP server.
# 2. Configure sender and receiver email addresses.
# 3. Use environment variables for secure authentication.
# 4. Combine rule-based and ML-based detection results.
# 5. Send consolidated email alerts when suspicious activity is detected.

# Email notification functionality will be added in a future update.


#----------------------TO RUN-----------------------------
# .\.venv\Scripts\activate
# pip install streamlit
# python -m streamlit run hybrid_system_run.py



#Suspicious Logs: 60,
"""Failed passwords,Invalid users,Unauthorized access,Sudo misuse,Privilege escalation,Windows Event ID 4625,404 scans on admin/login pages
,Disk failure / high CPU / abnormal system behavior,Suspicious processes,Unauthorized SSH keys,Unexpected service restarts
,New admin accounts,Outbound suspicious connections"""
#Non-Suspicious Logs: 29
"""Normal logins,System backups,Regular cron jobs,Normal 404s for favicon/robots,Successful service starts,Normal HTTP 200 responses"""

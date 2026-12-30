import re
import pandas as pd
import streamlit as st

LOG_FILE = "system.log"

PATTERNS = {
    "Failed login": r"failed password|authentication failure|invalid user",
    "Sudo misuse": r"sudo:",
    "Windows failed logon": r"4625",  # Event ID for failed logon
    "Web 404 error": r" 404 ",
}

def analyze_logs():
    results = []
    try:
        with open(LOG_FILE, "r", errors="ignore") as f:
            lines = f.readlines()
    except FileNotFoundError:
        st.error(f"❌ Could not find {LOG_FILE}. Please create it and add some logs.")
        return pd.DataFrame()

    for i, line in enumerate(lines, start=1):
        for rule, pattern in PATTERNS.items():
            if re.search(pattern, line, re.IGNORECASE):
                results.append({"Line": i, "Rule": rule, "Log": line.strip()})

    return pd.DataFrame(results)

# ---------------- Streamlit UI ----------------
st.title("🔎 Smart Threat Analyzer Dashboard")

df = analyze_logs()

if df.empty:
    st.success("✅ No suspicious activity detected.")
else:
    st.warning("⚠️ Suspicious activity found!")
    st.dataframe(df)   # show table of findings
    st.bar_chart(df["Rule"].value_counts())  # simple chart

#streamlit run dashboard.py
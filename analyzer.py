import re
from datetime import datetime

# Load logs (example: system.log file)
LOG_FILE = "system.log"

# Suspicious patterns to detect
PATTERNS = {
    "Failed login": r"failed password|authentication failure|invalid user",
    "Sudo misuse": r"sudo:",
    "Windows failed logon": r"4625",  # Event ID for failed logon
    "Web 404 error": r" 404 ",
}

def analyze_logs():
    try:
        with open(LOG_FILE, "r", errors="ignore") as f:
            lines = f.readlines()
    except FileNotFoundError:
        print(f"❌ Could not find {LOG_FILE}. Please create it and add some logs.")
        return

    findings = []
    for i, line in enumerate(lines, start=1):
        for rule, pattern in PATTERNS.items():
            if re.search(pattern, line, re.IGNORECASE):
                findings.append((i, rule, line.strip()))

    if findings:
        print("\n⚠️ Suspicious activity found:\n")
        for f in findings:
            print(f"[Line {f[0]}] {f[1]} → {f[2]}")
    else:
        print("✅  No suspicious patterns detected.")

if __name__ == "__main__":
    print("🔎 Running Smart Threat Analyzer...")
    analyze_logs()

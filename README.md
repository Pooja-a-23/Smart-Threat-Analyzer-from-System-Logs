# 🔐 Smart Threat Analyzer Using System Logs

A Python-based system log analysis project that identifies potentially suspicious activities using **Rule-Based Detection** and **Machine Learning-Based Anomaly Detection**.

The project includes three implementations, progressing from a basic command-line log analyzer to a Streamlit dashboard with hybrid threat detection.

## 📌 Project Overview

System logs contain important information about user authentication, system activities, service events, and potential security incidents. Manually examining large volumes of logs can be time-consuming.

The Smart Threat Analyzer automates parts of this process by:

- Scanning system logs for predefined suspicious patterns.
- Identifying potentially suspicious activities such as failed login attempts and privilege-related events.
- Applying Isolation Forest to identify unusual log entries.
- Displaying detection results through an interactive Streamlit dashboard.
- Providing a foundation for future automated security alert notifications.

## ✨ Key Features

- **Rule-Based Detection:** Uses regular expressions to identify predefined suspicious log patterns.
- **Machine Learning-Based Detection:** Uses the Isolation Forest algorithm to identify anomalous log entries.
- **Interactive Dashboard:** Displays suspicious activities and anomaly detection results using Streamlit.
- **Visual Analytics:** Uses tables and bar charts to present detection results.
- **Multiple Implementations:** Includes command-line, rule-based dashboard, and hybrid detection versions.
- **Future Email Integration:** Includes a planned extension for automated email alerts when suspicious activities are detected.

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| Python | Core programming language |
| Regular Expressions (`re`) | Pattern matching and rule-based detection |
| Pandas | Data processing and tabular representation |
| NumPy | Numerical operations and feature extraction |
| Scikit-learn | Isolation Forest anomaly detection |
| Streamlit | Interactive dashboard |
| Pathlib | File path handling |
| SMTP / Email MIME | Libraries reserved for future email notification integration |

## 📂 Project Structure

```text
Smart-Threat-Analyzer/
│
├── analyzer.py
├── dashboard.py
├── hybrid_system_run.py
│
├── system.log
├── system_logs_100
│
├── requirements.txt
└── README.md
```

### Python Files

**1. `analyzer.py` – Basic CLI-Based Analyzer**

- Reads log entries from `system.log`.
- Uses regular expressions to identify suspicious patterns.
- Displays detected activities in the terminal.
- Reports the corresponding line number, detection rule, and log entry.

**2. `dashboard.py` – Rule-Based Streamlit Dashboard**

- Performs rule-based log analysis.
- Displays suspicious log entries in a tabular format.
- Generates a bar chart showing the number of detections under each rule.
- Provides a visual interface for monitoring suspicious activities.

**3. `hybrid_system_run.py` – Hybrid Threat Analyzer**

- Combines rule-based detection with machine-learning-based anomaly detection.
- Extracts numerical features from individual log entries.
- Uses Isolation Forest to identify unusual log entries.
- Displays both rule-based findings and ML-based anomalies through a Streamlit dashboard.
- Contains a placeholder for future automated email notification integration.

## 🔍 Detection Methodology

### 1. Rule-Based Detection

The analyzer uses predefined regular-expression patterns to identify potentially suspicious activities.

| Detection Rule | Pattern / Indicator |
|---|---|
| Failed Login | `failed password`, `authentication failure`, `invalid user` |
| Sudo Misuse | `sudo:` |
| Windows Failed Logon | Event ID `4625` |
| Web 404 Error | HTTP `404` response |

Each matching log entry is recorded with its line number, detection category, and original log message.

### 2. Machine Learning-Based Anomaly Detection

The hybrid implementation uses the **Isolation Forest** algorithm from Scikit-learn.

For every log entry, the following numerical features are extracted:

- **Log Length:** Total number of characters in the log entry.
- **Number Count:** Number of numerical digits in the entry.
- **Special Character Count:** Number of special characters in the entry.

These features are provided to the Isolation Forest model.

```python
clf = IsolationForest(
    contamination=0.2,
    random_state=42
)

clf.fit(X)
preds = clf.predict(X)
```

The model produces the following predictions:

- `-1` – Anomalous log entry.
- `1` – Normal log entry.

The detected anomalies are displayed separately in the Streamlit dashboard.

*Note: Isolation Forest identifies statistical outliers based on the extracted features. An anomaly does not necessarily indicate a confirmed security threat.*

## 🚨 Suspicious and Non-Suspicious Log Examples

The sample dataset used during project testing includes:

### Suspicious Log Categories

- Failed password attempts.
- Invalid user authentication attempts.
- Unauthorized access attempts.
- Sudo misuse.
- Privilege escalation.
- Windows Event ID 4625.
- Repeated HTTP 404 requests targeting admin or login pages.
- Disk failures and abnormal CPU activity.
- Suspicious processes.
- Unauthorized SSH keys.
- Unexpected service restarts.
- Creation of unexpected administrator accounts.
- Suspicious outbound connections.

### Non-Suspicious Log Categories

- Normal user logins.
- System backups.
- Regular cron jobs.
- Normal 404 responses for favicon or robots.txt.
- Successful service starts.
- Normal HTTP 200 responses.

## ⚙️ Installation and Setup

### Prerequisites

- Python 3.9 or later.
- pip package manager.

### Step 1: Clone the Repository

```bash
git clone https://github.com/Pooja-a-23/Smart-Threat-Analyzer.git
```

```bash
cd Smart-Threat-Analyzer
```

### Step 2: Create a Virtual Environment

```bash
python -m venv .venv
```

Activate the environment on Windows:

```powershell
.\.venv\Scripts\activate
```

### Step 3: Install Dependencies

Create a `requirements.txt` file containing:

```text
pandas
numpy
scikit-learn
streamlit
```

Install the dependencies:

```bash
pip install -r requirements.txt
```

## ▶️ Running the Project

### Version 1: Command-Line Analyzer

```bash
python analyzer.py
```

The program scans `system.log` and prints suspicious log entries directly in the terminal.

### Version 2: Rule-Based Dashboard

```bash
python -m streamlit run dashboard.py
```

The Streamlit dashboard displays rule-based detection results in a table and bar chart.

### Version 3: Hybrid Threat Analyzer

```bash
python -m streamlit run hybrid_system_run.py
```

The hybrid dashboard displays:

- Rule-based suspicious activity detection.
- ML-based anomaly detection.
- Detection tables.
- Visual summaries of rule-based findings.

The hybrid implementation uses `system_logs_100` as its input file, while the other two implementations use `system.log`.

## 📧 Future Enhancements

- Implement automated email notifications using SMTP.
- Configure secure email authentication through environment variables.
- Send consolidated alerts containing rule-based and ML-based findings.
- Improve anomaly detection through additional log features.
- Explore more advanced machine learning techniques.
- Extend support for different system log formats.
- Introduce real-time log monitoring.

## ⚠️ Limitations

- Rule-based detection identifies only activities matching predefined patterns.
- The current Isolation Forest implementation uses basic numerical log features and does not understand the semantic meaning of log messages.
- Anomalies require further investigation before being classified as actual threats.
- Automated email notifications are not currently implemented.
- Detection performance depends on the quality and representativeness of the input logs.

## 👩‍💻 Author

**Pooja**

AI/ML Engineer | Python | Machine Learning | Data Science

---

⭐ If you find this project useful, feel free to star the repository!

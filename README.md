# 🛡️ Windows Security Tools (Read-Only)

A collection of safe, read-only PowerShell tools for Windows system monitoring and security log analysis.

## 📦 Tools

### 1. `system_monitor.ps1` — System Monitor
- Top 5 CPU-consuming processes.
- Top 5 RAM-consuming processes.
- First 15 listening TCP ports.
- Saves a text report inside `reports/`.

### 2. `log_analyzer.ps1` — Windows Security Log Analyzer
- Failed logins (Event ID 4625).
- Successful logins (Event ID 4624).
- Account lockouts (Event ID 4740).
- Special privileges (Event ID 4672).
- Process creation (Event ID 4688).
- New services installed (Event ID 7045) — persistence detection.
- Critical system errors.
- Established TCP connections with process names.
- Saves TXT + JSON reports inside `reports/`.

## 🔒 Safety
- **Read-Only:** Both tools only read system information and logs.
- They do **not** terminate processes, modify the registry, or change system settings.
- Reports are excluded from Git via `.gitignore`.

## 🚀 Usage

Run from PowerShell (Administrator recommended for log analysis):

```powershell
powershell -ExecutionPolicy Bypass -File .\system_monitor.ps1
powershell -ExecutionPolicy Bypass -File .\log_analyzer.ps1

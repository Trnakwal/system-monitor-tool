# 🛡️ System Monitor Tool

A read-only Windows system monitoring tool built with PowerShell.

## ✨ Features
- List Top 5 CPU-consuming processes.
- List Top 5 RAM-consuming processes.
- List the first 15 listening TCP ports.
- Save reports automatically inside the `reports/` folder (excluded via `.gitignore`).

## 🔒 Safety
- **Read-Only:** This tool only reads system information.
- It does **not** terminate processes, modify registry keys, or change system settings.

## 🚀 Usage
Open PowerShell and run:

```powershell
powershell -ExecutionPolicy Bypass -File .\system_monitor.ps
```


https://github.com/user-attachments/assets/8278d5cb-1c30-4e9a-8534-5ce8e2fda18e









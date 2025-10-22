# windows-security-audit
Collects local Windows security posture and exports CSV artifacts plus a single HTML summary report.

[![Language](https://img.shields.io/badge/lang-PowerShell-1f5aa6.svg)]() [![License](https://img.shields.io/badge/license-MIT-green.svg)]() [![Status](https://img.shields.io/badge/status-active-success.svg)]()

# Windows Security Audit Tool (PowerShell)
Collects local Windows security posture and exports **CSV artifacts** plus a single **HTML summary** report.

## How to Run
```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
.\windows-security-audit.ps1 -OutDir .udit_out -FailedLogonHours 24
Start-Process .udit_out
eport.html
```

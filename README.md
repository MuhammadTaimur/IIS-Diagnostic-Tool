# IIS Diagnostic Tool

A standalone PowerShell diagnostic tool for Windows IIS servers. Runs a comprehensive health check and generates a self-contained HTML report — no external dependencies required.

## Features

The tool checks the following and flags issues by severity (Critical / Warning / Info):

| Category | What is checked |
|---|---|
| **IIS Installation** | Registry detection, Windows Optional Features |
| **Windows Services** | W3SVC, WAS, IISADMIN, WMSvc — state and start type |
| **Websites** | State, bindings, physical path existence |
| **Application Pools** | State, .NET version, pipeline mode, identity, auto-start |
| **SSL Certificates** | Expiry date, days remaining, private key presence |
| **Disk Space** | All drives — usage percentage with visual bar |
| **Event Log** | IIS-related errors from the last 24 hours |
| **Port Listeners** | Active listeners on ports 80, 443, 8080 with process names |
| **IIS Log Files** | Location, file count, total size, newest log date |
| **.NET Framework** | Installed versions detected via registry |
| **ASP.NET Registration** | ISAPI DLL and `*.aspx` handler mapping in IIS |
| **Temp ASP.NET Files** | Folder existence and IIS_IUSRS / NETWORK SERVICE / SYSTEM permissions |
| **Windows\\Temp** | IIS_IUSRS and NETWORK SERVICE access |
| **App Pool Advanced** | Load User Profile, bitness, idle timeout, recycle interval, Rapid Fail Protection |
| **Site Permissions** | Per-site physical path ACLs for app pool identity, IIS_IUSRS, IUSR |
| **web.config** | XML validity check for each site |

The HTML report includes a colour-coded summary dashboard (Critical / Warnings / Event errors), collapsible sections for each category, and inline suggestions for every flagged issue.

## Requirements

- Windows with IIS installed (or being diagnosed for absence)
- PowerShell 3.0 or later
- **Administrator privileges** for full results (WebAdministration module, ACL checks, Windows Features enumeration)

## Usage

### Recommended — double-click launcher

```
Run-As-Admin.bat
```

Automatically requests UAC elevation and runs the script. The HTML report opens in your default browser when complete.

### Direct PowerShell

```powershell
# Run with defaults (report saved to Desktop)
.\IIS-Diagnostic.ps1

# Specify a custom output path
.\IIS-Diagnostic.ps1 -ReportPath "C:\Reports\iis-check.html"

# Run without auto-opening the report
.\IIS-Diagnostic.ps1 -OpenReport $false
```

If your execution policy blocks the script, run from an elevated PowerShell session:

```powershell
powershell.exe -ExecutionPolicy Bypass -File ".\IIS-Diagnostic.ps1"
```

## Output

The report is saved to:
1. **Desktop** — `IIS-Diagnostic-Report.html` (default)
2. **Script directory** — fallback if Desktop is unavailable

A summary is also printed to the console:

```
=============================================
  IIS Diagnostic Report Complete
=============================================
  Report saved to: C:\Users\...\Desktop\IIS-Diagnostic-Report.html
  Overall Status : Warnings Detected
  Critical Issues: 0
  Warnings       : 3
  Event Errors   : 1 (last 24h)
=============================================
```

## Parameters

| Parameter | Type | Default | Description |
|---|---|---|---|
| `-ReportPath` | String | Desktop or script dir | Full path for the output HTML file |
| `-OpenReport` | Bool | `$true` | Open the report in the default browser after generation |

## Notes

- The tool uses only built-in Windows components (`WebAdministration`, `CIM/WMI`, `Get-WinEvent`, `netstat`). No modules need to be installed.
- Running without Administrator privileges will still produce a partial report; sections that require elevation will display a notice in place of data.
- The generated HTML file is fully self-contained (inline CSS) and can be shared or archived.

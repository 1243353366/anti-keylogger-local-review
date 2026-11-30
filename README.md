# Anti-Keylogger Local Review

A read-only-by-default PowerShell heuristic for reviewing common local persistence locations and processes in user-writable directories.

## What it checks

- Current-user and machine Run/RunOnce registry keys
- User and common startup folders
- Processes launched from user-writable directories with an invalid or unavailable Authenticode signature

The findings are signals for review, not proof of malware.

## Optional actions

- `-DefenderQuickScan` requests a Microsoft Defender quick scan.
- `-BlockAddress` creates Windows Defender Firewall outbound rules for one or more IP addresses. This action requires an elevated PowerShell session.

## Usage

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\Anti-Keylogger.ps1

# Heuristic review plus Defender quick scan
.\Anti-Keylogger.ps1 -DefenderQuickScan

# Review plus firewall blocks; run PowerShell as Administrator
.\Anti-Keylogger.ps1 -BlockAddress "203.0.113.10","198.51.100.25"
```

Use `-BlockAddress` only with addresses you have independently identified and confirmed should be blocked. Blocking an address does not remove malware or provide forensics-grade keylogger detection.

## Requirements

- Windows PowerShell or PowerShell 7
- CIM and Authenticode access
- Administrator privileges only for firewall changes
- Microsoft Defender cmdlets for `-DefenderQuickScan`

## Safety

The script does not remove processes or files and does not modify startup entries. Firewall rules are the only persistent system changes, and they are created only when `-BlockAddress` is explicitly supplied.

Review detected startup entries and executables independently before uninstalling, deleting, or blocking anything.

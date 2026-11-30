# Anti-Keylogger Local Review

A read-only-by-default PowerShell heuristic for reviewing common local persistence locations, unsigned processes in user-writable directories, registered antivirus products, and selected Windows security posture.

## What it checks

- Current-user and machine Run/RunOnce registry keys
- User and common startup folders
- Processes launched from common user-writable directories with an invalid or unavailable Authenticode signature
- Antivirus products registered with Windows Security Center (including Malwarebytes or Norton only when registered there)
- Windows Device Guard / VBS status, when the CIM provider is available
- A basic local OS snapshot (OS name, version, build, and architecture)

Findings are review signals, not proof of malware. The host snapshot is intentionally non-unique and excludes usernames, serial numbers, MAC addresses, and network data.

## Optional actions

- `-DefenderQuickScan` requests a Microsoft Defender quick scan.
- `-BlockAddress` creates Windows Firewall outbound rules for one or more IP addresses. This action requires an elevated PowerShell session.

This utility does not invoke Malwarebytes or Norton scans. Their command-line interfaces and licensing vary by product/version; use the installed vendor application or its official documentation to run scans and verify protection status. Windows Security Center registration is only an inventory signal, not confirmation of current protection.

## Kernel-level scope

The script does **not** load or install a kernel driver, inspect kernel memory, detect all rootkits, or provide kernel-level protection. It reports Windows VBS/Device Guard configuration when available. For protection, use supported Windows security features such as Memory integrity (HVCI) and Secure Boot through Windows Security/firmware settings, and keep Windows and trusted security products updated. Do not install an untrusted driver as an anti-keylogger measure.

## HTTPS, HTML, and decoy/tarpit scope

This repository does not run an HTTP/HTTPS server, accept inbound connections, fingerprint visitors, or redirect anyone into a fake environment. A remotely accessible decoy can expose the host and collect other people's data. If building an authorized lab decoy, keep it in an isolated VM/network, bind only to loopback by default, use a test-only certificate and synthetic data, prohibit outbound access, avoid credential collection, and provide explicit operator-controlled shutdown and log-retention limits. Do not deploy a tarpit against third-party systems or use browser fingerprinting for covert tracking.

## Usage

```powershell
# Heuristic local review
.\Anti-Keylogger.ps1

# Review plus Microsoft Defender quick scan
.\Anti-Keylogger.ps1 -DefenderQuickScan

# Add outbound blocks; run PowerShell as Administrator and use confirmed IPs only
.\Anti-Keylogger.ps1 -BlockAddress "203.0.113.10","198.51.100.25"
```

Only use `-BlockAddress` for addresses you independently confirmed should be blocked. Blocking an address does not remove malware or provide forensics-grade detection.

## Requirements

- Windows PowerShell or PowerShell 7 on Windows
- CIM and Authenticode access
- Administrator privileges only for firewall changes
- Microsoft Defender cmdlets for `-DefenderQuickScan`

## Safety

The script does not remove files or stop processes and does not modify startup entries. Firewall rules are the only persistent system changes, and they are created only when `-BlockAddress` is explicitly supplied. Review findings independently before uninstalling, deleting, or blocking anything.

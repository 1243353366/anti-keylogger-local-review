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

The review script does **not** load or install a kernel driver, inspect kernel memory, detect all rootkits, or provide kernel-level protection. It reports Windows VBS/Device Guard configuration when available. For protection, use supported Windows security features such as Memory integrity (HVCI) and Secure Boot through Windows Security/firmware settings, and keep Windows and trusted security products updated. Do not install an untrusted driver as an anti-keylogger measure.

## Safe deception demo

`Safe-Local-Decoy.ps1` serves a static, fake informational page on `127.0.0.1` only. It is intended for local testing and demonstration; it cannot attract remote connections and does not attempt to exhaust or trap anyone's resources. It has request and runtime limits, does not read or store request bodies, query strings, headers, cookies, or credentials, and has no outbound networking behavior.

```powershell
# Local only; stops after at most 20 requests or 60 seconds
.\Safe-Local-Decoy.ps1

# Customize the local port and tighter run bounds
.\Safe-Local-Decoy.ps1 -Port 8765 -MaxRequests 5 -MaxSeconds 20
```

Do not change the listener to `0.0.0.0` or expose it to the Internet. This project intentionally does not implement a tarpit or resource-exhaustion behavior. For an authorized network deception lab, use a maintained honeypot in a dedicated isolated VM/network, restrict outbound traffic, use synthetic content, cap connections and retention, and follow applicable laws and organizational policies. Do not collect real credentials or use browser fingerprinting for covert tracking.

## HTTPS and HTML

The local demo uses HTTP bound to loopback and serves fixed HTML with restrictive browser security headers. It does not provide TLS or accept user-supplied HTML. If you need a network-facing HTTPS lab, deploy it behind a properly configured TLS terminator in an isolated environment; do not disable certificate validation or reuse production credentials/certificates.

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
- CIM and Authenticode access for the review script
- .NET `HttpListener` support for the local decoy demo
- Administrator privileges only for firewall changes
- Microsoft Defender cmdlets for `-DefenderQuickScan`

## Safety

The review script does not remove files or stop processes and does not modify startup entries. Firewall rules are the only persistent system changes, and they are created only when `-BlockAddress` is explicitly supplied. The decoy is a separate, temporary, loopback-only demo. Review findings independently before uninstalling, deleting, or blocking anything.

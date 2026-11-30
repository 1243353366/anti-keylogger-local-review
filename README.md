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

## Local deception and sinkhole testing

Two separate loopback-only examples are provided:

- `Safe-Local-Decoy.ps1` serves a fixed informational HTML page for local demonstrations.
- `Local-Sinkhole.ps1` records limited HTTP request metadata and promptly returns a generic `204` response. It can help observe traffic from software you are testing **only after you have independently configured a controlled lab to direct that traffic to loopback**.

The sinkhole binds only to `127.0.0.1`; it does not change DNS or the hosts file, forward traffic, inspect request bodies, store paths/query strings/cookies/authorization headers, or emulate a remote service. Its JSONL log contains the timestamp, method, client-provided Host header, and declared content length; protect and remove that log when no longer needed. Responses are immediate: this tool does not stall clients, consume their resources, or guarantee that a program believes an upload succeeded.

```powershell
# Start with default limits: 50 requests or 120 seconds
.\Local-Sinkhole.ps1

# Shorter, lower-volume test and explicit log location
.\Local-Sinkhole.ps1 -Port 8766 -MaxRequests 10 -MaxSeconds 30 -LogPath .\sink-events.jsonl
```

Use only in an isolated VM/lab with systems and software you are authorized to test. Do not change the listener to `0.0.0.0` or expose it to the Internet. This project intentionally does not implement a resource-exhaustion tarpit, credential collection, domain redirection, certificate spoofing, or covert fingerprinting.

## HTTPS and HTML

The local examples use HTTP bound to loopback. The decoy serves fixed HTML with restrictive browser security headers; the sinkhole returns no content. Neither implements TLS nor accepts user-supplied HTML. For an authorized network-facing HTTPS lab, use a properly configured TLS terminator in an isolated environment, with test-only certificates and synthetic data; do not disable certificate validation or reuse production credentials/certificates.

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
- .NET `HttpListener` support for local demos
- Administrator privileges only for firewall changes
- Microsoft Defender cmdlets for `-DefenderQuickScan`

## Safety

The review script does not remove files or stop processes and does not modify startup entries. Firewall rules are the only persistent system changes, and they are created only when `-BlockAddress` is explicitly supplied. Local demos are separate, temporary, loopback-only tools. Review findings independently before uninstalling, deleting, or blocking anything.

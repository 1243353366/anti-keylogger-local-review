[CmdletBinding()]
param(
    [string[]]$BlockAddress = @(),
    [switch]$DefenderQuickScan
)

$ErrorActionPreference = 'Stop'

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Add-Finding {
    param(
        [string]$Category,
        [string]$Name,
        [string]$Location,
        [string]$Details
    )

    [pscustomobject]@{
        Category = $Category
        Name = $Name
        Location = $Location
        Details = $Details
    }
}

$findings = [System.Collections.Generic.List[object]]::new()
$userWritableRoots = @(
    $env:APPDATA,
    $env:LOCALAPPDATA,
    $env:TEMP,
    (Join-Path $env:USERPROFILE 'Downloads'),
    $env:PUBLIC
) | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') }

# Review common persistence locations. These are inventory signals, not malware verdicts.
$runKeyPaths = @(
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
)

foreach ($keyPath in $runKeyPaths) {
    if (Test-Path -LiteralPath $keyPath) {
        $key = Get-ItemProperty -LiteralPath $keyPath
        foreach ($property in $key.PSObject.Properties) {
            if ($property.Name -notlike 'PS*' -and $property.Value) {
                $findings.Add((Add-Finding -Category 'Run key' -Name $property.Name -Location $keyPath -Details ([string]$property.Value)))
            }
        }
    }
}

$startupFolders = @(
    [Environment]::GetFolderPath('Startup'),
    [Environment]::GetFolderPath('CommonStartup')
) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique

foreach ($folder in $startupFolders) {
    Get-ChildItem -LiteralPath $folder -Force | ForEach-Object {
        $findings.Add((Add-Finding -Category 'Startup item' -Name $_.Name -Location $_.FullName -Details 'Starts when a user signs in.'))
    }
}

# Report processes in common user-writable locations if their signature is not valid.
foreach ($process in Get-CimInstance Win32_Process -ErrorAction Stop | Where-Object { $_.ExecutablePath }) {
    $processPath = $process.ExecutablePath
    $isUserWritable = $false

    foreach ($root in $userWritableRoots) {
        if ($processPath.StartsWith($root + '\', [StringComparison]::OrdinalIgnoreCase)) {
            $isUserWritable = $true
            break
        }
    }

    if ($isUserWritable) {
        $signature = Get-AuthenticodeSignature -FilePath $processPath
        if ($signature.Status -ne 'Valid') {
            $findings.Add((Add-Finding -Category 'Review process' -Name $process.Name -Location $processPath -Details "Signature status: $($signature.Status); PID: $($process.ProcessId). This is a review signal, not proof of malware."))
        }
    }
}

# Inventory antivirus products registered with Windows Security Center. This does not
# invoke vendor products or imply that a provider is active or healthy.
try {
    $avProducts = Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop
    foreach ($product in $avProducts) {
        $findings.Add((Add-Finding -Category 'Security product inventory' -Name $product.displayName -Location $product.pathToSignedProductExe -Details 'Registered with Windows Security Center; verify protection and update status in the vendor application.'))
    }
} catch {
    $findings.Add((Add-Finding -Category 'Security product inventory' -Name 'Inventory unavailable' -Location 'root/SecurityCenter2' -Details 'Windows Security Center antivirus inventory is unavailable on this Windows edition or could not be queried.'))
}

# Read-only status check for Windows virtualization-based security (VBS) and
# configured security services. This is not a kernel scan or driver inspection.
try {
    $deviceGuard = Get-CimInstance -Namespace 'root/Microsoft/Windows/DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction Stop
    $vbsStatus = switch ([int]$deviceGuard.VirtualizationBasedSecurityStatus) {
        0 { 'Not enabled' }
        1 { 'Enabled but not running' }
        2 { 'Running' }
        default { "Unknown status ($($deviceGuard.VirtualizationBasedSecurityStatus))" }
    }
    $runningServices = @($deviceGuard.SecurityServicesRunning) -join ', '
    $configuredServices = @($deviceGuard.SecurityServicesConfigured) -join ', '
    $details = "VBS: $vbsStatus; security services running: $runningServices; configured: $configuredServices. This reports Windows configuration only."
    $findings.Add((Add-Finding -Category 'Kernel security posture' -Name 'Windows Device Guard status' -Location 'root/Microsoft/Windows/DeviceGuard:Win32_DeviceGuard' -Details $details))
} catch {
    $findings.Add((Add-Finding -Category 'Kernel security posture' -Name 'Status unavailable' -Location 'Windows Device Guard' -Details 'VBS status could not be queried. This utility does not inspect kernel memory or install drivers.'))
}

# Local, non-unique-by-design host fingerprint for recording a review snapshot.
# Intentionally excludes serial numbers, MAC addresses, usernames, and network data.
try {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $hostSnapshot = "OS: $($os.Caption); version: $($os.Version); build: $($os.BuildNumber); architecture: $($os.OSArchitecture)"
    $findings.Add((Add-Finding -Category 'Local system fingerprint' -Name 'Basic host snapshot' -Location 'This computer' -Details $hostSnapshot))
} catch {
    $findings.Add((Add-Finding -Category 'Local system fingerprint' -Name 'Snapshot unavailable' -Location 'This computer' -Details 'Operating system details could not be queried.'))
}

Write-Output 'Anti-keylogger local review'
Write-Output 'These checks are heuristic. Review findings before taking action; legitimate software may appear.'
Write-Output 'No kernel driver inspection, network listener, remote fingerprinting, or automatic remediation is performed.'

if ($findings.Count -eq 0) {
    Write-Output 'No findings were reported by these checks.'
} else {
    $findings | Format-Table -Wrap -AutoSize | Out-String -Width 240 | Write-Output
}

if ($DefenderQuickScan) {
    if (-not (Get-Command Start-MpScan -ErrorAction SilentlyContinue)) {
        throw 'Microsoft Defender scan cmdlets are unavailable on this system.'
    }

    Start-MpScan -ScanType QuickScan
    Write-Output 'Microsoft Defender quick scan requested.'
}

if ($BlockAddress.Count -gt 0) {
    if (-not (Test-IsAdministrator)) {
        throw 'Run this script in an elevated PowerShell session to add Windows Firewall rules.'
    }

    foreach ($address in $BlockAddress) {
        $parsedAddress = $null
        if (-not [System.Net.IPAddress]::TryParse($address, [ref]$parsedAddress)) {
            throw "Invalid IP address '$address'. Supply an IP address, not a domain name."
        }

        $displayName = "Anti-Keylogger outbound block $($parsedAddress.ToString())"
        $existingRule = Get-NetFirewallRule -DisplayName $displayName -ErrorAction SilentlyContinue
        if ($existingRule) {
            Write-Output "Firewall block already exists for $($parsedAddress.ToString())."
            continue
        }

        New-NetFirewallRule `
            -DisplayName $displayName `
            -Group 'Anti-Keylogger local blocks' `
            -Direction Outbound `
            -Action Block `
            -RemoteAddress $parsedAddress.ToString() `
            -Profile Any | Out-Null
        Write-Output "Added outbound firewall block for $($parsedAddress.ToString())."
    }
}

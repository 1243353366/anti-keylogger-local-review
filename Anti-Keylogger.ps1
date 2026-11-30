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

Write-Output 'Anti-keylogger local review'
Write-Output 'These checks are heuristic. Review findings before taking action; legitimate software may appear.'

if ($findings.Count -eq 0) {
    Write-Output 'No startup entries or unsigned user-writable-path processes were reported by these checks.'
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

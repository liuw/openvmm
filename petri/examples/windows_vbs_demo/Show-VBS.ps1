# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

$ErrorActionPreference = 'Stop'
trap {
    $_ | Out-String | Set-Content -LiteralPath 'C:\VbsDemo\rdp-session-error.txt' -Encoding UTF8
    throw $_
}
$Host.UI.RawUI.WindowTitle = 'Windows VBS - native MSHV guest VTLs'
Clear-Host
$null = & C:\VbsDemo\verify_windows_vbs.ps1 -RunStress $false
$guard = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
$os = Get-CimInstance Win32_OperatingSystem
$computer = Get-CimInstance Win32_ComputerSystem
Write-Host 'WINDOWS VIRTUALIZATION-BASED SECURITY' -ForegroundColor Cyan
Write-Host ''
Write-Host 'VBS, Credential Guard and HVCI are RUNNING' -ForegroundColor Green
Write-Host ''
$report = [ordered]@{
    Account = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    SessionId = [System.Diagnostics.Process]::GetCurrentProcess().SessionId
    Windows = $os.Caption
    Version = $os.Version
    Processors = $computer.NumberOfLogicalProcessors
    HypervisorPresent = $computer.HypervisorPresent
    SecureBoot = Confirm-SecureBootUEFI
    VirtualizationBasedSecurityStatus = $guard.VirtualizationBasedSecurityStatus
    SecurityServicesConfigured = ($guard.SecurityServicesConfigured -join ', ')
    SecurityServicesRunning = ($guard.SecurityServicesRunning -join ', ')
    CheckedAtUtc = [DateTime]::UtcNow.ToString('o')
}
$report | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath 'C:\VbsDemo\rdp-session.json' -Encoding UTF8
[pscustomobject]$report | Format-List
Write-Host 'VBS status 2 = running; service 1 = Credential Guard; service 2 = HVCI.'
Write-Host 'Run this script again to refresh the live CIM evidence.'

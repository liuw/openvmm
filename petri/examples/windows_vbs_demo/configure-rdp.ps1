# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
# Skip first-sign-in privacy setup and disable diagnostic data in this Server guest.
foreach ($setting in @(
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\OOBE'
       Name = 'DisablePrivacyExperience'; Value = 1 },
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection'
       Name = 'AllowTelemetry'; Value = 0 }
)) {
    if (-not (Test-Path -LiteralPath $setting.Path)) {
        New-Item -Path $setting.Path | Out-Null
    }
    New-ItemProperty -LiteralPath $setting.Path -Name $setting.Name `
        -PropertyType DWord -Value $setting.Value -Force | Out-Null
}
[Console]::InputEncoding = [System.Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$password = [Console]::In.ReadLine()
if ([string]::IsNullOrEmpty($password) -or $password.Length -lt 12) {
    throw 'A demo password of at least 12 characters must be supplied through stdin'
}
$securePassword = ConvertTo-SecureString -String $password -AsPlainText -Force
$password = $null
[Console]::Error.WriteLine('Creating the disposable RDP account.')
$username = 'vbsdemo'
$user = New-LocalUser -Name $username -Password $securePassword `
    -Description 'Disposable Windows VBS recording account'
$securePassword.Dispose()
foreach ($sid in 'S-1-5-32-544', 'S-1-5-32-555') {
    $group = Get-LocalGroup -SID $sid
    Add-LocalGroupMember -Group $group -Member $user
}
Set-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' `
    -Name fDenyTSConnections -Value 0
Set-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' `
    -Name UserAuthentication -Value 1
Enable-NetFirewallRule -Name 'RemoteDesktop-UserMode-In-TCP'
Start-Service -Name TermService
[Console]::Error.WriteLine('Installing the interactive VBS proof task.')
$account = "$env:COMPUTERNAME\$username"
$action = New-ScheduledTaskAction -Execute 'powershell.exe' `
    -Argument '-NoProfile -ExecutionPolicy Bypass -NoExit -File C:\VbsDemo\Show-VBS.ps1'
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $account
$principal = New-ScheduledTaskPrincipal -UserId $account -LogonType Interactive -RunLevel Highest
Register-ScheduledTask -TaskName 'VBS Demo Proof' -Action $action -Trigger $trigger `
    -Principal $principal -Description 'Show live VBS evidence after RDP logon' | Out-Null
$shortcut = "@echo off`r`npowershell.exe -NoProfile -ExecutionPolicy Bypass -NoExit -File C:\VbsDemo\Show-VBS.ps1`r`n"
if (-not (Test-Path -LiteralPath 'C:\Users\Public\Desktop')) {
    New-Item -ItemType Directory -Path 'C:\Users\Public\Desktop' | Out-Null
}
Set-Content -LiteralPath 'C:\Users\Public\Desktop\Show VBS.cmd' -Value $shortcut -Encoding ASCII
$deadline = [DateTime]::UtcNow.AddSeconds(30)
do {
    $listener = @(Get-NetTCPConnection -State Listen | Where-Object LocalPort -eq 3389)
    if ($listener.Count -gt 0) { break }
    Start-Sleep -Seconds 1
} while ([DateTime]::UtcNow -lt $deadline)
if ($listener.Count -eq 0) { throw 'Windows RDP did not start listening on TCP 3389' }
[Console]::Error.WriteLine('RDP is listening; querying Windows VBS services.')
$vbs = & C:\VbsDemo\verify_windows_vbs.ps1 -RunStress $false | ConvertFrom-Json
[ordered]@{
    Account = $account
    InstallationType = Get-ItemPropertyValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name InstallationType
    RdpPort = 3389
    NetworkLevelAuthentication = $true
    Vbs = $vbs
} | ConvertTo-Json -Depth 12

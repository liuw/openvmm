# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

param([switch]$ReuseAccount)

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
$username = 'vbsdemo'
if ($ReuseAccount) {
    [Console]::Error.WriteLine('Using the RDP account already present in the base image.')
} else {
    $password = [Console]::In.ReadLine()
    if ([string]::IsNullOrEmpty($password) -or $password.Length -lt 12) {
        throw 'A demo password of at least 12 characters must be supplied through stdin'
    }
    $securePassword = ConvertTo-SecureString -String $password -AsPlainText -Force
    $password = $null
    [Console]::Error.WriteLine('Creating the RDP account.')
    try {
        New-LocalUser -Name $username -Password $securePassword -PasswordNeverExpires `
            -Description 'Windows VBS demo account' | Out-Null
    } finally {
        $securePassword.Dispose()
    }
    # Supplying a password to New-LocalUser does not always set this account flag.
    & net.exe user $username /passwordreq:yes | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Setting the password-required account flag failed: $LASTEXITCODE"
    }
}
$user = Get-LocalUser -Name $username
if (-not $user.Enabled -or -not $user.PasswordRequired -or
    $null -ne $user.PasswordExpires -or $null -eq $user.PasswordLastSet) {
    throw "Invalid demo account: enabled=$($user.Enabled), passwordRequired=$($user.PasswordRequired), expires=$($user.PasswordExpires), lastSet=$($user.PasswordLastSet)"
}
foreach ($sid in 'S-1-5-32-544', 'S-1-5-32-555') {
    $group = Get-LocalGroup -SID $sid
    if ($ReuseAccount) {
        $members = @(Get-LocalGroupMember -Group $group | ForEach-Object { $_.SID.Value })
        if ($user.SID.Value -notin $members) {
            throw "The prepared demo account is not a member of $($group.Name)"
        }
    } else {
        Add-LocalGroupMember -Group $group -Member $user
    }
}
Set-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' `
    -Name fDenyTSConnections -Value 0
Set-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' `
    -Name UserAuthentication -Value 1
Enable-NetFirewallRule -Name 'RemoteDesktop-UserMode-In-TCP'
Start-Service -Name TermService
foreach ($file in 'C:\VbsDemo\rdp-session.json', 'C:\VbsDemo\rdp-session-error.txt') {
    if (Test-Path -LiteralPath $file) {
        Remove-Item -LiteralPath $file
    }
}
[Console]::Error.WriteLine('Installing the interactive VBS proof task.')
$account = "$env:COMPUTERNAME\$username"
$action = New-ScheduledTaskAction -Execute 'powershell.exe' `
    -Argument '-NoProfile -ExecutionPolicy Bypass -NoExit -File C:\VbsDemo\Show-VBS.ps1'
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $account
$principal = New-ScheduledTaskPrincipal -UserId $account -LogonType Interactive -RunLevel Highest
Register-ScheduledTask -TaskName 'VBS Demo Proof' -Action $action -Trigger $trigger `
    -Principal $principal -Description 'Show live VBS evidence after RDP logon' -Force | Out-Null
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
    AccountSid = $user.SID.Value
    PasswordLastSetUtc = $user.PasswordLastSet.ToUniversalTime().ToString('o')
    ReusedAccount = [bool]$ReuseAccount
    InstallationType = Get-ItemPropertyValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name InstallationType
    RdpPort = 3389
    NetworkLevelAuthentication = $true
    Vbs = $vbs
} | ConvertTo-Json -Depth 12

# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

# OS.2020: vm/test/outerloop/vbstest/GuestVBSCrashDump.ps1, "Guest VBS tests".
# Adapt its CIM VBS-running/HVCI checks and required-Secure-Boot-off expectation.
# Disabled baseline, Credential Guard, configured-service assertions and the
# before/after workload are additional coverage. This does not port credential
# setup, PSSessions, reboot orchestration, NMI injection or crash-dump checks.
# Native MSHV acceptance uses cold boots, not the original restart/dump workflow.

param(
    [ValidateSet(0, 1, 2)][int]$ExpectedStatus = 2,
    [bool]$RequireSecureBoot = $true,
    [bool]$RunStress = $true
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Get-VbsState {
    $guard = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
    $computer = Get-CimInstance Win32_ComputerSystem
    $os = Get-CimInstance Win32_OperatingSystem
    [ordered]@{
        OsVersion = $os.Version
        LogicalProcessors = $computer.NumberOfLogicalProcessors
        HypervisorPresent = [bool]$computer.HypervisorPresent
        SecureBootEnabled = [bool](Confirm-SecureBootUEFI)
        VirtualizationBasedSecurityStatus = [int]$guard.VirtualizationBasedSecurityStatus
        SecurityServicesConfigured = @($guard.SecurityServicesConfigured)
        SecurityServicesRunning = @($guard.SecurityServicesRunning)
        AvailableSecurityProperties = @($guard.AvailableSecurityProperties)
    }
}

function Assert-VbsState($State) {
    if ($State.VirtualizationBasedSecurityStatus -ne $ExpectedStatus) {
        throw "Expected VBS status $ExpectedStatus, got $($State.VirtualizationBasedSecurityStatus)"
    }
    if (-not $State.HypervisorPresent) {
        throw 'Windows does not detect its hypervisor'
    }
    if ($RequireSecureBoot -and -not $State.SecureBootEnabled) {
        throw 'Secure Boot is not enabled'
    }
    foreach ($service in 1, 2) {
        if ($ExpectedStatus -eq 2) {
            if ($service -notin $State.SecurityServicesConfigured -or
                $service -notin $State.SecurityServicesRunning) {
                throw "Credential Guard/HVCI service $service is not configured and running"
            }
        } elseif ($service -in $State.SecurityServicesRunning) {
            throw "Security service $service is running in an expected inactive VBS state"
        }
    }
    if ($ExpectedStatus -eq 1) {
        # Persist this policy before the cold boot, not only in a changed IMC.
        # OS.2020 minkernel/boot/environ/app/osloader/vsmpolicy.c:1674-1684
        # reads the stored SYSTEM hive; minkernel/ntos/config/cmsysini.c:1459-1469
        # applies IMC later, after the loader has decided whether to start VBS.
        $policy = Get-ItemPropertyValue -Path HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard `
            -Name RequirePlatformSecurityFeatures
        if ($State.SecureBootEnabled -or ($policy -band 1) -eq 0) {
            throw 'The negative case requires Secure Boot disabled and required by Device Guard'
        }
    }
}

$before = Get-VbsState
Assert-VbsState $before
$workload = $null

if ($RunStress) {
    if ($ExpectedStatus -ne 2) {
        throw 'The workload is only valid when VBS is expected to be running'
    }
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

public sealed class VbsWorkloadResult
{
    public int Threads;
    public int MemoryProtectionCycles;
    public long DiskBytes;
    public string Sha256;
}

public static class VbsWorkload
{
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr VirtualAlloc(IntPtr address, UIntPtr size, uint allocation, uint protection);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool VirtualProtect(IntPtr address, UIntPtr size, uint protection, out uint oldProtection);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool VirtualFree(IntPtr address, UIntPtr size, uint freeType);

    public static VbsWorkloadResult Run(string path)
    {
        int threads = Math.Min(Environment.ProcessorCount, 8);
        int completed = 0;
        Parallel.For(0, threads, worker =>
        {
            byte[] data = new byte[65536];
            for (int iteration = 0; iteration < 64; iteration++)
            {
                byte pattern = (byte)(worker * 17 + iteration);
                for (int i = 0; i < data.Length; i++)
                    data[i] = pattern;
                IntPtr memory = VirtualAlloc(IntPtr.Zero, new UIntPtr((uint)data.Length), 0x3000, 0x04);
                if (memory == IntPtr.Zero)
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "VirtualAlloc");
                try
                {
                    Marshal.Copy(data, 0, memory, data.Length);
                    uint oldProtection;
                    if (!VirtualProtect(memory, new UIntPtr((uint)data.Length), 0x02, out oldProtection))
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "VirtualProtect read-only");
                    for (int page = 0; page < data.Length; page += 4096)
                        if (Marshal.ReadByte(memory, page) != pattern)
                            throw new InvalidDataException("Read-only memory pattern mismatch");
                    if (!VirtualProtect(memory, new UIntPtr((uint)data.Length), 0x04, out oldProtection))
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "VirtualProtect read-write");
                    Marshal.WriteByte(memory, data.Length - 1, (byte)(pattern ^ 0xff));
                    if (Marshal.ReadByte(memory, data.Length - 1) != (byte)(pattern ^ 0xff))
                        throw new InvalidDataException("Writable memory pattern mismatch");
                }
                finally
                {
                    if (!VirtualFree(memory, UIntPtr.Zero, 0x8000))
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "VirtualFree");
                }
                Interlocked.Increment(ref completed);
            }
        });

        byte[] block = new byte[1024 * 1024];
        new Random(0x2157).NextBytes(block);
        string expected;
        string actual;
        long diskBytes;
        using (FileStream file = new FileStream(path, FileMode.CreateNew,
            FileAccess.ReadWrite, FileShare.None, 4096,
            FileOptions.WriteThrough | FileOptions.DeleteOnClose))
        {
            using (SHA256 hash = SHA256.Create())
            {
                for (int i = 0; i < 16; i++)
                {
                    file.Write(block, 0, block.Length);
                    hash.TransformBlock(block, 0, block.Length, block, 0);
                }
                file.Flush(true);
                hash.TransformFinalBlock(new byte[0], 0, 0);
                expected = BitConverter.ToString(hash.Hash).Replace("-", "");
            }
            file.Position = 0;
            using (SHA256 hash = SHA256.Create())
                actual = BitConverter.ToString(hash.ComputeHash(file)).Replace("-", "");
            diskBytes = file.Length;
        }
        if (actual != expected)
            throw new InvalidDataException("Disk SHA-256 mismatch");
        return new VbsWorkloadResult {
            Threads = threads, MemoryProtectionCycles = completed,
            DiskBytes = diskBytes, Sha256 = actual
        };
    }
}
'@
    $path = Join-Path ([IO.Path]::GetTempPath()) ("vbs-validation-" + [Guid]::NewGuid().ToString('N'))
    $workload = [VbsWorkload]::Run($path)
}

$after = Get-VbsState
Assert-VbsState $after
[ordered]@{
    ExpectedStatus = $ExpectedStatus
    Before = $before
    Workload = $workload
    After = $after
} | ConvertTo-Json -Depth 8

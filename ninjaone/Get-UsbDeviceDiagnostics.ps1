#Requires -Version 5.1
<#
.SYNOPSIS
    Read-only USB device diagnostic for "USB device not recognized" errors, with extra DYMO LabelWriter checks.

.DESCRIPTION
    Run from NinjaOne as SYSTEM. Answers "which USB device is failing, and why" without remoting in:
      - Model, BIOS, OS build (flags Insider / pre-release builds) and pending reboot
      - Every present USB device in an error state, with its problem code explained
        (e.g. Code 43 / "Device Descriptor Request Failed" = the "USB device not recognized" popup)
      - Ghost (not present) USB entries left behind by earlier failures
      - DYMO: LabelWriter devices (USB vendor ID 0922), DYMO printers and their status,
        DymoPnpService state, installed DYMO software (flags DYMO Label 8.x vs DYMO Connect)
      - USB selective suspend setting and per-hub "allow the computer to turn off this device"
      - Recent Kernel-PnP / USB hub events (last 7 days)
      - USB / printer drivers installed in the last 30 days (catches a driver update that broke it)
    Makes no changes.

    Optional script variable:
      ninjaField - name of a device Text custom field to write a one-line summary to
                   (e.g. usbDeviceStatus). Leave blank to skip.

.NOTES
    Context: Runs as SYSTEM via RMM (NinjaOne). Windows PowerShell 5.1.
    Exit codes: 0 = no USB problems found
                1 = at least one present USB device (or DYMO printer) in an error state
                2 = script error
#>

[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

function Write-Section {
    param([string]$Title)
    Write-Output ''
    Write-Output ('=' * 70)
    Write-Output " $Title"
    Write-Output ('=' * 70)
}

function Get-ProblemCodeText {
    param($Code)
    switch ([int]$Code) {
        0  { 'OK' }
        1  { 'Code 1 - device not configured correctly (driver missing)' }
        3  { 'Code 3 - driver corrupted or out of memory' }
        10 { 'Code 10 - device cannot start' }
        14 { 'Code 14 - reboot required' }
        18 { 'Code 18 - reinstall the drivers' }
        19 { 'Code 19 - registry configuration corrupt' }
        21 { 'Code 21 - device is being removed' }
        22 { 'Code 22 - device disabled' }
        24 { 'Code 24 - device not present / not working / missing drivers' }
        28 { 'Code 28 - drivers not installed' }
        31 { 'Code 31 - driver could not be loaded' }
        39 { 'Code 39 - driver corrupted or missing' }
        43 { 'Code 43 - device reported a problem (USB: descriptor request failed / "USB device not recognized")' }
        45 { 'Code 45 - not currently connected (ghost entry)' }
        48 { 'Code 48 - driver blocked (known compatibility problem)' }
        52 { 'Code 52 - driver signature could not be verified' }
        default { "Code $Code" }
    }
}

function Get-DeviceProblemCode {
    param([string]$InstanceId)
    try {
        $Prop = Get-PnpDeviceProperty -InstanceId $InstanceId -KeyName 'DEVPKEY_Device_ProblemCode' -ErrorAction Stop
        return $Prop.Data
    }
    catch {
        return $null
    }
}

# Validate execution context
$CurrentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
if ($CurrentUser -notmatch '\\SYSTEM$' -and $CurrentUser -ne 'NT AUTHORITY\SYSTEM') {
    Write-Error "This script must run as SYSTEM, not '$CurrentUser'. Change the execution context in NinjaOne."
    exit 2
}

$Findings = New-Object System.Collections.Generic.List[string]
$ProblemFound = $false

try {
    Write-Output "Org: $($env:NINJA_ORGANIZATION_NAME)  Device: $($env:COMPUTERNAME)  Run: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"

    # ---------- System ----------
    Write-Section 'SYSTEM'
    $ComputerSystem = Get-CimInstance -ClassName Win32_ComputerSystem
    $Bios           = Get-CimInstance -ClassName Win32_BIOS
    $OS             = Get-CimInstance -ClassName Win32_OperatingSystem
    $CurrentVersion = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    [pscustomobject]@{
        Model    = "$($ComputerSystem.Manufacturer) $($ComputerSystem.Model)"
        BIOS     = "$($Bios.SMBIOSBIOSVersion) released $($Bios.ReleaseDate.ToString('yyyy-MM-dd'))"
        OS       = "$($OS.Caption) build $($CurrentVersion.CurrentBuild).$($CurrentVersion.UBR) ($($CurrentVersion.DisplayVersion))"
        LastBoot = $OS.LastBootUpTime
    } | Format-List | Out-String -Width 200 | Write-Output

    $Flight = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\WindowsSelfHost\Applicability' -ErrorAction SilentlyContinue
    if ($Flight -and ($Flight.BranchName -or $Flight.Ring)) {
        Write-Output "!! Insider / pre-release build detected. Branch: '$($Flight.BranchName)' Ring: '$($Flight.Ring)'"
        $Findings.Add('Insider build')
    }

    $RebootPending = (Test-Path -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
                     (Test-Path -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
    if ($RebootPending) {
        Write-Output '!! Reboot pending - reboot before troubleshooting further.'
        $Findings.Add('reboot pending')
    }
    else {
        Write-Output 'No reboot pending.'
    }

    # ---------- All PnP devices (one query, reused below) ----------
    $AllDevices = @(Get-PnpDevice -ErrorAction SilentlyContinue)
    $UsbPattern = '^USB\\|^USBPRINT\\|^HID\\VID_'
    $UsbDevices = @($AllDevices | Where-Object { $_.InstanceId -match $UsbPattern -or $_.Class -eq 'USB' })

    # ---------- USB devices in error ----------
    Write-Section 'PRESENT USB DEVICES IN ERROR STATE'
    $BadUsb = @($UsbDevices | Where-Object { $_.Present -and $_.Status -ne 'OK' })
    if ($BadUsb.Count -gt 0) {
        $ProblemFound = $true
        $BadUsb | ForEach-Object {
            $Code = Get-DeviceProblemCode -InstanceId $_.InstanceId
            [pscustomobject]@{
                Status  = $_.Status
                Name    = $_.FriendlyName
                Problem = Get-ProblemCodeText -Code $Code
                Id      = $_.InstanceId
            }
        } | Format-List | Out-String -Width 300 | Write-Output
        $Findings.Add("$($BadUsb.Count) USB device(s) in error")

        if ($BadUsb | Where-Object { $_.InstanceId -match 'VID_0000&PID_0002|VID_0000&PID_0001' }) {
            Write-Output '!! "Unknown USB Device" with VID_0000 = the device failed to enumerate at all.'
            Write-Output '   Windows never learned what it is. Cause is physical/firmware: cable, port, hub/dock, power, or the device itself.'
        }
    }
    else {
        Write-Output 'None - all present USB devices report OK (the failing device may be unplugged right now).'
    }

    # ---------- Ghost USB entries ----------
    Write-Section 'NOT-PRESENT (GHOST) USB ENTRIES OF INTEREST'
    $Ghosts = @($UsbDevices | Where-Object {
        -not $_.Present -and ($_.FriendlyName -match 'Unknown USB|DYMO|LabelWriter|Printing Support' -or $_.InstanceId -match 'VID_0922|VID_0000')
    })
    if ($Ghosts.Count -gt 0) {
        $Ghosts | Select-Object FriendlyName, Class, InstanceId |
            Format-Table -AutoSize | Out-String -Width 300 | Write-Output
        Write-Output 'Stale entries can be removed in Device Manager (View > Show hidden devices) or with pnputil /remove-device <InstanceId>.'
    }
    else {
        Write-Output 'None.'
    }

    # ---------- DYMO ----------
    Write-Section 'DYMO'
    $DymoDevices = @($AllDevices | Where-Object { $_.InstanceId -match 'VID_0922' -or $_.FriendlyName -match 'DYMO|LabelWriter' })
    if ($DymoDevices.Count -gt 0) {
        Write-Output 'DYMO PnP devices (USB vendor ID 0922):'
        $DymoDevices | ForEach-Object {
            $Code = Get-DeviceProblemCode -InstanceId $_.InstanceId
            [pscustomobject]@{
                Present = $_.Present
                Status  = $_.Status
                Name    = $_.FriendlyName
                Problem = Get-ProblemCodeText -Code $Code
                Id      = $_.InstanceId
            }
        } | Format-Table -AutoSize | Out-String -Width 300 | Write-Output
        if (-not ($DymoDevices | Where-Object { $_.Present })) {
            Write-Output '!! No DYMO device is currently connected/enumerated - it is unplugged, off, or failing to enumerate.'
            $Findings.Add('DYMO not enumerated')
        }
    }
    else {
        Write-Output 'No DYMO PnP devices found, present or historical.'
        $Findings.Add('no DYMO device ever seen')
    }

    $DymoPrinters = @(Get-Printer -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'DYMO|LabelWriter' -or $_.DriverName -match 'DYMO|LabelWriter' })
    if ($DymoPrinters.Count -gt 0) {
        Write-Output 'DYMO printers:'
        $DymoPrinters | Select-Object Name, DriverName, PortName, PrinterStatus, WorkOffline |
            Format-Table -AutoSize | Out-String -Width 300 | Write-Output
        if ($DymoPrinters | Where-Object { $_.PrinterStatus -ne 'Normal' -or $_.WorkOffline }) {
            $ProblemFound = $true
            $Findings.Add('DYMO printer not Normal')
        }
    }
    else {
        Write-Output 'No DYMO printer queues installed.'
    }

    $DymoService = Get-Service -Name 'DymoPnpService' -ErrorAction SilentlyContinue
    if ($DymoService) {
        Write-Output "DymoPnpService: $($DymoService.Status) (StartType $($DymoService.StartType))"
        if ($DymoService.Status -ne 'Running') { $Findings.Add('DymoPnpService not running') }
    }
    else {
        Write-Output 'DymoPnpService: not installed'
    }

    $UninstallPaths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    $DymoSoftware = @(Get-ItemProperty -Path $UninstallPaths -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -match 'DYMO' } |
        Select-Object DisplayName, DisplayVersion, InstallDate)
    if ($DymoSoftware.Count -gt 0) {
        $DymoSoftware | Format-Table -AutoSize | Out-String -Width 200 | Write-Output
        if (($DymoSoftware | Where-Object { $_.DisplayName -match 'DYMO Label' }) -and -not ($DymoSoftware | Where-Object { $_.DisplayName -match 'DYMO Connect' })) {
            Write-Output 'Note: only legacy DYMO Label 8.x is installed. LabelWriter 550-series printers need DYMO Connect.'
        }
    }

    # ---------- USB power management ----------
    Write-Section 'USB POWER MANAGEMENT'
    # USB settings subgroup / USB selective suspend setting GUIDs
    $PowerQuery = & powercfg.exe /query SCHEME_CURRENT 2a737441-1930-4402-8d77-b2bebba308a3 48e6b7a6-50f5-4782-a5d4-53bb8f07e226 2>&1
    $AcLine = $PowerQuery | Where-Object { $_ -match 'Current AC Power Setting Index' } | Select-Object -First 1
    if ($AcLine -match '0x([0-9a-fA-F]+)') {
        $AcValue = [Convert]::ToInt32($Matches[1], 16)
        if ($AcValue -eq 1) {
            Write-Output 'USB selective suspend (AC): ENABLED - can cause devices to drop and fail to come back.'
            $Findings.Add('USB selective suspend on')
        }
        else {
            Write-Output 'USB selective suspend (AC): disabled'
        }
    }
    else {
        Write-Output 'USB selective suspend: setting not exposed in current power plan.'
    }

    $PowerMgmt = @(Get-CimInstance -Namespace 'root\wmi' -ClassName MSPower_DeviceEnable -ErrorAction SilentlyContinue |
        Where-Object { $_.InstanceName -match '^USB\\ROOT_HUB|^USB\\VID_.*HUB' -or $_.InstanceName -match '^USB\\' })
    $HubsAllowedOff = @($PowerMgmt | Where-Object { $_.Enable })
    Write-Output "USB devices/hubs with 'Allow the computer to turn off this device' enabled: $($HubsAllowedOff.Count) of $($PowerMgmt.Count)"

    # ---------- Recent events ----------
    Write-Section 'RECENT USB / PNP EVENTS (LAST 7 DAYS)'
    $Since = (Get-Date).AddDays(-7)
    $Events = New-Object System.Collections.Generic.List[object]
    try {
        Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Kernel-PnP/Configuration'; Id = 411, 412; StartTime = $Since } -ErrorAction Stop |
            ForEach-Object { $Events.Add($_) }
    }
    catch { }
    try {
        Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'USBHUB3', 'Microsoft-Windows-USB-USBHUB3', 'usbhub'; StartTime = $Since } -ErrorAction Stop |
            ForEach-Object { $Events.Add($_) }
    }
    catch { }

    if ($Events.Count -gt 0) {
        Write-Output "$($Events.Count) event(s); newest 25:"
        $Events | Sort-Object -Property TimeCreated -Descending | Select-Object -First 25 | ForEach-Object {
            $Msg = ($_.Message -replace '\s+', ' ')
            if ($Msg.Length -gt 220) { $Msg = $Msg.Substring(0, 220) + '...' }
            Write-Output ("{0:yyyy-MM-dd HH:mm}  [{1} {2}]  {3}" -f $_.TimeCreated, $_.ProviderName, $_.Id, $Msg)
        }
    }
    else {
        Write-Output 'No device-start failures or USB hub events in the last 7 days.'
    }

    # ---------- Recent drivers ----------
    Write-Section 'USB / PRINTER DRIVERS INSTALLED IN LAST 30 DAYS'
    $DriverSince = (Get-Date).AddDays(-30)
    $RecentDrivers = @(Get-CimInstance -ClassName Win32_PnPSignedDriver -ErrorAction SilentlyContinue |
        Where-Object { $_.DeviceClass -match 'USB|PRINTER|HIDCLASS' -and $_.InstallDate -and $_.InstallDate -gt $DriverSince })
    if ($RecentDrivers.Count -gt 0) {
        $RecentDrivers | Sort-Object -Property InstallDate -Descending |
            Select-Object @{ n = 'Installed'; e = { $_.InstallDate.ToString('yyyy-MM-dd') } }, DeviceName, DriverVersion, DriverProviderName |
            Format-Table -AutoSize | Out-String -Width 300 | Write-Output
    }
    else {
        Write-Output 'None.'
    }

    # ---------- Summary ----------
    Write-Section 'SUMMARY'
    if ($Findings.Count -eq 0) { $Findings.Add('no USB problems found') }
    $Summary = "{0} | {1} | {2}" -f ($(if ($ProblemFound) { 'PROBLEM' } else { 'OK' })), (Get-Date -Format 'yyyy-MM-dd HH:mm'), ($Findings -join '; ')
    Write-Output $Summary

    if (-not [string]::IsNullOrWhiteSpace($env:ninjaField) -and $env:ninjaField -ne 'none') {
        try {
            $FieldValue = $Summary
            if ($FieldValue.Length -gt 200) { $FieldValue = $FieldValue.Substring(0, 200) }
            Set-NinjaProperty -Name $env:ninjaField -Value $FieldValue
            Write-Output "Wrote summary to custom field '$($env:ninjaField)'."
        }
        catch {
            Write-Output "Could not write custom field '$($env:ninjaField)': $($_.Exception.Message)"
        }
    }
}
catch {
    Write-Error "USB diagnostic failed: $($_.Exception.Message)"
    exit 2
}

if ($ProblemFound) { exit 1 }
exit 0

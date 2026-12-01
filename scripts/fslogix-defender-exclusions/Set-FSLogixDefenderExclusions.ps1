<#
.SYNOPSIS
    Adds Microsoft Defender Antivirus exclusions for FSLogix, per
    https://learn.microsoft.com/en-us/fslogix/overview-prerequisites (rev. 2026-03-30).

.DESCRIPTION
    - Translates the article's exclusion table into syntax Defender actually honors:
        * wildcards instead of user-scoped env vars (%username%, user %TEMP%), which
          Defender does not expand per user
        * full paths for process exclusions (bare names match any same-named binary)
        * driver paths resolved from the installed driver services
    - Auto-discovers container shares from VHDLocations / CCDLocations and any custom
      Cloud Cache CacheDirectory / ProxyDirectory in the local FSLogix config.
    - Adds only exclusions not already present, then re-reads Defender config to verify.
    - Exits 1 if anything failed to land (usable as an NMM scripted action or Intune
      remediation detection).

    NOT applied (Defender AV has no mechanism for them; handle in third-party AV/DLP):
        HKLM\SOFTWARE\FSLogix\, HKLM\SOFTWARE\Policies\FSLogix\, "profile mount points".

.PARAMETER SharePath
    Additional UNC share roots to exclude, e.g. \\stfslogix01.file.core.windows.net\profiles.
    Must match the exact form FSLogix uses to open the file (FQDN vs short name vs DFS path).

.PARAMETER SkipShareDiscovery
    Do not read VHDLocations / CCDLocations from the registry.

.EXAMPLE
    .\Set-FSLogixDefenderExclusions.ps1 -WhatIf

.EXAMPLE
    .\Set-FSLogixDefenderExclusions.ps1 -SharePath '\\stfslogix01.file.core.windows.net\profiles'
#>
#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess)]
param(
    [string[]]$SharePath,
    [switch]$SkipShareDiscovery
)

$ErrorActionPreference = 'Stop'

if (-not (Get-Command Add-MpPreference -ErrorAction SilentlyContinue)) {
    throw 'Defender cmdlets not available on this host (Defender AV removed or not installed).'
}

# --- Pre-flight: conditions under which local exclusions are ignored or meaningless --------
$status = Get-MpComputerStatus
$pref   = Get-MpPreference

if ($status.AMRunningMode -and $status.AMRunningMode -ne 'Normal') {
    Write-Warning "Defender running mode is '$($status.AMRunningMode)'. If a third-party AV is primary, it needs these exclusions too."
}
if ($pref.DisableLocalAdminMerge) {
    Write-Warning 'DisableLocalAdminMerge is enabled: locally added exclusions are ignored. Deploy via Intune/GPO instead.'
}
if ($status.IsTamperProtected) {
    Write-Verbose 'Tamper Protection is on. If exclusions are tamper-protected (Intune-managed + DisableLocalAdminMerge), local changes will not apply.'
}

# HideExclusionsFromLocalAdmins makes Get-MpPreference return an "N/A: ..." placeholder
# instead of the list, so existing exclusions can't be diffed or verified.
$exclusionsHidden = [bool]((@($pref.ExclusionPath) + @($pref.ExclusionProcess)) -match '^N/A')
if ($exclusionsHidden) {
    Write-Warning 'Exclusions are hidden from local admins on this host. All exclusions will be submitted, but the result cannot be verified locally.'
}

# --- Config sources ---------------------------------------------------------------------
$fslKeys = 'HKLM:\SOFTWARE\FSLogix\Profiles', 'HKLM:\SOFTWARE\Policies\FSLogix\ODFC'

$profilesRoot = [Environment]::ExpandEnvironmentVariables(
    (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList').ProfilesDirectory
).TrimEnd('\')

function Get-FslShareRoot {
    foreach ($key in $fslKeys) {
        if (-not (Test-Path $key)) { continue }
        $p = Get-ItemProperty $key

        # VHDLocations: REG_SZ (semicolon-delimited) or REG_MULTI_SZ
        foreach ($v in @($p.VHDLocations)) {
            if ($v) { $v -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ -like '\\*' } }
        }
        # CCDLocations: only SMB providers (UNC); Azure page-blob providers aren't file paths
        foreach ($v in @($p.CCDLocations)) {
            if ($v) {
                [regex]::Matches($v, 'connectionString="?(\\\\[^;"]+)') |
                    ForEach-Object { $_.Groups[1].Value.Trim() }
            }
        }
    }
}

# --- Build path exclusions --------------------------------------------------------------
$paths = [System.Collections.Generic.List[string]]::new()

# Directories
$paths.Add("$env:ProgramFiles\FSLogix\Apps")
$paths.Add("$env:ProgramData\FSLogix")                      # covers default Cache\, Proxy\, Logs\
$paths.Add("$profilesRoot\*\AppData\Local\FSLogix")         # article: C:\Users\%username%\AppData\Local\FSLogix

# Custom Cloud Cache locations, if configured
foreach ($key in $fslKeys) {
    if (-not (Test-Path $key)) { continue }
    $p = Get-ItemProperty $key
    foreach ($name in 'CacheDirectory', 'ProxyDirectory') {
        if ($p.$name) { $paths.Add([Environment]::ExpandEnvironmentVariables($p.$name).TrimEnd('\')) }
    }
}

# Temp VHD/VHDX (difference disks). User %TEMP% on RDSH is usually Temp\<SessionId>,
# so cover both the root and one subfolder level.
foreach ($tmp in "$profilesRoot\*\AppData\Local\Temp", "$env:windir\Temp") {
    foreach ($ext in 'VHD', 'VHDX') {
        $paths.Add("$tmp\*.$ext")
        $paths.Add("$tmp\*\*.$ext")
    }
}

# Drivers: resolve from installed services, plus default System32 locations (harmless if absent)
$driverNames = 'frxdrv', 'frxdrvvt', 'frxccd'
foreach ($d in $driverNames) { $paths.Add("$env:windir\System32\drivers\$d.sys") }
Get-CimInstance Win32_SystemDriver -Filter "Name='frxdrv' OR Name='frxdrvvt' OR Name='frxccd'" -ErrorAction SilentlyContinue |
    ForEach-Object {
        $p = $_.PathName.Trim('"') -replace '^\\\?\?\\', ''
        $p = $p -replace '^\\SystemRoot', $env:windir
        if ($p -match '^(?i)system32\\') { $p = "$env:windir\$p" }
        $paths.Add($p)
    }

# Container shares: containers sit one folder deep by default; NoProfileContainingFolder=1
# puts them at the share root, so cover both.
$shares = @(
    @($SharePath)
    if (-not $SkipShareDiscovery) { Get-FslShareRoot }
) | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') } | Sort-Object -Unique

if (-not $shares) {
    Write-Warning 'No container share found or supplied. SMB exclusions skipped; pass -SharePath.'
}
foreach ($s in $shares) {
    foreach ($ext in 'VHD', 'VHDX') {
        foreach ($suffix in '', '.lock', '.meta', '.metadata') {
            $paths.Add("$s\*.$ext$suffix")
            $paths.Add("$s\*\*.$ext$suffix")
        }
    }
}

# --- Process exclusions (full path) -----------------------------------------------------
$procs = "$env:ProgramFiles\FSLogix\Apps\frxsvc.exe",
         "$env:ProgramFiles\FSLogix\Apps\frxccds.exe"

# --- Diff and apply ---------------------------------------------------------------------
$existingPaths = if ($exclusionsHidden) { @() } else { @($pref.ExclusionPath) }
$existingProcs = if ($exclusionsHidden) { @() } else { @($pref.ExclusionProcess) }

$newPaths = @($paths | Sort-Object -Unique | Where-Object { $existingPaths -notcontains $_ })
$newProcs = @($procs | Where-Object { $existingProcs -notcontains $_ })

if (-not $newPaths -and -not $newProcs) {
    Write-Output 'All FSLogix exclusions already present.'
    exit 0
}

if ($newPaths -and $PSCmdlet.ShouldProcess("$($newPaths.Count) path exclusion(s)", 'Add-MpPreference -ExclusionPath')) {
    Add-MpPreference -ExclusionPath $newPaths
}
if ($newProcs -and $PSCmdlet.ShouldProcess("$($newProcs.Count) process exclusion(s)", 'Add-MpPreference -ExclusionProcess')) {
    Add-MpPreference -ExclusionProcess $newProcs
}

$report = @(
    $newPaths | ForEach-Object { [pscustomobject]@{ Type = 'Path';    Value = $_ } }
    $newProcs | ForEach-Object { [pscustomobject]@{ Type = 'Process'; Value = $_ } }
)

if ($WhatIfPreference) {
    $report | Format-Table -AutoSize
    exit 0
}

Write-Output 'Not applied (no Defender AV equivalent): HKLM\SOFTWARE\FSLogix\, HKLM\SOFTWARE\Policies\FSLogix\, profile mount points.'

if ($exclusionsHidden) {
    $report | Format-Table -AutoSize
    Write-Warning 'Submitted, but not verified: exclusions are hidden from local admins. Confirm in the Defender portal or MDM report.'
    exit 0
}

# --- Verify -----------------------------------------------------------------------------
$after   = Get-MpPreference
$missing = @(
    $newPaths | Where-Object { @($after.ExclusionPath)    -notcontains $_ }
    $newProcs | Where-Object { @($after.ExclusionProcess) -notcontains $_ }
)

$report | ForEach-Object {
    $_ | Add-Member -NotePropertyName Applied -NotePropertyValue ($missing -notcontains $_.Value) -PassThru
} | Format-Table -AutoSize

if ($missing) {
    Write-Warning "$($missing.Count) exclusion(s) did not take effect. Check DisableLocalAdminMerge / tamper-protected exclusions and deploy via Intune or GPO."
    exit 1
}
exit 0

<#
.SYNOPSIS
    TENANT-WIDE: creates or updates an Intune endpoint security policy
    ("Microsoft Defender Antivirus exclusions") holding the Defender exclusions FSLogix needs,
    per https://learn.microsoft.com/en-us/fslogix/overview-prerequisites (rev. 2026-03-30).

.DESCRIPTION
    This script changes the TENANT, not the machine it runs on. The policy it writes applies to
    every device in the groups it is assigned to (Intune-enrolled devices, and devices managed
    through Defender for Endpoint security settings management).

    - Uses the endpoint security "Microsoft Defender Antivirus exclusions" template, discovered at
      runtime so template version changes don't break the script.
    - Builds exclusions with SYSTEM environment variables and wildcards only. Defender does not
      expand user variables (%USERNAME%, user %TEMP%).
    - Safe to re-run: finds the policy by name and updates it. By default it MERGES with values
      already in the policy; -Replace overwrites them.
    - Adds group assignments without removing existing ones.

    NOT applied (Defender AV has no mechanism for them; handle in third-party AV/DLP):
        HKLM\SOFTWARE\FSLogix\, HKLM\SOFTWARE\Policies\FSLogix\, "profile mount points".

.PARAMETER ShareRoot
    UNC roots of the container shares, e.g. \\stfslogix01.file.core.windows.net\profiles.
    Must match the exact path in VHDLocations / CCDLocations on the hosts (FQDN vs short name vs
    DFS path are not interchangeable).

.PARAMETER PolicyName
    Name of the policy to create or update.

.PARAMETER AssignGroupId
    Entra group object IDs to assign the policy to. Existing assignments are kept.

.PARAMETER TenantId
    Stops the script if the Graph session is signed in to a different tenant. Strongly recommended.

.PARAMETER ProfilesRoot
    Profile root on the hosts. Default %SystemDrive%\Users.

.PARAMETER AdditionalPath
    Extra path exclusions, e.g. a custom Cloud Cache CacheDirectory / ProxyDirectory.

.PARAMETER Replace
    Overwrite the policy's existing path and process lists instead of merging.

.EXAMPLE
    Connect-MgGraph -TenantId <tenant-id> -Scopes DeviceManagementConfiguration.ReadWrite.All
    .\Set-FSLogixDefenderExclusionPolicy.ps1 -TenantId <tenant-id> -ShareRoot '\\stfslogix01.file.core.windows.net\profiles' -WhatIf

.EXAMPLE
    .\Set-FSLogixDefenderExclusionPolicy.ps1 -TenantId <tenant-id> -ShareRoot '\\stfslogix01.file.core.windows.net\profiles' -AssignGroupId <group-object-id>
#>
#Requires -Modules Microsoft.Graph.Authentication
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^\\\\[^\\]+\\[^\\]+')]
    [string[]]$ShareRoot,

    [string]$PolicyName = 'FSLogix - Defender Antivirus exclusions',
    [string[]]$AssignGroupId,
    [string]$TenantId,
    [string]$ProfilesRoot = '%SystemDrive%\Users',
    [string[]]$AdditionalPath,
    [switch]$Replace
)

$ErrorActionPreference = 'Stop'
$graph        = 'https://graph.microsoft.com/beta'
$templateName = 'Microsoft Defender Antivirus exclusions'
$requiredScope = 'DeviceManagementConfiguration.ReadWrite.All'

# --- Connection checks --------------------------------------------------------------------
$ctx = Get-MgContext
if (-not $ctx) {
    throw "Not connected to Graph. Run: Connect-MgGraph -TenantId <tenant-id> -Scopes $requiredScope"
}
if ($TenantId -and $ctx.TenantId -ne $TenantId) {
    throw "Graph session is signed in to tenant $($ctx.TenantId), not $TenantId. Stopping."
}
if (-not $TenantId) {
    Write-Warning "No -TenantId given. Writing to tenant $($ctx.TenantId) as $($ctx.Account)."
}
if ($ctx.AuthType -eq 'Delegated' -and @($ctx.Scopes) -notcontains $requiredScope) {
    throw "Graph session lacks $requiredScope. Reconnect with that scope."
}

function Get-GraphAll {
    param([string]$Uri)
    while ($Uri) {
        $r = Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType PSObject
        if ($r.PSObject.Properties.Name -contains 'value') { $r.value } else { $r }
        $Uri = $r.'@odata.nextLink'
    }
}

function Join-Sorted {
    param([string[]]$Values)
    (@($Values | Where-Object { $_ } | Sort-Object -Unique) -join '|').ToLowerInvariant()
}

# --- Desired exclusions -------------------------------------------------------------------
$ProfilesRoot = $ProfilesRoot.TrimEnd('\')
$paths = [System.Collections.Generic.List[string]]::new()

# Directories
$paths.Add('%ProgramFiles%\FSLogix\Apps')
$paths.Add('%ProgramData%\FSLogix')                       # covers default Cache\, Proxy\, Logs\
$paths.Add("$ProfilesRoot\*\AppData\Local\FSLogix")       # article: C:\Users\%username%\AppData\Local\FSLogix

# Temp VHD/VHDX (difference disks). User %TEMP% on RDSH is usually Temp\<SessionId>.
# Only the VHD(X) files are excluded, never the Temp folders themselves.
foreach ($tmp in "$ProfilesRoot\*\AppData\Local\Temp", '%windir%\Temp') {
    foreach ($ext in 'VHD', 'VHDX') {
        $paths.Add("$tmp\*.$ext")
        $paths.Add("$tmp\*\*.$ext")
    }
}

# Drivers (default install locations)
foreach ($d in 'frxdrv', 'frxdrvvt', 'frxccd') { $paths.Add("%windir%\System32\drivers\$d.sys") }

# Container shares: one folder deep by default; at the root with NoProfileContainingFolder=1
foreach ($s in ($ShareRoot | ForEach-Object { $_.TrimEnd('\') } | Sort-Object -Unique)) {
    foreach ($ext in 'VHD', 'VHDX') {
        foreach ($suffix in '', '.lock', '.meta', '.metadata') {
            $paths.Add("$s\*.$ext$suffix")
            $paths.Add("$s\*\*.$ext$suffix")
        }
    }
}

foreach ($p in $AdditionalPath) { if ($p) { $paths.Add($p.TrimEnd('\')) } }

$desiredPaths = @($paths | Sort-Object -Unique)
$desiredProcs = @('%ProgramFiles%\FSLogix\Apps\frxsvc.exe', '%ProgramFiles%\FSLogix\Apps\frxccds.exe')

# --- Existing policy ----------------------------------------------------------------------
$existing = @(Get-GraphAll "$graph/deviceManagement/configurationPolicies" | Where-Object { $_.name -eq $PolicyName })
if ($existing.Count -gt 1) {
    throw "More than one policy is named '$PolicyName'. Rename or remove the duplicates first."
}
$policy = $existing | Select-Object -First 1

if ($policy) {
    if ($policy.templateReference.templateDisplayName -ne $templateName) {
        throw "Policy '$PolicyName' exists but is not a '$templateName' policy ($($policy.templateReference.templateDisplayName)). Use a different -PolicyName."
    }
    $templateId   = $policy.templateReference.templateId
    $platforms    = $policy.platforms
    $technologies = $policy.technologies
    $scopeTags    = @($policy.roleScopeTagIds)
}
else {
    $template = Get-GraphAll "$graph/deviceManagement/configurationPolicyTemplates" |
        Where-Object {
            $_.displayName -eq $templateName -and
            $_.platforms -match 'windows10' -and
            $_.lifecycleState -eq 'active'
        } |
        Sort-Object version -Descending | Select-Object -First 1
    if (-not $template) { throw "No active '$templateName' template found. Is Intune licensed in this tenant?" }
    $templateId   = $template.id
    $platforms    = $template.platforms
    $technologies = $template.technologies
    $scopeTags    = @('0')
}

# --- Setting instance templates (from the template the policy uses) ------------------------
$settingTemplates = @(Get-GraphAll "$graph/deviceManagement/configurationPolicyTemplates('$templateId')/settingTemplates")

function Get-InstanceTemplate {
    param([string]$Suffix)
    $t = $settingTemplates |
        Where-Object { $_.settingInstanceTemplate.settingDefinitionId -like "*_defender_$Suffix" } |
        Select-Object -First 1
    if (-not $t) { throw "Template $templateId has no '$Suffix' setting." }
    $t.settingInstanceTemplate
}
$pathTpl = Get-InstanceTemplate 'excludedpaths'
$procTpl = Get-InstanceTemplate 'excludedprocesses'

function New-CollectionSetting {
    param($Template, [string[]]$Values, [string]$Id)
    @{
        '@odata.type'   = '#microsoft.graph.deviceManagementConfigurationSetting'
        id              = $Id
        settingInstance = @{
            '@odata.type'                    = '#microsoft.graph.deviceManagementConfigurationSimpleSettingCollectionInstance'
            settingDefinitionId              = $Template.settingDefinitionId
            settingInstanceTemplateReference = @{ settingInstanceTemplateId = $Template.settingInstanceTemplateId }
            simpleSettingCollectionValue     = @($Values | ForEach-Object {
                @{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationStringSettingValue'; value = $_ }
            })
        }
    }
}

# --- Merge with what the policy already holds ---------------------------------------------
$curPaths = @(); $curProcs = @()
if ($policy) {
    $current  = @(Get-GraphAll "$graph/deviceManagement/configurationPolicies('$($policy.id)')/settings")
    $curPaths = @($current | Where-Object { $_.settingInstance.settingDefinitionId -eq $pathTpl.settingDefinitionId } |
        ForEach-Object { $_.settingInstance.simpleSettingCollectionValue.value })
    $curProcs = @($current | Where-Object { $_.settingInstance.settingDefinitionId -eq $procTpl.settingDefinitionId } |
        ForEach-Object { $_.settingInstance.simpleSettingCollectionValue.value })
}

if ($Replace) {
    $finalPaths = $desiredPaths
    $finalProcs = $desiredProcs
}
else {
    $finalPaths = @(@($curPaths) + $desiredPaths | Where-Object { $_ } | Sort-Object -Unique)
    $finalProcs = @(@($curProcs) + $desiredProcs | Where-Object { $_ } | Sort-Object -Unique)
}

$settingsChanged = -not $policy -or
    (Join-Sorted $curPaths) -ne (Join-Sorted $finalPaths) -or
    (Join-Sorted $curProcs) -ne (Join-Sorted $finalProcs)

$body = @{
    name              = $PolicyName
    description       = 'Defender Antivirus exclusions for FSLogix. Source: https://learn.microsoft.com/en-us/fslogix/overview-prerequisites. Managed by Set-FSLogixDefenderExclusionPolicy.ps1 (365-toolkit).'
    platforms         = $platforms
    technologies      = $technologies
    roleScopeTagIds   = $scopeTags
    templateReference = @{ templateId = $templateId }
    settings          = @(
        (New-CollectionSetting -Template $pathTpl -Values $finalPaths -Id '0'),
        (New-CollectionSetting -Template $procTpl -Values $finalProcs -Id '1')
    )
}
$json = $body | ConvertTo-Json -Depth 20

# --- Create or update ---------------------------------------------------------------------
$action = 'NoChange'
if (-not $policy) {
    if ($PSCmdlet.ShouldProcess("tenant $($ctx.TenantId)", "Create policy '$PolicyName' ($($finalPaths.Count) paths, $($finalProcs.Count) processes)")) {
        $policy = Invoke-MgGraphRequest -Method POST -Uri "$graph/deviceManagement/configurationPolicies" `
            -Body $json -ContentType 'application/json' -OutputType PSObject
        $action = 'Created'
    }
    else { $action = 'WouldCreate' }
}
elseif ($settingsChanged) {
    if ($PSCmdlet.ShouldProcess("tenant $($ctx.TenantId)", "Update policy '$PolicyName' ($($finalPaths.Count) paths, $($finalProcs.Count) processes)")) {
        Invoke-MgGraphRequest -Method PUT -Uri "$graph/deviceManagement/configurationPolicies('$($policy.id)')" `
            -Body $json -ContentType 'application/json' | Out-Null
        $action = 'Updated'
    }
    else { $action = 'WouldUpdate' }
}

# --- Assignments (additive) ---------------------------------------------------------------
$assigned = @()
if ($policy -and $policy.id) {
    $targets = @(Get-GraphAll "$graph/deviceManagement/configurationPolicies('$($policy.id)')/assignments" |
        ForEach-Object { $_.target })
    $included = @($targets | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.groupAssignmentTarget' } | ForEach-Object { $_.groupId })
    $excluded = @($targets | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.exclusionGroupAssignmentTarget' } | ForEach-Object { $_.groupId })

    $toAdd = @()
    foreach ($g in $AssignGroupId) {
        if ($excluded -contains $g) { Write-Warning "Group $g is an exclusion target on this policy. Not adding it." }
        elseif ($included -notcontains $g) { $toAdd += $g }
    }

    if ($toAdd -and $PSCmdlet.ShouldProcess("policy '$PolicyName'", "Assign to $($toAdd.Count) group(s): $($toAdd -join ', ')")) {
        $assignments = @($targets | ForEach-Object { @{ target = $_ } }) +
                       @($toAdd   | ForEach-Object { @{ target = @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = $_ } } })
        Invoke-MgGraphRequest -Method POST -Uri "$graph/deviceManagement/configurationPolicies('$($policy.id)')/assign" `
            -Body (@{ assignments = $assignments } | ConvertTo-Json -Depth 10) -ContentType 'application/json' | Out-Null
        $included += $toAdd
    }
    $assigned = $included
}

if (-not $assigned -and -not $AssignGroupId) {
    Write-Warning 'The policy has no group assignments, so it has no effect yet. Re-run with -AssignGroupId or assign it in Intune.'
}

# --- Report -------------------------------------------------------------------------------
if ($WhatIfPreference) {
    Write-Output "`nPath exclusions ($($finalPaths.Count)):"
    $finalPaths | ForEach-Object { Write-Output "  $_" }
    Write-Output "`nProcess exclusions ($($finalProcs.Count)):"
    $finalProcs | ForEach-Object { Write-Output "  $_" }
}

Write-Output 'Not applied (no Defender AV equivalent): HKLM\SOFTWARE\FSLogix\, HKLM\SOFTWARE\Policies\FSLogix\, profile mount points.'

[pscustomobject]@{
    TenantId      = $ctx.TenantId
    PolicyName    = $PolicyName
    PolicyId      = $policy.id
    Action        = $action
    TemplateId    = $templateId
    PathCount     = $finalPaths.Count
    ProcessCount  = $finalProcs.Count
    AssignedGroups = ($assigned -join ', ')
}

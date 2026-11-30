<#
.SYNOPSIS
    Zero-knowledge, read-only breach triage for a Microsoft Entra tenant and its Azure subscriptions.

.DESCRIPTION
    Built to be step one when you pick up an incident late and know nothing yet: not the admin
    accounts, not the attacker IPs, not when it started. Run it while you start containment.

    PHASE 0  Snapshot (minutes)
             Captures the state that cleanup will change: privileged role holders (Entra, PIM,
             role-assignable groups, Azure RBAC incl. management groups and root), MFA methods on
             admins, app and service principal credentials, OAuth grants, app-only permissions,
             Conditional Access policies and named locations. When the banner says Phase 0 is
             complete, it is safe to start removing attacker MFA methods, roles and secrets.

    PHASE 1  Analysis
             Directory audit log, account and admin hygiene, app backdoors, Identity Protection,
             sign-ins (interactive, non-interactive, service principal), Azure Activity log and
             exposure checks. Calibrates itself from the tenant's own data:
               - home countries learned from successful sign-ins
               - per-user baseline; anything first seen in the last -RecentDays is flagged
               - responder accounts and IPs are labelled, not reported as attacker activity

    PIVOT    Takes the IPs and accounts behind high-confidence findings and re-sweeps every log
             for them (two rounds), so one detection expands into the full set of affected
             accounts.

    OUTPUT   TRIAGE.html: accounts to contain (ranked), IPs to block, apps and credentials to
             review, earliest indicator per account, coverage gaps. Plus findings, timeline,
             snapshot JSON, raw evidence, a run manifest and SHA-256 hashes of every file.

    The script is read-only and enforces it: the API wrapper refuses any call other than GET,
    except the two read-only query endpoints it needs (Resource Graph, directoryObjects/getByIds).

.PARAMETER TenantId
    Recommended. The script stops if you are signed in to a different tenant.

.PARAMETER EntraDaysBack
    Entra audit and sign-in look-back. Default 30 (the retention limit for P1/P2).

.PARAMETER AzureDaysBack
    Azure Activity log look-back. Default 90 (the retention limit).

.PARAMETER RecentDays
    The "recent" window compared against each user's earlier baseline. Default 7.

.PARAMETER ResponderAccounts
    UPNs of people working the incident. Their actions are labelled "Responder action".
    The signed-in account is always treated as a responder.

.PARAMETER ResponderIps
    Extra responder IPs. The signed-in account's own recent sign-in IPs are added automatically.

.PARAMETER SuspectIps / SuspectIds
    Optional seeds if you already know something. Not required.

.PARAMETER HomeCountries
    Optional override for the learned home countries (two-letter codes).

.PARAMETER SnapshotOnly
    Stop after Phase 0.

.EXAMPLE
    az login --tenant <tenant-id>
    .\Invoke-TenantBreachHunt.ps1 -TenantId <tenant-id>

.EXAMPLE
    .\Invoke-TenantBreachHunt.ps1 -TenantId <tenant-id> -ResponderAccounts ir1@contoso.com,ir2@contoso.com

.NOTES
    Rights (read-only): Global Reader or Security Reader + Reports Reader in Entra; Reader on
    subscriptions (and management groups for MG-scope roles). Sign-in logs need Entra ID P1;
    risk data and PIM eligibility need P2. Windows PowerShell 5.1 or PowerShell 7+, Azure CLI.
    If Graph checks are denied under Azure CLI, Connect-MgGraph and re-run with -UseMgGraph.
    Exit code: 2 when High findings exist, otherwise 0.
#>
[CmdletBinding()]
param(
    [string]$TenantId,
    [ValidateRange(1, 30)] [int]$EntraDaysBack = 30,
    [ValidateRange(1, 90)] [int]$AzureDaysBack = 90,
    [ValidateRange(1, 29)] [int]$RecentDays = 7,
    [string[]]$ResponderAccounts = @(),
    [string[]]$ResponderIps = @(),
    [string[]]$SuspectIps = @(),
    [string[]]$SuspectIds = @(),
    [string[]]$HomeCountries = @(),
    [string[]]$SubscriptionId,
    [string]$OutputPath = (Join-Path (Get-Location) ('BreachHunt_' + (Get-Date).ToUniversalTime().ToString('yyyyMMdd_HHmm') + 'Z')),
    [switch]$UseMgGraph,
    [int]$MaxSignIns = 50000,
    [int]$FailedSignInThreshold = 25,
    [switch]$SnapshotOnly,
    [switch]$SkipSignIns,
    [switch]$SkipAzure
)

$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'
$ScriptVersion         = '2.0.0-test'

#region ---------- Constants ----------
$Graph    = 'https://graph.microsoft.com'
$GraphRes = 'https://graph.microsoft.com'
$Arm      = 'https://management.azure.com'
$ArmRes   = 'https://management.azure.com/'
# Microsoft first-party app owner tenants (public values)
$MicrosoftTenants = @('f8cdef31-a31e-4b4a-93e4-5f571e91255a', '72f988bf-86f1-41af-91ab-2d7cd011db47')
$GraphAppId    = '00000003-0000-0000-c000-000000000000'
$ExchangeAppId = '00000002-0000-0ff1-ce00-000000000000'

$PrivilegedRoleNames = @(
    'Global Administrator', 'Privileged Role Administrator', 'Privileged Authentication Administrator',
    'Application Administrator', 'Cloud Application Administrator', 'Authentication Administrator',
    'User Administrator', 'Helpdesk Administrator', 'Password Administrator', 'Security Administrator',
    'Conditional Access Administrator', 'Exchange Administrator', 'SharePoint Administrator',
    'Intune Administrator', 'Hybrid Identity Administrator', 'Domain Name Administrator',
    'External Identity Provider Administrator', 'Partner Tier1 Support', 'Partner Tier2 Support',
    'Directory Writers', 'Groups Administrator', 'Cloud Device Administrator', 'Security Operator',
    'Purview Workload Content Writer', 'Purview Workload Content Administrator', 'eDiscovery Manager',
    'Compliance Administrator', 'Billing Administrator'
)
$PrivilegedAzureRoles = @(
    'Owner', 'User Access Administrator', 'Contributor', 'Role Based Access Control Administrator',
    'Virtual Machine Contributor', 'Virtual Machine Administrator Login', 'Backup Contributor',
    'Backup Operator', 'Key Vault Administrator', 'Key Vault Secrets Officer', 'Storage Account Contributor',
    'Storage Blob Data Owner', 'Network Contributor', 'Automation Contributor', 'Desktop Virtualization Contributor'
)
$TopAzureRoles = @('Owner', 'User Access Administrator', 'Contributor', 'Role Based Access Control Administrator')
$GenericNamePattern = '(^|[._-])(admin|administrator|support|backup|backups|scan|scanner|svc|service|test|temp|tmp|helpdesk|it)([._@-]|$)'
$RiskyDelegatedScopes = 'Mail\.|Files\.|Sites\.|full_access_as_user|EWS\.|MailboxSettings|Contacts\.|Notes\.|Directory\.ReadWrite|User\.ReadWrite\.All|Chat\.|ChannelMessage'
$RiskyAppRoles = 'Directory\.ReadWrite\.All|RoleManagement\.ReadWrite|Application\.ReadWrite\.All|AppRoleAssignment\.ReadWrite\.All|Mail\.ReadWrite|Mail\.Read$|Mail\.Send|MailboxSettings\.ReadWrite|Files\.ReadWrite\.All|Files\.Read\.All|Sites\.FullControl\.All|Sites\.ReadWrite\.All|User\.ReadWrite\.All|Policy\.ReadWrite|Group\.ReadWrite\.All|full_access_as_app|Exchange\.ManageAsApp|UserAuthenticationMethod\.ReadWrite\.All|PrivilegedAccess\.ReadWrite'
$ToolUserAgents = 'python-requests|python/|aiohttp|axios|node-fetch|go-http-client|okhttp|curl/|wget/|libwww|httpclient'
#endregion

#region ---------- State ----------
$script:Findings     = New-Object System.Collections.Generic.List[object]
$script:Timeline     = New-Object System.Collections.Generic.List[object]
$script:CheckLog     = New-Object System.Collections.Generic.List[object]
$script:Coverage     = New-Object System.Collections.Generic.List[object]
$script:Tokens       = @{}
$script:Can          = @{}
$script:UserById     = @{}
$script:UserByUpn    = @{}
$script:Priv         = @{}   # object id -> @{ Name; Type; Roles(list) }
$script:SpById       = @{}
$script:Responders   = @{}   # lower-case UPN -> $true
$script:ResponderIpSet = @{} # ip -> $true
$script:SuspectIpSet = @{}   # ip -> List[string] reasons
$script:SuspectAcct  = @{}   # lower-case UPN -> List[string] reasons
$script:Audits       = @()
$script:SignIns      = @()   # interactive + non-interactive user sign-ins (projected)
$script:SpSignIns    = @()
$script:Activity     = New-Object System.Collections.Generic.List[object]
$script:HomeSet         = @()
$script:Baseline     = @{}   # userId -> @{ Countries = set; Ips = set; Count }
$script:SecInfoTargets = @{} # user id -> UPN, for accounts with MFA/security-info audit events
$script:AuditRows    = @()
$script:SignInsByIp  = @{}
$script:SignInsByUser = @{}
$script:SuccessIps   = @{}
$script:Subs         = @()
$script:RbacRows     = @()
$script:EntraRoleRows = @()
$script:Phase0Done   = $null
$script:RunStart     = [datetime]::UtcNow
#endregion

#region ---------- Helpers ----------
function Get-First { foreach ($a in $args) { if ($null -ne $a -and "$a" -ne '') { return $a } }; return $null }

function ConvertTo-Utc($Value) {
    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    if ($Value -is [datetime]) {
        if ($Value.Kind -eq [DateTimeKind]::Unspecified) { return [datetime]::SpecifyKind($Value, [DateTimeKind]::Utc) }
        return $Value.ToUniversalTime()
    }
    try {
        return ([DateTimeOffset]::Parse("$Value", [Globalization.CultureInfo]::InvariantCulture,
                [Globalization.DateTimeStyles]::AssumeUniversal)).UtcDateTime
    } catch { return $null }
}
function Format-Utc($Value) { $d = ConvertTo-Utc $Value; if ($d) { return $d.ToString('yyyy-MM-dd HH:mm:ss') + 'Z' }; return '' }
function Test-After($Value, [datetime]$Cutoff) { $d = ConvertTo-Utc $Value; return ($null -ne $d -and $d -ge $Cutoff) }
function Get-Key([string]$s) { if ($s) { return $s.ToLowerInvariant() }; return '' }

function Test-Responder([string]$Actor, [string]$Ip) {
    if ($Actor -and $script:Responders.ContainsKey((Get-Key $Actor))) { return $true }
    if ($Ip -and $script:ResponderIpSet.ContainsKey($Ip)) { return $true }
    return $false
}

function Add-TimelineEvent($Time, [string]$Account, [string]$Source, [string]$What, [string]$Ip, [string]$Detail) {
    $d = ConvertTo-Utc $Time
    if (-not $d) { return }
    $script:Timeline.Add([pscustomobject]@{
            TimeUTC = $d.ToString('yyyy-MM-dd HH:mm:ss') + 'Z'; Account = $Account; Source = $Source
            Event = $What; IP = $Ip; Detail = $Detail })
}

function Add-Finding {
    param(
        [ValidateSet('High', 'Medium', 'Low', 'Info')] [string]$Severity,
        [string]$Area, [string]$Check, $Time, [string]$Actor, [string]$Target, [string]$Detail,
        [string]$Account, [string]$Ip
    )
    if (Test-Responder $Actor $Ip) { $Severity = 'Info'; $Check = "Responder action: $Check" }
    if ($Detail -and $Detail.Length -gt 600) { $Detail = $Detail.Substring(0, 600) + '...' }
    $t = Format-Utc $Time
    $script:Findings.Add([pscustomobject]@{
            Severity = $Severity; Area = $Area; Check = $Check; TimeUTC = $t
            Account = $Account; Actor = $Actor; Target = $Target; IP = $Ip; Detail = $Detail })
    if ($t) { Add-TimelineEvent $Time (Get-First $Account $Actor $Target) $Area "$($Severity): $Check" $Ip $Detail }
}

$script:CommonIps = @{}      # IPs in the normal history of 3+ users (office NAT etc.): never auto-pivoted on
$script:SkippedCommon = @{}
function Add-SuspectIp([string]$Ip, [string]$Reason) {
    if (-not $Ip -or $script:ResponderIpSet.ContainsKey($Ip)) { return }
    if ($script:CommonIps.ContainsKey($Ip) -and $Reason -notlike 'Supplied*') { $script:SkippedCommon[$Ip] = $Reason; return }
    if (-not $script:SuspectIpSet.ContainsKey($Ip)) { $script:SuspectIpSet[$Ip] = New-Object System.Collections.Generic.List[string] }
    if (-not $script:SuspectIpSet[$Ip].Contains($Reason)) { $script:SuspectIpSet[$Ip].Add($Reason) }
}
function Add-SuspectAccount([string]$Upn, [string]$Reason) {
    $k = Get-Key $Upn
    if (-not $k -or $script:Responders.ContainsKey($k)) { return }
    if (-not $script:SuspectAcct.ContainsKey($k)) { $script:SuspectAcct[$k] = New-Object System.Collections.Generic.List[string] }
    if (-not $script:SuspectAcct[$k].Contains($Reason)) { $script:SuspectAcct[$k].Add($Reason) }
}
function Test-Privileged([string]$IdOrUpn) {
    if (-not $IdOrUpn) { return $false }
    if ($script:Priv.ContainsKey($IdOrUpn)) { return $true }
    $u = $script:UserByUpn[(Get-Key $IdOrUpn)]
    return ($u -and $script:Priv.ContainsKey($u.id))
}

function Add-Coverage([string]$Source, $From, [int]$Records, [string]$Status, [string]$Note = '', $Earliest = $null) {
    $script:Coverage.Add([pscustomobject]@{
            Source = $Source; RequestedFromUTC = (Format-Utc $From); EarliestRecordUTC = (Format-Utc $Earliest)
            Records = $Records; Status = $Status; Note = $Note })
}

function Invoke-Check {
    param([string]$Name, [scriptblock]$Script)
    Write-Host "[*] $Name" -ForegroundColor Cyan
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try {
        & $Script
        $script:CheckLog.Add([pscustomobject]@{ Check = $Name; Status = 'OK'; Seconds = [int]$sw.Elapsed.TotalSeconds; Note = '' })
    } catch {
        $msg = $_.Exception.Message
        if ($msg -match '403|Forbidden|Authorization_RequestDenied|AuthorizationFailed') { $msg = "Access denied (permission or license). $msg" }
        Write-Warning "    $Name skipped: $msg"
        $script:CheckLog.Add([pscustomobject]@{ Check = $Name; Status = 'Skipped/Error'; Seconds = [int]$sw.Elapsed.TotalSeconds; Note = $msg })
    }
}

function Save-Csv($Data, [string]$Name) {
    $rows = @($Data | Where-Object { $_ })
    if ($rows.Count -gt 0) { $rows | Export-Csv -Path (Join-Path $OutputPath "$Name.csv") -NoTypeInformation -Encoding UTF8 }
}
function Save-Json($Data, [string]$Name) {
    $Data | ConvertTo-Json -Depth 15 | Set-Content -Path (Join-Path $OutputPath "$Name.json") -Encoding UTF8
}
#endregion

#region ---------- API access (read-only enforced) ----------
# The only non-GET calls this script may make. Both are read-only queries.
$ReadOnlyPostPatterns = @(
    '^https://management\.azure\.com/providers/Microsoft\.ResourceGraph/resources\?',
    '^https://graph\.microsoft\.com/v1\.0/directoryObjects/getByIds$'
)

function Get-AccessToken([string]$Resource) {
    $c = $script:Tokens[$Resource]
    if ($c -and $c.Expires -gt [datetime]::UtcNow.AddMinutes(5)) { return $c.Token }
    $raw = az account get-access-token --resource $Resource -o json 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $raw) { throw "Could not get a token for $Resource. Run 'az login --tenant <tenant>' first." }
    $j = ($raw -join '') | ConvertFrom-Json
    $exp = if ($j.expires_on) { [DateTimeOffset]::FromUnixTimeSeconds([int64]$j.expires_on).UtcDateTime } else { ConvertTo-Utc $j.expiresOn }
    $script:Tokens[$Resource] = @{ Token = $j.accessToken; Expires = $exp }
    return $j.accessToken
}

function Invoke-Api {
    param([string]$Uri, [string]$Resource = $GraphRes, [string]$Method = 'GET', $Body, [int]$MaxItems = 0)
    if ($Method -ne 'GET') {
        $allowed = $false
        foreach ($p in $ReadOnlyPostPatterns) { if ($Uri -match $p) { $allowed = $true } }
        if (-not ($Method -eq 'POST' -and $allowed)) { throw "Read-only guard blocked $Method $Uri" }
    }
    $results = New-Object System.Collections.Generic.List[object]
    $script:LastCapped = $false
    $next = $Uri
    while ($next) {
        $attempt = 0
        while ($true) {
            $attempt++
            try {
                if ($UseMgGraph -and $Resource -eq $GraphRes) {
                    $mg = @{ Method = $Method; Uri = $next; OutputType = 'PSObject'; Headers = @{ ConsistencyLevel = 'eventual' } }
                    if ($Body) { $mg.Body = ($Body | ConvertTo-Json -Depth 10); $mg.ContentType = 'application/json' }
                    $resp = Invoke-MgGraphRequest @mg
                } else {
                    $headers = @{ Authorization = "Bearer $(Get-AccessToken $Resource)"; ConsistencyLevel = 'eventual' }
                    $p = @{ Uri = $next; Method = $Method; Headers = $headers; ErrorAction = 'Stop' }
                    if ($Body) { $p.Body = ($Body | ConvertTo-Json -Depth 10); $p.ContentType = 'application/json' }
                    $resp = Invoke-RestMethod @p
                }
                break
            } catch {
                $code = $null
                if ($_.Exception.Response) { try { $code = [int]$_.Exception.Response.StatusCode } catch {} }
                if (($code -eq 429 -or $code -ge 500) -and $attempt -le 5) { Start-Sleep -Seconds ([math]::Min(60, [math]::Pow(2, $attempt) * 2)); continue }
                throw
            }
        }
        if ($null -eq $resp) { break }
        if ($null -eq $resp.PSObject.Properties['value']) { return $resp }
        foreach ($v in $resp.value) { $results.Add($v) }
        if ($MaxItems -gt 0 -and $results.Count -ge $MaxItems) { $script:LastCapped = [bool](Get-First $resp.'@odata.nextLink' $resp.nextLink); break }
        $next = Get-First $resp.'@odata.nextLink' $resp.nextLink
    }
    return , $results
}

function Invoke-ARG([string]$Query) {
    $all = New-Object System.Collections.Generic.List[object]
    $skip = $null
    do {
        $opts = @{ resultFormat = 'objectArray'; '$top' = 1000 }
        if ($skip) { $opts['$skipToken'] = $skip }
        $body = @{ query = $Query; options = $opts }
        if ($SubscriptionId) { $body.subscriptions = @($SubscriptionId) }
        $resp = Invoke-Api -Uri "$Arm/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01" -Resource $ArmRes -Method POST -Body $body
        foreach ($r in $resp.data) { $all.Add($r) }
        $skip = $resp.'$skipToken'
    } while ($skip)
    return , $all
}

$script:NameCache = @{}
function Resolve-DirectoryObjects([string[]]$Ids) {
    $need = @($Ids | Where-Object { $_ -and ($_ -match '^[0-9a-fA-F-]{36}$') -and -not $script:NameCache.ContainsKey((Get-Key $_)) } | ForEach-Object { Get-Key $_ } | Select-Object -Unique)
    for ($i = 0; $i -lt $need.Count; $i += 1000) {
        $chunk = @($need[$i..([math]::Min($i + 999, $need.Count - 1))])
        $resp = Invoke-Api -Uri "$Graph/v1.0/directoryObjects/getByIds" -Method POST -Body @{ ids = $chunk; types = @('user', 'group', 'servicePrincipal') }
        foreach ($o in $resp) {
            $script:NameCache[(Get-Key $o.id)] = [pscustomobject]@{
                Name = Get-First $o.userPrincipalName $o.displayName; Type = ($o.'@odata.type' -replace '#microsoft.graph.', '')
                AppOwner = $o.appOwnerOrganizationId }
        }
    }
}
function Get-ObjectName([string]$Id) {
    if (-not $Id) { return '' }
    $k = Get-Key $Id
    if ($script:NameCache.ContainsKey($k)) { return $script:NameCache[$k].Name }
    if ($k -match '^[0-9a-f-]{36}$') { return "UNRESOLVED ($Id)" }
    return $Id
}

function Test-Access([string]$Name, [string]$Uri, [string]$Resource = $GraphRes) {
    try {
        $r = Invoke-Api -Uri $Uri -Resource $Resource -MaxItems 1
        $script:Can[$Name] = $true
        return $r
    } catch {
        $script:Can[$Name] = $false
        $script:CanWhy[$Name] = $_.Exception.Message
        return $null
    }
}
$script:CanWhy = @{}
#endregion

#region ---------- Preflight ----------
if (-not (Get-Command az -ErrorAction SilentlyContinue)) { throw 'Azure CLI (az) is not installed or not on PATH.' }
$acct = (az account show -o json 2>$null) -join ''
if (-not $acct) { throw "Not signed in. Run 'az login --tenant <tenant>' first." }
$acct = $acct | ConvertFrom-Json
if ($TenantId -and $acct.tenantId -ne $TenantId) {
    throw "Signed-in tenant ($($acct.tenantId)) does not match -TenantId $TenantId. Run 'az login --tenant $TenantId'."
}
if ($UseMgGraph -and -not (Get-Command Invoke-MgGraphRequest -ErrorAction SilentlyContinue)) {
    throw '-UseMgGraph needs the Microsoft.Graph.Authentication module and an active Connect-MgGraph session.'
}

$NowUtc      = [datetime]::UtcNow
$EntraSince  = $NowUtc.AddDays(-$EntraDaysBack)
$AzureSince  = $NowUtc.AddDays(-$AzureDaysBack)
$RecentSince = $NowUtc.AddDays(-$RecentDays)
$EntraIso    = $EntraSince.ToString('yyyy-MM-ddTHH:mm:ssZ')
$AzureIso    = $AzureSince.ToString('yyyy-MM-ddTHH:mm:ssZ')
$NowIso      = $NowUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')

New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $OutputPath 'snapshot') -Force | Out-Null
# Output holds sign-in data and user names: restrict the folder to the current user.
try {
    $onWindows = ($PSVersionTable.PSEdition -eq 'Desktop') -or $IsWindows
    if ($onWindows) { & icacls $OutputPath /inheritance:r /grant:r "$($env:USERDOMAIN)\$($env:USERNAME):(OI)(CI)F" | Out-Null }
    else { & chmod 700 $OutputPath }
} catch { Write-Warning "Could not restrict permissions on $OutputPath; protect it manually." }

# Responders: the signed-in identity plus anything supplied
$me = $acct.user.name
foreach ($r in @($ResponderAccounts) + @($me)) { if ($r) { $script:Responders[(Get-Key $r)] = $true } }
foreach ($ip in $ResponderIps) { if ($ip) { $script:ResponderIpSet[$ip] = $true } }
foreach ($ip in $SuspectIps) { Add-SuspectIp $ip 'Supplied with -SuspectIps' }

Write-Host ''
Write-Host "Tenant breach hunt $ScriptVersion (read-only)" -ForegroundColor Yellow
Write-Host "Tenant      : $($acct.tenantId)" -ForegroundColor Yellow
Write-Host "Responder   : $me" -ForegroundColor Yellow
Write-Host "Entra window: $(Format-Utc $EntraSince) -> now   Azure window: $(Format-Utc $AzureSince) -> now   Recent: last $RecentDays days" -ForegroundColor Yellow
Write-Host "Output      : $OutputPath" -ForegroundColor Yellow
Write-Host ''
Write-Host '[*] Checking what this identity can read...' -ForegroundColor Cyan

$probeUser = Test-Access 'Users' "$Graph/v1.0/users?`$top=1&`$select=id"
$null = Test-Access 'SignInActivity' "$Graph/v1.0/users?`$top=1&`$select=id,signInActivity"
$null = Test-Access 'AuditLog'       "$Graph/v1.0/auditLogs/directoryAudits?`$top=1"
$null = Test-Access 'SignIns'        "$Graph/beta/auditLogs/signIns?`$top=1"
$null = Test-Access 'ConditionalAccess' "$Graph/v1.0/identity/conditionalAccess/policies?`$top=1"
$null = Test-Access 'RiskDetections' "$Graph/v1.0/identityProtection/riskDetections?`$top=1"
$null = Test-Access 'PIM'            "$Graph/v1.0/roleManagement/directory/roleEligibilityScheduleInstances?`$top=1"
if ($probeUser -and @($probeUser).Count -gt 0) {
    $null = Test-Access 'AuthMethods' "$Graph/v1.0/users/$(@($probeUser)[0].id)/authentication/methods"
} else { $script:Can['AuthMethods'] = $false; $script:CanWhy['AuthMethods'] = 'No user readable to test with' }
if (-not $SkipAzure) {
    $null = Test-Access 'AzureSubscriptions' "$Arm/subscriptions?api-version=2022-12-01" $ArmRes
}

$capRows = foreach ($k in ($script:Can.Keys | Sort-Object)) {
    [pscustomobject]@{ Capability = $k; Available = $script:Can[$k]; Reason = if ($script:Can[$k]) { '' } else { "$($script:CanWhy[$k])".Split("`n")[0] } }
}
$capRows | Format-Table Capability, Available, Reason -AutoSize -Wrap
Save-Csv $capRows 'preflight_capabilities'
if (-not $script:Can['Users']) { throw 'Cannot read users from Microsoft Graph. Check the signed-in account and its roles, or use -UseMgGraph.' }
#endregion

#region ---------- PHASE 0: snapshot ----------
Write-Host '================ PHASE 0: SNAPSHOT (do not remove anything yet) ================' -ForegroundColor Yellow

Invoke-Check 'Snapshot: users' {
    $sel = 'id,displayName,userPrincipalName,userType,accountEnabled,createdDateTime,lastPasswordChangeDateTime,onPremisesSyncEnabled'
    if ($script:Can['SignInActivity']) { $sel += ',signInActivity' }
    $users = Invoke-Api -Uri "$Graph/v1.0/users?`$select=$sel&`$top=999"
    foreach ($u in $users) {
        $script:UserById[$u.id] = $u
        if ($u.userPrincipalName) { $script:UserByUpn[(Get-Key $u.userPrincipalName)] = $u }
    }
    foreach ($id in $SuspectIds) {
        $u = Get-First $script:UserById[$id] $script:UserByUpn[(Get-Key $id)]
        if ($u) { Add-SuspectAccount $u.userPrincipalName 'Supplied with -SuspectIds' }
    }
    Save-Json $users 'snapshot/users'
    Write-Host "    $(@($users).Count) users"
}

Invoke-Check 'Snapshot: Entra privileged roles (active, PIM eligible, via groups)' {
    $defs = Invoke-Api -Uri "$Graph/beta/roleManagement/directory/roleDefinitions?`$select=id,displayName,isPrivileged,templateId"
    $defById = @{}; foreach ($d in $defs) { $defById[$d.id] = $d; if ($d.templateId) { $defById[$d.templateId] = $d } }
    $assign = New-Object System.Collections.Generic.List[object]
    foreach ($a in (Invoke-Api -Uri "$Graph/v1.0/roleManagement/directory/roleAssignments")) { $assign.Add([pscustomobject]@{ A = $a; Kind = 'Active' }) }
    if ($script:Can['PIM']) {
        foreach ($a in (Invoke-Api -Uri "$Graph/v1.0/roleManagement/directory/roleEligibilityScheduleInstances")) { $assign.Add([pscustomobject]@{ A = $a; Kind = 'Eligible' }) }
    }
    Resolve-DirectoryObjects @($assign | ForEach-Object { $_.A.principalId })
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($x in $assign) {
        $def  = $defById[$x.A.roleDefinitionId]
        $role = Get-First $def.displayName $x.A.roleDefinitionId
        $priv = [bool]($def.isPrivileged -or ($PrivilegedRoleNames -contains $role))
        $pid0 = $x.A.principalId
        $obj  = $script:NameCache[(Get-Key $pid0)]
        $type = Get-First $obj.Type 'unknown'
        $rows.Add([pscustomobject]@{ Role = $role; Privileged = $priv; Kind = $x.Kind; Principal = (Get-ObjectName $pid0); PrincipalType = $type
                                     PrincipalId = $pid0; Via = ''; Scope = $x.A.directoryScopeId; AppOwnerTenant = $obj.AppOwner })
        if (-not $priv) { continue }
        if ($type -eq 'group') {
            # Everyone in a role-holding group is effectively an admin
            foreach ($m in (Invoke-Api -Uri "$Graph/v1.0/groups/$pid0/transitiveMembers?`$select=id,userPrincipalName,displayName")) {
                $rows.Add([pscustomobject]@{ Role = $role; Privileged = $true; Kind = $x.Kind; Principal = (Get-First $m.userPrincipalName $m.displayName)
                                             PrincipalType = ($m.'@odata.type' -replace '#microsoft.graph.', ''); PrincipalId = $m.id
                                             Via = "group $(Get-ObjectName $pid0)"; Scope = $x.A.directoryScopeId; AppOwnerTenant = '' })
            }
        }
    }
    foreach ($r in ($rows | Where-Object { $_.Privileged -and $_.PrincipalType -ne 'group' })) {
        if (-not $script:Priv.ContainsKey($r.PrincipalId)) {
            $script:Priv[$r.PrincipalId] = @{ Name = $r.Principal; Type = $r.PrincipalType; Roles = New-Object System.Collections.Generic.List[string] }
        }
        $script:Priv[$r.PrincipalId].Roles.Add("$($r.Role) ($($r.Kind))")
    }
    $script:EntraRoleRows = $rows
    Save-Csv ($rows | Sort-Object Role, Principal) 'entra_role_assignments'
    Save-Json $rows 'snapshot/entra_role_assignments'
    Write-Host "    $($rows.Count) assignments, $(@($script:Priv.Keys).Count) privileged principals"
}

if (-not $SkipAzure -and $script:Can['AzureSubscriptions']) {
    Invoke-Check 'Snapshot: Azure role assignments (subscriptions, management groups, root)' {
        $subs = Invoke-Api -Uri "$Arm/subscriptions?api-version=2022-12-01" -Resource $ArmRes
        $script:Subs = @($subs | Where-Object { -not $SubscriptionId -or $SubscriptionId -contains $_.subscriptionId })
        Save-Csv ($script:Subs | Select-Object displayName, subscriptionId, state) 'azure_subscriptions'

        $roleNames = @{}
        foreach ($d in (Invoke-ARG "authorizationresources | where type =~ 'microsoft.authorization/roledefinitions' | project id = tolower(name), roleName = tostring(properties.roleName)")) { $roleNames[$d.id] = $d.roleName }
        $ra = New-Object System.Collections.Generic.List[object]
        foreach ($x in (Invoke-ARG "authorizationresources | where type =~ 'microsoft.authorization/roleassignments' | project id, p = properties")) { $ra.Add($x.p) }
        try {
            foreach ($mg in (Invoke-Api -Uri "$Arm/providers/Microsoft.Management/managementGroups?api-version=2021-04-01" -Resource $ArmRes)) {
                foreach ($x in (Invoke-Api -Uri "$Arm/providers/Microsoft.Management/managementGroups/$($mg.name)/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&`$filter=atScope()" -Resource $ArmRes)) { $ra.Add($x.properties) }
            }
        } catch { Write-Warning '    Management group assignments not readable; skipped.' }
        try {
            foreach ($x in (Invoke-Api -Uri "$Arm/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&`$filter=atScope()" -Resource $ArmRes)) {
                if ($x.properties.scope -eq '/') { $ra.Add($x.properties) }
            }
        } catch { Write-Warning '    Root-scope (/) assignments not readable without elevated access; skipped.' }

        Resolve-DirectoryObjects @($ra | ForEach-Object { $_.principalId; $_.createdBy })
        $seen = @{}
        $rows = foreach ($p in $ra) {
            $key = "$($p.principalId)|$($p.roleDefinitionId)|$($p.scope)"
            if ($seen.ContainsKey($key)) { continue }; $seen[$key] = $true
            $role = Get-First $roleNames[(Get-Key (($p.roleDefinitionId -split '/')[-1]))] (($p.roleDefinitionId -split '/')[-1])
            [pscustomobject]@{ Role = $role; Principal = (Get-ObjectName $p.principalId); PrincipalType = $p.principalType
                               PrincipalId = $p.principalId; Scope = $p.scope; CreatedUTC = (Format-Utc $p.createdOn)
                               CreatedBy = (Get-ObjectName $p.createdBy); Privileged = ($PrivilegedAzureRoles -contains $role) }
        }
        foreach ($r in ($rows | Where-Object { $TopAzureRoles -contains $_.Role -and $_.PrincipalType -eq 'User' })) {
            if (-not $script:Priv.ContainsKey($r.PrincipalId)) {
                $script:Priv[$r.PrincipalId] = @{ Name = $r.Principal; Type = 'user'; Roles = New-Object System.Collections.Generic.List[string] }
            }
            $script:Priv[$r.PrincipalId].Roles.Add("Azure $($r.Role) at $($r.Scope)")
        }
        $script:RbacRows = @($rows)
        Save-Csv ($rows | Sort-Object Privileged, Role -Descending) 'azure_rbac_assignments'
        Save-Json $rows 'snapshot/azure_rbac_assignments'
        Write-Host "    $(@($rows).Count) Azure role assignments across $($script:Subs.Count) subscriptions"
    }
}

$script:MethodsByUser = @{}
function Get-UserMethods([string]$UserId, [string]$Upn) {
    if ($script:MethodsByUser.ContainsKey($UserId)) { return }
    $rows = foreach ($m in (Invoke-Api -Uri "$Graph/v1.0/users/$UserId/authentication/methods")) {
        $type = ($m.'@odata.type' -replace '#microsoft.graph.', '' -replace 'AuthenticationMethod$', '')
        [pscustomobject]@{ User = $Upn; UserId = $UserId; Method = $type
                           Detail = (Get-First $m.displayName $m.phoneNumber $m.emailAddress $m.model $m.deviceTag '')
                           CreatedUTC = (Format-Utc $m.createdDateTime); Created = $m.createdDateTime }
    }
    $script:MethodsByUser[$UserId] = @($rows)
}

if ($script:Can['AuthMethods']) {
    Invoke-Check 'Snapshot: MFA methods on privileged users' {
        foreach ($id in @($script:Priv.Keys)) {
            if ($script:Priv[$id].Type -ne 'user') { continue }
            try { Get-UserMethods $id $script:Priv[$id].Name } catch { Write-Warning "    methods for $($script:Priv[$id].Name): $($_.Exception.Message)" }
        }
        $all = @($script:MethodsByUser.Values | ForEach-Object { $_ })
        Save-Csv ($all | Select-Object User, Method, Detail, CreatedUTC) 'snapshot_admin_mfa_methods'
        Save-Json ($all | Select-Object User, UserId, Method, Detail, CreatedUTC) 'snapshot/admin_mfa_methods'
    }
}

Invoke-Check 'Snapshot: apps, service principals, credentials' {
    $sps  = Invoke-Api -Uri "$Graph/v1.0/servicePrincipals?`$select=id,appId,displayName,appOwnerOrganizationId,passwordCredentials,keyCredentials,servicePrincipalType,accountEnabled&`$top=999"
    $apps = Invoke-Api -Uri "$Graph/v1.0/applications?`$select=id,appId,displayName,createdDateTime,passwordCredentials,keyCredentials,signInAudience&`$top=999"
    foreach ($s in $sps) { $script:SpById[$s.id] = $s; $script:NameCache[(Get-Key $s.id)] = [pscustomobject]@{ Name = $s.displayName; Type = 'servicePrincipal'; AppOwner = $s.appOwnerOrganizationId } }
    $script:Apps = @($apps); $script:Sps = @($sps)
    $creds = New-Object System.Collections.Generic.List[object]
    foreach ($o in @($sps | Select-Object *, @{ n = 'Obj'; e = { 'ServicePrincipal' } }) + @($apps | Select-Object *, @{ n = 'Obj'; e = { 'Application' } })) {
        foreach ($c in @($o.passwordCredentials) + @($o.keyCredentials)) {
            if (-not $c) { continue }
            $kind = if ($c.PSObject.Properties['hint']) { 'Secret' } else { 'Certificate' }
            $days = $null; try { $days = [int]((ConvertTo-Utc $c.endDateTime) - (ConvertTo-Utc $c.startDateTime)).TotalDays } catch {}
            $creds.Add([pscustomobject]@{ Object = $o.Obj; Name = $o.displayName; ObjectId = $o.id; AppId = $o.appId; OwnerTenant = $o.appOwnerOrganizationId
                                          CredType = $kind; Credential = $c.displayName; KeyId = $c.keyId; AddedUTC = (Format-Utc $c.startDateTime)
                                          Added = $c.startDateTime; ExpiresUTC = (Format-Utc $c.endDateTime); LifetimeDays = $days })
        }
    }
    $script:Creds = $creds
    Save-Csv ($creds | Select-Object * -ExcludeProperty Added) 'entra_app_credentials'
    Save-Json ($creds | Select-Object * -ExcludeProperty Added) 'snapshot/app_credentials'
    Write-Host "    $(@($apps).Count) apps, $(@($sps).Count) service principals, $($creds.Count) credentials"
}

Invoke-Check 'Snapshot: OAuth grants and app-only permissions' {
    $grants = Invoke-Api -Uri "$Graph/v1.0/oauth2PermissionGrants"
    $script:Grants = @($grants)
    Save-Json $grants 'snapshot/oauth2_permission_grants'
    $perm = New-Object System.Collections.Generic.List[object]
    foreach ($resAppId in @($GraphAppId, $ExchangeAppId)) {
        $resSp = @($script:Sps | Where-Object { $_.appId -eq $resAppId }) | Select-Object -First 1
        if (-not $resSp) { continue }
        $full = Invoke-Api -Uri "$Graph/v1.0/servicePrincipals/$($resSp.id)?`$select=id,appRoles"
        $roleName = @{}; foreach ($ar in @($full.appRoles)) { $roleName["$($ar.id)"] = $ar.value }
        foreach ($a in (Invoke-Api -Uri "$Graph/v1.0/servicePrincipals/$($resSp.id)/appRoleAssignedTo?`$top=999")) {
            $client = $script:SpById[$a.principalId]
            $perm.Add([pscustomobject]@{ Client = $a.principalDisplayName; ClientId = $a.principalId; ClientOwnerTenant = $client.appOwnerOrganizationId
                                         Resource = $resSp.displayName; Permission = (Get-First $roleName["$($a.appRoleId)"] $a.appRoleId)
                                         GrantedUTC = (Format-Utc $a.createdDateTime); Granted = $a.createdDateTime })
        }
    }
    $script:AppPerms = $perm
    Save-Csv ($perm | Select-Object * -ExcludeProperty Granted) 'entra_app_only_permissions'
    Save-Json ($perm | Select-Object * -ExcludeProperty Granted) 'snapshot/app_only_permissions'
}

if ($script:Can['ConditionalAccess']) {
    Invoke-Check 'Snapshot: Conditional Access, named locations, domains' {
        # Assign first, then wrap: Invoke-Api returns a list object, and @(Invoke-Api ...) would nest it
        $pol = Invoke-Api -Uri "$Graph/v1.0/identity/conditionalAccess/policies";      $script:CaPolicies = @($pol)
        $loc = Invoke-Api -Uri "$Graph/v1.0/identity/conditionalAccess/namedLocations"; $script:NamedLocations = @($loc)
        Save-Json $script:CaPolicies 'snapshot/conditional_access_policies'
        Save-Json $script:NamedLocations 'snapshot/named_locations'
        $dom = Invoke-Api -Uri "$Graph/v1.0/domains"; $script:Domains = @($dom)
        Save-Json $script:Domains 'snapshot/domains'
    }
}

#region ---------- Report functions (used after Phase 0 and at the end) ----------
$SevOrder = @{ High = 0; Medium = 1; Low = 2; Info = 3 }

function Get-AccountTriage {
    $byAcct = @{}
    foreach ($f in $script:Findings) {
        if ($f.Severity -eq 'Info' -or -not $f.Account) { continue }
        $k = Get-Key $f.Account
        if (-not $byAcct.ContainsKey($k)) { $byAcct[$k] = New-Object System.Collections.Generic.List[object] }
        $byAcct[$k].Add($f)
    }
    foreach ($k in @($script:SuspectAcct.Keys)) { if (-not $byAcct.ContainsKey($k)) { $byAcct[$k] = New-Object System.Collections.Generic.List[object] } }
    $rows = foreach ($k in @($byAcct.Keys)) {
        $fs = @($byAcct[$k])
        $h = @($fs | Where-Object { $_.Severity -eq 'High' }).Count
        $m = @($fs | Where-Object { $_.Severity -eq 'Medium' }).Count
        $l = @($fs | Where-Object { $_.Severity -eq 'Low' }).Count
        $susp = $script:SuspectAcct.ContainsKey($k)
        $score = 10 * $h + 3 * $m + $l
        if ($susp) { $score += 15 }
        $priv = [bool](Test-Privileged $k)
        if ($priv) { $score = [int]($score * 1.5) }
        $times = @($fs | Where-Object { $_.Severity -in 'High', 'Medium' -and $_.TimeUTC } | ForEach-Object { $_.TimeUTC } | Sort-Object)
        $reasons = @()
        if ($susp) { $reasons += @($script:SuspectAcct[$k] | Select-Object -First 2) }
        $reasons += @($fs | Sort-Object { $SevOrder[$_.Severity] } | ForEach-Object { $_.Check } | Select-Object -Unique -First 5)
        [pscustomobject]@{ Account = $k; Score = $score; Privileged = $priv; High = $h; Medium = $m; Low = $l
                           EarliestIndicatorUTC = $(if ($times.Count) { $times[0] } else { '' }); Reasons = ($reasons -join ' | ') }
    }
    return @($rows | Where-Object { $_.Score -ge 3 } | Sort-Object Score -Descending)
}

function Get-IpTriage {
    $rows = foreach ($ip in @($script:SuspectIpSet.Keys)) {
        $si = @(); if ($script:SignInsByIp -and $script:SignInsByIp.ContainsKey($ip)) { $si = @($script:SignInsByIp[$ip]) }
        $ok = @($si | Where-Object { $_.ErrorCode -eq 0 })
        $times = @(@($si | ForEach-Object { Format-Utc $_.Time }) + @($script:Timeline | Where-Object { $_.IP -eq $ip } | ForEach-Object { $_.TimeUTC }) | Where-Object { $_ } | Sort-Object)
        [pscustomobject]@{
            IP = $ip; Reasons = (@($script:SuspectIpSet[$ip]) -join ' | ')
            AccountsSignedInSuccessfully = (@($ok.UPN | Select-Object -Unique) -join ', ')
            FailedAttempts = @($si | Where-Object { $_.ErrorCode -ne 0 }).Count
            Countries = (@($si.Country | Where-Object { $_ } | Select-Object -Unique) -join ',')
            FirstSeenUTC = $(if ($times.Count) { $times[0] } else { '' }); LastSeenUTC = $(if ($times.Count) { $times[-1] } else { '' })
        }
    }
    return @($rows | Sort-Object { -1 * ($_.AccountsSignedInSuccessfully.Length) })
}

function ConvertTo-SevHtml($Data, [string[]]$Props) {
    if (-not @($Data).Count) { return '<p class="meta">None.</p>' }
    $h = ($Data | Select-Object $Props | ConvertTo-Html -Fragment) -join "`n"
    return ($h -replace '<td>(High|Medium|Low|Info)</td>', '<td class="$1">$1</td>' -replace '<td>False</td>', '<td>no</td>' -replace '<td>True</td>', '<td class="Medium">yes</td>')
}

function Write-Report([string]$Stage) {
    $sorted = @($script:Findings | Sort-Object @{ e = { $SevOrder[$_.Severity] } }, @{ e = { $_.TimeUTC }; Descending = $true })
    $accts = Get-AccountTriage
    $ips   = Get-IpTriage
    $apps  = @($sorted | Where-Object { $_.Area -eq 'Entra apps' -and $_.Severity -in 'High', 'Medium' })
    Save-Csv $sorted 'FINDINGS'
    Save-Csv $accts 'TRIAGE_accounts_to_contain'
    Save-Csv $ips 'TRIAGE_ips_to_block'
    Save-Csv $apps 'TRIAGE_apps_to_review'
    Save-Csv ($script:Timeline | Sort-Object TimeUTC) 'timeline'
    Save-Csv $script:CheckLog 'check_log'
    Save-Csv $script:Coverage 'coverage'

    $gaps = @($script:Can.Keys | Where-Object { -not $script:Can[$_] } | ForEach-Object { [pscustomobject]@{ Gap = "Cannot read: $_"; Why = "$($script:CanWhy[$_])".Split("`n")[0] } }) +
            @($script:CheckLog | Where-Object { $_.Status -ne 'OK' } | ForEach-Object { [pscustomobject]@{ Gap = "Check skipped: $($_.Check)"; Why = $_.Note } }) +
            @($script:Coverage | Where-Object { $_.Status -ne 'OK' } | ForEach-Object { [pscustomobject]@{ Gap = "Partial data: $($_.Source)"; Why = "$($_.Note) Earliest record $($_.EarliestRecordUTC)" } })
    $counts = foreach ($s in 'High', 'Medium', 'Low', 'Info') { [pscustomobject]@{ Severity = $s; Count = @($sorted | Where-Object { $_.Severity -eq $s }).Count } }
    $homeTxt = if ($script:HomeSet.Count) { $script:HomeSet -join ', ' } else { 'not yet determined' }
    $css = @'
<style>
:root{--bg:#fff;--fg:#1b1b1b;--muted:#555;--line:#ddd;--head:#f0f0f0;--hi:#fde2e1;--hifg:#9b1c1c;--md:#fff1d6;--mdfg:#8a5300;--lo:#eef4fb}
@media (prefers-color-scheme: dark){:root{--bg:#16181d;--fg:#e6e6e6;--muted:#a0a4ab;--line:#30343b;--head:#22262d;--hi:#4a1f22;--hifg:#ffb4b0;--md:#43361c;--mdfg:#ffd38a;--lo:#1d2a3a}}
body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:var(--fg);background:var(--bg)}
h1{font-size:22px;margin-bottom:4px} h2{font-size:17px;margin-top:28px;border-bottom:1px solid var(--line);padding-bottom:4px}
table{border-collapse:collapse;width:100%;font-size:12.5px} th{background:var(--head);text-align:left}
th,td{border:1px solid var(--line);padding:5px 7px;vertical-align:top}
td.High{background:var(--hi);font-weight:600;color:var(--hifg)} td.Medium{background:var(--md);color:var(--mdfg)} td.Low{background:var(--lo)}
.meta{color:var(--muted);font-size:13px} .note{border-left:4px solid var(--mdfg);padding:6px 10px;background:var(--md)}
</style>
'@
    $html = @"
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Breach Triage</title>$css</head><body>
<h1>Tenant breach triage</h1>
<div class="meta">Version $ScriptVersion &middot; tenant $($acct.tenantId) &middot; run by $me &middot; started $(Format-Utc $script:RunStart) &middot; stage: <b>$Stage</b> &middot; read-only</div>
<div class="meta">Windows: Entra from $(Format-Utc $EntraSince), Azure from $(Format-Utc $AzureSince), recent = last $RecentDays days &middot; home countries: $homeTxt &middot; all times UTC</div>
<h2>Coverage gaps (what this run could NOT see)</h2>
<p class="note">An empty section below does not mean clean. Anything listed here was not checked or only partly checked.</p>
$(ConvertTo-SevHtml $gaps 'Gap', 'Why')
<h2>Summary</h2>$(ConvertTo-SevHtml $counts 'Severity', 'Count')
<h2>1. Accounts to contain now</h2>
<p class="meta">Ranked by score: High=10, Medium=3, Low=1, +15 if tied to a suspected attacker IP or account, x1.5 for privileged accounts. Reset password, revoke sessions, review MFA methods.</p>
$(ConvertTo-SevHtml ($accts | Select-Object -First 50) 'Account', 'Score', 'Privileged', 'High', 'Medium', 'EarliestIndicatorUTC', 'Reasons')
<h2>2. IPs to block / investigate</h2>
<p class="meta">Discovered from high-confidence findings and expanded by the pivot sweep.</p>
$(ConvertTo-SevHtml $ips 'IP', 'Reasons', 'AccountsSignedInSuccessfully', 'FailedAttempts', 'Countries', 'FirstSeenUTC', 'LastSeenUTC')
<h2>3. Apps and credentials to review</h2>
$(ConvertTo-SevHtml $apps 'Severity', 'Check', 'TimeUTC', 'Target', 'Detail')
<h2>4. All High and Medium findings</h2>
$(ConvertTo-SevHtml ($sorted | Where-Object { $_.Severity -in 'High', 'Medium' }) 'Severity', 'Area', 'Check', 'TimeUTC', 'Account', 'Actor', 'Target', 'IP', 'Detail')
<h2>5. Checks run</h2>$(ConvertTo-SevHtml $script:CheckLog 'Check', 'Status', 'Seconds', 'Note')
<p class="meta">Findings are leads, not verdicts. Low and Info findings, the timeline and raw evidence are in the CSV files in this folder. Responder actions are labelled Info.</p>
</body></html>
"@
    $html | Set-Content -Path (Join-Path $OutputPath 'TRIAGE.html') -Encoding UTF8
}

function Complete-Run([string]$Stage) {
    Write-Report $Stage
    $manifest = [ordered]@{
        tool = 'Invoke-TenantBreachHunt'; version = $ScriptVersion; stage = $Stage
        tenantId = $acct.tenantId; operator = $me; host = [Environment]::MachineName
        powershell = "$($PSVersionTable.PSVersion) $($PSVersionTable.PSEdition)"
        runStartUTC = (Format-Utc $script:RunStart); phase0CompleteUTC = (Format-Utc $script:Phase0Done); runEndUTC = (Format-Utc ([datetime]::UtcNow))
        parameters = [ordered]@{ EntraDaysBack = $EntraDaysBack; AzureDaysBack = $AzureDaysBack; RecentDays = $RecentDays
                                 ResponderAccounts = @($ResponderAccounts); ResponderIps = @($ResponderIps); SuspectIps = @($SuspectIps)
                                 SuspectIds = @($SuspectIds); HomeCountries = @($HomeCountries); SubscriptionId = @($SubscriptionId)
                                 UseMgGraph = [bool]$UseMgGraph; MaxSignIns = $MaxSignIns; SnapshotOnly = [bool]$SnapshotOnly }
        homeCountriesUsed = @($script:HomeSet); capabilities = $script:Can
    }
    $manifest | ConvertTo-Json -Depth 6 | Set-Content -Path (Join-Path $OutputPath 'run_manifest.json') -Encoding UTF8
    # Hash every output file so the evidence can be shown unaltered later
    $hashFile = Join-Path $OutputPath 'hashes.sha256'
    $base = (Resolve-Path $OutputPath).Path
    Get-ChildItem -Path $OutputPath -Recurse -File | Where-Object { $_.FullName -ne $hashFile } | Sort-Object FullName | ForEach-Object {
        "$((Get-FileHash -Algorithm SHA256 -Path $_.FullName).Hash.ToLower())  $($_.FullName.Substring($base.Length + 1))"
    } | Set-Content -Path $hashFile -Encoding ASCII
}
#endregion

$script:Phase0Done = [datetime]::UtcNow
Write-Report 'Phase 0 snapshot complete; analysis pending'
Write-Host ''
Write-Host '================ PHASE 0 COMPLETE ================' -ForegroundColor Green
Write-Host 'Current state is captured in the snapshot folder. It is now safe to start removing attacker' -ForegroundColor Green
Write-Host 'MFA methods, roles, app secrets and grants. Analysis continues; TRIAGE.html updates at the end.' -ForegroundColor Green
Write-Host ''

if ($SnapshotOnly) {
    Complete-Run 'Snapshot only'
    Write-Host "Report : $(Join-Path $OutputPath 'TRIAGE.html')" -ForegroundColor Green
    exit 0
}

#region ---------- PHASE 1: Entra analysis ----------
Write-Host '================ PHASE 1: ANALYSIS ================' -ForegroundColor Yellow

# Ordered rules: first match wins. Escalate = raise Medium/Low to High when the target is privileged.
$AuditRules = @(
    @{ P = 'Add (eligible |scoped )?member to role';                           S = 'High';   C = 'Role granted' }
    @{ P = 'service principal credentials|Certificates and secrets management|federated identity credential'; S = 'High'; C = 'App/SP credential added or changed' }
    @{ P = 'Add owner to (application|service principal)';                     S = 'High';   C = 'App ownership added' }
    @{ P = 'Consent to application|delegated permission grant|app role assignment to service principal'; S = 'High'; C = 'App consent / permission grant' }
    @{ P = 'domain authentication|federation settings|Add unverified domain|Verify domain|Add partner to company'; S = 'High'; C = 'Domain / federation / partner change' }
    @{ P = 'conditional access|named location';                                S = 'High';   C = 'Conditional Access change' }
    @{ P = 'Temporary Access Pass';                                            S = 'High';   C = 'Temporary Access Pass' }
    @{ P = 'Disable Strong Authentication|authorization policy|authentication methods policy|security defaults'; S = 'High'; C = 'Auth policy change' }
    @{ P = 'security info|StrongAuthentication';                               S = 'Medium'; C = 'MFA / security info change'; Escalate = $true }
    @{ P = 'Reset password|Reset user password|Change user password|Change password'; S = 'Medium'; C = 'Password change'; Escalate = $true }
    @{ P = '^Add user$|Restore user|Enable account|Invite external user';       S = 'Medium'; C = 'Account created / enabled' }
    @{ P = '^Add application$|^Add service principal$';                        S = 'Medium'; C = 'App / service principal created' }
    @{ P = 'Register device|registered owner to device|registered users to device|^Add device$'; S = 'Medium'; C = 'Device registered'; Escalate = $true }
    @{ P = 'Update user';                                                      S = 'Low';    C = 'User updated'; Escalate = $true; OnlyPriv = $true }
    @{ P = 'Remove (eligible |scoped )?member from role';                      S = 'Low';    C = 'Role removed' }
    @{ P = 'Add member to group';                                              S = 'Low';    C = 'Group membership added' }
    @{ P = 'Delete user|Disable account|Hard delete|Delete application|Remove service principal'; S = 'Low'; C = 'Object deleted / disabled' }
)

if ($script:Can['AuditLog']) {
    Invoke-Check 'Entra: directory audit log' {
        $audits = Invoke-Api -Uri "$Graph/v1.0/auditLogs/directoryAudits?`$filter=activityDateTime ge $EntraIso&`$top=500"
        $script:AuditRows = New-Object System.Collections.Generic.List[object]
        $script:SecInfoTargets = @{}
        $earliest = $null
        foreach ($a in $audits) {
            $actor  = Get-First $a.initiatedBy.user.userPrincipalName $a.initiatedBy.app.displayName $a.initiatedBy.app.servicePrincipalName
            $ip     = Get-First $a.initiatedBy.user.ipAddress ''
            $tUsers = @($a.targetResources | Where-Object { $_.userPrincipalName } | ForEach-Object { $_.userPrincipalName })
            $tIds   = @($a.targetResources | ForEach-Object { $_.id })
            $tgt    = ($a.targetResources | ForEach-Object { Get-First $_.userPrincipalName $_.displayName $_.id }) -join '; '
            $mods   = ($a.targetResources.modifiedProperties | Where-Object { $_.newValue } | Select-Object -First 4 |
                       ForEach-Object { "$($_.displayName)=$($_.newValue)" }) -join ' | '
            $row = [pscustomobject]@{ TimeUTC = (Format-Utc $a.activityDateTime); Time = $a.activityDateTime; Activity = $a.activityDisplayName
                                      Category = $a.category; Result = $a.result; InitiatedBy = $actor; IP = $ip; Target = $tgt
                                      TargetUsers = ($tUsers -join ';'); Changes = $mods; Id = $a.id }
            $script:AuditRows.Add($row)
            $d = ConvertTo-Utc $a.activityDateTime; if ($d -and (-not $earliest -or $d -lt $earliest)) { $earliest = $d }
            if ($a.activityDisplayName -match 'security info|StrongAuthentication') { foreach ($t in $a.targetResources) { if ($t.id) { $script:SecInfoTargets[$t.id] = Get-First $t.userPrincipalName $t.displayName } } }
            if ($a.result -ne 'success') { continue }
            $rule = $AuditRules | Where-Object { $a.activityDisplayName -match $_.P } | Select-Object -First 1
            if (-not $rule) { continue }
            $privTarget = [bool](@($tIds + $tUsers) | Where-Object { Test-Privileged $_ } | Select-Object -First 1)
            if ($rule.OnlyPriv -and -not $privTarget) { continue }
            $sev = $rule.S
            $note = ''
            if ($rule.Escalate -and $privTarget) { $sev = 'High'; $note = ' [target is privileged]' }
            $subject = Get-First ($tUsers | Select-Object -First 1) $actor
            Add-Finding $sev 'Entra audit' "$($rule.C)$note" $a.activityDateTime $actor $tgt "$($a.activityDisplayName) $mods" $subject $ip
        }
        Save-Csv ($script:AuditRows | Select-Object * -ExcludeProperty Time) 'entra_directory_audits'
        $status = if ($earliest -and $earliest -gt $EntraSince.AddDays(1)) { 'Partial' } else { 'OK' }
        Add-Coverage 'Entra directory audit log' $EntraSince $script:AuditRows.Count $status $(if ($status -eq 'Partial') { 'Log retention shorter than requested window (likely free tier: 7 days).' } else { '' }) $earliest
        Write-Host "    $($script:AuditRows.Count) audit events"
    }
} else { Add-Coverage 'Entra directory audit log' $EntraSince 0 'Missing' 'Not readable with this identity.' }

if ($script:Can['AuthMethods']) {
    Invoke-Check 'Entra: MFA methods (admins + accounts with security-info changes)' {
        $extra = 0
        foreach ($id in @($script:SecInfoTargets.Keys)) {
            if ($extra -ge 300) { Write-Warning '    Stopped after 300 extra accounts.'; break }
            if (-not $script:MethodsByUser.ContainsKey($id) -and $script:UserById.ContainsKey($id)) {
                try { Get-UserMethods $id $script:UserById[$id].userPrincipalName; $extra++ } catch {}
            }
        }
        foreach ($id in @($script:MethodsByUser.Keys)) {
            $isPriv = Test-Privileged $id
            $methods = @($script:MethodsByUser[$id])
            foreach ($m in $methods) {
                if (Test-After $m.Created $EntraSince) {
                    $sev = if ($isPriv) { 'High' } else { 'Medium' }
                    Add-Finding $sev 'Entra MFA' 'MFA method registered in window' $m.Created '' $m.User "$($m.Method) $($m.Detail). Confirm with the user." $m.User
                }
            }
            if ($isPriv -and $script:Priv[$id].Type -eq 'user') {
                $strong = @($methods | Where-Object { $_.Method -match 'microsoftAuthenticator|fido2|windowsHelloForBusiness|softwareOath|platformCredential|passkey' })
                $any = @($methods | Where-Object { $_.Method -ne 'password' })
                if ($any.Count -eq 0) {
                    Add-Finding 'High' 'Entra MFA' 'Admin with no MFA method' $null '' $script:Priv[$id].Name ($script:Priv[$id].Roles -join '; ') $script:Priv[$id].Name
                } elseif ($strong.Count -eq 0) {
                    Add-Finding 'Medium' 'Entra MFA' 'Admin relies on phone/email MFA only' $null '' $script:Priv[$id].Name ($script:Priv[$id].Roles -join '; ') $script:Priv[$id].Name
                }
            }
        }
        Save-Csv (@($script:MethodsByUser.Values | ForEach-Object { $_ }) | Select-Object User, Method, Detail, CreatedUTC) 'entra_mfa_methods_reviewed'
    }
}

Invoke-Check 'Entra: account and admin hygiene' {
    foreach ($u in $script:UserById.Values) {
        if (Test-After $u.createdDateTime $EntraSince) {
            $sev = if (Test-Privileged $u.id) { 'High' } else { 'Medium' }
            Add-Finding $sev 'Entra users' 'Account created in window' $u.createdDateTime '' $u.userPrincipalName "Type=$($u.userType) Enabled=$($u.accountEnabled)" $u.userPrincipalName
        }
    }
    foreach ($id in @($script:Priv.Keys)) {
        $p = $script:Priv[$id]; $roles = ($p.Roles | Select-Object -Unique) -join '; '
        if ($p.Type -eq 'servicePrincipal') {
            $obj = $script:NameCache[(Get-Key $id)]
            if ($obj -and $MicrosoftTenants -notcontains $obj.AppOwner) {
                $sev = if ($obj.AppOwner -eq $acct.tenantId) { 'Medium' } else { 'High' }
                Add-Finding $sev 'Entra roles' 'App/service principal holds privileged role' $null '' $p.Name "$roles; owner tenant $($obj.AppOwner)." $p.Name
            }
            continue
        }
        $u = $script:UserById[$id]
        if (-not $u) { continue }
        if ($u.userPrincipalName -match $GenericNamePattern) {
            Add-Finding 'Medium' 'Entra roles' 'Shared/generic account is privileged' $null '' $u.userPrincipalName "$roles. Shared credentials survive user password resets." $u.userPrincipalName
        }
        $last = Get-First $u.signInActivity.lastSignInDateTime $u.signInActivity.lastNonInteractiveSignInDateTime
        if ($u.accountEnabled -and $last -and (ConvertTo-Utc $last) -lt $NowUtc.AddDays(-60)) {
            Add-Finding 'Medium' 'Entra roles' 'Dormant admin (no sign-in 60+ days)' $last '' $u.userPrincipalName $roles $u.userPrincipalName
        }
        if (-not $u.accountEnabled) { Add-Finding 'Low' 'Entra roles' 'Disabled account still privileged' $null '' $u.userPrincipalName $roles $u.userPrincipalName }
        if (-not $u.onPremisesSyncEnabled -and $u.lastPasswordChangeDateTime -and (ConvertTo-Utc $u.lastPasswordChangeDateTime) -lt $RecentSince) {
            Add-Finding 'Medium' 'Entra roles' 'Cloud-only admin password not changed recently' $u.lastPasswordChangeDateTime '' $u.userPrincipalName "$roles. On-prem AD resets do not cover cloud-only accounts." $u.userPrincipalName
        }
    }
    $ga = @($script:EntraRoleRows | Where-Object { $_.Role -eq 'Global Administrator' -and $_.PrincipalType -ne 'group' } | Select-Object -ExpandProperty PrincipalId -Unique).Count
    if ($ga -gt 4) { Add-Finding 'Medium' 'Entra roles' 'More than 4 Global Administrators' $null '' '' "$ga Global Administrators." }
}

$script:NewCredSp = @{}
Invoke-Check 'Entra: app backdoors' {
    foreach ($c in $script:Creds) {
        if (-not (Test-After $c.Added $EntraSince)) { continue }
        $note = if ($c.Object -eq 'ServicePrincipal') { 'On the service principal itself (hidden from App registrations). ' } else { '' }
        if ($c.LifetimeDays -gt 730) { $note += "Lifetime $($c.LifetimeDays) days. " }
        Add-Finding 'High' 'Entra apps' "$($c.CredType) added to $($c.Object)" $c.Added '' $c.Name "$($note)AppId $($c.AppId). Survives every user password reset."
        $script:NewCredSp[$c.AppId] = $true
    }
    foreach ($a in $script:Apps) {
        if (Test-After $a.createdDateTime $EntraSince) { Add-Finding 'Medium' 'Entra apps' 'App registration created in window' $a.createdDateTime '' $a.displayName "AppId $($a.appId) Audience=$($a.signInAudience)" }
    }
    foreach ($g in $script:Grants) {
        $sp = $script:SpById[$g.clientId]; if (-not $sp) { continue }
        $third = ($MicrosoftTenants -notcontains $sp.appOwnerOrganizationId) -and ($sp.appOwnerOrganizationId -ne $acct.tenantId)
        if (-not ($third -and "$($g.scope)" -match $RiskyDelegatedScopes)) { continue }
        $who = if ($g.consentType -eq 'AllPrincipals') { 'ALL USERS' } elseif ($g.principalId -and $script:UserById.ContainsKey($g.principalId)) { $script:UserById[$g.principalId].userPrincipalName } else { $g.principalId }
        $sev = if ($g.consentType -eq 'AllPrincipals') { 'High' } else { 'Medium' }
        $acctName = if ($g.consentType -eq 'AllPrincipals') { '' } else { $who }
        Add-Finding $sev 'Entra apps' 'Third-party app with mail/file access' $null $who $sp.displayName "Scopes: $("$($g.scope)".Trim())" $acctName
    }
    foreach ($p in $script:AppPerms) {
        if ($p.Permission -notmatch $RiskyAppRoles) { continue }
        $third = ($MicrosoftTenants -notcontains $p.ClientOwnerTenant)
        if (Test-After $p.Granted $EntraSince) {
            Add-Finding 'High' 'Entra apps' 'High-impact app-only permission granted in window' $p.Granted '' $p.Client "$($p.Resource): $($p.Permission)"
        } elseif ($third -and $p.ClientOwnerTenant -ne $acct.tenantId) {
            Add-Finding 'Medium' 'Entra apps' 'Third-party app holds high-impact app-only permission' $p.Granted '' $p.Client "$($p.Resource): $($p.Permission). Works without any user signed in."
        }
    }
    foreach ($t in 'application', 'servicePrincipal') {
        try {
            foreach ($o in (Invoke-Api -Uri "$Graph/v1.0/directory/deletedItems/microsoft.graph.$t")) {
                if (Test-After $o.deletedDateTime $EntraSince) { Add-Finding 'Medium' 'Entra apps' "Deleted $t in window (possible cleanup)" $o.deletedDateTime '' $o.displayName "AppId $($o.appId). Restorable from the recycle bin for 30 days." }
            }
        } catch { Write-Warning "    recycle bin ($t): $($_.Exception.Message)" }
    }
}

if ($script:Can['ConditionalAccess']) {
    Invoke-Check 'Entra: Conditional Access, named locations, federation' {
        foreach ($p in $script:CaPolicies) {
            $changed = Get-First $p.modifiedDateTime $p.createdDateTime
            if (Test-After $changed $EntraSince) {
                Add-Finding 'High' 'Conditional Access' 'Policy created/modified in window' $changed '' $p.displayName "State=$($p.state). Check the audit log for who changed it."
            }
            if ($p.state -ne 'enabled') { Add-Finding 'Low' 'Conditional Access' "Policy not enforced ($($p.state))" $null '' $p.displayName '' }
            $exU = @($p.conditions.users.excludeUsers).Count; $exG = @($p.conditions.users.excludeGroups).Count; $exL = @($p.conditions.locations.excludeLocations).Count
            if ($p.state -eq 'enabled' -and ($exU + $exG + $exL) -gt 0) {
                Add-Finding 'Low' 'Conditional Access' 'Enforced policy has exclusions' $null '' $p.displayName "Excluded users=$exU groups=$exG locations=$exL"
            }
        }
        foreach ($n in $script:NamedLocations) {
            $changed = Get-First $n.modifiedDateTime $n.createdDateTime
            if (Test-After $changed $EntraSince) {
                $sev = if ($n.isTrusted) { 'High' } else { 'Medium' }
                $ranges = (@($n.ipRanges | ForEach-Object { $_.cidrAddress }) -join ', ')
                Add-Finding $sev 'Conditional Access' 'Named location created/changed in window' $changed '' $n.displayName "Trusted=$($n.isTrusted) Ranges=$ranges. A trusted location can exempt an attacker IP from MFA."
            }
        }
        foreach ($d in $script:Domains) {
            if ($d.authenticationType -eq 'Federated') {
                Add-Finding 'Medium' 'Conditional Access' 'Federated domain' $null '' $d.id 'Sign-in is delegated to an external identity provider. Confirm the federation trust is yours.'
            }
        }
    }
}

if ($script:Can['RiskDetections']) {
    Invoke-Check 'Entra: Identity Protection' {
        $risky = Invoke-Api -Uri "$Graph/v1.0/identityProtection/riskyUsers?`$filter=riskState eq 'atRisk' or riskState eq 'confirmedCompromised'"
        foreach ($r in $risky) {
            $sev = if ($r.riskLevel -in 'high', 'medium' -or $r.riskState -eq 'confirmedCompromised') { 'High' } else { 'Medium' }
            Add-Finding $sev 'Identity Protection' "Risky user ($($r.riskState))" $r.riskLastUpdatedDateTime '' $r.userPrincipalName "RiskLevel=$($r.riskLevel) Detail=$($r.riskDetail)" $r.userPrincipalName
            if ($r.riskState -eq 'confirmedCompromised') { Add-SuspectAccount $r.userPrincipalName 'Confirmed compromised in Identity Protection' }
        }
        $det = Invoke-Api -Uri "$Graph/v1.0/identityProtection/riskDetections?`$filter=detectedDateTime ge $EntraIso"
        foreach ($d in $det) {
            $sev = if ($d.riskLevel -eq 'high') { 'High' } else { 'Medium' }
            Add-Finding $sev 'Identity Protection' "Risk detection: $($d.riskEventType)" $d.detectedDateTime '' $d.userPrincipalName "$($d.location.city),$($d.location.countryOrRegion) Level=$($d.riskLevel) State=$($d.riskState)" $d.userPrincipalName $d.ipAddress
            if ($d.riskLevel -eq 'high' -and $d.ipAddress) { Add-SuspectIp $d.ipAddress "High-risk detection ($($d.riskEventType)) for $($d.userPrincipalName)" }
        }
        Save-Csv $risky 'entra_risky_users'
        Save-Csv ($det | Select-Object detectedDateTime, userPrincipalName, riskEventType, riskLevel, riskState, ipAddress) 'entra_risk_detections'
    }
}

#region ---------- Sign-ins: collection and calibration ----------
function ConvertTo-SignInRow($s, [string]$Type) {
    [pscustomobject]@{
        Id = $s.id; Time = (ConvertTo-Utc $s.createdDateTime); Type = $Type; UPN = (Get-Key $s.userPrincipalName); UserId = $s.userId
        App = $s.appDisplayName; Resource = $s.resourceDisplayName; IP = $s.ipAddress
        Country = $s.location.countryOrRegion; City = $s.location.city
        Lat = $s.location.geoCoordinates.latitude; Lon = $s.location.geoCoordinates.longitude
        ErrorCode = [int]$s.status.errorCode; ClientApp = $s.clientAppUsed; Protocol = $s.authenticationProtocol
        AuthReq = $s.authenticationRequirement; SessionId = $s.sessionId; DeviceId = $s.deviceDetail.deviceId
        Os = $s.deviceDetail.operatingSystem; UserAgent = $s.userAgent; Risk = $s.riskLevelDuringSignIn; CA = $s.conditionalAccessStatus
    }
}
function Get-SignInBatch([string]$EventType, [string]$ExtraFilter, [int]$Cap) {
    $f = "createdDateTime ge $EntraIso and signInEventTypes/any(t: t eq '$EventType')"
    if ($ExtraFilter) { $f += " and $ExtraFilter" }
    $raw = Invoke-Api -Uri "$Graph/beta/auditLogs/signIns?`$filter=$([uri]::EscapeDataString($f))&`$top=999" -MaxItems $Cap
    return @{ Rows = $raw; Capped = $script:LastCapped }
}

if (-not $SkipSignIns -and $script:Can['SignIns']) {
    Invoke-Check 'Sign-ins: collect interactive and non-interactive' {
        $byId = @{}
        foreach ($type in 'interactiveUser', 'nonInteractiveUser') {
            Write-Host "    pulling $type sign-ins (cap $MaxSignIns)..."
            $b = Get-SignInBatch $type '' $MaxSignIns
            $earliest = $null
            foreach ($s in $b.Rows) {
                $row = ConvertTo-SignInRow $s $type
                $byId[$row.Id] = $row
                if ($row.Time -and (-not $earliest -or $row.Time -lt $earliest)) { $earliest = $row.Time }
            }
            $status = if ($b.Capped) { 'Partial' } else { 'OK' }
            Add-Coverage "Sign-ins ($type)" $EntraSince @($b.Rows).Count $status $(if ($b.Capped) { "Capped at $MaxSignIns; oldest data missing. Privileged users pulled in full." } else { '' }) $earliest
            if ($b.Capped) {
                foreach ($id in @($script:Priv.Keys)) {
                    if ($script:Priv[$id].Type -ne 'user') { continue }
                    try { foreach ($s in (Get-SignInBatch $type "userId eq '$id'" 20000).Rows) { $byId[$s.id] = ConvertTo-SignInRow $s $type } } catch {}
                }
            }
        }
        $script:SignIns = @($byId.Values | Sort-Object Time)
        $script:SignInsByIp = @{}; $script:SignInsByUser = @{}
        foreach ($s in $script:SignIns) {
            if ($s.IP) { if (-not $script:SignInsByIp.ContainsKey($s.IP)) { $script:SignInsByIp[$s.IP] = New-Object System.Collections.Generic.List[object] }; $script:SignInsByIp[$s.IP].Add($s) }
            if ($s.UPN) { if (-not $script:SignInsByUser.ContainsKey($s.UPN)) { $script:SignInsByUser[$s.UPN] = New-Object System.Collections.Generic.List[object] }; $script:SignInsByUser[$s.UPN].Add($s) }
        }
        # Responder IPs: where responder accounts signed in successfully in the last 24 hours
        foreach ($s in $script:SignIns) {
            if ($s.ErrorCode -eq 0 -and $s.IP -and $script:Responders.ContainsKey($s.UPN) -and $s.Time -ge $NowUtc.AddHours(-24)) { $script:ResponderIpSet[$s.IP] = $true }
        }
        # Home countries: learned from successful interactive sign-ins unless supplied
        $okInt = @($script:SignIns | Where-Object { $_.ErrorCode -eq 0 -and $_.Type -eq 'interactiveUser' -and $_.Country })
        if ($HomeCountries.Count -gt 0) { $script:HomeSet = @($HomeCountries | ForEach-Object { $_.ToUpper() }) }
        elseif ($okInt.Count -gt 0) {
            $script:HomeSet = @($okInt | Group-Object Country | Sort-Object Count -Descending | Where-Object { $_.Count / $okInt.Count -ge 0.05 } | Select-Object -First 5 | ForEach-Object { $_.Name })
            if (-not $script:HomeSet.Count) { $script:HomeSet = @(($okInt | Group-Object Country | Sort-Object Count -Descending | Select-Object -First 1).Name) }
        }
        if ($HomeCountries.Count -eq 0 -and $okInt.Count -lt 50) { Add-Coverage 'Home-country learning' $EntraSince $okInt.Count 'Partial' 'Fewer than 50 successful interactive sign-ins; learned home countries are low confidence. Consider -HomeCountries.' }
        # Per-user baseline from sign-ins older than the recent window; IPs each user has succeeded from
        $script:SuccessIps = @{}
        foreach ($s in $script:SignIns) {
            if ($s.ErrorCode -ne 0 -or -not $s.UPN) { continue }
            if (-not $script:SuccessIps.ContainsKey($s.UPN)) { $script:SuccessIps[$s.UPN] = @{} }
            if ($s.IP) { $script:SuccessIps[$s.UPN][$s.IP] = $true }
            if ($s.Time -lt $RecentSince) {
                if (-not $script:Baseline.ContainsKey($s.UPN)) { $script:Baseline[$s.UPN] = @{ Countries = @{}; Ips = @{}; N = 0 } }
                $bl = $script:Baseline[$s.UPN]; $bl['N'] = $bl['N'] + 1
                if ($s.Country) { $bl.Countries[$s.Country] = $true }
                if ($s.IP) { $bl.Ips[$s.IP] = $true }
            }
        }
        # Shared known-good IPs (in 3+ users' baselines) are excluded from automatic pivoting
        $ipUsers = @{}
        foreach ($k in @($script:Baseline.Keys)) { foreach ($ip in @($script:Baseline[$k].Ips.Keys)) { $ipUsers[$ip] = 1 + [int]$ipUsers[$ip] } }
        foreach ($ip in @($ipUsers.Keys)) { if ($ipUsers[$ip] -ge 3) { $script:CommonIps[$ip] = $true } }
        Save-Csv ($script:SignIns | Select-Object @{ n = 'TimeUTC'; e = { Format-Utc $_.Time } }, * -ExcludeProperty Time) 'entra_signins'
        Write-Host "    $($script:SignIns.Count) sign-ins; home countries: $($script:HomeSet -join ', '); $(@($script:ResponderIpSet.Keys).Count) responder IPs"
    }
} elseif (-not $SkipSignIns) { Add-Coverage 'Sign-ins' $EntraSince 0 'Missing' 'Not readable (needs Entra ID P1 and AuditLog.Read.All).' }

function Get-DistanceKm([double]$Lat1, [double]$Lon1, [double]$Lat2, [double]$Lon2) {
    $rad = [math]::PI / 180
    $dLat = ($Lat2 - $Lat1) * $rad; $dLon = ($Lon2 - $Lon1) * $rad
    $h = [math]::Sin($dLat / 2) * [math]::Sin($dLat / 2) + [math]::Cos($Lat1 * $rad) * [math]::Cos($Lat2 * $rad) * [math]::Sin($dLon / 2) * [math]::Sin($dLon / 2)
    return 2 * 6371 * [math]::Asin([math]::Min(1, [math]::Sqrt($h)))
}
# Unknown is treated as normal, so missing data never creates a finding on its own
function Test-Home([string]$Country) { return (-not $script:HomeSet.Count) -or (-not $Country) -or ($script:HomeSet -contains $Country) }
function Test-InBaseline([string]$Upn, [string]$Country) {
    $b = $script:Baseline[$Upn]
    if (-not $b -or $b['N'] -lt 10 -or -not $Country) { return $true }
    return $b.Countries.ContainsKey($Country)
}
function Format-Ips($Rows) { return (@($Rows | ForEach-Object { $_.IP } | Where-Object { $_ } | Select-Object -Unique | Select-Object -First 8) -join ',') }
function Format-Apps($Rows) { return (@($Rows | ForEach-Object { $_.App } | Where-Object { $_ } | Select-Object -Unique | Select-Object -First 5) -join ',') }

if ($script:SignIns.Count -gt 0) {
    Invoke-Check 'Sign-ins: detections' {
        $ok   = @($script:SignIns | Where-Object { $_.ErrorCode -eq 0 -and $_.UPN })
        $fail = @($script:SignIns | Where-Object { $_.ErrorCode -ne 0 })

        # Device code flow: common token-phishing method
        $ok | Where-Object { $_.Protocol -eq 'deviceCode' } | Group-Object UPN, IP | ForEach-Object {
            $x = @($_.Group | Sort-Object Time); $f = $x[0]
            Add-Finding 'High' 'Sign-ins' 'Device code sign-in' $f.Time $f.UPN $f.App "IP=$($f.IP) $($f.City),$($f.Country) Count=$($x.Count). Used in token phishing; also used legitimately by CLI tools and shared devices." $f.UPN $f.IP
            if (-not (Test-Responder $f.UPN $f.IP) -and (-not (Test-Home $f.Country) -or -not (Test-InBaseline $f.UPN $f.Country))) {
                Add-SuspectIp $f.IP "Device code sign-in for $($f.UPN) from unusual location"; Add-SuspectAccount $f.UPN 'Device code sign-in from unusual location'
            }
        }

        # One session ID used from several countries: stolen token or cookie
        $ok | Where-Object { $_.SessionId } | Group-Object SessionId | ForEach-Object {
            $countries = @($_.Group | ForEach-Object { $_.Country } | Where-Object { $_ } | Select-Object -Unique)
            if ($countries.Count -lt 2) { return }
            $x = @($_.Group | Sort-Object Time); $f = $x[0]
            Add-Finding 'High' 'Sign-ins' 'One session used from several countries (token replay)' $f.Time $f.UPN "Session $($_.Name)" "Countries=$($countries -join ',') IPs=$(Format-Ips $x)" $f.UPN
            if (-not (Test-Responder $f.UPN '')) {
                Add-SuspectAccount $f.UPN 'Session token used from several countries'
                foreach ($s in $x) { if (-not (Test-Home $s.Country) -or -not (Test-InBaseline $s.UPN $s.Country)) { Add-SuspectIp $s.IP "Replayed session of $($s.UPN) ($($s.Country))" } }
            }
        }

        # Successful sign-ins Microsoft scored as risky
        $ok | Where-Object { $_.Risk -in 'high', 'medium' } | Group-Object UPN, IP | ForEach-Object {
            $x = @($_.Group | Sort-Object Time); $f = $x[0]
            $sev = if ($f.Risk -eq 'high') { 'High' } else { 'Medium' }
            Add-Finding $sev 'Sign-ins' "Successful sign-in with $($f.Risk) risk" $f.Time $f.UPN $f.App "IP=$($f.IP) $($f.Country) Count=$($x.Count)" $f.UPN $f.IP
            if ($f.Risk -eq 'high') { Add-SuspectIp $f.IP "High-risk successful sign-in for $($f.UPN)"; Add-SuspectAccount $f.UPN 'High-risk successful sign-in' }
        }

        # Unusual country: outside learned home countries, or first seen for this user in the recent window
        $ok | Where-Object { $_.Country -and (-not (Test-Home $_.Country) -or ($_.Time -ge $RecentSince -and -not (Test-InBaseline $_.UPN $_.Country))) } |
            Group-Object UPN, Country | ForEach-Object {
                $x = @($_.Group | Sort-Object Time); $f = $x[0]
                $out = -not (Test-Home $f.Country)
                $new = (@($x | Where-Object { $_.Time -ge $RecentSince }).Count -gt 0) -and -not (Test-InBaseline $f.UPN $f.Country)
                $why = @(); if ($out) { $why += 'outside home countries' }; if ($new) { $why += "new for this user in last $RecentDays days" }
                $sev = if ((Test-Privileged $f.UPN) -and $out) { 'High' } else { 'Medium' }
                Add-Finding $sev 'Sign-ins' "Successful sign-in from unusual country ($($why -join '; '))" $f.Time $f.UPN $f.Country "IPs=$(Format-Ips $x) Apps=$(Format-Apps $x) Count=$($x.Count) Last=$(Format-Utc $x[-1].Time)" $f.UPN $f.IP
            }

        # Legacy authentication bypasses MFA
        $modern = @('Browser', 'Mobile Apps and Desktop clients', '')
        $ok | Where-Object { $modern -notcontains "$($_.ClientApp)" } | Group-Object UPN, ClientApp | ForEach-Object {
            $x = @($_.Group | Sort-Object Time); $f = $x[0]
            $outside = @($x | Where-Object { -not (Test-Home $_.Country) })
            $sev = if ($outside.Count) { 'High' } else { 'Medium' }
            Add-Finding $sev 'Sign-ins' 'Legacy authentication succeeded (bypasses MFA)' $f.Time $f.UPN $f.ClientApp "Count=$($x.Count) IPs=$(Format-Ips $x)" $f.UPN $f.IP
            foreach ($s in $outside) { Add-SuspectIp $s.IP "Legacy authentication success for $($s.UPN) from $($s.Country)" }
        }

        # Admins signing in interactively without MFA
        $ok | Where-Object { $_.Type -eq 'interactiveUser' -and $_.AuthReq -eq 'singleFactorAuthentication' -and (Test-Privileged $_.UPN) } |
            Group-Object UPN, App | ForEach-Object {
                $x = @($_.Group | Sort-Object Time); $f = $x[0]
                Add-Finding 'Medium' 'Sign-ins' 'Admin interactive sign-in without MFA' $x[-1].Time $f.UPN $f.App "Count=$($x.Count) IPs=$(Format-Ips $x)" $f.UPN $f.IP
            }

        # Scripted / tool user agents used by token-theft kits
        $ok | Where-Object { $_.UserAgent -match $ToolUserAgents } | Group-Object UPN, UserAgent | ForEach-Object {
            $x = @($_.Group | Sort-Object Time); $f = $x[0]
            $sev = if (Test-Privileged $f.UPN) { 'High' } else { 'Medium' }
            Add-Finding $sev 'Sign-ins' 'Sign-in from a scripting/tool user agent' $f.Time $f.UPN $f.UserAgent "Count=$($x.Count) IPs=$(Format-Ips $x) Apps=$(Format-Apps $x)" $f.UPN $f.IP
        }

        # Impossible travel between consecutive successful sign-ins in different countries
        foreach ($upn in @($script:SignInsByUser.Keys)) {
            $pts = @($script:SignInsByUser[$upn] | Where-Object { $_.ErrorCode -eq 0 -and $null -ne $_.Lat -and $null -ne $_.Lon -and $_.IP -and $_.Country })
            $hits = New-Object System.Collections.Generic.List[string]; $firstHit = $null
            for ($i = 1; $i -lt $pts.Count; $i++) {
                $p1 = $pts[$i - 1]; $p2 = $pts[$i]
                if ($p1.IP -eq $p2.IP -or $p1.Country -eq $p2.Country) { continue }
                $km = Get-DistanceKm $p1.Lat $p1.Lon $p2.Lat $p2.Lon
                if ($km -lt 500) { continue }
                $hrs = [math]::Max(0.05, ($p2.Time - $p1.Time).TotalHours)
                if ($km / $hrs -gt 1000) {
                    if (-not $firstHit) { $firstHit = $p2 }
                    if ($hits.Count -lt 3) { $hits.Add("$($p1.Country)->$($p2.Country) $([int]$km) km in $([math]::Round($hrs, 1)) h ($($p1.IP) -> $($p2.IP))") }
                }
            }
            if ($firstHit) {
                $sev = if (Test-Privileged $upn) { 'High' } else { 'Medium' }
                Add-Finding $sev 'Sign-ins' 'Impossible travel between successful sign-ins' $firstHit.Time $upn '' ($hits -join ' | ') $upn $firstHit.IP
            }
        }

        # Correct password, MFA not completed, from somewhere the user has never succeeded from
        $mfaCodes = @(50074, 50076, 500121)
        $fail | Where-Object { $mfaCodes -contains $_.ErrorCode -and $_.UPN -and $_.IP } | Where-Object {
            $known = $script:Baseline.ContainsKey($_.UPN) -and $script:Baseline[$_.UPN].Ips.ContainsKey($_.IP)
            (-not $known) -and ((-not (Test-Home $_.Country)) -or (-not (Test-InBaseline $_.UPN $_.Country)))
        } | Group-Object UPN, IP | ForEach-Object {
            $x = @($_.Group | Sort-Object Time); $f = $x[0]
            $denied = @($x | Where-Object { $_.ErrorCode -eq 500121 }).Count
            $sev = if ($denied -gt 0 -or $x.Count -ge 3) { 'High' } else { 'Medium' }
            Add-Finding $sev 'Sign-ins' 'Correct password, MFA not completed, from unfamiliar location' $f.Time $f.UPN $f.App "IP=$($f.IP) $($f.City),$($f.Country) Attempts=$($x.Count) MFA failures=$denied. The password is very likely known to someone else." $f.UPN $f.IP
            if ($sev -eq 'High') { Add-SuspectIp $f.IP "Correct password for $($f.UPN), MFA not completed"; Add-SuspectAccount $f.UPN 'Password appears compromised (MFA stopped an unfamiliar sign-in)' }
        }

        # MFA fatigue: 5+ MFA failures in an hour
        $fail | Where-Object { $_.ErrorCode -eq 500121 -and $_.UPN } | Group-Object UPN | ForEach-Object {
            $u = $_.Name; $t = @($_.Group | Sort-Object Time); $j = 0; $burst = $null
            for ($i = 0; $i -lt $t.Count; $i++) {
                while (($t[$i].Time - $t[$j].Time) -gt [timespan]::FromMinutes(60)) { $j++ }
                if (($i - $j + 1) -ge 5) { $burst = $t[$i]; break }
            }
            if ($burst) {
                Add-Finding 'High' 'Sign-ins' 'MFA fatigue: 5+ MFA failures within an hour' $burst.Time $u '' "IPs=$(Format-Ips $t)" $u $burst.IP
                Add-SuspectAccount $u 'Repeated MFA prompts (push fatigue)'
                $after = @($script:SignInsByUser[$u] | Where-Object { $_.ErrorCode -eq 0 -and $_.Time -gt $burst.Time -and $_.Time -lt $burst.Time.AddHours(2) }) | Select-Object -First 1
                if ($after -and -not (Test-InBaseline $u $after.Country)) {
                    Add-Finding 'High' 'Sign-ins' 'Success shortly after MFA fatigue burst' $after.Time $u $after.App "IP=$($after.IP) $($after.Country)" $u $after.IP
                    Add-SuspectIp $after.IP "Success after MFA fatigue for $u"
                }
            }
        }

        # Password spray, brute force, and success after a failure burst
        $credFail = @($fail | Where-Object { $_.ErrorCode -in 50126, 50053, 50057, 50055, 50034 })
        $credFail | Where-Object { $_.IP } | Group-Object IP | ForEach-Object {
            $users = @($_.Group | ForEach-Object { $_.UPN } | Where-Object { $_ } | Select-Object -Unique)
            if ($users.Count -ge 10) {
                $t = @($_.Group | Sort-Object Time)
                Add-Finding 'High' 'Sign-ins' 'Password spray from one IP' $t[0].Time '' $_.Name "$($users.Count) accounts targeted, $($_.Count) failures" '' $_.Name
                Add-SuspectIp $_.Name "Password spray against $($users.Count) accounts"
            }
        }
        $credFail | Where-Object { $_.UPN } | Group-Object UPN | ForEach-Object {
            $u = $_.Name; $t = @($_.Group | Sort-Object Time)
            if ($t.Count -ge $FailedSignInThreshold) {
                Add-Finding 'Medium' 'Sign-ins' 'Repeated failed sign-ins (brute force / lockout)' $t[0].Time '' $u "Failures=$($t.Count) IPs=$(Format-Ips $t)" $u
            }
            if ($t.Count -ge 10) {
                $lastFail = $t[-1].Time
                $after = @($script:SignInsByUser[$u] | Where-Object { $_.ErrorCode -eq 0 -and $_.Time -gt $lastFail -and $_.Time -lt $lastFail.AddHours(2) }) | Select-Object -First 1
                $knownIp = $script:Baseline.ContainsKey($u) -and $script:Baseline[$u].Ips.ContainsKey("$($after.IP)")
                if ($after -and (-not (Test-Home $after.Country) -or -not (Test-InBaseline $u $after.Country) -or -not $knownIp)) {
                    Add-Finding 'High' 'Sign-ins' 'Success shortly after failure burst' $after.Time $u $after.App "$($t.Count) failures, then success from $($after.IP) $($after.Country)" $u $after.IP
                    Add-SuspectIp $after.IP "Success after failure burst for $u"; Add-SuspectAccount $u 'Success after failure burst'
                }
            }
        }

        # Blocked by Conditional Access from outside home countries: who is being targeted
        $fail | Where-Object { $_.ErrorCode -eq 53003 -and $_.UPN -and -not (Test-Home $_.Country) } | Group-Object UPN | ForEach-Object {
            $t = @($_.Group | Sort-Object Time)
            Add-Finding 'Low' 'Sign-ins' 'Blocked by Conditional Access from outside home countries' $t[0].Time '' $_.Name "Attempts=$($t.Count) IPs=$(Format-Ips $t)" $_.Name
        }
    }
}

if (-not $SkipSignIns -and $script:Can['SignIns']) {
    Invoke-Check 'Sign-ins: service principals (are app credentials being used?)' {
        $b = Get-SignInBatch 'servicePrincipal' '' 20000
        $script:SpSignIns = @(foreach ($s in $b.Rows) {
                [pscustomobject]@{ Time = (ConvertTo-Utc $s.createdDateTime); App = (Get-First $s.servicePrincipalName $s.appDisplayName); AppId = $s.appId
                                   SpId = $s.servicePrincipalId; IP = $s.ipAddress; Country = $s.location.countryOrRegion
                                   Resource = $s.resourceDisplayName; ErrorCode = [int]$s.status.errorCode } })
        Add-Coverage 'Sign-ins (service principal)' $EntraSince $script:SpSignIns.Count $(if ($b.Capped) { 'Partial' } else { 'OK' }) $(if ($b.Capped) { 'Capped at 20000.' } else { '' })
        $script:SpSignIns | Where-Object { $_.ErrorCode -eq 0 -and $script:NewCredSp.ContainsKey("$($_.AppId)") } | Group-Object AppId, IP | ForEach-Object {
            $x = @($_.Group | Sort-Object Time); $f = $x[0]
            Add-Finding 'High' 'Entra apps' 'App with a credential added in window is signing in' $f.Time '' $f.App "IP=$($f.IP) $($f.Country) Resource=$($f.Resource) Count=$($x.Count). Check whether this is the legitimate workload." '' $f.IP
            if (-not (Test-Home $f.Country)) { Add-SuspectIp $f.IP "New app credential used by $($f.App) from $($f.Country)" }
        }
        $script:SpSignIns | Where-Object { $_.ErrorCode -eq 0 -and $_.Country -and -not (Test-Home $_.Country) } | Group-Object AppId, Country | ForEach-Object {
            $x = @($_.Group | Sort-Object Time); $f = $x[0]
            $sp = $script:SpById[$f.SpId]
            if ($sp -and $sp.appOwnerOrganizationId -eq $acct.tenantId) {
                Add-Finding 'Medium' 'Entra apps' 'Tenant-owned app signing in from outside home countries' $f.Time '' $f.App "Country=$($f.Country) IPs=$(Format-Ips $x) Count=$($x.Count)" '' $f.IP
            }
        }
        Save-Csv ($script:SpSignIns | Select-Object @{ n = 'TimeUTC'; e = { Format-Utc $_.Time } }, * -ExcludeProperty Time) 'entra_serviceprincipal_signins'
    }
}
#endregion

#region ---------- PHASE 1: Azure analysis ----------
$ActivityRules = @(
    @{ P = 'microsoft\.authorization/elevateaccess/action';                     S = 'High';   C = 'Global Admin elevated to User Access Administrator at root' }
    @{ P = 'microsoft\.authorization/roleassignments/(write|delete)';            S = 'High';   C = 'Azure role assignment changed' }
    @{ P = 'virtualmachines/runcommand/action|virtualmachines/runcommands/write'; S = 'High';   C = 'VM Run Command (code executed on a VM)' }
    @{ P = 'virtualmachines/extensions/write';                                   S = 'High';   C = 'VM extension installed/changed (can reset passwords or run code)' }
    @{ P = 'begingetaccess/action';                                              S = 'High';   C = 'Disk/snapshot export link generated' }
    @{ P = 'recoverypoints/restore/action|provisioninstantitemrecovery';        S = 'High';   C = 'Backup restore' }
    @{ P = 'microsoft\.recoveryservices/.*/delete$|backupconfig/write|backupstorageconfig'; S = 'High'; C = 'Backup deleted / vault security changed' }
    @{ P = 'diagnosticsettings/delete|activitylogalerts/delete|operationalinsights/workspaces/delete|microsoft\.security/.*/delete'; S = 'High'; C = 'Logging / alerting removed' }
    @{ P = 'microsoft\.authorization/locks/delete|policyassignments/delete';     S = 'Medium'; C = 'Lock or policy removed' }
    @{ P = 'networksecuritygroups(/securityrules)?/write';                       S = 'Medium'; C = 'NSG rule changed' }
    @{ P = 'publicipaddresses/write|networkinterfaces/write|bastionhosts/write'; S = 'Medium'; C = 'Public IP / NIC changed' }
    @{ P = 'storageaccounts/listkeys/action|regeneratekey|listaccountsas|listservicesas'; S = 'Medium'; C = 'Storage keys / SAS retrieved' }
    @{ P = 'microsoft\.keyvault/vaults/(write|accesspolicies/write)';            S = 'Medium'; C = 'Key Vault access changed' }
    @{ P = 'microsoft\.automation/.*(runbooks|jobs|webhooks)/write|microsoft\.logic/workflows/write'; S = 'Medium'; C = 'Automation / runbook created' }
    @{ P = 'microsoft\.managedidentity/.*/write|federatedidentitycredentials/write'; S = 'Medium'; C = 'Managed identity changed' }
    @{ P = 'virtualmachines/write$|virtualmachines/delete$';                     S = 'Low';    C = 'VM created / changed / deleted' }
    @{ P = 'resourcegroups/write$';                                              S = 'Low';    C = 'Resource group created/updated' }
)

if (-not $SkipAzure -and $script:Subs) {
    Invoke-Check 'Azure: Activity log (all subscriptions)' {
        $filter = [uri]::EscapeDataString("eventTimestamp ge '$AzureIso' and eventTimestamp le '$NowIso'")
        $select = 'eventTimestamp,caller,operationName,status,resourceId,httpRequest,resourceGroupName'
        foreach ($s in $script:Subs) {
            Write-Host "    $($s.displayName) ($($s.subscriptionId))"
            $earliest = $null; $n = 0
            $ev = Invoke-Api -Resource $ArmRes -Uri "$Arm/subscriptions/$($s.subscriptionId)/providers/Microsoft.Insights/eventtypes/management/values?api-version=2015-04-01&`$filter=$filter&`$select=$select"
            try { Resolve-DirectoryObjects @($ev | ForEach-Object { $_.caller }) } catch {}
            foreach ($e in $ev) {
                $d = ConvertTo-Utc $e.eventTimestamp; if ($d -and (-not $earliest -or $d -lt $earliest)) { $earliest = $d }
                $op = "$($e.operationName.value)".ToLower()
                if ($op -match '/read$' -or $e.status.value -notin 'Succeeded', 'Failed') { continue }
                $n++
                $ip = $e.httpRequest.clientIpAddress
                $rule = $ActivityRules | Where-Object { $op -match $_.P } | Select-Object -First 1
                $caller = Get-ObjectName $e.caller
                if ($rule) {
                    Add-Finding $rule.S 'Azure activity' $rule.C $e.eventTimestamp $caller (($e.resourceId -split '/providers/')[-1]) "Sub=$($s.displayName) Op=$($e.operationName.value) Status=$($e.status.value)" $caller $ip
                }
                $script:Activity.Add([pscustomobject]@{ TimeUTC = (Format-Utc $e.eventTimestamp); Time = $d; Subscription = $s.displayName; Caller = $caller; IP = $ip
                                                        Operation = $e.operationName.value; Status = $e.status.value; ResourceGroup = $e.resourceGroupName
                                                        ResourceId = $e.resourceId; Flag = $(if ($rule) { $rule.C } else { '' }) })
            }
            Add-Coverage "Azure Activity log: $($s.displayName)" $AzureSince $n 'OK' '' $earliest
        }
        Save-Csv ($script:Activity | Select-Object * -ExcludeProperty Time) 'azure_activity_log'
        Save-Csv ($script:Activity | Group-Object Caller | Sort-Object Count -Descending | ForEach-Object {
                [pscustomobject]@{ Caller = $_.Name; Changes = $_.Count; Flagged = @($_.Group | Where-Object { $_.Flag }).Count
                                   IPs = (@($_.Group | ForEach-Object { $_.IP } | Where-Object { $_ } | Select-Object -Unique) -join ', ')
                                   FirstUTC = ($_.Group | Sort-Object Time)[0].TimeUTC; LastUTC = ($_.Group | Sort-Object Time)[-1].TimeUTC } }) 'azure_activity_by_caller'
        Write-Host "    $($script:Activity.Count) write/delete/action events"
    }

    Invoke-Check 'Azure: RBAC review' {
        foreach ($r in $script:RbacRows) {
            if ($r.Scope -eq '/') {
                Add-Finding 'High' 'Azure RBAC' 'Role assignment at root scope (/)' $r.CreatedUTC $r.CreatedBy $r.Principal "$($r.Role). Controls every subscription; usually from 'elevate access'." $r.Principal
            } elseif ($r.Privileged -and (Test-After $r.CreatedUTC $AzureSince)) {
                Add-Finding 'High' 'Azure RBAC' 'Privileged Azure role granted in window' $r.CreatedUTC $r.CreatedBy $r.Principal "$($r.Role) on $($r.Scope)" $r.Principal
            } elseif (Test-After $r.CreatedUTC $AzureSince) {
                Add-Finding 'Low' 'Azure RBAC' 'Azure role granted in window' $r.CreatedUTC $r.CreatedBy $r.Principal "$($r.Role) on $($r.Scope)" $r.Principal
            }
            if ($r.Privileged -and $r.Principal -like 'UNRESOLVED*') {
                Add-Finding 'Medium' 'Azure RBAC' 'Privileged role held by a deleted or foreign principal' $r.CreatedUTC $r.CreatedBy $r.Principal "$($r.Role) on $($r.Scope)"
            }
        }
    }

    $ArgChecks = @(
        @{ Name = 'Azure: public IPs attached to NICs'; Csv = 'azure_public_ips_on_nics'; Q = @'
resources
| where type =~ 'microsoft.network/publicipaddresses'
| extend ip = tostring(properties.ipAddress), attached = tostring(properties.ipConfiguration.id)
| where attached contains '/networkinterfaces/'
| project name, ip, attached, resourceGroup, subscriptionId
'@ }
        @{ Name = 'Azure: NSG rules open to the Internet'; Csv = 'azure_nsg_internet_inbound'; Q = @'
resources
| where type =~ 'microsoft.network/networksecuritygroups'
| mv-expand r = properties.securityRules
| extend dir = tostring(r.properties.direction), acc = tostring(r.properties.access),
         src = tostring(r.properties.sourceAddressPrefix), srcs = tostring(r.properties.sourceAddressPrefixes),
         port = tostring(r.properties.destinationPortRange), ports = tostring(r.properties.destinationPortRanges)
| where dir =~ 'Inbound' and acc =~ 'Allow' and (src in~ ('*', 'Internet', '0.0.0.0/0', 'Any') or srcs contains '0.0.0.0/0')
| project nsg = name, rule = tostring(r.name), priority = toint(r.properties.priority), port, ports, src, resourceGroup, subscriptionId
'@ }
        @{ Name = 'Azure: VM extensions / run commands'; Csv = 'azure_vm_exec_extensions'; Q = @'
resources
| where type =~ 'microsoft.compute/virtualmachines/extensions' or type =~ 'microsoft.compute/virtualmachines/runcommands'
| extend extType = tostring(properties.type), state = tostring(properties.provisioningState)
| where type =~ 'microsoft.compute/virtualmachines/runcommands'
     or extType in~ ('VMAccessAgent', 'VMAccessForLinux', 'CustomScriptExtension', 'CustomScript', 'RunCommandWindows', 'RunCommandLinux')
| project id, name, type, extType, state, resourceGroup, subscriptionId
'@ }
        @{ Name = 'Azure: backup vault security'; Csv = 'azure_backup_vaults'; Q = @'
resources
| where type =~ 'microsoft.recoveryservices/vaults' or type =~ 'microsoft.dataprotection/backupvaults'
| extend softDelete = tostring(properties.securitySettings.softDeleteSettings.softDeleteState)
| project name, type, resourceGroup, subscriptionId, softDelete
'@ }
        @{ Name = 'Azure: resources created in last 14 days'; Csv = 'azure_resources_created_14d'; Q = @'
resourcechanges
| extend t = todatetime(properties.changeAttributes.timestamp), ct = tostring(properties.changeType),
         target = tostring(properties.targetResourceId), rtype = tostring(properties.targetResourceType),
         by = tostring(properties.changeAttributes.changedBy), byType = tostring(properties.changeAttributes.changedByType)
| where ct == 'Create' and t > ago(14d)
| project t, rtype, target, by, byType
| order by t desc
'@ }
    )
    $sensitiveTypes = 'virtualmachines$|publicipaddresses|networkinterfaces|networksecuritygroups|automationaccounts|runbooks|storageaccounts$|userassignedidentities|vaults|runcommands|extensions|snapshots|disks$'
    foreach ($c in $ArgChecks) {
        $chk = $c
        Invoke-Check $chk.Name {
            $r = Invoke-ARG $chk.Q
            foreach ($x in $r) {
                switch ($chk.Csv) {
                    'azure_public_ips_on_nics' { Add-Finding 'Medium' 'Azure exposure' 'Public IP on a NIC' $null '' "$($x.name) $($x.ip)" "Attached to $((($x.attached) -split '/networkInterfaces/')[-1]). Reachable from the Internet if NSGs allow it." }
                    'azure_nsg_internet_inbound' {
                        $p = "$($x.port) $($x.ports)"
                        $sev = if ($p -match '(^|[^0-9])(3389|22|445|5985|5986)([^0-9]|$)|\*') { 'High' } else { 'Medium' }
                        Add-Finding $sev 'Azure exposure' 'NSG allows inbound from Internet' $null '' "$($x.nsg) / $($x.rule)" "Ports=$p Source=$($x.src) Priority=$($x.priority) RG=$($x.resourceGroup)"
                    }
                    'azure_vm_exec_extensions' {
                        $vm = (($x.id -split '/virtualMachines/')[-1] -split '/')[0]
                        $sev = if ($x.type -match 'runcommands$') { 'High' } else { 'Medium' }
                        Add-Finding $sev 'Azure VMs' "Execution-capable extension: $(Get-First $x.extType 'RunCommand')" $null '' $vm "Name=$($x.name) State=$($x.state). Check the Activity log for who deployed it."
                    }
                    'azure_backup_vaults' { if ($x.softDelete -match 'Disabled') { Add-Finding 'High' 'Azure backup' 'Backup vault soft delete disabled' $null '' $x.name "RG=$($x.resourceGroup). Backups can be permanently deleted." } }
                    'azure_resources_created_14d' {
                        if ($x.byType -eq 'User' -and $x.rtype -match $sensitiveTypes) {
                            Add-Finding 'Medium' 'Azure resources' 'Sensitive resource created by a user' $x.t $x.by (($x.target -split '/providers/')[-1]) '' $x.by
                        }
                    }
                }
            }
            Save-Csv $r $chk.Csv
        }
    }
} elseif (-not $SkipAzure) { Add-Coverage 'Azure' $AzureSince 0 'Missing' 'No readable subscriptions.' }
#endregion

#region ---------- PIVOT: expand from high-confidence indicators ----------
Invoke-Check 'Pivot: sweep every log for suspected attacker IPs and accounts (2 rounds)' {
    $auditByIp = @{}; foreach ($a in @($script:AuditRows)) { if ($a -and $a.IP) { if (-not $auditByIp.ContainsKey($a.IP)) { $auditByIp[$a.IP] = @() }; $auditByIp[$a.IP] += $a } }
    $actByIp   = @{}; foreach ($e in $script:Activity) { if ($e.IP) { if (-not $actByIp.ContainsKey($e.IP)) { $actByIp[$e.IP] = @() }; $actByIp[$e.IP] += $e } }
    $spByIp    = @{}; foreach ($s in @($script:SpSignIns)) { if ($s -and $s.IP) { if (-not $spByIp.ContainsKey($s.IP)) { $spByIp[$s.IP] = @() }; $spByIp[$s.IP] += $s } }
    # Drop shared known-good IPs seeded before the baseline existed (unless supplied by the responder)
    foreach ($ip in @($script:SuspectIpSet.Keys)) {
        if ($script:CommonIps.ContainsKey($ip) -and -not (@($script:SuspectIpSet[$ip]) -like 'Supplied*')) {
            $script:SkippedCommon[$ip] = ($script:SuspectIpSet[$ip] -join ' | '); $script:SuspectIpSet.Remove($ip)
        }
    }
    foreach ($ip in @($script:SkippedCommon.Keys)) {
        Add-Finding 'Low' 'Pivot' 'Indicator on a shared known-good IP (not pivoted)' $null '' $ip "$($script:SkippedCommon[$ip]). This IP is in 3+ users' normal history (office or VPN egress?). Review manually." '' $ip
    }
    $doneIp = @{}; $doneAcct = @{}
    for ($round = 1; $round -le 2; $round++) {
        $ips   = @($script:SuspectIpSet.Keys | Where-Object { -not $doneIp.ContainsKey($_) })
        $accts = @($script:SuspectAcct.Keys | Where-Object { -not $doneAcct.ContainsKey($_) })
        if (-not $ips.Count -and -not $accts.Count) { break }
        Write-Host "    round $($round): $($ips.Count) IPs, $($accts.Count) accounts"
        foreach ($ip in $ips) {
            $doneIp[$ip] = $true
            $why = $script:SuspectIpSet[$ip][0]
            if ($script:SignInsByIp -and $script:SignInsByIp.ContainsKey($ip)) {
                @($script:SignInsByIp[$ip] | Where-Object { $_.ErrorCode -eq 0 -and $_.UPN }) | Group-Object UPN | ForEach-Object {
                    $x = @($_.Group | Sort-Object Time)
                    Add-Finding 'High' 'Pivot' 'Successful sign-in from suspected attacker IP' $x[0].Time $_.Name $ip "Count=$($x.Count) Apps=$(Format-Apps $x) Last=$(Format-Utc $x[-1].Time). IP flagged because: $why" $_.Name $ip
                    Add-SuspectAccount $_.Name "Signed in from suspected attacker IP $ip"
                }
            }
            if ($auditByIp.ContainsKey($ip)) {
                foreach ($a in $auditByIp[$ip]) { Add-Finding 'High' 'Pivot' 'Directory change from suspected attacker IP' $a.Time $a.InitiatedBy $a.Target "$($a.Activity). IP flagged because: $why" $a.InitiatedBy $ip }
            }
            if ($actByIp.ContainsKey($ip)) {
                foreach ($e in $actByIp[$ip]) { Add-Finding 'High' 'Pivot' 'Azure change from suspected attacker IP' $e.Time $e.Caller (($e.ResourceId -split '/providers/')[-1]) "$($e.Operation) [$($e.Status)]. IP flagged because: $why" $e.Caller $ip }
            }
            if ($spByIp.ContainsKey($ip)) {
                $spByIp[$ip] | Where-Object { $_.ErrorCode -eq 0 } | Group-Object App | ForEach-Object {
                    $x = @($_.Group | Sort-Object Time)
                    Add-Finding 'High' 'Pivot' 'App/service principal sign-in from suspected attacker IP' $x[0].Time '' $_.Name "Count=$($x.Count). A backdoor app credential may be in use. IP flagged because: $why" '' $ip
                }
            }
        }
        foreach ($k in $accts) {
            $doneAcct[$k] = $true
            $acts = @(@($script:AuditRows) | Where-Object { $_ -and (Get-Key $_.InitiatedBy) -eq $k -and $_.Result -eq 'success' -and $_.Activity -notmatch '^Update (user|device|StsRefreshTokenValidFrom)' } | Select-Object -First 50)
            foreach ($a in $acts) { Add-Finding 'Medium' 'Pivot' 'Directory change by suspected-compromised account' $a.Time $a.InitiatedBy $a.Target $a.Activity $k $a.IP }
            $az = @($script:Activity | Where-Object { (Get-Key $_.Caller) -eq $k } | Select-Object -First 50)
            foreach ($e in $az) { Add-Finding 'Medium' 'Pivot' 'Azure change by suspected-compromised account' $e.Time $e.Caller (($e.ResourceId -split '/providers/')[-1]) "$($e.Operation) [$($e.Status)]" $k $e.IP }
            # Unusual IPs this account used become suspects too (first round only, to avoid runaway expansion)
            if ($round -eq 1 -and $script:SignInsByUser -and $script:SignInsByUser.ContainsKey($k)) {
                foreach ($s in @($script:SignInsByUser[$k] | Where-Object { $_.ErrorCode -eq 0 -and $_.IP })) {
                    $knownIp = $script:Baseline.ContainsKey($k) -and $script:Baseline[$k].Ips.ContainsKey($s.IP)
                    if (-not $knownIp -and (-not (Test-Home $s.Country) -or -not (Test-InBaseline $k $s.Country))) {
                        Add-SuspectIp $s.IP "Used by suspected-compromised account $k from an unusual location"
                    }
                }
            }
        }
    }
}
#endregion

#region ---------- Finish ----------
Complete-Run 'Complete'
$high = @($script:Findings | Where-Object { $_.Severity -eq 'High' }).Count
$med  = @($script:Findings | Where-Object { $_.Severity -eq 'Medium' }).Count
Write-Host ''
Write-Host '================ RESULTS ================' -ForegroundColor Yellow
Write-Host ("High {0}   Medium {1}   Suspected attacker IPs {2}   Accounts flagged {3}" -f $high, $med, @($script:SuspectIpSet.Keys).Count, @($script:SuspectAcct.Keys).Count) -ForegroundColor $(if ($high) { 'Red' } else { 'Gray' })
$top = @(Get-AccountTriage | Select-Object -First 10)
if ($top.Count) {
    Write-Host 'Accounts to contain first:' -ForegroundColor Yellow
    $top | Format-Table Account, Score, Privileged, High, Medium, EarliestIndicatorUTC -AutoSize
}
$gapCount = @($script:CheckLog | Where-Object { $_.Status -ne 'OK' }).Count + @($script:Coverage | Where-Object { $_.Status -ne 'OK' }).Count
if ($gapCount) { Write-Warning "$gapCount coverage gaps. See the top of TRIAGE.html before treating anything as clean." }
Write-Host "Report   : $(Join-Path $OutputPath 'TRIAGE.html')" -ForegroundColor Green
Write-Host "Evidence : $OutputPath (hashes in hashes.sha256). Treat as sensitive." -ForegroundColor Green
if ($high -gt 0) { exit 2 } else { exit 0 }
#endregion


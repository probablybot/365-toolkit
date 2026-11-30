# Tenant Breach Hunt

Zero-knowledge, read-only breach triage for a Microsoft Entra tenant and its Azure subscriptions.

It is built to be **step one** when you pick up an incident late and know nothing yet: not which accounts are admins, not the attacker's IPs, not when it started. Run it while you begin containment. It works out the context from the tenant's own data and puts the urgent answers first.

> **Status:** testing (v2.0.0-test). Not yet validated against a live tenant. Validate in a lab or test tenant before relying on it during an incident.

## How a run works

| Phase | What happens | Time |
|---|---|---|
| **Preflight** | Checks what the signed-in identity can read and prints it, so you know up front which checks will run | Seconds |
| **Phase 0: Snapshot** | Captures the state cleanup will change: privileged role holders (Entra, PIM eligible, role-holding groups, Azure RBAC including management groups and root), admin MFA methods, app and service principal credentials, OAuth grants, app-only permissions, Conditional Access, named locations, domains | Minutes |
| **Phase 1: Analysis** | Directory audit log, account and admin hygiene, app backdoors, Identity Protection, sign-ins (interactive, non-interactive, service principal), Azure Activity log, exposure checks | Longer on big tenants |
| **Pivot** | Re-sweeps every log for the IPs and accounts behind high-confidence findings (two rounds), so one detection expands into the full set of affected accounts | Seconds |

When the console shows **PHASE 0 COMPLETE**, the current state is saved in `snapshot/`. It is then safe to start removing attacker MFA methods, roles, secrets and grants without losing the evidence.

## No inputs required

- **Window:** everything retained by default (30 days of Entra logs, 90 days of Activity log).
- **Home countries:** learned from the tenant's successful sign-ins. Override with `-HomeCountries` if the tenant is small.
- **Per-user baseline:** each user's countries and IPs from before the last `-RecentDays` (default 7). Anything first seen recently is flagged.
- **Admins:** discovered automatically, including members of role-holding groups and Azure Owners.
- **Responders:** the signed-in account and its recent IPs are treated as responders. Their resets, revocations and removals are labelled `Responder action` instead of being reported as attacker activity. Add colleagues with `-ResponderAccounts`.
- **Shared IPs:** IPs in the normal history of 3 or more users (office or VPN egress) are never pivoted on automatically, to stop one noisy signal flagging a whole office. They are listed for manual review.

## Requirements

- Azure CLI, signed in to the target tenant
- Windows PowerShell 5.1 or PowerShell 7+
- Read-only rights: **Global Reader** (or Security Reader + Reports Reader) in Entra; **Reader** on subscriptions and, for management group roles, on management groups
- Licensing: Entra ID **P1** for sign-in logs; **P2** for risk data and PIM eligible assignments. Missing licenses show up as coverage gaps, not silent blanks.

## Usage

```powershell
az login --tenant <tenant-id>
.\Invoke-TenantBreachHunt.ps1 -TenantId <tenant-id>
```

Other common runs:

```powershell
# Several people working the incident
.\Invoke-TenantBreachHunt.ps1 -TenantId <tenant-id> -ResponderAccounts ir1@contoso.com,ir2@contoso.com

# Capture state fast, analyse later
.\Invoke-TenantBreachHunt.ps1 -TenantId <tenant-id> -SnapshotOnly

# You already know a bad IP or account
.\Invoke-TenantBreachHunt.ps1 -TenantId <tenant-id> -SuspectIps 203.0.113.9 -SuspectIds user@contoso.com
```

If preflight shows Graph capabilities as unavailable under Azure CLI, sign in with Microsoft Graph PowerShell and add `-UseMgGraph`:

```powershell
Connect-MgGraph -TenantId <tenant-id> -Scopes AuditLog.Read.All,Directory.Read.All,RoleManagement.Read.Directory,Policy.Read.All,IdentityRiskyUser.Read.All,IdentityRiskEvent.Read.All,UserAuthenticationMethod.Read.All,Application.Read.All
.\Invoke-TenantBreachHunt.ps1 -TenantId <tenant-id> -UseMgGraph
```

### Parameters

| Parameter | Default | Purpose |
|---|---|---|
| `-TenantId` | none | Stops the script if you are signed in to a different tenant. Strongly recommended. |
| `-EntraDaysBack` | 30 | Entra audit and sign-in look-back (1-30) |
| `-AzureDaysBack` | 90 | Azure Activity log look-back (1-90) |
| `-RecentDays` | 7 | Recent window compared against each user's baseline |
| `-ResponderAccounts`, `-ResponderIps` | signed-in account and its IPs | People and IPs working the incident |
| `-SuspectIps`, `-SuspectIds` | none | Optional seeds for the pivot |
| `-HomeCountries` | learned | Override learned home countries (two-letter codes) |
| `-SubscriptionId` | all readable | Limit Azure checks |
| `-OutputPath` | `.\BreachHunt_<UTC timestamp>` | Output folder (permissions restricted to you) |
| `-UseMgGraph` | off | Use an existing `Connect-MgGraph` session for Graph calls |
| `-MaxSignIns` | 50000 per type | Cap per sign-in type. If hit, privileged users are still pulled in full. |
| `-FailedSignInThreshold` | 25 | Failures per user before a brute-force finding |
| `-SnapshotOnly`, `-SkipSignIns`, `-SkipAzure` | off | Shorter runs |

Exit code: `2` when High findings exist, otherwise `0`.

## Output

| File | Contents |
|---|---|
| `TRIAGE.html` | **Start here.** Coverage gaps first, then: 1) accounts to contain now (ranked), 2) IPs to block, 3) apps and credentials to review, 4) all High and Medium findings, 5) checks run. Written after Phase 0 and again at the end. |
| `TRIAGE_accounts_to_contain.csv` | Ranked accounts with score, privileged flag, earliest indicator and reasons |
| `TRIAGE_ips_to_block.csv` | Suspected attacker IPs, why, and which accounts signed in from them |
| `TRIAGE_apps_to_review.csv` | App backdoor findings |
| `FINDINGS.csv` | Every finding, all severities |
| `timeline.csv` | Findings and key events in one chronological list, per account |
| `coverage.csv`, `preflight_capabilities.csv`, `check_log.csv` | What was and was not checked, and why |
| `snapshot/` | Phase 0 state as JSON |
| `entra_*.csv`, `azure_*.csv` | Raw evidence |
| `run_manifest.json` | Version, operator, tenant, parameters, timings, capabilities |
| `hashes.sha256` | SHA-256 of every output file, for chain of custody |

All times are UTC. The output contains user names, IPs and sign-in data: keep it secure and never commit it.

## Read-only, enforced

The API wrapper refuses any call other than `GET`, except two read-only query endpoints (Azure Resource Graph and `directoryObjects/getByIds`). You can verify this in `Invoke-Api` and `$ReadOnlyPostPatterns`.

## Scoring

Accounts are ranked by: High = 10, Medium = 3, Low = 1, +15 if tied to a suspected attacker IP or account, x1.5 if privileged. The score orders the work; it is not a verdict.

## Limitations

- **Scope:** Entra ID and Azure only. It does not yet check Exchange Online (inbox rules, forwarding, mailbox permissions), the Unified Audit Log (mail read, file downloads, Purview exports), SharePoint, Teams, Defender XDR alerts, endpoints or on-prem Active Directory. Business email compromise can leave little trace here.
- **Retention:** Entra logs 30 days (7 on free tier), Activity log 90 days, Resource Graph change history 14 days.
- **Blending in:** attackers relaying through the victim's own country and ISP type may not trigger the country and travel checks.
- **Learning needs data:** home countries and baselines are weak in very small or new tenants; the report says so.
- **Findings are leads, not verdicts.** An empty report does not clear a tenant; read the coverage gaps first.

See [CHECKS.md](CHECKS.md) for every check, its severity and why it matters.

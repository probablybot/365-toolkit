# Checks reference (v2)

Each check, its severity, and why it matters. Severities are starting points for triage, not verdicts.

**Common rules**
- Any finding whose actor is a responder (the signed-in account, `-ResponderAccounts`, or their recent IPs) becomes **Info** and is labelled `Responder action`.
- "Privileged" means an Entra role Microsoft labels privileged or on the script's list (directly, via PIM eligibility, or via a role-holding group), or Owner / User Access Administrator / Contributor / RBAC Administrator in Azure.
- **Seeds pivot** means the IP or account is added to the suspect list and every log is re-swept for it.

## Phase 0: snapshot (no findings, state capture)
Privileged role holders, admin MFA methods, app and service principal credentials, OAuth grants, app-only permissions on Microsoft Graph and Exchange, Conditional Access policies, named locations, domains, Azure role assignments (subscriptions, management groups, root). Saved to `snapshot/`.

## Entra directory audit log
| Activity | Severity |
|---|---|
| Member added to a directory role (active, eligible or scoped) | High |
| Secret, certificate or federated credential added to an app or service principal | High |
| Owner added to an app or service principal | High |
| Consent or permission grant to an app | High |
| Domain authentication, federation or partner change | High |
| Conditional Access policy or named location change | High |
| Temporary Access Pass; authentication policy or security defaults change | High |
| MFA / security info change; password change; device registration | Medium, **High if the target is privileged** |
| Account created, restored or enabled; guest invited | Medium |
| App registration or service principal created | Medium |
| "Update user" on a privileged account | High (only reported for privileged targets) |
| Role removed, group membership added, object deleted or disabled | Low |

## MFA methods
| Check | Severity |
|---|---|
| Method registered in the window (admins, plus any account with security-info audit events) | High for admins, otherwise Medium |
| Admin with no MFA method | High |
| Admin with phone or email MFA only | Medium |

## Accounts and admins
| Check | Severity | Why |
|---|---|---|
| Account created in the window | High if privileged, otherwise Medium | Persistence accounts |
| Third-party app or service principal holds a privileged role | High (Medium if owned by this tenant) | Survives every user reset |
| Shared or generic account is privileged | Medium | Shared credentials survive user resets |
| Dormant admin (no sign-in 60+ days) | Medium | Common place to hide |
| Cloud-only admin password not changed in the recent window | Medium | On-prem AD resets do not cover it |
| Disabled account still privileged | Low | Cleanup |
| More than 4 Global Administrators | Medium | Attack surface |

## App backdoors
| Check | Severity |
|---|---|
| Secret or certificate added in the window (app or service principal; notes lifetimes over 2 years) | High |
| App with a credential added in the window is signing in | High; seeds pivot if from outside home countries |
| High-impact app-only permission granted in the window (Mail, Files, Sites, Directory/Role/App write, full_access_as_app and others) | High |
| Third-party app holds a high-impact app-only permission | Medium |
| Third-party app with mail, file, chat or directory-write delegated scopes | High if consented for all users, otherwise Medium |
| App registration created in the window | Medium |
| Application or service principal deleted in the window | Medium (possible cleanup) |
| Tenant-owned app signing in from outside home countries | Medium |

## Conditional Access and federation
| Check | Severity |
|---|---|
| Policy created or modified in the window | High |
| Named location created or changed in the window | High if trusted, otherwise Medium |
| Federated domain present | Medium |
| Policy not enforced | Low |
| Enforced policy with exclusions | Low |

## Identity Protection (P2)
| Check | Severity |
|---|---|
| Risky user (high/medium or confirmed compromised) | High (confirmed compromised seeds pivot) |
| Risky user (low) | Medium |
| Risk detection in the window | High if high risk (seeds pivot), otherwise Medium |

## Sign-ins (P1)
Home countries are learned from successful interactive sign-ins (countries with 5% or more, up to 5). Each user's baseline is their sign-ins before the last `-RecentDays`; users with fewer than 10 baseline sign-ins are not judged against a baseline.

| Check | Severity | Seeds pivot |
|---|---|---|
| Device code sign-in | High | If from outside home countries or new for the user |
| One session ID used from several countries (token replay) | High | Yes, for the unusual-location IPs |
| Successful sign-in with high risk | High | Yes |
| Successful sign-in with medium risk | Medium | No |
| Correct password, MFA not completed, from an IP and location the user never used | High if MFA was denied or 3+ attempts, otherwise Medium | Yes (High) |
| MFA fatigue: 5+ MFA failures within an hour | High | Account; plus the IP of any success within 2 hours |
| Password spray: 10+ accounts failing from one IP | High | Yes |
| Success within 2 hours of 10+ failures, from an unusual location or new IP | High | Yes |
| Successful sign-in from outside home countries or from a country new for the user | High for admins outside home, otherwise Medium | No |
| Impossible travel (over 1000 km/h between successful sign-ins in different countries, 500 km+) | High for admins, otherwise Medium | No |
| Legacy authentication succeeded | High if from outside home countries, otherwise Medium | Yes, outside-home IPs |
| Scripting or tool user agent (python, axios, Go, node-fetch, curl and similar) | High for admins, otherwise Medium | No |
| Admin interactive sign-in without MFA | Medium | No |
| Repeated failed sign-ins for one user | Medium | No |
| Blocked by Conditional Access from outside home countries | Low | No |

## Azure
### Activity log (write, delete and action events, Succeeded or Failed)
| Operation | Severity |
|---|---|
| `elevateAccess`; role assignment written or deleted; VM Run Command; VM extension written; disk or snapshot export; backup restore; backup deleted or vault security changed; diagnostic settings, alerts or workspaces deleted | High |
| Lock or policy assignment deleted; NSG, public IP, NIC or Bastion changed; storage keys or SAS retrieved; Key Vault access changed; automation runbook, job, webhook or Logic App written; managed identity or federated credential written | Medium |
| VM created, changed or deleted; resource group written | Low |

### RBAC
| Check | Severity |
|---|---|
| Any assignment at root scope (`/`) | High |
| Privileged Azure role granted in the window | High |
| Privileged role held by a deleted or foreign principal | Medium |
| Other role granted in the window | Low |

### Resource Graph
| Check | Severity |
|---|---|
| NSG allows inbound from the Internet on RDP, SSH, SMB, WinRM or all ports | High (other ports Medium) |
| Public IP attached to a NIC | Medium |
| Run Command resource on a VM | High |
| VMAccess, Custom Script or RunCommand extension present | Medium |
| Backup vault with soft delete disabled | High |
| Sensitive resource created by a user in the last 14 days | Medium |

## Pivot (two rounds)
| Check | Severity |
|---|---|
| Successful sign-in from a suspected attacker IP (account becomes a suspect) | High |
| Directory change or Azure change from a suspected attacker IP | High |
| App or service principal sign-in from a suspected attacker IP | High |
| Directory or Azure change by a suspected-compromised account (up to 50 each) | Medium |
| Unusual-location IPs used by a suspected-compromised account become suspects (round 1) | n/a |
| Indicator on a shared known-good IP (3+ users' normal history), not pivoted | Low |

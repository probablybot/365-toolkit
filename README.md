# Microsoft 365 Security Toolkit

PowerShell scripts for security fact-finding, incident response and hardening in Microsoft 365, Entra ID and Azure tenants and the Windows hosts in them.

> **Status:** testing. Scripts here are being validated before release. Do not rely on them in a live incident until they are marked as validated below.

## Scripts

| Script | Purpose | Changes the tenant? | Status |
|---|---|---|---|
| [tenant-breach-hunt](scripts/tenant-breach-hunt/) | Zero-knowledge first-step triage for Entra ID and Azure: snapshots attacker-relevant state before cleanup, learns the tenant's normal sign-in patterns, finds compromised accounts, attacker IPs and app backdoors, and pivots from them. Outputs a ranked containment list. | No (read-only, enforced) | Testing (v2.0.0-test) |
| [fslogix-defender-exclusions](scripts/fslogix-defender-exclusions/) | Adds the Microsoft Defender Antivirus exclusions FSLogix needs, translated from Microsoft's FSLogix prerequisites article into syntax Defender honors. Discovers container shares from the FSLogix config. The README lists the article items Defender cannot exclude. | No tenant changes. **Changes the host:** adds local Defender exclusions | Testing |
| [fslogix-defender-exclusions-tenant](scripts/fslogix-defender-exclusions-tenant/) | **Tenant-wide** version of the above: creates or updates an Intune endpoint security "Microsoft Defender Antivirus exclusions" policy through Graph and assigns it to session-host groups. Merges with existing entries and assignments. | **Yes:** writes an Intune policy that applies to every device in the assigned groups | Testing |

Each script folder has its own README with requirements, usage and output.

## Ground rules

- **Read-only by default.** Any script that can change a tenant says so in the table above and in its README.
- **Run with least privilege.** Prefer Global Reader, Security Reader and Azure Reader over admin roles.
- **Output is sensitive.** Reports contain tenant identifiers, user names and sign-in data. The `.gitignore` blocks common output files; never commit results.
- **Findings are leads, not verdicts.** Validate before acting.

## Layout

```
scripts/
  <script-name>/
    <Script>.ps1
    README.md
```

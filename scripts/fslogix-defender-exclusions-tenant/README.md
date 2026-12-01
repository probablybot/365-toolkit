# FSLogix Defender Exclusions (Tenant-Wide)

Creates or updates an Intune endpoint security policy that holds the Microsoft Defender Antivirus exclusions FSLogix needs, translated from Microsoft's exclusion table into syntax Defender honors.

> [!CAUTION]
> **This is a tenant-wide change.** The script writes an Intune policy to your tenant through Microsoft Graph. Every device in the groups the policy is assigned to receives these exclusions, now and in the future. It does not change the machine you run it from. Run it with `-WhatIf` first and assign it only to session-host groups.

> **Status:** testing. Not yet validated against a live tenant. Validate in a test tenant or against a test group before relying on it.

## Why an Intune policy instead of a local script

- **Tamper protection.** With tamper protection on, exclusions can only be added or changed when they meet Microsoft's conditions for tamper-protected exclusions. Exclusions delivered by Intune are the supported way to meet them; `Add-MpPreference` on the host may be ignored.
- **No overwrite.** Intune merges path and process exclusions from every assigned policy into one list on each device, so this policy adds to your existing exclusions.
- **Coverage.** The same policy type applies to Intune-enrolled devices and to devices managed through Defender for Endpoint security settings management.

## Not transferable to Defender

> [!WARNING]
> **The Microsoft article lists items that Defender Antivirus cannot exclude.** This script does not apply them, and no Intune or Defender setting can. If you need them, configure them in a third-party AV, DLP or EDR product.
>
> | Article item | Why it can't be applied in Defender |
> |---|---|
> | `HKLM\SOFTWARE\FSLogix\` | Defender Antivirus has no registry exclusions. |
> | `HKLM\SOFTWARE\Policies\FSLogix\` | Defender Antivirus has no registry exclusions. |
> | FSLogix profile mount points | Not a path you can enter. Containers attach into the user's profile, so excluding the attach point means excluding the user's profile content, which defeats the AV. |

## Transferred, but changed

Defender runs as SYSTEM and expands only **system** environment variables, never user ones. Every entry in the policy is therefore built from system variables and wildcards.

| Article item | Problem as written | What the policy contains |
|---|---|---|
| `C:\Users\%username%\AppData\Local\FSLogix\` | `%username%` is not expanded per user. | `%SystemDrive%\Users\*\AppData\Local\FSLogix` |
| `%TEMP%\*\*.VHD`, `%TEMP%\*\*.VHDX` | User `%TEMP%` resolves to `C:\Windows\TEMP` under SYSTEM. On RDSH, user temp is usually `Temp\<SessionId>`. | `%SystemDrive%\Users\*\AppData\Local\Temp\*.VHD(X)` and `...\Temp\*\*.VHD(X)` |
| `%WINDIR%\TEMP\*\*.VHD(X)` | Covers one subfolder level only. | `%windir%\Temp\*.VHD(X)` and `%windir%\Temp\*\*.VHD(X)` |
| `frxsvc.exe`, `frxccds.exe` | A bare process name matches any binary with that name anywhere on disk. | `%ProgramFiles%\FSLogix\Apps\frxsvc.exe`, `...\frxccds.exe` |
| `frxdrv.sys`, `frxdrvvt.sys`, `frxccd.sys` | Bare filenames, no location. | `%windir%\System32\drivers\<driver>.sys`, plus the `%ProgramFiles%\FSLogix\Apps` folder |
| `*.VHD.lock`, `*.VHD.meta`, `*.VHD.metadata` (and VHDX) | No path prefix. | Built under each `-ShareRoot`, at the share root and one folder deep |
| `\\{SMB or UNC path}\*\*.VHD(X)` | The share is a placeholder. | Built from `-ShareRoot` |
| `%ProgramData%\FSLogix\Cache\*`, `Proxy\*` | Already covered by `C:\ProgramData\FSLogix\`. | Covered by `%ProgramData%\FSLogix`. Pass custom locations with `-AdditionalPath`. |

Only the VHD/VHDX files in the Temp folders are excluded, never the Temp folders themselves. Microsoft lists user and Windows Temp folders as exclusions to avoid.

## What the tenant script can't see

A tenant-wide policy can't read each host's FSLogix configuration, so:

- **Share paths must be supplied** with `-ShareRoot`. They must match `VHDLocations` / `CCDLocations` on the hosts exactly: FQDN, short name, IP and DFS namespace paths are not interchangeable.
- **Non-default locations aren't detected.** If a host has a moved profiles folder (`-ProfilesRoot`) or a custom Cloud Cache `CacheDirectory` / `ProxyDirectory` (`-AdditionalPath`), pass it in.
- **Driver paths are the defaults**, not read from the installed driver services.

## Requirements

- Microsoft Intune licensed in the tenant
- Target devices enrolled in Intune, or onboarded to Defender for Endpoint with security settings management
- PowerShell 5.1 or 7+ with the `Microsoft.Graph.Authentication` module
- Graph permission `DeviceManagementConfiguration.ReadWrite.All`, and an Intune role that can manage endpoint security policy (for example Intune Administrator or Endpoint Security Manager)

The script uses the Graph **beta** endpoint. Intune configuration policies (Settings Catalog and endpoint security templates) are not in Graph v1.0. Beta APIs change more often than v1.0.

## Usage

```powershell
Connect-MgGraph -TenantId <tenant-id> -Scopes DeviceManagementConfiguration.ReadWrite.All

# Preview: shows the full exclusion list and what would be created, updated or assigned
.\Set-FSLogixDefenderExclusionPolicy.ps1 -TenantId <tenant-id> `
    -ShareRoot '\\stfslogix01.file.core.windows.net\profiles' -WhatIf

# Create or update the policy and assign it to the session-host group
.\Set-FSLogixDefenderExclusionPolicy.ps1 -TenantId <tenant-id> `
    -ShareRoot '\\stfslogix01.file.core.windows.net\profiles', '\\stfslogix01.file.core.windows.net\odfc' `
    -AssignGroupId <session-host-group-object-id>
```

### Parameters

| Parameter | Default | Purpose |
|---|---|---|
| `-ShareRoot` | required | UNC roots of the container shares |
| `-AssignGroupId` | none | Entra group object IDs to assign. Existing assignments are kept. Without this, a new policy is created unassigned and has no effect. |
| `-TenantId` | none | Stops the script if the Graph session is in a different tenant. Strongly recommended. |
| `-PolicyName` | `FSLogix - Defender Antivirus exclusions` | Policy to create or update |
| `-ProfilesRoot` | `%SystemDrive%\Users` | Profile root on the hosts |
| `-AdditionalPath` | none | Extra path exclusions, such as a custom Cloud Cache location |
| `-Replace` | off | Overwrite the policy's lists instead of merging with what's already there |
| `-WhatIf` | off | Show the exclusion list and planned changes without writing to the tenant |

### How re-runs behave

- The policy is found by name. If a policy with that name exists but isn't a Defender Antivirus exclusions policy, the script stops rather than overwrite it.
- By default the computed exclusions are **merged** with what the policy already holds, so entries added by hand in the Intune portal are kept. `-Replace` makes the policy match the computed list exactly.
- If nothing changed, nothing is written.
- Assignments are only ever added. A group that is already an exclusion target on the policy is skipped with a warning.

## Verifying on a host

After the policy has synced to a session host, check the effective exclusions there from an elevated PowerShell session:

```powershell
(Get-MpPreference).ExclusionPath | Where-Object { $_ -match 'FSLogix|\.VHD' }
(Get-MpPreference).ExclusionProcess
```

Then confirm the share entries use the same path form the host uses:

```powershell
Get-ItemProperty HKLM:\SOFTWARE\FSLogix\Profiles | Select-Object VHDLocations, CCDLocations
```

If `Get-MpPreference` returns `N/A: Must be an administrator to view exclusions` from an elevated session, exclusions are hidden from local admins on that device; check in the Defender portal instead. Policy status per device is also in the Intune admin center under **Endpoint security > Antivirus**.

## Not covered by this script

- **File server side.** If containers are on a Windows file server running Defender, that server needs local-path exclusions (for example `D:\Profiles\*\*.vhdx`) in a policy assigned to it.
- **ASR rules and Controlled Folder Access** have separate exclusion lists. This policy doesn't cover them.
- **Removal.** Delete or edit the policy in Intune.

## Sources

- [Prerequisites for FSLogix: Configure Antivirus file and folder exclusions](https://learn.microsoft.com/en-us/fslogix/overview-prerequisites#configure-antivirus-file-and-folder-exclusions) (the exclusion list this script implements)
- [Configure custom exclusions for Microsoft Defender Antivirus](https://learn.microsoft.com/defender-endpoint/microsoft-defender-antivirus-exclusions-configure)
- [Exclusions in Microsoft Defender Antivirus: wildcards and system environment variables](https://learn.microsoft.com/defender-endpoint/microsoft-defender-antivirus-exclusions-overview#wildcards-in-microsoft-defender-antivirus-exclusions)
- [Exclusions to avoid in Microsoft Defender Antivirus and Defender for Endpoint](https://learn.microsoft.com/defender-endpoint/defender-endpoint-exclusions-common-mistakes)
- [Tamper protection and antivirus exclusions](https://learn.microsoft.com/defender-endpoint/tamper-protection-antivirus-exclusions)
- [Antivirus policy for endpoint security in Intune: policy merge](https://learn.microsoft.com/intune/device-configuration/endpoint-security/antivirus#policy-merge-for-settings)
- [Settings for Microsoft Defender Antivirus policy in Intune: exclusions](https://learn.microsoft.com/intune/device-configuration/endpoint-security/ref-antivirus-defender-settings-windows#microsoft-defender-antivirus-exclusions)
- [Manage endpoint security policies in the Microsoft Defender portal](https://learn.microsoft.com/defender-endpoint/endpoint-security-policies-configure)
- [Policy CSP - Defender: ExcludedPaths and ExcludedProcesses](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender#excludedpaths)
- [Create deviceManagementConfigurationPolicy (Graph beta)](https://learn.microsoft.com/graph/api/intune-deviceconfigv2-devicemanagementconfigurationpolicy-create?view=graph-rest-beta)
- [deviceManagementConfigurationSettingInstance resource type (Graph beta)](https://learn.microsoft.com/graph/api/resources/intune-deviceconfigv2-devicemanagementconfigurationsettinginstance?view=graph-rest-beta)

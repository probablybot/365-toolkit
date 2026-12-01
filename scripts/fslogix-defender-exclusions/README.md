# FSLogix Defender Exclusions

Adds the Microsoft Defender Antivirus exclusions that FSLogix needs, translated from Microsoft's exclusion table into syntax Defender actually honors.

**Source:** [Prerequisites for FSLogix: Configure Antivirus file and folder exclusions](https://learn.microsoft.com/en-us/fslogix/overview-prerequisites#configure-antivirus-file-and-folder-exclusions) (Microsoft Learn, last updated 2026-03-30)

> **Status:** testing. Not yet validated on a live session host. Run with `-WhatIf` and validate on one host before rolling out.

To deploy the same exclusions to every session host through an Intune policy instead, use the tenant-wide script: [fslogix-defender-exclusions-tenant](../fslogix-defender-exclusions-tenant/).

> [!CAUTION]
> **This script changes the host it runs on.** It adds local Defender exclusions. It does not change the tenant, and it never removes existing exclusions.

## Not transferable to Defender

> [!WARNING]
> **The Microsoft article lists items that Defender Antivirus cannot exclude.** This script does not apply them, and no Defender setting can. If you need them, configure them in a third-party AV, DLP or EDR product.
>
> | Article item | Why it can't be applied in Defender |
> |---|---|
> | `HKLM\SOFTWARE\FSLogix\` | Defender Antivirus has no registry exclusions. |
> | `HKLM\SOFTWARE\Policies\FSLogix\` | Defender Antivirus has no registry exclusions. |
> | FSLogix profile mount points | Not a path you can enter. Containers attach into the user's profile, so excluding the attach point means excluding the user's profile content, which defeats the AV. |

## Transferred, but changed

These article items don't work in Defender exactly as written. The script applies a working equivalent.

| Article item | Problem as written | What the script applies |
|---|---|---|
| `C:\Users\%username%\AppData\Local\FSLogix\` | Defender evaluates environment variables as SYSTEM. It does not expand `%username%` per user. | `<ProfilesDirectory>\*\AppData\Local\FSLogix` |
| `%TEMP%\*\*.VHD`, `%TEMP%\*\*.VHDX` | User `%TEMP%` is not expanded per user. On RDSH, user temp is usually `Temp\<SessionId>`. | `<ProfilesDirectory>\*\AppData\Local\Temp\*.VHD(X)` and `...\Temp\*\*.VHD(X)` |
| `%WINDIR%\TEMP\*\*.VHD(X)` | Covers one subfolder level only. | `%WINDIR%\Temp\*.VHD(X)` and `%WINDIR%\Temp\*\*.VHD(X)` |
| `frxsvc.exe`, `frxccds.exe` | A bare process name matches any binary with that name anywhere on disk, which is a known way to abuse exclusions. | Full paths under `%ProgramFiles%\FSLogix\Apps\` |
| `frxdrv.sys`, `frxdrvvt.sys`, `frxccd.sys` | Bare filenames, no location. | Paths read from the installed driver services, plus the `System32\drivers` defaults |
| `*.VHD.lock`, `*.VHD.meta`, `*.VHD.metadata` (and VHDX) | No path prefix. | Built under each container share, at the share root and one folder deep |
| `\\{SMB or UNC path}\*\*.VHD(X)` | The share is a placeholder. | Share paths read from `VHDLocations` and `CCDLocations`, or passed with `-SharePath` |
| `%ProgramData%\FSLogix\Cache\*`, `Proxy\*` | Already covered by `C:\ProgramData\FSLogix\`. | Covered by the parent folder. Custom `CacheDirectory` / `ProxyDirectory` locations are read from the registry and added. |

Applied as written: `C:\Program Files\FSLogix\Apps\`, `C:\ProgramData\FSLogix\`.

## When the exclusions won't take effect

The script checks for these and warns. They can't be fixed from the host.

| Condition | Effect | What to do |
|---|---|---|
| `DisableLocalAdminMerge` enabled | Locally added exclusions are ignored. | Deploy through Intune or GPO. |
| Tamper-protected exclusions (Intune-managed, Tamper Protection on) | Local changes don't apply. | Deploy through Intune. |
| Defender in passive mode | Defender isn't the primary AV. | Add the same exclusions to the primary AV. |
| Exclusions hidden from local admins | The script can't see existing exclusions or confirm new ones. It submits everything and warns. | Confirm in the Defender portal or MDM report. |

## Requirements

- Windows 10/11 or Windows Server 2016+ with Microsoft Defender Antivirus
- Run as administrator
- Windows PowerShell 5.1 or PowerShell 7+
- FSLogix installed and configured, for share and driver discovery. Before that (for example during image build), pass `-SharePath`.

## Usage

```powershell
# Preview what would be added
.\Set-FSLogixDefenderExclusions.ps1 -WhatIf

# Apply, using shares discovered from the FSLogix registry config
.\Set-FSLogixDefenderExclusions.ps1

# Apply with an explicit share
.\Set-FSLogixDefenderExclusions.ps1 -SharePath '\\stfslogix01.file.core.windows.net\profiles'
```

### Parameters

| Parameter | Default | Purpose |
|---|---|---|
| `-SharePath` | none | Extra UNC share roots to exclude. Must match the exact path FSLogix opens: FQDN, short name, IP and DFS namespace paths are not interchangeable. |
| `-SkipShareDiscovery` | off | Don't read `VHDLocations` / `CCDLocations` from the registry. |
| `-WhatIf` | off | Show what would be added without changing anything. |

Share discovery reads `HKLM\SOFTWARE\FSLogix\Profiles` and `HKLM\SOFTWARE\Policies\FSLogix\ODFC`. Only SMB `CCDLocations` entries are used; Azure page blob providers aren't file paths.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | All exclusions present, added and verified, or submitted where verification isn't possible |
| 1 | One or more exclusions didn't take effect |

The exit code makes the script usable as a Nerdio Manager scripted action or an Intune remediation.

## Deployment options

Ranked by reliability:

1. **Intune:** Endpoint security > Antivirus > Microsoft Defender Antivirus exclusions. The only option that survives tamper-protected exclusions. Use the same wildcard and full-path syntax as this script.
2. **Group Policy:** Computer Configuration > Administrative Templates > Windows Components > Microsoft Defender Antivirus > Exclusions. Reliable for domain-joined hosts, but share paths must be hardcoded.
3. **This script:** in the golden image, as a scripted action, or run per host. Handles discovery, but only works where local exclusions are honored.

## Not covered by this script

- **File server side.** A UNC exclusion on the session host doesn't stop Defender on a Windows file server that hosts the containers. Add local-path exclusions on that server (for example `D:\Profiles\*\*.vhdx`).
- **ASR rules and Controlled Folder Access** have separate exclusion lists (`-AttackSurfaceReductionOnlyExclusions`, `-ControlledFolderAccessAllowedApplications`). `ExclusionPath` doesn't cover them.
- **Removal.** The script only adds. Remove exclusions with `Remove-MpPreference`.

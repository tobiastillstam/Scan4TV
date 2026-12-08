# Scan4TV

PowerShell audit that finds TeamViewer on Windows servers - installed or
portable - and tells you whether each copy is affected by TeamViewer security
bulletin **TV-2026-1017** (CVE-2026-125690, CVSS 10.0, remote code execution).
Part of the Tillnet toolset.

Works on AD-joined and standalone/workgroup Windows Server, locally or over
WinRM. With `-ADServers` it discovers every server in Active Directory
(ADSI, no RSAT module needed) and scans them all.

AD discovery takes enabled computer accounts whose operating system contains
"Server", including domain controllers. Accounts with no logon for
`-StaleDays` (default 90) are skipped and listed with the reason.
`lastLogonTimestamp` can lag up to 14 days, so keep `-StaleDays` well
above that. A short name and an FQDN for the same server (`SRV01`,
`srv01.corp.local`) are scanned once.

## What it checks

| Source     | What is searched |
|------------|------------------|
| `Registry` | Uninstall entries (HKLM, WOW6432Node, every loaded hive under HKEY_USERS) whose name starts with `TeamViewer` |
| `Service`  | Services named `TeamViewer*`: state, start mode, version of the service binary |
| `Process`  | Running processes named `TeamViewer*`: version of the executable |
| `File`     | All fixed drives (or `-Drives`): `TeamViewer.exe`, `TeamViewerQS*.exe`, `TeamViewer_Host*.exe`, `TeamViewerPortable*.exe`, `TeamViewer*Setup*.exe`, `TeamViewer*.msi`, `TeamViewer*.zip` |

File hits are categorised as `Installed` (in a registered install folder),
`Portable`, `QuickSupport`, `Host`, `Installer` or `Archive`. The version is
read from the file itself, not from its name.

## Verdicts

The bulletin lists fixed versions; anything older is affected.

| Verdict          | Versions |
|------------------|----------|
| `Fixed`          | 15.x >= 15.84.7, 15.64.x >= 15.64.12 (Win7/8 legacy line), 14.x >= 14.7.48883, 13.x >= 13.2.36233, 16+ |
| `Affected`       | Older 13.x / 14.x / 15.x builds (`FixedIn` column shows the target build) |
| `Affected-NoFix` | 12 and older - no fixed build exists, remove or upgrade to a current major |
| `NotAffected`    | TeamViewer DEX, Frontline, Engage |
| `Unknown`        | Version not readable (zip archives, MSI files, damaged binaries) - review by hand |

Setup files count like any other copy: setup has a "run only" mode that starts
the vulnerable client without installing it.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7
- Elevated session (`#Requires -RunAsAdministrator`)
- Remote scans: WinRM enabled on the targets. Workgroup targets must be in
  the scanning host's `TrustedHosts`; pass `-Credential`.

## Usage

```powershell
# Local computer
.\Scan4TV.ps1

# Every server in a list (one name per line, '#' comments allowed)
.\Scan4TV.ps1 -ListPath .\servers.txt -Verbose

# All servers in Active Directory: preview the list first, then scan
.\Scan4TV.ps1 -ADServers -ListTargets
.\Scan4TV.ps1 -ADServers

# One OU, servers that logged on within 60 days
.\Scan4TV.ps1 -ADServers -SearchBase 'OU=Servers,DC=corp,DC=local' -StaleDays 60

# Two servers, only C: and D:, skipping a backup folder
.\Scan4TV.ps1 -ComputerName SRV01,SRV02 -Drives C,D -ExcludePath 'D:\Backup'

# Workgroup server
.\Scan4TV.ps1 -ComputerName WG-SRV01 -Credential (Get-Credential)

# Bulletin workaround until you can update: preview, then apply
.\Scan4TV.ps1 -ListPath .\servers.txt -StopService -StopProcess -WhatIf
.\Scan4TV.ps1 -ListPath .\servers.txt -StopService -StopProcess
```

## Parameters

| Parameter        | Description                                                  | Default |
|------------------|--------------------------------------------------------------|---------|
| `-ComputerName`  | One or more server names                                     | Local computer |
| `-ListPath`      | Text file with one server name per line (must not be empty)  | - |
| `-ADServers`     | Add every enabled AD computer account with a Server OS (DCs included) | off |
| `-SearchBase`    | OU distinguished name for `-ADServers`                       | Domain root |
| `-Server`        | Domain controller or domain for `-ADServers` (needed from a non-domain host, with `-Credential`) | This computer's domain |
| `-StaleDays`     | Skip AD accounts with no logon for more than N days (0 = off) | 90 |
| `-ListTargets`   | Resolve and list targets with a reason per name; no scan     | off |
| `-Drives`        | Drive letters to walk: `C`, `C:` or `C:\`                    | All fixed drives |
| `-ExcludePath`   | Paths to skip; each excludes itself and everything below it  | none |
| `-ThrottleLimit` | Maximum parallel remote sessions (1-64)                      | 16 |
| `-Credential`    | Credential for remote WinRM sessions                         | Current user |
| `-OutputPath`    | Folder for the CSV report and transcript log                 | `Reports\` next to the script |
| `-StopService`   | Stop **and disable** `TeamViewer*` services with an affected binary | off |
| `-StopProcess`   | Kill running `TeamViewer*` processes with an affected binary (incl. portable/QuickSupport) | off |

`-StopProcess` ends any session that reaches the server through TeamViewer -
including your own. Re-enable the service after updating TeamViewer.

## Output

- `Reports\Scan4TV-<COMPUTER>-<yyyyMMdd-HHmmss-fff>.csv`, UTF-8 with BOM.
  Columns: `ComputerName, Status, Source, Category, Product, Version, Verdict,
  FixedIn, Path, Detail, Action`. One row per target (`Scanned` /
  `NotScanned`) plus one row per hit (`Finding`). Written on every run;
  header only after a script error.
- `Reports\Scan4TV-<COMPUTER>-<yyyyMMdd-HHmmss-fff>.log`: transcript with a
  per-target summary and every hit.
- `Reports\Scan4TV-Targets-<COMPUTER>-<yyyyMMdd-HHmmss-fff>.csv`: written by
  `-ListTargets` and by every `-ADServers` scan. Columns: `Name, Target,
  Source, OperatingSystem, LastLogon, Role, Included, Reason` (Included,
  Included (Local), Stale, Disabled, Duplicate). Skipped names never count as
  "not scanned".
- Names are never reused (`-1`, `-2` ... suffix), so concurrent runs into a
  shared folder never overwrite evidence.

## Exit codes

| Code | Meaning |
|------|---------|
| 0    | Scan complete, no affected TeamViewer found |
| 1    | Scan complete, affected TeamViewer found (see CSV) |
| 2    | A target could not be scanned, or a stop action failed |
| 3    | Script error (invalid input, unexpected failure) |

Highest applicable wins. Parameter binding errors (unknown parameter, wrong
value type) are raised by PowerShell before the script runs and exit 1.

## Author

Tobias Tillstam, Tillnet - <https://tillnet.se> -
<https://github.com/tobiastillstam>

## License

MIT - see [LICENSE](LICENSE).

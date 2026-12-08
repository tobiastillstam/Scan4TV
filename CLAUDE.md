# Scan4TV - project notes

Audit for TeamViewer on Windows Server (AD-joined or workgroup), local or
over WinRM: installed and portable copies, with a per-hit verdict against
security bulletin TV-2026-1017 (CVE-2026-125690, CVSS 10.0).
Single script: `Scan4TV.ps1`.

Test suite: `Tests\Invoke-ScanTests.ps1` (local only, `Tests/` is gitignored).
Test plan: `Tests\TestPlan.md`.

## Conventions

- Follows the Tillnet PowerShell script template (`#Requires`, CmdletBinding
  with SupportsShouldProcess, full `.NOTES`, one flat try/catch/finally).
- ASCII-only source and console; CSV is UTF-8 with BOM.
- Same structure as the sibling Scan-* audit tools (targets, report naming,
  exit codes).

## Design decisions

- Targets: local + WinRM (`-ComputerName`, `-ListPath`, `-Credential`,
  `-ThrottleLimit`). Names meaning this computer run locally, never WinRM.
  Workgroup targets need TrustedHosts + `-Credential` (documented, not set).
- AD discovery (`-ADServers`): ADSI DirectorySearcher, no RSAT module.
  Enabled computer accounts with operatingSystem *Server*, whole current
  domain by default; `-SearchBase` (OU DN) and `-Server` (DC or domain)
  narrow or redirect it; `-Credential` is reused for LDAP when given.
  Domain controllers are included. `-StaleDays 90` (default) skips accounts
  whose lastLogonTimestamp (or whenCreated, if never logged on) is older;
  0 disables. Skipped accounts never cause exit 2. AD names (dNSHostName,
  else Name) merge with `-ComputerName` / `-ListPath`; dedupe matches a short
  name against an FQDN's first label.
- `-ListTargets`: resolve targets only, write
  `Scan4TV-Targets-<COMPUTER>-<stamp>.csv` (Included + Reason per name),
  no scan, exit 0. The targets CSV is also written on every `-ADServers`
  scan as evidence of what was skipped and why.
- Detection sources (all read-only):
  1. Uninstall registry keys: HKLM 64-bit, HKLM WOW6432Node, every loaded
     HKU hive (per-user installs).
  2. Services named `TeamViewer*` (state, start mode, binary path).
  3. Running processes named `TeamViewer*` (path, file version).
  4. File walk of fixed drives for `TeamViewer*.exe`; version from the file's
     FileVersion. Junctions/reparse points are not followed.
- Verdict per hit, version normalized to 3 parts (Major.Minor.Build):
  - 16+                          -> Fixed
  - 15.64.x, x >= 12 (legacy)    -> Fixed
  - 15.x >= 15.84.7              -> Fixed
  - other 15.x                   -> Affected
  - 14.x >= 14.7.48883           -> Fixed, else Affected
  - 13.x >= 13.2.36233           -> Fixed, else Affected
  - 12 and older                 -> Affected-NoFix (no fixed build exists)
  - unreadable / non-numeric     -> Unknown
  - product DEX / Frontline / Engage -> NotAffected (bulletin section 5)
- File categories: QuickSupport (TeamViewerQS*), Installer (*Setup*.exe,
  *.msi), Host (TeamViewer_Host*), Portable (TeamViewerPortable*, or a
  TeamViewer.exe outside every known install folder), Installed (TeamViewer.exe
  inside an Uninstall InstallLocation or service binary folder), Archive
  (TeamViewer*.zip). Helper binaries (TeamViewer_Service.exe, _Desktop, _Note
  ...) are not reported from the walk; services/processes cover them.
- Installers count like any other copy: setup has a "run only" mode that
  starts the vulnerable client without installing.
- Archives and MSI files are listed with verdict Unknown (contents/version
  not inspected) and do not raise exit 1.
- Version comes from FileMajorPart/MinorPart/BuildPart (numeric), not the
  FileVersion string; 0.0.0 counts as Unknown.
- Exit codes 0 clean / 1 affected found / 2 partial / 3 error; highest wins.
  Fixed, Unknown and NotAffected hits are reported but do not raise exit 1.
- CSV holds one summary row per target (Status Scanned/NotScanned) plus one
  row per hit (Status Finding). Error runs (exit 3) write header only.
- Remediation is two named, opt-in switches, gated by ShouldProcess in the
  main scope (so -WhatIf/-Confirm work for remote targets too):
  - `-StopService`: stop + disable `TeamViewer*` services whose binary is
    Affected/Affected-NoFix.
  - `-StopProcess`: kill running `TeamViewer*` processes whose binary is
    Affected/Affected-NoFix (also portable/QuickSupport). Re-checks the PID's
    path before killing. Warning: kills any session coming in via TeamViewer.
  Scan first, remediate second (second Invoke-Command per affected host).
  Any failed action raises exit 2. Findings still raise exit 1 afterwards.
  ConfirmImpact Medium, so non-interactive runs do not hang on a prompt.
- Report + transcript are written on every run (also -WhatIf and errors).
  A failed or incomplete report write forces exit 3 (never a silent 0).

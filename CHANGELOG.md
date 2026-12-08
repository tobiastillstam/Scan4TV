# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-08

### Added
- `-ADServers`: discover every enabled server computer account in Active
  Directory (ADSI, no RSAT module) and scan them over WinRM. Domain
  controllers included. `-SearchBase` limits it to an OU, `-Server` targets
  a specific DC or domain; `-Credential` is reused for the LDAP bind.
- `-StaleDays` (default 90): skip AD accounts with no recent logon
  (lastLogonTimestamp, or whenCreated when never logged on); 0 disables.
- `-ListTargets`: resolve and list targets without scanning.
- `Scan4TV-Targets-<COMPUTER>-<stamp>.csv` with a reason per name
  (Included, Stale, Disabled, Duplicate), also written on every
  `-ADServers` scan.

### Changed
- Targets from `-ListPath`, `-ComputerName` and AD are deduplicated across
  sources; a short name matches an FQDN's first label.

## [0.1.0] - 2026-12-08

### Added
- `Scan4TV.ps1`: audit for TeamViewer on Windows Server, local or over WinRM.
- Detection from uninstall registry (HKLM, WOW6432Node, HKEY_USERS), services,
  running processes and a full-drive file walk (installed, portable,
  QuickSupport, Host, setup/MSI files and zip archives).
- Per-hit verdict against bulletin TV-2026-1017 (CVE-2026-125690):
  Affected, Affected-NoFix, Fixed, NotAffected, Unknown, with the fixed build.
- `-StopService` (stop + disable) and `-StopProcess` (kill) for affected
  copies, gated by `-WhatIf` / `-Confirm`.
- CSV report (UTF-8 with BOM) and transcript on every run; exit codes
  0 clean / 1 affected / 2 partial / 3 error (incl. a report that could
  not be written).

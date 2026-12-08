# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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

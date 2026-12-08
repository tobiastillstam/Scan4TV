#Requires -Version 5.1
#Requires -RunAsAdministrator

<#
.SYNOPSIS
    Audits Windows servers for TeamViewer (installed and portable) and flags versions affected by TV-2026-1017.

.DESCRIPTION
    Searches each target for TeamViewer and rates every copy against TeamViewer security
    bulletin TV-2026-1017 (CVE-2026-125690, CVSS 10.0, remote code execution):
      1. Installed programs: uninstall registry (HKLM, WOW6432Node and every loaded user
         hive under HKEY_USERS) whose DisplayName starts with TeamViewer
      2. Services named TeamViewer* (state, start mode, version of the service binary)
      3. Running processes named TeamViewer* (version of the executable)
      4. Files on all fixed drives (or -Drives): TeamViewer.exe, TeamViewerQS*.exe,
         TeamViewer_Host*.exe, TeamViewerPortable*.exe, TeamViewer*Setup*.exe,
         TeamViewer*.msi and TeamViewer*.zip. The version is read from the file itself.

    Verdicts (bulletin lists fixed versions; anything older is affected):
      Fixed          15.x >= 15.84.7, 15.64.x >= 15.64.12 (Win7/8 legacy line),
                     14.x >= 14.7.48883, 13.x >= 13.2.36233, 16 and later
      Affected       older 13.x / 14.x / 15.x builds
      Affected-NoFix 12 and older (no fixed build published)
      NotAffected    TeamViewer DEX, Frontline and Engage (bulletin section 5)
      Unknown        version not readable (archives, MSI files, damaged binaries)

    Runs locally by default. With -ComputerName, -ListPath or -ADServers it runs remotely
    over WinRM. -ADServers reads every enabled server computer account from Active
    Directory (ADSI, no RSAT module needed), skips stale accounts (-StaleDays) and merges
    the result with the other target sources. -ListTargets shows the resolved target list
    with a reason per name and does not scan.
    Names that refer to this computer (localhost, ., 127.0.0.1, ::1, its own short or
    DNS name) are scanned locally instead of over WinRM.

    The scan is read-only. Two opt-in switches apply the bulletin's workaround (stop
    TeamViewer until it is updated); both honour -WhatIf and -Confirm:
      -StopService  stops and disables TeamViewer* services with an affected binary
      -StopProcess  kills running TeamViewer* processes with an affected binary

    Exit codes (highest applicable wins: 3 > 2 > 1 > 0):
      0 = Scan complete, no affected TeamViewer found
      1 = Scan complete, affected TeamViewer found (see CSV)
      2 = One or more targets could not be scanned, or a stop action failed
      3 = Script error (invalid input, unexpected failure, report could not be written)

.PARAMETER ComputerName
    One or more server names. Default: the local computer.

.PARAMETER ListPath
    Path to a text file with one server name per line. Blank lines and text after # are ignored.
    The file must contain at least one name.

.PARAMETER ADServers
    Add every enabled computer account in Active Directory whose operating system contains
    "Server" (domain controllers included). Default scope: the whole current domain.

.PARAMETER SearchBase
    Distinguished name of the OU to search with -ADServers, for example
    'OU=Servers,DC=corp,DC=local'. Default: the domain root.

.PARAMETER Server
    Domain controller or domain name to query with -ADServers. Default: the domain of this
    computer. Needed (with -Credential) when the scanning host is not domain-joined.

.PARAMETER StaleDays
    With -ADServers, skip accounts whose last logon (lastLogonTimestamp, or creation date
    when it never logged on) is older than this many days. 0 = no filter. Default: 90.
    lastLogonTimestamp can lag up to 14 days, so keep this well above 14.

.PARAMETER ListTargets
    Resolve the targets (AD, list, names), write them to Scan4TV-Targets-<COMPUTER>-<stamp>.csv
    with a reason per name, and stop without scanning. Exit code 0 unless input is invalid.

.PARAMETER Drives
    Drive letters to scan for files, as C, C: or C:\. Default: all fixed drives.

.PARAMETER ExcludePath
    Paths to skip during the file scan, for example D:\Backup. A path excludes itself and
    everything below it (D:\Backup does not exclude D:\Backup2).

.PARAMETER ThrottleLimit
    Maximum number of parallel remote sessions, 1-64. Default: 16.

.PARAMETER Credential
    Credential for the remote WinRM sessions. Default: the current user. Not used for a local scan.

.PARAMETER OutputPath
    Folder for the CSV report and transcript log. Default: a 'Reports' folder next to the
    script, or under the current directory when the script path is unavailable.

.PARAMETER StopService
    Stop and disable every TeamViewer* service whose binary is Affected or Affected-NoFix.
    Re-enable the service after updating TeamViewer.

.PARAMETER StopProcess
    Kill every running TeamViewer* process whose executable is Affected or Affected-NoFix,
    including portable and QuickSupport copies. This ends any session that reaches the
    server through TeamViewer - possibly your own.

.EXAMPLE
    .\Scan4TV.ps1

    Scans the local computer and writes the report to .\Reports.

.EXAMPLE
    .\Scan4TV.ps1 -ListPath .\servers.txt -Verbose

    Scans every server in servers.txt and shows progress.

.EXAMPLE
    .\Scan4TV.ps1 -ADServers -ListTargets

    Lists every server Active Directory knows about, with included / stale / disabled per name.

.EXAMPLE
    .\Scan4TV.ps1 -ADServers -SearchBase 'OU=Servers,DC=corp,DC=local' -StaleDays 60

    Scans every server in one OU that logged on within the last 60 days.

.EXAMPLE
    .\Scan4TV.ps1 -ComputerName SRV01,SRV02 -Drives C,D -ExcludePath 'D:\Backup'

    Scans two servers, only C: and D:, and skips D:\Backup.

.EXAMPLE
    .\Scan4TV.ps1 -ListPath .\servers.txt -StopService -StopProcess -WhatIf

    Shows which services would be stopped and disabled and which processes would be killed.

.EXAMPLE
    .\Scan4TV.ps1 -ComputerName WG-SRV01 -Credential (Get-Credential); "Exit code: $LASTEXITCODE"

    Scans a workgroup server (TrustedHosts must list it) and shows the exit code.

.NOTES
    Author        : Tobias Tillstam, Tillnet
    Webpage       : https://tillnet.se
    GitHub        : https://github.com/tobiastillstam
    License       : MIT
    Version       : 0.2.0
    Date Created  : 2026-12-08
    Last Modified : 2026-12-08

    Change Log
    ----------
    0.1.0 (2026-12-08) - Initial release.
    0.2.0 (2026-12-08) - AD discovery (-ADServers, -SearchBase, -Server, -StaleDays),
                         -ListTargets and targets CSV, cross-source target dedupe.

    Operational notes:
    - Source: https://www.teamviewer.com/en/resources/trust-center/security-bulletins/tv-2026-1017/
    - Output: <OutputPath>\Scan4TV-<COMPUTER>-<yyyyMMdd-HHmmss-fff>.csv and .log, where
      COMPUTER is the host running the scan. The CSV name is reserved atomically; if it is
      taken, -1, -2 ... is appended, so a run never overwrites earlier evidence.
    - CSV columns: ComputerName, Status, Source, Category, Product, Version, Verdict,
      FixedIn, Path, Detail, Action. One row per target (Status Scanned / NotScanned) and
      one row per hit (Status Finding). An error run (exit 3) writes the header only.
      UTF-8 with BOM so non-ASCII paths survive and Excel opens it correctly.
    - File categories: Installed (TeamViewer.exe in a registered install folder or service
      folder), Portable (any other TeamViewer.exe, TeamViewerPortable*.exe), QuickSupport,
      Host, Installer (setup .exe and .msi; setup has a "run only" mode, so an affected
      setup file counts as affected), Archive (.zip, contents not inspected).
      Helper binaries (TeamViewer_Service.exe, TeamViewer_Desktop.exe ...) are covered by
      the service and process checks and not listed from the file walk.
    - A full walk of every fixed drive can take a long time on large file servers;
      narrow it with -Drives and -ExcludePath. Junctions, symlinks and mount points are
      not followed. Folders that cannot be read are counted per target (see the log, and
      -Verbose for the paths). They do not change the exit code.
    - -StopService / -StopProcess run after the scan, per target, with one ShouldProcess
      prompt per service or process. A process is only killed if its PID still runs the
      same executable. Findings still give exit 1 after a stop; a failed stop gives exit 2.
    - Workgroup targets: add them to WinRM TrustedHosts and pass -Credential.
    - -ADServers: every -ADServers run also writes Scan4TV-Targets-<COMPUTER>-<stamp>.csv
      (Name, Target, Source, OperatingSystem, LastLogon, Role, Included, Reason), so the
      skipped stale / disabled / duplicate names are on record. Skipped names are never
      counted as "not scanned". A short name and an FQDN with the same first label are
      treated as one server. -Credential is also used for the LDAP bind when given.
    - Parameter binding errors (unknown parameter name, value of the wrong type) are raised
      by PowerShell before the script runs and exit with code 1, not 3.
#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    # One or more server names to scan. Default: the local computer.
    [Parameter(Mandatory = $false)]
    [string[]]$ComputerName,

    # Text file with one server name per line; blank lines and text after # are ignored.
    [Parameter(Mandatory = $false)]
    [string]$ListPath,

    # Add every enabled server computer account from Active Directory.
    [Parameter(Mandatory = $false)]
    [switch]$ADServers,

    # OU distinguished name to search with -ADServers. Default: domain root.
    [Parameter(Mandatory = $false)]
    [string]$SearchBase,

    # Domain controller or domain to query with -ADServers. Default: this computer's domain.
    [Parameter(Mandatory = $false)]
    [string]$Server,

    # Skip AD accounts with no logon for more than this many days (0 = no filter).
    [Parameter(Mandatory = $false)]
    [int]$StaleDays = 90,

    # Resolve and list the targets only; no scan.
    [Parameter(Mandatory = $false)]
    [switch]$ListTargets,

    # Drive letters to walk (C, C: or C:\). Default: all fixed drives on each target.
    [Parameter(Mandatory = $false)]
    [string[]]$Drives,

    # Paths to skip during the file walk; each excludes itself and everything below it.
    [Parameter(Mandatory = $false)]
    [string[]]$ExcludePath = @(),

    # Maximum number of parallel remote sessions (1-64).
    [Parameter(Mandatory = $false)]
    [int]$ThrottleLimit = 16,

    # Credential for remote WinRM sessions. Default: the current user.
    [Parameter(Mandatory = $false)]
    [System.Management.Automation.PSCredential]$Credential,

    # Folder for the CSV report and transcript log. Default: <script folder>\Reports.
    [Parameter(Mandatory = $false)]
    [string]$OutputPath,

    # Stop and disable TeamViewer* services whose binary is affected.
    [Parameter(Mandatory = $false)]
    [switch]$StopService,

    # Kill running TeamViewer* processes whose executable is affected.
    [Parameter(Mandatory = $false)]
    [switch]$StopProcess
)

# -------------------------------------------------------------------------
# Scan block (runs on each target, locally or via Invoke-Command)
# -------------------------------------------------------------------------
# Emits one 'Finding' record per hit, then exactly one 'Status' record. A target
# without a Status record was not scanned.
$ScanBlock = {
    param(
        [string[]]$Drives,
        [string[]]$ExcludePath,
        [string]$VerbosePref = 'SilentlyContinue'
    )

    $VerbosePreference = $VerbosePref
    $ignoreCase   = [System.StringComparison]::OrdinalIgnoreCase
    $findings     = New-Object System.Collections.Generic.List[object]
    $warnings     = New-Object System.Collections.Generic.List[string]
    $installDirs  = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $accessErrors = 0
    $drivesDone   = 0
    $excludes     = @($ExcludePath | Where-Object { $_ } | ForEach-Object { $_.Trim().TrimEnd('\') })

    function Get-TVVerdict {
        # Rates a TeamViewer version against TV-2026-1017. Returns Version (Major.Minor.Build
        # or '' when unreadable), Verdict and FixedIn (the fixed build for that line).
        param([string]$Version, [string]$Product)
        $norm = ''
        $m = [regex]::Match([string]$Version, '^\s*(\d+)\s*[.,]\s*(\d+)\s*[.,]\s*(\d+)')
        if ($m.Success) {
            $maj = [long]$m.Groups[1].Value; $min = [long]$m.Groups[2].Value; $bld = [long]$m.Groups[3].Value
            if ($maj -ne 0 -or $min -ne 0 -or $bld -ne 0) { $norm = '{0}.{1}.{2}' -f $maj, $min, $bld }
        }
        $verdict = 'Unknown'; $fixedIn = ''
        if ([string]$Product -match '\b(DEX|Frontline|Engage)\b') { $verdict = 'NotAffected' }
        elseif ($norm) {
            $v = [version]$norm
            if ($maj -ge 16) { $verdict = 'Fixed' }
            elseif ($maj -eq 15 -and $min -eq 64) {
                if ($v -ge [version]'15.64.12') { $verdict = 'Fixed' } else { $verdict = 'Affected'; $fixedIn = '15.64.12' }
            }
            elseif ($maj -eq 15) {
                if ($v -ge [version]'15.84.7') { $verdict = 'Fixed' } else { $verdict = 'Affected'; $fixedIn = '15.84.7' }
            }
            elseif ($maj -eq 14) {
                if ($v -ge [version]'14.7.48883') { $verdict = 'Fixed' } else { $verdict = 'Affected'; $fixedIn = '14.7.48883' }
            }
            elseif ($maj -eq 13) {
                if ($v -ge [version]'13.2.36233') { $verdict = 'Fixed' } else { $verdict = 'Affected'; $fixedIn = '13.2.36233' }
            }
            else { $verdict = 'Affected-NoFix'; $fixedIn = 'none' }
        }
        [pscustomobject]@{ Version = $norm; Verdict = $verdict; FixedIn = $fixedIn }
    }

    function Get-ExeInfo {
        # Numeric file version (Major.Minor.Build) and product name; empty when unreadable
        param([string]$Path)
        $info = [pscustomobject]@{ Version = ''; Product = '' }
        if (-not $Path -or -not [System.IO.File]::Exists($Path)) { return $info }
        try {
            $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($Path)
            $info.Version = '{0}.{1}.{2}' -f $vi.FileMajorPart, $vi.FileMinorPart, $vi.FileBuildPart
            $info.Product = [string]$vi.ProductName
        }
        catch { Write-Verbose "Cannot read version: $Path - $($_.Exception.Message)" }
        return $info
    }

    function Add-Finding {
        param($Source, $Category, $Product, $Version, $Path, $Detail, $ProcessId = 0, $ServiceName = '')
        $v = Get-TVVerdict -Version $Version -Product $Product
        $findings.Add([pscustomobject]@{
            RecordType   = 'Finding'
            ComputerName = $env:COMPUTERNAME
            Status       = 'Finding'
            Source       = $Source
            Category     = $Category
            Product      = [string]$Product
            Version      = $v.Version
            Verdict      = $v.Verdict
            FixedIn      = $v.FixedIn
            Path         = [string]$Path
            Detail       = [string]$Detail
            Action       = ''
            ProcessId    = [int]$ProcessId
            ServiceName  = [string]$ServiceName
        })
    }

    function Test-Excluded {
        param([string]$FullName)
        foreach ($ex in $excludes) {
            if ($FullName.Equals($ex, $ignoreCase) -or $FullName.StartsWith($ex + '\', $ignoreCase)) { return $true }
        }
        return $false
    }

    function Get-ServiceExePath {
        # Executable from a Win32_Service PathName ("C:\x\a.exe" -arg or C:\x\a.exe -arg)
        param([string]$PathName)
        $p = ([string]$PathName).Trim()
        if (-not $p) { return '' }
        if ($p.StartsWith('"')) {
            $end = $p.IndexOf('"', 1)
            if ($end -gt 1) { return $p.Substring(1, $end - 1) }
            return $p.Trim('"')
        }
        $i = $p.IndexOf('.exe', $ignoreCase)
        if ($i -ge 0) { return $p.Substring(0, $i + 4) }
        return $p
    }

    function Add-InstallDir {
        param([string]$Dir)
        if ($Dir) { [void]$installDirs.Add($Dir.Trim().Trim('"').TrimEnd('\')) }
    }

    foreach ($pf in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) {
        if ($pf) { Add-InstallDir (Join-Path $pf 'TeamViewer') }
    }

    # --- 1. Installed programs ----------------------------------------------
    $uninstallKeys = @(
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'Registry::HKEY_USERS\*\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    Get-ItemProperty -Path $uninstallKeys -ErrorAction SilentlyContinue |
        Where-Object { [string]$_.DisplayName -like 'TeamViewer*' } |
        ForEach-Object {
            $location = $_.PSPath -replace '^Microsoft\.PowerShell\.Core\\Registry::', ''
            $detail   = "InstallLocation=$($_.InstallLocation)"
            if (-not (Get-TVVerdict -Version $_.DisplayVersion -Product '').Version -and $_.DisplayVersion) { $detail += " RawVersion=$($_.DisplayVersion)" }
            Add-InstallDir ([string]$_.InstallLocation)
            Add-Finding -Source 'Registry' -Category 'Installed' -Product $_.DisplayName -Version ([string]$_.DisplayVersion) -Path $location -Detail $detail
        }

    # --- 2. Services --------------------------------------------------------
    foreach ($svc in @(Get-CimInstance -ClassName Win32_Service -Filter "Name LIKE 'TeamViewer%'" -ErrorAction SilentlyContinue)) {
        $exe  = Get-ServiceExePath -PathName $svc.PathName
        $info = Get-ExeInfo -Path $exe
        if ($exe) { Add-InstallDir ([System.IO.Path]::GetDirectoryName($exe)) }
        Add-Finding -Source 'Service' -Category 'Service' -Product $svc.Name -Version $info.Version -Path $exe `
            -Detail ("State={0} StartMode={1} DisplayName={2}" -f $svc.State, $svc.StartMode, $svc.DisplayName) -ServiceName $svc.Name
    }

    # --- 3. Processes -------------------------------------------------------
    foreach ($proc in @(Get-CimInstance -ClassName Win32_Process -Filter "Name LIKE 'TeamViewer%'" -ErrorAction SilentlyContinue)) {
        $info = Get-ExeInfo -Path $proc.ExecutablePath
        Add-Finding -Source 'Process' -Category 'Process' -Product $proc.Name -Version $info.Version -Path $proc.ExecutablePath `
            -Detail ("PID {0}" -f $proc.ProcessId) -ProcessId $proc.ProcessId
    }

    # --- 4. File walk -------------------------------------------------------
    if (-not ($Drives | Where-Object { $_ })) {
        $Drives = @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction SilentlyContinue |
            ForEach-Object { $_.DeviceID.Substring(0, 1) })
        if (-not $Drives) { $warnings.Add('No fixed drives could be enumerated (Win32_LogicalDisk)') }
    }
    $dirFlag     = [System.IO.FileAttributes]::Directory
    $reparseFlag = [System.IO.FileAttributes]::ReparsePoint
    foreach ($d in $Drives) {
        $root = "$($d.Trim().Substring(0, 1).ToUpper()):\"
        if (-not [System.IO.Directory]::Exists($root)) { $warnings.Add("Drive not found: $root"); continue }
        $drivesDone++
        if (Test-Excluded -FullName $root) { Write-Verbose "Excluded drive: $root"; continue }
        Write-Verbose "Walking $root on $env:COMPUTERNAME"
        $stack = New-Object System.Collections.Generic.Stack[System.IO.DirectoryInfo]
        $stack.Push((New-Object System.IO.DirectoryInfo -ArgumentList $root))
        while ($stack.Count -gt 0) {
            $dir = $stack.Pop()
            try { $entries = $dir.GetFileSystemInfos() }
            catch {
                $accessErrors++
                Write-Verbose "Cannot read: $($dir.FullName) - $($_.Exception.Message)"
                continue
            }
            foreach ($e in $entries) {
                $isDir = ($e.Attributes -band $dirFlag) -ne 0
                if ($isDir) {
                    # Junctions, symlinks and mount points are not followed (loops, double counting)
                    if (($e.Attributes -band $reparseFlag) -eq 0 -and ($excludes.Count -eq 0 -or -not (Test-Excluded -FullName $e.FullName))) { $stack.Push($e) }
                    continue
                }
                $name = $e.Name
                if (-not $name.StartsWith('TeamViewer', $ignoreCase)) { continue }
                if ($excludes.Count -gt 0 -and (Test-Excluded -FullName $e.FullName)) { continue }
                $category = ''
                if     ($name -match '\.zip$')                      { $category = 'Archive' }
                elseif ($name -match '\.msi$')                      { $category = 'Installer' }
                elseif ($name -notmatch '\.exe$')                   { continue }
                elseif ($name -match 'Setup')                       { $category = 'Installer' }
                elseif ($name -match '^TeamViewerQS')               { $category = 'QuickSupport' }
                elseif ($name -match '^TeamViewer_Host')            { $category = 'Host' }
                elseif ($name -match '^TeamViewerPortable')         { $category = 'Portable' }
                elseif ($name -match '^TeamViewer\.exe$') {
                    $category = if ($installDirs.Contains($e.DirectoryName.TrimEnd('\'))) { 'Installed' } else { 'Portable' }
                }
                else { continue }                                   # helper binaries
                if ($category -eq 'Archive' -or $name -match '\.msi$') {
                    Add-Finding -Source 'File' -Category $category -Product '' -Version '' -Path $e.FullName -Detail 'Contents/version not inspected'
                }
                else {
                    $info = Get-ExeInfo -Path $e.FullName
                    Add-Finding -Source 'File' -Category $category -Product $info.Product -Version $info.Version -Path $e.FullName -Detail ("Size={0}" -f $e.Length)
                }
            }
        }
    }

    # --- Emit ---------------------------------------------------------------
    foreach ($f in $findings) { $f }
    [pscustomobject]@{
        RecordType   = 'Status'
        ComputerName = $env:COMPUTERNAME
        Complete     = ($drivesDone -gt 0)
        Findings     = $findings.Count
        Affected     = @($findings | Where-Object { $_.Verdict -like 'Affected*' }).Count
        AccessErrors = $accessErrors
        Warnings     = ($warnings -join '; ')
    }
}

# -------------------------------------------------------------------------
# Remediation block (runs on a target, only for actions ShouldProcess approved)
# -------------------------------------------------------------------------
$RemediateBlock = {
    param(
        [string[]]$ServiceNames,
        [int[]]$ProcessIds,
        [string[]]$ProcessPaths
    )
    foreach ($n in @($ServiceNames | Where-Object { $_ })) {
        $action = 'Stopped+Disabled'
        # Disable first: if the stop fails the service still will not come back at boot
        try {
            Set-Service -Name $n -StartupType Disabled -ErrorAction Stop -WhatIf:$false -Confirm:$false
            Stop-Service -Name $n -Force -ErrorAction Stop -WarningAction SilentlyContinue -WhatIf:$false -Confirm:$false
        }
        catch { $action = "Failed: $($_.Exception.Message)" }
        [pscustomobject]@{ Kind = 'Service'; Key = $n; Action = $action }
    }
    for ($i = 0; $i -lt @($ProcessIds).Count; $i++) {
        $procId = $ProcessIds[$i]
        $cur    = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId=$procId" -ErrorAction SilentlyContinue
        if (-not $cur) { $action = 'Not running (already stopped)' }
        elseif ([string]$cur.ExecutablePath -ne [string]$ProcessPaths[$i]) { $action = 'Skipped: PID now runs another executable' }
        else {
            $action = 'Killed'
            try { Stop-Process -Id $procId -Force -ErrorAction Stop -WhatIf:$false -Confirm:$false }
            catch { $action = "Failed: $($_.Exception.Message)" }
        }
        [pscustomobject]@{ Kind = 'Process'; Key = [string]$procId; Action = $action }
    }
}

# -------------------------------------------------------------------------
# Helpers
# -------------------------------------------------------------------------
function New-ReportBaseName {
    # Reserves <Prefix>.csv (or <Prefix>-1.csv, -2 ...) by creating it with CreateNew, which
    # fails if the file exists - so concurrent runs into one folder never share a name.
    param([string]$Folder, [string]$Prefix)
    for ($n = 0; $n -lt 1000; $n++) {
        $name = if ($n -eq 0) { $Prefix } else { "$Prefix-$n" }
        $csv  = Join-Path $Folder "$name.csv"
        if ([System.IO.File]::Exists($csv) -or [System.IO.File]::Exists((Join-Path $Folder "$name.log"))) { continue }
        try {
            [System.IO.File]::Open($csv, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write).Dispose()
            return $name
        }
        catch [System.IO.IOException] {
            # Taken by a concurrent run between the check and the create; try the next suffix
        }
    }
    throw "No free report name for '$Prefix' in $Folder"
}

function Get-ADTargetVerdict {
    # Decides whether one AD computer record becomes a scan target. Record properties:
    # Name, DnsHostName, OperatingSystem, UserAccountControl, LastLogonTimestamp (FileTime),
    # WhenCreated. Disabled wins over stale; stale = older than StaleDays (0 = no filter).
    param($Record, [datetime]$Now, [int]$StaleDays)
    $uac    = [int]$Record.UserAccountControl
    $target = if ($Record.DnsHostName) { [string]$Record.DnsHostName } else { [string]$Record.Name }
    $role   = if ($uac -band 0x2000) { 'DomainController' } else { 'Server' }   # SERVER_TRUST_ACCOUNT
    $last   = $null
    if ($Record.LastLogonTimestamp) { $last = [datetime]::FromFileTimeUtc([long]$Record.LastLogonTimestamp) }
    $reason = 'Included'
    if ($uac -band 0x2) { $reason = 'Disabled' }                                 # ACCOUNTDISABLE
    elseif ($StaleDays -gt 0) {
        $limit = $Now.ToUniversalTime().AddDays(-$StaleDays)
        if ($last) { if ($last -lt $limit) { $reason = 'Stale' } }
        elseif ($Record.WhenCreated -and ([datetime]$Record.WhenCreated).ToUniversalTime() -lt $limit) { $reason = 'Stale (never logged on)' }
    }
    [pscustomobject]@{
        Name            = [string]$Record.Name
        Target          = $target
        Source          = 'AD'
        OperatingSystem = [string]$Record.OperatingSystem
        LastLogon       = $(if ($last) { $last.ToString('yyyy-MM-dd') } else { '' })
        Role            = $role
        Included        = ($reason -eq 'Included')
        Reason          = $reason
    }
}

function Get-ADServerRecord {
    # Reads computer accounts whose operatingSystem contains "Server" via ADSI (paged).
    # Throws with an 'Active Directory' message when AD cannot be reached.
    param([string]$SearchBase, [string]$Server, [System.Management.Automation.PSCredential]$Credential)
    if (-not $Server -and -not (Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain) {
        throw 'Active Directory: this computer is not domain-joined. Use -Server <domain or DC> (with -Credential) to query a domain.'
    }
    $prefix = if ($Server) { "LDAP://$Server/" } else { 'LDAP://' }
    try {
        $newEntry = {
            param([string]$Path)
            if ($Credential) { New-Object System.DirectoryServices.DirectoryEntry -ArgumentList $Path, $Credential.UserName, $Credential.GetNetworkCredential().Password }
            else { New-Object System.DirectoryServices.DirectoryEntry -ArgumentList $Path }
        }
        if (-not $SearchBase) { $SearchBase = [string](& $newEntry "${prefix}RootDSE").Properties['defaultNamingContext'][0] }
        $searcher = New-Object System.DirectoryServices.DirectorySearcher -ArgumentList (& $newEntry "$prefix$SearchBase")
        $searcher.Filter   = '(&(objectCategory=computer)(operatingSystem=*Server*))'
        $searcher.PageSize = 1000
        foreach ($p in 'name', 'dnshostname', 'operatingsystem', 'useraccountcontrol', 'lastlogontimestamp', 'whencreated') { [void]$searcher.PropertiesToLoad.Add($p) }
        $results = $searcher.FindAll()
        $records = foreach ($r in $results) {
            $pr = $r.Properties
            [pscustomobject]@{
                Name               = [string]($pr['name'] | Select-Object -First 1)
                DnsHostName        = [string]($pr['dnshostname'] | Select-Object -First 1)
                OperatingSystem    = [string]($pr['operatingsystem'] | Select-Object -First 1)
                UserAccountControl = [int]($pr['useraccountcontrol'] | Select-Object -First 1)
                LastLogonTimestamp = ($pr['lastlogontimestamp'] | Select-Object -First 1)
                WhenCreated        = ($pr['whencreated'] | Select-Object -First 1)
            }
        }
        $results.Dispose()
        Write-Verbose ("AD: {0} server account(s) under {1}{2}" -f @($records).Count, $prefix, $SearchBase)
        $records                                  # unrolled: one pipeline object per record
    }
    catch { throw "Active Directory query failed ($prefix$SearchBase): $($_.Exception.Message)" }
}

function Resolve-ADTargetRows {
    # One target row per AD record, sorted by target. Flattens nested arrays, so the shape
    # of the query output can never turn a whole record set into one "record".
    param([object[]]$Records, [datetime]$Now, [int]$StaleDays)
    @($Records | ForEach-Object { $_ }) | Where-Object { $null -ne $_ } |
        ForEach-Object { Get-ADTargetVerdict -Record $_ -Now $Now -StaleDays $StaleDays } |
        Sort-Object -Property Target
}

function Test-DuplicateTarget {
    # True when Name is already in Accepted: same name, or a short name matching the first
    # label of an FQDN (SRV01 = srv01.corp.local). Two FQDNs are compared in full.
    param([string]$Name, [System.Collections.Generic.List[string]]$Accepted)
    $ic    = [System.StringComparison]::OrdinalIgnoreCase
    $short = $Name.Split('.')[0]
    foreach ($a in $Accepted) {
        if ($a.Equals($Name, $ic)) { return $true }
        if ((-not $a.Contains('.') -or -not $Name.Contains('.')) -and $a.Split('.')[0].Equals($short, $ic)) { return $true }
    }
    return $false
}

# -------------------------------------------------------------------------
# Begin script body
# -------------------------------------------------------------------------

Write-Verbose "Starting $($MyInvocation.MyCommand.Name)"

$exitCode          = 3
$transcriptStarted = $false
$csvPath           = $null
$logPath           = $null
$columns           = 'ComputerName', 'Status', 'Source', 'Category', 'Product', 'Version', 'Verdict', 'FixedIn', 'Path', 'Detail', 'Action'
$csvHeader         = '"' + ($columns -join '","') + '"'
$csvEncoding       = if ($PSVersionTable.PSVersion.Major -ge 6) { 'utf8BOM' } else { 'UTF8' }
$targetsCsvPath    = $null
$targetRows        = New-Object System.Collections.Generic.List[object]
$targetColumns     = 'Name', 'Target', 'Source', 'OperatingSystem', 'LastLogon', 'Role', 'Included', 'Reason'
$allFindings       = New-Object System.Collections.Generic.List[object]
$statusRows        = New-Object System.Collections.Generic.List[object]
$failed            = New-Object System.Collections.Generic.List[string]
$actionFailures    = 0
$scannedCount      = 0

try {
    # --- Output paths and transcript -------------------------------------
    # Report files are audit evidence, not state changes: written even under -WhatIf / -Confirm.
    if (-not $OutputPath) {
        $baseDir    = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
        $OutputPath = Join-Path $baseDir 'Reports'
    }
    if (-not (Test-Path -LiteralPath $OutputPath -PathType Container)) {
        New-Item -ItemType Directory -Path $OutputPath -Force -WhatIf:$false -Confirm:$false -ErrorAction Stop | Out-Null
    }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss-fff'
    if ($ListTargets) {
        # Target listing only: the targets CSV is the evidence file, no scan report
        $baseName       = New-ReportBaseName -Folder $OutputPath -Prefix "Scan4TV-Targets-$env:COMPUTERNAME-$stamp"
        $targetsCsvPath = Join-Path $OutputPath "$baseName.csv"
    }
    else {
        $baseName = New-ReportBaseName -Folder $OutputPath -Prefix "Scan4TV-$env:COMPUTERNAME-$stamp"
        $csvPath  = Join-Path $OutputPath "$baseName.csv"
    }
    $logPath  = Join-Path $OutputPath "$baseName.log"
    Start-Transcript -LiteralPath $logPath -Force -WhatIf:$false -Confirm:$false -ErrorAction Stop | Out-Null
    $transcriptStarted = $true
    Write-Host '=== start ==='
    Write-Verbose "Scan4TV 0.1.0 on $env:COMPUTERNAME as $([Environment]::UserDomainName)\$([Environment]::UserName)"
    if ($WhatIfPreference -and -not ($StopService -or $StopProcess)) { Write-Host 'Read-only scan: -WhatIf has no effect; the report and log are still written.' }

    # --- Input validation ------------------------------------------------
    # powershell.exe -File passes "A,B" as one string; names and drive letters never hold commas
    $ComputerName = @($ComputerName | ForEach-Object { ([string]$_) -split ',' } | Where-Object { $_.Trim() })
    $Drives       = @($Drives | ForEach-Object { ([string]$_) -split ',' } | Where-Object { $_.Trim() })
    if ($ThrottleLimit -lt 1 -or $ThrottleLimit -gt 64) { throw "ThrottleLimit must be 1-64, got $ThrottleLimit" }
    if ($StaleDays -lt 0) { throw "StaleDays must be 0 or more, got $StaleDays" }
    if (-not $ADServers -and ($SearchBase -or $Server)) { throw '-SearchBase and -Server only apply together with -ADServers' }
    foreach ($d in $Drives) {
        if ([string]$d -notmatch '^\s*[A-Za-z](:\\?)?\s*$') { throw "Invalid drive '$d'. Use a letter such as C, C: or C:\" }
    }
    # C, C: and c are the same drive: walk it once
    $Drives = @($Drives | ForEach-Object { $_.Trim().Substring(0, 1).ToUpper() } | Select-Object -Unique)

    # --- Resolve target list ---------------------------------------------
    Write-Verbose '--- Resolving target list ---'
    # Candidates in order: ListPath, ComputerName, AD. Each becomes one target row.
    $candidates = New-Object System.Collections.Generic.List[object]
    $newRow = { param($n, $src) [pscustomobject]@{ Name = $n; Target = $n; Source = $src; OperatingSystem = ''; LastLogon = ''; Role = ''; Included = $true; Reason = 'Included' } }
    if ($PSBoundParameters.ContainsKey('ListPath')) {
        if (-not $ListPath -or -not (Test-Path -LiteralPath $ListPath -PathType Leaf)) { throw "ListPath not found: $ListPath" }
        $fromList = @(Get-Content -LiteralPath $ListPath -ErrorAction Stop |
            ForEach-Object { ($_ -replace '#.*$', '').Trim() } |
            Where-Object { $_ })
        if ($fromList.Count -eq 0) { throw "ListPath contains no target names: $ListPath" }
        foreach ($n in $fromList) { $candidates.Add((& $newRow $n 'ListPath')) }
    }
    foreach ($n in @($ComputerName | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ })) { $candidates.Add((& $newRow $n 'ComputerName')) }
    if ($ADServers) {
        $now = [datetime]::UtcNow
        $adRecords = @(Get-ADServerRecord -SearchBase $SearchBase -Server $Server -Credential $Credential)
        $adRows    = @(Resolve-ADTargetRows -Records $adRecords -Now $now -StaleDays $StaleDays)
        foreach ($row in $adRows) { $candidates.Add($row) }
        Write-Host ("AD: {0} server account(s), {1} included, {2} stale, {3} disabled (StaleDays {4})" -f $adRows.Count,
            @($adRows | Where-Object { $_.Included }).Count, @($adRows | Where-Object { $_.Reason -like 'Stale*' }).Count,
            @($adRows | Where-Object { $_.Reason -eq 'Disabled' }).Count, $StaleDays)
        if (-not $ListTargets) {
            $tName          = New-ReportBaseName -Folder $OutputPath -Prefix "Scan4TV-Targets-$env:COMPUTERNAME-$stamp"
            $targetsCsvPath = Join-Path $OutputPath "$tName.csv"
        }
    }
    if ($candidates.Count -eq 0) { $candidates.Add((& $newRow $env:COMPUTERNAME 'Default')) }

    # Names that mean "this computer" are scanned in-process, never over WinRM
    $localNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($n in @('localhost', '.', '127.0.0.1', '::1', $env:COMPUTERNAME)) { [void]$localNames.Add($n) }
    $dnsDomain = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().DomainName
    if ($dnsDomain) { [void]$localNames.Add("$env:COMPUTERNAME.$dnsDomain") }

    # Dedupe: all local names collapse into one local target; remote names by Test-DuplicateTarget
    $accepted     = New-Object System.Collections.Generic.List[string]
    $localTargets = @()
    foreach ($row in $candidates) {
        if ($row.Included) {
            if ($localNames.Contains($row.Target)) {
                if ($localTargets.Count -gt 0) { $row.Included = $false; $row.Reason = 'Duplicate (Local)' }
                else { $localTargets = @($row.Target); $row.Reason = 'Included (Local)' }
            }
            elseif (Test-DuplicateTarget -Name $row.Target -Accepted $accepted) { $row.Included = $false; $row.Reason = 'Duplicate' }
            else { $accepted.Add($row.Target) }
        }
        $targetRows.Add($row)
    }
    $remoteTargets = @($accepted)
    Write-Verbose ("Targets: {0}" -f ((@($localTargets) + $remoteTargets) -join ', '))

    if ($ListTargets) {
        foreach ($row in $targetRows) {
            $tag = if ($row.Included) { 'Included' } else { 'Skipped' }
            Write-Host ("  [{0}] {1} ({2}, {3})" -f $tag, $row.Target, $row.Source, $row.Reason)
        }
        Write-Host ("Listed {0} target(s): {1} to scan, {2} skipped. No scan was run." -f $targetRows.Count,
            @($targetRows | Where-Object { $_.Included }).Count, @($targetRows | Where-Object { -not $_.Included }).Count)
        $exitCode = 0
        return
    }

    # --- Scan ------------------------------------------------------------
    $statusRecords = New-Object System.Collections.Generic.List[object]
    if ($localTargets.Count -gt 0) {
        Write-Verbose "--- Scanning local computer ($($localTargets -join ', ')) ---"
        foreach ($rec in (& $ScanBlock $Drives $ExcludePath ([string]$VerbosePreference))) {
            $rec | Add-Member -NotePropertyName Target -NotePropertyValue $localTargets[0] -Force
            $rec | Add-Member -NotePropertyName IsLocal -NotePropertyValue $true -Force
            if ($rec.RecordType -eq 'Status') { $statusRecords.Add($rec) } else { $allFindings.Add($rec) }
        }
    }
    if ($remoteTargets.Count -gt 0) {
        Write-Verbose "--- Scanning remote targets ($($remoteTargets -join ', ')) ---"
        $icmParams = @{
            ComputerName  = $remoteTargets
            ScriptBlock   = $ScanBlock
            ArgumentList  = $Drives, $ExcludePath, ([string]$VerbosePreference)
            ThrottleLimit = $ThrottleLimit
            ErrorAction   = 'SilentlyContinue'
            ErrorVariable = 'remoteErrors'
        }
        if ($Credential) { $icmParams.Credential = $Credential }
        $remoteResults = Invoke-Command @icmParams
        foreach ($rec in $remoteResults) {
            if ($rec.RecordType -notin @('Status', 'Finding')) { continue }
            $rec | Add-Member -NotePropertyName Target -NotePropertyValue $rec.PSComputerName -Force
            $rec | Add-Member -NotePropertyName IsLocal -NotePropertyValue $false -Force
            if ($rec.RecordType -eq 'Status') { $statusRecords.Add($rec) } else { $allFindings.Add($rec) }
        }
        foreach ($err in $remoteErrors) { Write-Warning "Remote error: $($err.Exception.Message)" }
        $answered = @($statusRecords | ForEach-Object { [string]$_.Target })
        foreach ($t in $remoteTargets) {
            if ($answered -notcontains $t) {
                $failed.Add($t)
                $statusRows.Add([pscustomobject]@{ ComputerName = $t; Status = 'NotScanned'; Detail = 'No result over WinRM (unreachable, access denied or session error; see log)' })
            }
        }
    }

    # --- Remediation (opt-in, gated) ---------------------------------------
    if ($StopService -or $StopProcess) {
        Write-Verbose '--- Remediation ---'
        foreach ($s in $statusRecords) {
            $hits = @($allFindings | Where-Object { $_.Target -eq $s.Target -and $_.Verdict -like 'Affected*' })
            $svcNames = New-Object System.Collections.Generic.List[string]
            $procIds  = New-Object System.Collections.Generic.List[int]
            $procPath = New-Object System.Collections.Generic.List[string]
            foreach ($f in $hits) {
                if ($StopService -and $f.Source -eq 'Service') {
                    if ($PSCmdlet.ShouldProcess("$($s.Target)", "Stop and disable service '$($f.ServiceName)'")) { $svcNames.Add($f.ServiceName) }
                    elseif ($WhatIfPreference) { $f.Action = 'WhatIf: stop+disable' }
                    else { $f.Action = 'Skipped: declined' }
                }
                if ($StopProcess -and $f.Source -eq 'Process' -and $f.ProcessId -gt 0) {
                    if ($PSCmdlet.ShouldProcess("$($s.Target)", "Kill process $($f.ProcessId) ($($f.Path))")) { $procIds.Add($f.ProcessId); $procPath.Add($f.Path) }
                    elseif ($WhatIfPreference) { $f.Action = 'WhatIf: kill' }
                    else { $f.Action = 'Skipped: declined' }
                }
            }
            if ($svcNames.Count -eq 0 -and $procIds.Count -eq 0) { continue }
            $remArgs = @(, $svcNames.ToArray()) + @(, $procIds.ToArray()) + @(, $procPath.ToArray())
            if ($s.IsLocal) { $results = @(& $RemediateBlock @remArgs) }
            else {
                $rp = @{ ComputerName = $s.Target; ScriptBlock = $RemediateBlock; ArgumentList = $remArgs; ErrorAction = 'SilentlyContinue'; ErrorVariable = 'remErrors' }
                if ($Credential) { $rp.Credential = $Credential }
                $results = @(Invoke-Command @rp)
                foreach ($err in $remErrors) { Write-Warning "Remediation error on $($s.Target): $($err.Exception.Message)" }
            }
            foreach ($f in $hits) {
                $res = $null
                if ($f.Source -eq 'Service' -and $svcNames.Contains($f.ServiceName)) {
                    $res = $results | Where-Object { $_.Kind -eq 'Service' -and $_.Key -eq $f.ServiceName } | Select-Object -First 1
                }
                elseif ($f.Source -eq 'Process' -and $procIds.Contains($f.ProcessId)) {
                    $res = $results | Where-Object { $_.Kind -eq 'Process' -and $_.Key -eq [string]$f.ProcessId } | Select-Object -First 1
                }
                else { continue }
                $f.Action = if ($res) { [string]$res.Action } else { 'Failed: no result from target' }
                if ($f.Action -like 'Failed*') { $actionFailures++ }
                Write-Host ("{0}: {1} {2} -> {3}" -f $s.Target, $f.Source, $(if ($f.Source -eq 'Service') { $f.ServiceName } else { "PID $($f.ProcessId)" }), $f.Action)
            }
        }
    }

    # --- Per-target summary ----------------------------------------------
    foreach ($s in $statusRecords) {
        $line = "{0}: {1} finding(s), {2} affected, {3} unreadable folder(s)" -f $s.ComputerName, $s.Findings, $s.Affected, $s.AccessErrors
        if ($s.Warnings) { $line += "; $($s.Warnings)" }
        Write-Host $line
        foreach ($f in @($allFindings | Where-Object { $_.Target -eq $s.Target } | Sort-Object Source, Path)) {
            Write-Host ("  [{0}] {1}/{2} {3} {4}" -f $f.Verdict, $f.Source, $f.Category, $(if ($f.Version) { $f.Version } else { '-' }), $f.Path)
        }
        $st = if ($s.Complete) { 'Scanned' } else { 'NotScanned' }
        $statusRows.Add([pscustomobject]@{ ComputerName = $s.ComputerName; Status = $st; Detail = $line.Substring($s.ComputerName.Length + 2) })
        if (-not $s.Complete) { $failed.Add([string]$s.Target) }
        else { $scannedCount++ }
    }

    $affectedCount = @($allFindings | Where-Object { $_.Verdict -like 'Affected*' }).Count
    if ($failed.Count -gt 0 -or $actionFailures -gt 0) { $exitCode = 2 }
    elseif ($affectedCount -gt 0)                      { $exitCode = 1 }
    else                                               { $exitCode = 0 }
}
catch {
    $exitCode = 3
    Write-Error $_
    throw
}
finally {
    # --- Targets CSV (-ListTargets, or any -ADServers run) ----------------
    if ($targetsCsvPath) {
        $tErr = $null
        if ($targetRows.Count -gt 0) {
            $targetRows | Select-Object -Property $targetColumns |
                Export-Csv -LiteralPath $targetsCsvPath -NoTypeInformation -Encoding $csvEncoding -WhatIf:$false -Confirm:$false -ErrorAction SilentlyContinue -ErrorVariable tErr
        }
        else {
            Set-Content -LiteralPath $targetsCsvPath -Value ('"' + ($targetColumns -join '","') + '"') -Encoding $csvEncoding -WhatIf:$false -Confirm:$false -ErrorAction SilentlyContinue -ErrorVariable tErr
        }
        if ($tErr) {
            Write-Warning ("Report could not be written: {0}" -f $tErr[0].Exception.Message)
            $exitCode = 3
        }
        Write-Host ("Targets: {0}" -f $targetsCsvPath)
    }

    # --- Report ----------------------------------------------------------
    if ($csvPath) {
        $rows = @()
        if ($exitCode -ne 3) {
            # ToArray(): @(List) + @(List) throws 'Argument types do not match'
            $rows = @(([object[]]$statusRows.ToArray() + [object[]]$allFindings.ToArray()) |
                Sort-Object -Property ComputerName, @{ Expression = { if ($_.Status -eq 'Finding') { 1 } else { 0 } } }, Source, Path |
                Select-Object -Property $columns)
        }
        # A report that cannot be written (or is incomplete) must never end as a clean exit
        $reportErr = $null
        if ($rows.Count -gt 0) {
            $rows | Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding $csvEncoding -WhatIf:$false -Confirm:$false -ErrorAction SilentlyContinue -ErrorVariable reportErr
        }
        else {
            Set-Content -LiteralPath $csvPath -Value $csvHeader -Encoding $csvEncoding -WhatIf:$false -Confirm:$false -ErrorAction SilentlyContinue -ErrorVariable reportErr
        }
        $expectedRows = if ($exitCode -ne 3) { $statusRows.Count + $allFindings.Count } else { 0 }
        if ($reportErr -or $rows.Count -ne $expectedRows) {
            $reason = if ($reportErr) { $reportErr[0].Exception.Message } else { "$($rows.Count) of $expectedRows row(s) built" }
            Write-Warning ("Report could not be written: {0}" -f $reason)
            $exitCode = 3
        }
        if ($failed.Count -gt 0) { Write-Warning ("Could not scan: {0}" -f (($failed | Sort-Object -Unique) -join ', ')) }
        if ($actionFailures -gt 0) { Write-Warning ("{0} stop action(s) failed (see Action column)" -f $actionFailures) }
        if ($exitCode -ne 3) {
            $affected = @($allFindings | Where-Object { $_.Verdict -like 'Affected*' }).Count
            if ($affected -gt 0) { Write-Host ("Affected TeamViewer found: {0} item(s) on {1} scanned target(s)." -f $affected, $scannedCount) }
            else                 { Write-Host ("No affected TeamViewer found on {0} scanned target(s)." -f $scannedCount) }
        }
        Write-Host ("Report: {0}" -f $csvPath)
    }
    if ($logPath) { Write-Host ("Log: {0}" -f $logPath) }
    Write-Host ("Exit code: {0}" -f $exitCode)
    if ($transcriptStarted) {
        Write-Host '=== end ==='
        Stop-Transcript | Out-Null
    }
    Write-Verbose "Finished $($MyInvocation.MyCommand.Name)"
    exit $exitCode
}

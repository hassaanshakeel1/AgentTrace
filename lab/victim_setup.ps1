<#
.SYNOPSIS
    Prepares this Windows 10 VM as the VICTIM machine of a digital forensics lab.

.DESCRIPTION
    Installs Node.js + DVAA (Damn Vulnerable AI Agent), Sysmon and detailed Windows
    logging, opens the DVAA ports on the Private profile, and records a clean baseline.

    FOR THE ISOLATED LAB VM ONLY: it deliberately exposes vulnerable software.

    Outputs: C:\lab\baseline.json and C:\lab\setup_log.txt
    Safe to re-run: finished steps are reported as [SKIP].

.PARAMETER BaselineOnly
    Only re-writes baseline.json; changes nothing else.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File C:\lab\victim_setup.ps1
    powershell -ExecutionPolicy Bypass -File C:\lab\victim_setup.ps1 -BaselineOnly
#>
[CmdletBinding()]
param([switch]$BaselineOnly)

# ---------------------------------------------------------------------------
# Settings and shared state
# ---------------------------------------------------------------------------
$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'      # progress bars make downloads very slow
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$LabDir        = 'C:\lab'
$LogFile       = Join-Path $LabDir 'setup_log.txt'
$BaselineFile  = Join-Path $LabDir 'baseline.json'
$DownloadDir   = Join-Path $env:TEMP 'victim_setup_dl'   # deleted at the end
$TimeZoneId    = 'Pakistan Standard Time'
$PackageName   = 'damn-vulnerable-ai-agent'
$TaskName      = 'DVAA-Lab'
$FirewallRule  = 'DVAA-Lab-Inbound'
$DashboardPort = 9000
$LogSizeBytes  = 512MB
$SysmonExe     = Join-Path $env:SystemRoot 'Sysmon64.exe'
$SysmonLog     = 'Microsoft-Windows-Sysmon/Operational'
$PowerShellLog = 'Microsoft-Windows-PowerShell/Operational'

# Audit subcategories, by GUID so this works on any Windows display language.
$AuditPolicies = @(
    @{ Name = 'Process Creation (4688)';                    Guid = '{0CCE922B-69AE-11D9-BED3-505054503030}' }
    @{ Name = 'Logon (4624/4625)';                          Guid = '{0CCE9215-69AE-11D9-BED3-505054503030}' }
    @{ Name = 'Logoff (4634)';                              Guid = '{0CCE9216-69AE-11D9-BED3-505054503030}' }
    @{ Name = 'User Account Management (4720)';             Guid = '{0CCE9235-69AE-11D9-BED3-505054503030}' }
    @{ Name = 'Security Group Management (4732)';           Guid = '{0CCE9237-69AE-11D9-BED3-505054503030}' }
    @{ Name = 'Other Object Access Events (4698)';          Guid = '{0CCE9227-69AE-11D9-BED3-505054503030}' }
    @{ Name = 'Security System Extension (4697)';           Guid = '{0CCE9211-69AE-11D9-BED3-505054503030}' }
)

$script:Results = New-Object System.Collections.ArrayList
$script:Ports   = @()        # DVAA listening ports

# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------
function Write-Log {
    # Prints a line and appends it to setup_log.txt with a UTC timestamp.
    param([string]$Text, [string]$Color = 'Gray')
    Write-Host $Text -ForegroundColor $Color
    $stamp = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    [IO.File]::AppendAllText($LogFile, "$stamp $Text`r`n")
}

function New-Result {
    # What every step returns: OK (did something) or SKIP (already done).
    param([ValidateSet('OK', 'SKIP')][string]$Status, [string]$Detail)
    [pscustomobject]@{ StepStatus = $Status; Detail = $Detail }
}

function Invoke-Step {
    # Runs one step. Any exception becomes [FAIL] and the script carries on.
    param([int]$Number, [string]$Name, [scriptblock]$Action)
    try {
        $r = & $Action | Where-Object { $_ -and $_.PSObject.Properties['StepStatus'] } | Select-Object -Last 1
        if (-not $r) { throw 'The step returned no result.' }
        $status = $r.StepStatus; $detail = $r.Detail
    } catch {
        $status = 'FAIL'; $detail = "$($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))"
    }
    $color = @{ OK = 'Green'; SKIP = 'Yellow'; FAIL = 'Red' }[$status]
    Write-Log "[$status] Step ${Number}: $Name - $detail" $color
    [void]$script:Results.Add([pscustomobject]@{ Step = $Number; Name = $Name; Status = $status; Detail = $detail })
}

function Invoke-Native {
    # Runs a console program, returns its output, throws on an unexpected exit code.
    # stderr is merged safely (PowerShell 5.1 otherwise treats it as an error).
    param([string]$File, [string[]]$Arguments, [int[]]$OkCodes = @(0))
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { $out = & $File @Arguments 2>&1 | ForEach-Object { "$_" } } finally { $ErrorActionPreference = $old }
    if ($OkCodes -notcontains $LASTEXITCODE) {
        throw "$(Split-Path $File -Leaf) exited with $LASTEXITCODE. $(($out | Select-Object -Last 5) -join ' ')"
    }
    $out
}

function Get-Download {
    # Downloads a URL into the temporary download folder and returns the file path.
    param([string]$Url, [string]$FileName)
    New-Item -ItemType Directory -Force $DownloadDir | Out-Null
    $path = Join-Path $DownloadDir $FileName
    Invoke-WebRequest $Url -OutFile $path -UseBasicParsing -TimeoutSec 300
    $path
}

function Update-SessionPath {
    # Re-reads PATH from the registry so newly installed tools are found right away.
    $env:Path = (@([Environment]::GetEnvironmentVariable('Path', 'Machine'),
                   [Environment]::GetEnvironmentVariable('Path', 'User')) | Where-Object { $_ }) -join ';'
}

function Set-RegistryValue {
    # Creates the key if needed and sets the value. Returns $true if it changed.
    param([string]$Path, [string]$Name, $Value, [string]$Type = 'DWord')
    if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
    $key = Get-Item -LiteralPath $Path
    if ($key.GetValue($Name) -eq $Value) { return $false }
    New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
    $true
}

function Get-NodePath {
    $c = Get-Command node.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($c) { $c.Source }
}

function Get-DvaaInfo {
    # Finds the global DVAA install. Returns $null if it is not installed.
    $npm = Get-Command npm.cmd -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $npm) { return $null }
    $root = Invoke-Native $npm.Source @('root', '-g') | Select-Object -Last 1
    $dir  = Join-Path $root.Trim() $PackageName
    $pkg  = Join-Path $dir 'package.json'
    if (-not (Test-Path $pkg)) { return $null }
    [pscustomobject]@{
        Path    = $dir
        Version = [string](Get-Content $pkg -Raw | ConvertFrom-Json).version
        Entry   = Join-Path $dir 'src\index.js'
    }
}

function Get-SavedDvaa {
    # DVAA details stored in the previous baseline.json, if there is one.
    if (Test-Path $BaselineFile) {
        try { (Get-Content $BaselineFile -Raw | ConvertFrom-Json).dvaa } catch { $null }
    }
}

function Get-DvaaProcess {
    # node.exe processes that are running DVAA.
    Get-CimInstance Win32_Process -Filter "Name='node.exe'" |
        Where-Object { $_.CommandLine -like "*$PackageName*src\index.js*" }
}

function Get-LabIPv4 {
    # This VM's own IPv4 addresses (no loopback / link-local).
    Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254\.)' } |
        ForEach-Object { [string]$_.IPAddress }
}

function Get-AuditSettings {
    # Current effective audit policy: GUID, subcategory, setting value (3 = success+failure).
    # auditpol's backup format has a numeric value that does not depend on the language.
    New-Item -ItemType Directory -Force $DownloadDir | Out-Null
    $csv = Join-Path $DownloadDir 'audit.csv'
    Remove-Item $csv -Force -ErrorAction SilentlyContinue
    Invoke-Native 'auditpol.exe' @('/backup', "/file:$csv") | Out-Null
    foreach ($line in (Get-Content $csv | Select-Object -Skip 1)) {
        $f = $line -split ','
        if ($f.Count -ge 7 -and $f[3] -match '^\{') {
            [pscustomobject]@{ subcategory = $f[2]; guid = $f[3].ToUpper(); setting = $f[4]; value = $f[6] }
        }
    }
}

function Wait-ProcessEvent {
    # Waits (max 30 s) for a process-creation event for one PID; returns its data fields.
    param([string]$LogName, [int]$EventId, [string]$PidField, [int]$ProcessId, [DateTime]$Since)
    $deadline = (Get-Date).AddSeconds(30)
    do {
        $events = Get-WinEvent -FilterHashtable @{ LogName = $LogName; Id = $EventId; StartTime = $Since } -ErrorAction SilentlyContinue
        foreach ($e in $events) {
            $data = @{}
            foreach ($d in ([xml]$e.ToXml()).Event.EventData.Data) { $data[$d.Name] = $d.'#text' }
            # The PID is decimal in Sysmon and hexadecimal (0x..) in the Security log.
            $value = $data[$PidField]
            if ($value -like '0x*') { $value = [Convert]::ToInt64($value, 16) }
            if ([int64]$value -eq $ProcessId) { return $data }
        }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $deadline)
}

# ---------------------------------------------------------------------------
# Baseline collection (used by step 12 and by -BaselineOnly)
# ---------------------------------------------------------------------------
function Write-Baseline {
    $saved = Get-SavedDvaa
    $dvaa  = Get-DvaaInfo
    # Ports: from this run, otherwise from the previous baseline.
    $ports = @($script:Ports)
    if (-not $ports -and $saved) { $ports = @($saved.ports) }

    $os = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'

    # Process names, to label the listening ports.
    $procs = @{}
    Get-Process | ForEach-Object { $procs[[int]$_.Id] = $_.ProcessName }

    # Members of the local Administrators group (by SID; ADSI tolerates orphaned accounts).
    $adminName = (Get-LocalGroup -SID 'S-1-5-32-544').Name
    $admins = @(([ADSI]"WinNT://./$adminName,group").Invoke('Members') | ForEach-Object {
        [string]$_.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $_, $null) -replace '^WinNT://', ''
    })

    # Autorun keys, 64-bit and 32-bit, machine and current user.
    $runKeys = foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion',
                              'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion',
                              'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion') {
        foreach ($leaf in 'Run', 'RunOnce') {
            $key = Get-Item "$k\$leaf" -ErrorAction SilentlyContinue
            if ($key) {
                foreach ($n in $key.GetValueNames()) {
                    [pscustomobject]@{ key = "$k\$leaf"; name = $n; value = [string]$key.GetValue($n) }
                }
            }
        }
    }

    $sysmonVersion = $null; $sysmonConfigHash = $null
    if (Test-Path $SysmonExe) {
        $sysmonVersion = [string](Get-Item $SysmonExe).VersionInfo.FileVersion
        $sysmonConfigHash = [string](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\SysmonDrv\Parameters' -ErrorAction SilentlyContinue).ConfigHash
    }

    $baseline = [ordered]@{
        utc_time            = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
        time_zone           = [string](Get-TimeZone).Id
        hostname            = [string]$env:COMPUTERNAME
        collected_by        = "$env:USERDOMAIN\$env:USERNAME"
        os                  = [ordered]@{
            product = [string]$os.ProductName; version = [string]$os.DisplayVersion
            build   = "$($os.CurrentBuild).$($os.UBR)"
        }
        ip_addresses        = @(Get-NetIPAddress | Sort-Object InterfaceAlias, IPAddress | ForEach-Object {
            [ordered]@{ interface = [string]$_.InterfaceAlias; address = [string]$_.IPAddress; prefix = [int]$_.PrefixLength } })
        users               = @(Get-LocalUser | ForEach-Object {
            [ordered]@{ name = [string]$_.Name; sid = [string]$_.SID; enabled = [bool]$_.Enabled
                        last_logon_utc = $(if ($_.LastLogon) { $_.LastLogon.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }) } })
        local_admins        = $admins
        services            = @(Get-CimInstance Win32_Service | Sort-Object Name | ForEach-Object {
            [ordered]@{ name = [string]$_.Name; display_name = [string]$_.DisplayName; state = [string]$_.State
                        start_mode = [string]$_.StartMode; account = [string]$_.StartName; path = [string]$_.PathName } })
        scheduled_tasks     = @(Get-ScheduledTask | Sort-Object TaskPath, TaskName | ForEach-Object {
            [ordered]@{ path = [string]$_.TaskPath; name = [string]$_.TaskName; state = [string]$_.State
                        author = [string]$_.Author; run_as = [string]$_.Principal.UserId
                        actions = @($_.Actions | ForEach-Object {
                            if ($_.PSObject.Properties['Execute']) { "$($_.Execute) $($_.Arguments)".Trim() }
                            else { "COM handler $($_.ClassId)" } }) } })
        run_keys            = @($runKeys)
        listening_tcp_ports = @(Get-NetTCPConnection -State Listen | Sort-Object LocalPort, LocalAddress | ForEach-Object {
            [ordered]@{ address = [string]$_.LocalAddress; port = [int]$_.LocalPort; pid = [int]$_.OwningProcess
                        process = [string]$procs[[int]$_.OwningProcess] } })
        listening_udp_ports = @(Get-NetUDPEndpoint | Sort-Object LocalPort, LocalAddress | ForEach-Object {
            [ordered]@{ address = [string]$_.LocalAddress; port = [int]$_.LocalPort; pid = [int]$_.OwningProcess
                        process = [string]$procs[[int]$_.OwningProcess] } })
        dvaa                = [ordered]@{
            installed = [bool]$dvaa
            path      = $(if ($dvaa) { [string]$dvaa.Path })
            version   = $(if ($dvaa) { [string]$dvaa.Version })
            ports     = @($ports | ForEach-Object { [int]$_ })
        }
        sysmon              = [ordered]@{ version = $sysmonVersion; config_hash = $sysmonConfigHash }
        audit_settings      = @(Get-AuditSettings)
    }
    $json = $baseline | ConvertTo-Json -Depth 6
    [IO.File]::WriteAllText($BaselineFile, $json)          # UTF-8 without BOM
    New-Result OK ("{0}: {1} services, {2} tasks, {3} TCP listeners, {4} DVAA ports" -f $BaselineFile,
        $baseline.services.Count, $baseline.scheduled_tasks.Count, $baseline.listening_tcp_ports.Count, $baseline.dvaa.ports.Count)
}

# ---------------------------------------------------------------------------
# Administrator check
# ---------------------------------------------------------------------------
$me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'ERROR: this script must run as Administrator. Right-click PowerShell > "Run as administrator", then try again.' -ForegroundColor Red
    exit 1
}
New-Item -ItemType Directory -Force $LabDir | Out-Null
Update-SessionPath

# ---------------------------------------------------------------------------
# -BaselineOnly mode: refresh baseline.json and stop
# ---------------------------------------------------------------------------
if ($BaselineOnly) {
    Write-Log '=== victim_setup.ps1 -BaselineOnly started ===' 'Cyan'
    Invoke-Step 12 'Baseline' { Write-Baseline }
    Remove-Item $DownloadDir -Recurse -Force -ErrorAction SilentlyContinue
    if ($script:Results[0].Status -eq 'FAIL') { exit 1 } else { exit 0 }
}

Write-Log '=== victim_setup.ps1 started ===' 'Cyan'

# ===========================================================================
# STEP 1 - Time zone, automatic time, resync
# ===========================================================================
Invoke-Step 1 'Time' {
    if ((Get-TimeZone).Id -ne $TimeZoneId) { Set-TimeZone -Id $TimeZoneId }
    # Type=NTP is what the "Set time automatically" switch in Settings controls.
    [void](Set-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters' 'Type' 'NTP' 'String')
    Set-Service W32Time -StartupType Automatic
    if ((Get-Service W32Time).Status -ne 'Running') { Start-Service W32Time }
    Invoke-Native 'w32tm.exe' @('/config', '/update') | Out-Null

    # The first sync just after the service starts often fails, so try a few times.
    for ($i = 1; ; $i++) {
        try { Invoke-Native 'w32tm.exe' @('/resync', '/force') | Out-Null; break }
        catch { if ($i -ge 5) { throw }; Start-Sleep -Seconds 3 }
    }
    $now = Get-Date
    New-Result OK ("{0}, synced; local {1:yyyy-MM-dd HH:mm:ss}, UTC {2:yyyy-MM-dd HH:mm:ss}" -f $TimeZoneId, $now, $now.ToUniversalTime())
}

# ===========================================================================
# STEP 2 - Active network profile = Private
# ===========================================================================
Invoke-Step 2 'Network profile' {
    $profiles = @(Get-NetConnectionProfile)
    if (-not $profiles) { throw 'No active network connection found.' }
    $names  = ($profiles | ForEach-Object { $_.InterfaceAlias }) -join ', '
    $change = @($profiles | Where-Object { $_.NetworkCategory -eq 'Public' })
    if (-not $change) { return New-Result SKIP "$names already Private" }
    $change | ForEach-Object { Set-NetConnectionProfile -InterfaceIndex $_.InterfaceIndex -NetworkCategory Private }
    New-Result OK "$names set to Private"
}

# ===========================================================================
# STEP 3 - Node.js LTS (winget, otherwise the official MSI, checksum verified)
# ===========================================================================
Invoke-Step 3 'Node.js LTS' {
    $status = 'SKIP'
    if (-not (Get-NodePath)) {
        $status = 'OK'
        try {
            Invoke-Native 'winget.exe' @('install', '--id', 'OpenJS.NodeJS.LTS', '--exact', '--source', 'winget', '--silent',
                '--accept-package-agreements', '--accept-source-agreements', '--disable-interactivity') | Out-Null
            Update-SessionPath
        } catch { Write-Log "       winget could not install Node.js, using the official MSI: $($_.Exception.Message)" }
    }
    if (-not (Get-NodePath)) {
        # index.json lists the newest release first; "lts" is false for non-LTS releases.
        # The inner parentheses matter: PowerShell 5.1 otherwise pipes the whole list as one item.
        $ver  = ((Invoke-RestMethod 'https://nodejs.org/dist/index.json' -TimeoutSec 60) | Where-Object { $_.lts } | Select-Object -First 1).version
        $name = "node-$ver-x64.msi"
        $msi  = Get-Download "https://nodejs.org/dist/$ver/$name" $name
        $sums = Get-Download "https://nodejs.org/dist/$ver/SHASUMS256.txt" 'SHASUMS256.txt'
        $line = Get-Content $sums | Where-Object { $_ -match "\s$([regex]::Escape($name))$" } | Select-Object -First 1
        if (-not $line -or ($line -split '\s+')[0] -ne (Get-FileHash $msi -Algorithm SHA256).Hash) { throw "Checksum mismatch for $name" }
        $p = Start-Process msiexec.exe -ArgumentList '/i', "`"$msi`"", '/qn', '/norestart' -Wait -PassThru
        if (0, 3010 -notcontains $p.ExitCode) { throw "msiexec exited with $($p.ExitCode)" }
        Update-SessionPath
    }
    $node = Get-NodePath
    if (-not $node) { throw 'node.exe not found on PATH after installation.' }
    $nodeVer = Invoke-Native $node @('--version')
    $npmVer  = Invoke-Native (Get-Command npm.cmd).Source @('--version') | Select-Object -Last 1
    New-Result $status "node $nodeVer, npm $npmVer"
}

# ===========================================================================
# STEP 4 - DVAA (global npm package)
# ===========================================================================
Invoke-Step 4 'DVAA install' {
    $status = 'SKIP'
    if (-not (Get-DvaaInfo)) {
        $status = 'OK'
        Invoke-Native (Get-Command npm.cmd).Source @('install', '-g', $PackageName, '--no-fund', '--no-audit') | Out-Null
        Update-SessionPath
    }
    $d = Get-DvaaInfo
    if (-not $d -or -not (Test-Path $d.Entry)) { throw 'DVAA files are missing after npm install.' }
    New-Result $status "v$($d.Version) at $($d.Path)"
}

# ===========================================================================
# STEP 5 - Defender exclusions (THIS VM ONLY; Defender itself stays on)
# ===========================================================================
Invoke-Step 5 'Defender exclusions' {
    $d = Get-DvaaInfo
    if (-not $d) { throw 'DVAA is not installed (step 4), so its folder is unknown.' }
    # Full TEMP path: DVAA creates its dvaa-sandbox-<pid> folder there.
    $wanted  = @($d.Path, (Get-Item -LiteralPath $env:TEMP).FullName, $LabDir)
    $missing = @($wanted | Where-Object { @((Get-MpPreference).ExclusionPath) -notcontains $_ })
    if ($missing) { Add-MpPreference -ExclusionPath $missing }
    $current = @((Get-MpPreference).ExclusionPath)
    $absent  = @($wanted | Where-Object { $current -notcontains $_ })
    if ($absent) { throw "Exclusions not applied: $($absent -join ', ')" }
    New-Result $(if ($missing) { 'OK' } else { 'SKIP' }) ($wanted -join '; ')
}

# ===========================================================================
# STEP 6 - Sysmon with the SwiftOnSecurity configuration
# ===========================================================================
Invoke-Step 6 'Sysmon' {
    $svc    = Get-Service Sysmon64 -ErrorAction SilentlyContinue
    $config = Get-Download 'https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml' 'sysmonconfig-export.xml'
    $hash   = (Get-FileHash $config -Algorithm SHA256).Hash
    $status = 'OK'
    if (-not $svc) {
        $zip = Get-Download 'https://download.sysinternals.com/files/Sysmon.zip' 'Sysmon.zip'
        $dir = Join-Path $DownloadDir 'Sysmon'
        Expand-Archive $zip $dir -Force
        $exe = Join-Path $dir 'Sysmon64.exe'
        $sig = Get-AuthenticodeSignature $exe
        if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Microsoft') { throw 'Sysmon64.exe is not validly signed by Microsoft.' }
        Invoke-Native $exe @('-accepteula', '-i', $config) | Out-Null
        $what = 'installed'
    } else {
        if ($svc.Status -ne 'Running') { Start-Service Sysmon64 }
        # Sysmon stores the hash of its loaded config; only reload if it differs.
        $loaded = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\SysmonDrv\Parameters').ConfigHash
        if ($loaded -match $hash) { $status = 'SKIP'; $what = 'already installed, config current' }
        else { Invoke-Native $SysmonExe @('-c', $config) | Out-Null; $what = 'config updated' }
    }
    if ((Get-Service Sysmon64).Status -ne 'Running') { throw 'The Sysmon64 service is not running.' }
    New-Result $status "v$((Get-Item $SysmonExe).VersionInfo.FileVersion) $what"
}

# ===========================================================================
# STEP 7 - PowerShell logging, audit policy, log sizes
# ===========================================================================
Invoke-Step 7 'Logging' {
    $psPolicy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
    $changes = @(
        # Script Block Logging (4104) and Module Logging for all modules (4103)
        Set-RegistryValue "$psPolicy\ScriptBlockLogging" 'EnableScriptBlockLogging' 1
        Set-RegistryValue "$psPolicy\ModuleLogging" 'EnableModuleLogging' 1
        Set-RegistryValue "$psPolicy\ModuleLogging\ModuleNames" '*' '*' 'String'
        # Include the full command line in event 4688
        Set-RegistryValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled' 1
        # Make subcategory settings (below) win over the old category-level policy
        Set-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'SCENoApplyLegacyAuditPolicy' 1
    )

    # Audit policy: success and failure for each subcategory
    $before = @(Get-AuditSettings)
    foreach ($a in $AuditPolicies) {
        if (($before | Where-Object { $_.guid -eq $a.Guid }).value -ne '3') {
            Invoke-Native 'auditpol.exe' @('/set', "/subcategory:$($a.Guid)", '/success:enable', '/failure:enable') | Out-Null
            $changes += $true
        }
    }
    $after = @(Get-AuditSettings)
    $bad = @($AuditPolicies | Where-Object { $g = $_.Guid; ($after | Where-Object { $_.guid -eq $g }).value -ne '3' })
    if ($bad) { throw "Audit policy not applied: $(($bad | ForEach-Object { $_.Name }) -join ', ')" }

    # Log sizes: 512 MB each
    foreach ($log in 'Security', $SysmonLog, $PowerShellLog) {
        if ((Get-WinEvent -ListLog $log).MaximumSizeInBytes -ne $LogSizeBytes) {
            Invoke-Native 'wevtutil.exe' @('sl', $log, "/ms:$LogSizeBytes") | Out-Null
            $changes += $true
        }
        if ((Get-WinEvent -ListLog $log).MaximumSizeInBytes -ne $LogSizeBytes) { throw "Log size not applied: $log" }
    }
    New-Result $(if ($changes -contains $true) { 'OK' } else { 'SKIP' }) "PowerShell 4103/4104, $($AuditPolicies.Count) audit subcategories, 4688 command line, 3 logs at 512 MB"
}

# ===========================================================================
# STEP 8 - Find the DVAA ports by briefly running it
# ===========================================================================
Invoke-Step 8 'DVAA ports' {
    $d = Get-DvaaInfo
    if (-not $d) { throw 'DVAA is not installed (step 4).' }
    $saved = Get-SavedDvaa
    if ($saved -and $saved.version -eq $d.Version -and @($saved.ports).Count -gt 0) {
        $script:Ports = @($saved.ports | ForEach-Object { [int]$_ })
        return New-Result SKIP "Known for v$($d.Version): $($script:Ports -join ', ')"
    }

    $running = Get-DvaaProcess | Select-Object -First 1     # e.g. started by the logon task
    $started = $null
    $outLog  = Join-Path $DownloadDir 'dvaa_out.txt'
    $errLog  = Join-Path $DownloadDir 'dvaa_err.txt'
    # Suppress the "allow this app?" firewall popup during the test: answering it with
    # Cancel would create block rules for node.exe. The old setting is restored below.
    $notify = @(Get-NetFirewallProfile | Select-Object Name, NotifyOnListen)
    try {
        if ($running) { $dvaaPid = [int]$running.ProcessId }
        else {
            New-Item -ItemType Directory -Force $DownloadDir | Out-Null
            Set-NetFirewallProfile -All -NotifyOnListen False
            $started = Start-Process (Get-NodePath) -ArgumentList "`"$($d.Entry)`"", '--offline' -WindowStyle Hidden -PassThru `
                        -RedirectStandardOutput $outLog -RedirectStandardError $errLog
            $dvaaPid = $started.Id
        }
        # Wait until the dashboard answers and the port list stops growing (max 60 s).
        $deadline = (Get-Date).AddSeconds(60); $ports = @(); $http = $null; $stable = 0
        while ((Get-Date) -lt $deadline -and -not ($http -eq 200 -and $stable -ge 3)) {
            Start-Sleep -Milliseconds 700
            if ($started -and $started.HasExited) { throw "DVAA exited early: $((Get-Content $errLog -Tail 5) -join ' ')" }
            $now = @(Get-NetTCPConnection -State Listen -OwningProcess $dvaaPid -ErrorAction SilentlyContinue |
                        Select-Object -ExpandProperty LocalPort | Sort-Object -Unique)
            if ($now.Count -gt 0 -and ($now -join ',') -eq ($ports -join ',')) { $stable++ } else { $stable = 0 }
            $ports = $now
            if ($http -ne 200 -and $ports -contains $DashboardPort) {
                try { $http = (Invoke-WebRequest "http://localhost:$DashboardPort/" -UseBasicParsing -TimeoutSec 5).StatusCode } catch { }
            }
        }
        if ($http -ne 200) { throw "The dashboard did not respond on localhost:$DashboardPort. Ports seen: $($ports -join ', ')" }
        $script:Ports = @($ports | ForEach-Object { [int]$_ })
    } finally {
        # Stop only the copy started here, and remove its sandbox folder.
        if ($started) {
            if (-not $started.HasExited) { Stop-Process -Id $started.Id -Force; [void]$started.WaitForExit(10000) }
            Remove-Item (Join-Path $env:TEMP "dvaa-sandbox-$($started.Id)") -Recurse -Force -ErrorAction SilentlyContinue
        }
        foreach ($n in $notify) { Set-NetFirewallProfile -Name $n.Name -NotifyOnListen $n.NotifyOnListen }
    }
    New-Result OK "Dashboard HTTP 200; $($script:Ports.Count) ports: $($script:Ports -join ', ')"
}

# ===========================================================================
# STEP 9 - Firewall: allow the DVAA ports inbound, Private profile only
# ===========================================================================
Invoke-Step 9 'Firewall' {
    if (-not $script:Ports) { throw 'No DVAA ports are known (step 8).' }
    # A block rule for node.exe would override the allow rule, so report it.
    $node  = Get-NodePath
    $block = @(Get-NetFirewallApplicationFilter -Program $node -ErrorAction SilentlyContinue | Get-NetFirewallRule |
                Where-Object { $_.Direction -eq 'Inbound' -and $_.Action -eq 'Block' -and "$($_.Enabled)" -eq 'True' })
    if ($block) { throw "Inbound block rule(s) for node.exe override the allow rule; remove: $(($block | ForEach-Object { $_.DisplayName }) -join ', ')" }

    $want = ($script:Ports | Sort-Object) -join ','
    $rule = Get-NetFirewallRule -Name $FirewallRule -ErrorAction SilentlyContinue
    if ($rule) {
        $have = (($rule | Get-NetFirewallPortFilter).LocalPort | Sort-Object { [int]$_ }) -join ','
        if ($have -eq $want -and "$($rule.Profile)" -eq 'Private' -and "$($rule.Enabled)" -eq 'True' -and "$($rule.Action)" -eq 'Allow') {
            return New-Result SKIP "Rule '$FirewallRule' already allows these ports (Private only)"
        }
        $rule | Remove-NetFirewallRule
    }
    New-NetFirewallRule -Name $FirewallRule -DisplayName 'DVAA-Lab (inbound, lab only)' -Direction Inbound -Action Allow `
        -Protocol TCP -LocalPort @($script:Ports | ForEach-Object { "$_" }) -Profile Private | Out-Null
    New-Result OK "Rule '$FirewallRule' allows TCP $want (Private only)"
}

# ===========================================================================
# STEP 10 - Start DVAA at user logon (scheduled task, hidden window) and start it now
# ===========================================================================
Invoke-Step 10 'Autostart task' {
    $d = Get-DvaaInfo; $node = Get-NodePath
    if (-not $d -or -not $node) { throw 'Node.js or DVAA is missing (steps 3-4).' }
    if (-not $script:Ports) { throw 'No DVAA ports are known (step 8).' }
    $user = "$env:USERDOMAIN\$env:USERNAME"
    $exe  = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $arg  = "-NoProfile -WindowStyle Hidden -Command `"& '$node' '$($d.Entry)' --offline`""

    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    $status = 'SKIP'
    if (-not ($task -and $task.Actions[0].Execute -eq $exe -and $task.Actions[0].Arguments -eq $arg -and "$($task.State)" -ne 'Disabled')) {
        $status = 'OK'
        # Runs as the normal (non-elevated) user, without a time limit.
        Register-ScheduledTask -TaskName $TaskName -Force -Description 'Forensics lab: starts DVAA at logon' `
            -Action    (New-ScheduledTaskAction -Execute $exe -Argument $arg) `
            -Trigger   (New-ScheduledTaskTrigger -AtLogOn -User $user) `
            -Principal (New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited) `
            -Settings (New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew) | Out-Null
    }

    # Start it now through the task itself, which also proves that the task works.
    if (-not (Get-DvaaProcess)) { $status = 'OK'; Start-ScheduledTask -TaskName $TaskName }
    $deadline = (Get-Date).AddSeconds(60)
    do {
        Start-Sleep -Milliseconds 500
        $pids   = @(Get-DvaaProcess | ForEach-Object { [int]$_.ProcessId })
        $open   = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
                    Where-Object { $pids -contains [int]$_.OwningProcess } | ForEach-Object { [int]$_.LocalPort })
        $closed = @($script:Ports | Where-Object { $open -notcontains $_ })
    } while ($closed -and (Get-Date) -lt $deadline)
    if ($closed) { throw "DVAA is not listening on: $($closed -join ', ')" }
    New-Result $status "Task '$TaskName' starts DVAA when $user logs on; running now (PID $($pids -join ', ')), all $($script:Ports.Count) ports listening"
}

# ===========================================================================
# STEP 11 - Logging test: whoami must appear in Sysmon and Security logs
# ===========================================================================
Invoke-Step 11 'Logging test' {
    $since = (Get-Date).AddSeconds(-2)
    $p = Start-Process (Join-Path $env:SystemRoot 'System32\whoami.exe') -WindowStyle Hidden -PassThru -Wait
    $sysmon   = Wait-ProcessEvent $SysmonLog 1 'ProcessId' $p.Id $since
    $security = Wait-ProcessEvent 'Security' 4688 'NewProcessId' $p.Id $since
    if (-not $sysmon   -or $sysmon.Image -notlike '*\whoami.exe')            { throw 'No Sysmon Event ID 1 for whoami.exe.' }
    if (-not $security -or $security.NewProcessName -notlike '*\whoami.exe') { throw 'No Security event 4688 for whoami.exe.' }
    if (-not $security.CommandLine) { throw 'Event 4688 was logged without a command line.' }
    New-Result OK "whoami (PID $($p.Id)) found in Sysmon ID 1 and Security 4688 with command line"
}

# ===========================================================================
# STEP 12 - Baseline
# ===========================================================================
Invoke-Step 12 'Baseline' { Write-Baseline }

# ===========================================================================
# STEP 13 - Clean up downloads and print the summary
# ===========================================================================
Invoke-Step 13 'Summary' {
    if (Test-Path $DownloadDir) { Remove-Item $DownloadDir -Recurse -Force }
    New-Result OK 'Downloads removed; summary below'
}
$table = ($script:Results | Format-Table Step, Name, Status, Detail -AutoSize -Wrap | Out-String -Width 160).Trim()
Write-Log "`r`n$table`r`n" 'White'
Write-Log "Attack from Kali - victim IP: $(@(Get-LabIPv4) -join ', ')" 'Cyan'
Write-Log "Attack from Kali - DVAA ports: $($script:Ports -join ', ')  (dashboard: $DashboardPort)" 'Cyan'

$failed = @($script:Results | Where-Object { $_.Status -eq 'FAIL' }).Count
Write-Log "=== Finished: $failed step(s) failed ===" $(if ($failed) { 'Red' } else { 'Green' })
exit $(if ($failed) { 1 } else { 0 })

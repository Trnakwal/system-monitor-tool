# ============================================================
# Windows Security Log & Audit Analyzer - Read-Only (Safe)
# Version: 2.0 (Enhanced)
# ============================================================

$BaseDir   = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$ReportDir = Join-Path $BaseDir "reports"

if (-not (Test-Path $ReportDir)) {
    New-Item -ItemType Directory -Path $ReportDir | Out-Null
}

$Timestamp  = Get-Date -Format "yyyy-MM-dd_HH-mm-ss"
$ReportTxt  = Join-Path $ReportDir "security_audit_$Timestamp.txt"
$ReportJson = Join-Path $ReportDir "security_audit_$Timestamp.json"

$Lines = @()
$Lines += "============================================================"qs
$Lines += " Windows Security Log & Audit Analyzer (Read-Only)"
$Lines += "============================================================"
$Lines += "Time     : $(Get-Date)"
$Lines += "Computer : $env:COMPUTERNAME"
$Lines += "User     : $env:USERNAME"
$Lines += "OS       : $((Get-CimInstance Win32_OperatingSystem).Caption)"
$Lines += ""

# Helper: Safe Event XML field extractor
function Get-EventField {
    param($XmlEvent, [string]$FieldName)
    $val = ($XmlEvent.Event.EventData.Data | Where-Object { $_.Name -eq $FieldName }).'#text'
    if ($null -eq $val) { return "N/A" }
    return $val
}

# 1. Windows Defender Status
$Lines += "--- [1] Windows Defender Status ---"
try {
    $def = Get-MpComputerStatus -ErrorAction Stop
    $Lines += "AntivirusEnabled      : $($def.AntivirusEnabled)"
    $Lines += "RealTimeProtection    : $($def.RealTimeProtectionEnabled)"
    $Lines += "AntispywareEnabled    : $($def.AntispywareEnabled)"
    $Lines += "QuickScanAge (days)   : $($def.QuickScanAge)"
    $Lines += "SignatureLastUpdated  : $($def.AntivirusSignatureLastUpdated)"
} catch {
    $Lines += "Defender status unavailable: $($_.Exception.Message)"
}
$Lines += ""

# 2. Firewall Profiles Status
$Lines += "--- [2] Windows Firewall Profiles ---"
try {
    $fw = Get-NetFirewallProfile -ErrorAction Stop
    foreach ($p in $fw) {
        $Lines += "$($p.Name) | Enabled: $($p.Enabled) | DefaultInbound: $($p.DefaultInboundAction)"
    }
} catch {
    $Lines += "Firewall status unavailable: $($_.Exception.Message)"
}
$Lines += ""

# 3. Failed Logins (4625)
$Lines += "--- [3] Failed Logins (Event ID 4625 - Last 15, 7 days) ---"
try {
    $failed = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=(Get-Date).AddDays(-7)} -MaxEvents 15 -ErrorAction Stop
    foreach ($e in $failed) {
        $xml    = [xml]$e.ToXml()
        $user   = Get-EventField $xml 'TargetUserName'
        $ip     = Get-EventField $xml 'IpAddress'
        $ltype  = Get-EventField $xml 'LogonType'
        $status = Get-EventField $xml 'Status'
        $Lines += "$($e.TimeCreated) | User: $user | IP: $ip | Type: $ltype | Status: $status"
    }
    if (-not $failed) { $Lines += "No failed logins found." }
} catch {
    $Lines += "Could not read Security log (Run as Administrator): $($_.Exception.Message)"
}
$Lines += ""

# 4. Account Lockouts (4740)
$Lines += "--- [4] Account Lockouts (Event ID 4740 - Last 10, 7 days) ---"
try {
    $locks = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4740; StartTime=(Get-Date).AddDays(-7)} -MaxEvents 10 -ErrorAction Stop
    foreach ($e in $locks) {
        $xml  = [xml]$e.ToXml()
        $user = Get-EventField $xml 'TargetUserName'
        $caller = Get-EventField $xml 'TargetDomainName'
        $Lines += "$($e.TimeCreated) | Locked User: $user | Caller: $caller"
    }
    if (-not $locks) { $Lines += "No account lockouts found." }
} catch {
    $Lines += "Could not read lockout events: $($_.Exception.Message)"
}
$Lines += ""

# 5. Successful Logins (4624)
$Lines += "--- [5] Successful Logins (Event ID 4624 - Last 15, 24h) ---"
try {
    $success = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624; StartTime=(Get-Date).AddHours(-24)} -MaxEvents 15 -ErrorAction Stop
    foreach ($e in $success) {
        $xml   = [xml]$e.ToXml()
        $user  = Get-EventField $xml 'TargetUserName'
        $ip    = Get-EventField $xml 'IpAddress'
        $ltype = Get-EventField $xml 'LogonType'
        $Lines += "$($e.TimeCreated) | User: $user | Type: $ltype | IP: $ip"
    }
    if (-not $success) { $Lines += "No successful logins found." }
} catch {
    $Lines += "Could not read successful logins: $($_.Exception.Message)"
}
$Lines += ""

# 6. Special Privileges Assigned (4672)
$Lines += "--- [6] Special Privileges Assigned (Event ID 4672 - Last 10, 24h) ---"
try {
    $privs = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4672; StartTime=(Get-Date).AddHours(-24)} -MaxEvents 10 -ErrorAction Stop
    foreach ($e in $privs) {
        $xml  = [xml]$e.ToXml()
        $user = Get-EventField $xml 'SubjectUserName'
        $Lines += "$($e.TimeCreated) | Subject: $user"
    }
    if (-not $privs) { $Lines += "No privilege events found." }
} catch {
    $Lines += "Could not read privilege events: $($_.Exception.Message)"
}
$Lines += ""

# 7. Process Creation (4688)
$Lines += "--- [7] Process Creation (Event ID 4688 - Last 10, 24h) ---"
try {
    $procs = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688; StartTime=(Get-Date).AddHours(-24)} -MaxEvents 10 -ErrorAction Stop
    foreach ($e in $procs) {
        $xml  = [xml]$e.ToXml()
        $user = Get-EventField $xml 'SubjectUserName'
        $proc = Get-EventField $xml 'NewProcessName'
        $Lines += "$($e.TimeCreated) | User: $user | Process: $proc"
    }
    if (-not $procs) { $Lines += "No 4688 events (Process Auditing may be disabled)." }
} catch {
    $Lines += "Could not read process events: $($_.Exception.Message)"
}
$Lines += ""

# 8. Service Installation (7045) - Persistence Detection
$Lines += "--- [8] New Services Installed (Event ID 7045 - Last 10, 7 days) ---"
try {
    $svc = Get-WinEvent -FilterHashtable @{LogName='System'; Id=7045; StartTime=(Get-Date).AddDays(-7)} -MaxEvents 10 -ErrorAction Stop
    foreach ($e in $svc) {
        $xml  = [xml]$e.ToXml()
        $name = Get-EventField $xml 'ServiceName'
        $path = Get-EventField $xml 'ImagePath'
        $Lines += "$($e.TimeCreated) | Service: $name | Path: $path"
    }
    if (-not $svc) { $Lines += "No new services installed." }
} catch {
    $Lines += "Could not read service installation events: $($_.Exception.Message)"
}
$Lines += ""

# 9. System Critical/Error Events (Last 24h)
$Lines += "--- [9] System Errors/Critical (Level 1,2 - Last 15, 24h) ---"
try {
    $sys = Get-WinEvent -FilterHashtable @{LogName='System'; Level=1,2; StartTime=(Get-Date).AddHours(-24)} -MaxEvents 15 -ErrorAction Stop
    foreach ($e in $sys) {
        $Lines += "$($e.TimeCreated) | ID: $($e.Id) | Level: $($e.LevelDisplayName) | Source: $($e.ProviderName)"
    }
    if (-not $sys) { $Lines += "No critical system errors found." }
} catch {
    $Lines += "Could not read System errors: $($_.Exception.Message)"
}
$Lines += ""

# 10. Established TCP Connections with Process Names
$Lines += "--- [10] Established TCP Connections (First 15) ---"
try {
    $conns = Get-NetTCPConnection -State Established -ErrorAction Stop | Select-Object -First 15
    foreach ($c in $conns) {
        $pname = "Unknown"
        try { $pname = (Get-Process -Id $c.OwningProcess -ErrorAction Stop).ProcessName } catch {}
        $Lines += "$($c.LocalAddress):$($c.LocalPort) -> $($c.RemoteAddress):$($c.RemotePort) | PID: $($c.OwningProcess) | Process: $pname"
    }
    if (-not $conns) { $Lines += "No established TCP connections." }
} catch {
    $Lines += "Could not read TCP connections: $($_.Exception.Message)"
}

# Save TXT report
$Lines | Out-File -FilePath $ReportTxt -Encoding UTF8

# Save JSON report (structured)
$JsonObj = [PSCustomObject]@{
    Timestamp = (Get-Date).ToString("s")
    Computer  = $env:COMPUTERNAME
    User      = $env:USERNAME
    Sections  = $Lines
}
try {
    $JsonObj | ConvertTo-Json -Depth 4 | Out-File -FilePath $ReportJson -Encoding UTF8
} catch {
    Write-Host "JSON export failed: $($_.Exception.Message)" -ForegroundColor Yellow
}

# Display report
Write-Host ($Lines -join "`n")
Write-Host ""
Write-Host "TXT report saved to : $ReportTxt"  -ForegroundColor Green
Write-Host "JSON report saved to: $ReportJson" -ForegroundColor Green
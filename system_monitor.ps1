$BaseDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$ReportDir = Join-Path $BaseDir "reports"

if (-not (Test-Path $ReportDir)) {
    New-Item -ItemType Directory -Path $ReportDir | Out-Null
}

$Timestamp = Get-Date -Format "yyyy-MM-ddHH-mm-ss"
$ReportFile = Join-Path $ReportDir "report$Timestamp.txt"

$Lines = @()
$Lines += "=== System Monitor Report (Read-Only) ==="
$Lines += "Time: $(Get-Date)"
$Lines += "Computer: $env:COMPUTERNAME"
$Lines += "User: $env:USERNAME"
$Lines += ""

$Lines += "--- Top 5 CPU Processes ---"
$TopCpu = Get-Process | Sort-Object CPU -Descending | Select-Object -First 5 ProcessName, Id, CPU
$Lines += ($TopCpu | Format-Table -AutoSize | Out-String)

$Lines += "--- Top 5 RAM Processes (MB) ---"
$TopMem = Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 5 ProcessName, Id, @{Name="RAM_MB";Expression={[math]::Round($_.WorkingSet64 / 1MB, 2)}}
$Lines += ($TopMem | Format-Table -AutoSize | Out-String)

$Lines += "--- Listening TCP Ports (First 15) ---"
try {
    $Ports = Get-NetTCPConnection -State Listen -ErrorAction Stop |
             Select-Object LocalAddress, LocalPort, OwningProcess |
             Sort-Object LocalPort | Select-Object -First 15
    $Lines += ($Ports | Format-Table -AutoSize | Out-String)
} catch {
    $Lines += "Could not read ports: $($_.Exception.Message)"
}

$Lines | Out-File -FilePath $ReportFile -Encoding UTF8
Write-Host ($Lines -join "`n")
Write-Host "Report saved to: $ReportFile" -ForegroundColor Green


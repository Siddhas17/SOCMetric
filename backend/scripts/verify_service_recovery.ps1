# Verification script for live database service interruption and recovery

$pgCtl = "E:\Sem7\COE project\pgsql\bin\pg_ctl.exe"
$pgData = "E:\Sem7\COE project\pgsql\data"
$backendExe = "E:\Sem7\COE project\backend\target\debug\soc_backend.exe"

Write-Output "=== [Step 1] Ensuring PostgreSQL is running ==="
$status = & $pgCtl -D $pgData status 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Output "Starting PostgreSQL..."
    & $pgCtl -D $pgData -l "E:\Sem7\COE project\pgsql\logfile.log" start
    Start-Sleep -Seconds 2
} else {
    Write-Output "PostgreSQL is already running."
}

Write-Output "`n=== [Step 2] Starting backend server ==="
$backendProc = Start-Process -FilePath $backendExe -WorkingDirectory "E:\Sem7\COE project\backend" -PassThru
Start-Sleep -Seconds 3

try {
    Write-Output "`n=== [Step 3] Confirming initial healthy state ==="
    $res1 = Invoke-RestMethod -Uri "http://127.0.0.1:8080/api/v1/health" -TimeoutSec 3
    Write-Output ("Server Status: " + $res1.status + " | DB Connected: " + $res1.database.connected + " | DB Name: " + $res1.database.details.database_name)
    if ($res1.status -ne "healthy" -or $res1.database.connected -ne $true) {
        throw "Expected status 'healthy' and connected=true in Step 3"
    }

    Write-Output "`n=== [Step 4] Stopping PostgreSQL (Simulating service interruption) ==="
    & $pgCtl -D $pgData -m immediate stop
    Start-Sleep -Seconds 2

    Write-Output "`n=== [Step 5] Confirming degraded state during outage ==="
    $res2 = Invoke-RestMethod -Uri "http://127.0.0.1:8080/api/v1/health" -TimeoutSec 10
    Write-Output ("Server Status: " + $res2.status + " | DB Connected: " + $res2.database.connected + " | Error: " + $res2.database.error)
    if ($res2.status -ne "degraded" -or $res2.database.connected -ne $false) {
        throw "Expected status 'degraded' and connected=false in Step 5"
    }

    Write-Output "`n=== [Step 6] Restarting PostgreSQL ==="
    & $pgCtl -D $pgData -l "E:\Sem7\COE project\pgsql\logfile.log" start
    Write-Output "Waiting 6 seconds for DatabaseManager background auto-reconnect..."
    Start-Sleep -Seconds 6

    Write-Output "`n=== [Step 7] Confirming automatic reconnection and recovery ==="
    $res3 = Invoke-RestMethod -Uri "http://127.0.0.1:8080/api/v1/health" -TimeoutSec 10
    Write-Output ("Server Status: " + $res3.status + " | DB Connected: " + $res3.database.connected + " | DB Name: " + $res3.database.details.database_name)
    if ($res3.status -ne "healthy" -or $res3.database.connected -ne $true) {
        throw "Expected status 'healthy' and connected=true in Step 7"
    }

    Write-Output "`n>>> RECOVERY VERIFICATION SUCCESS: All 7 steps confirmed live! <<<"
}
finally {
    Write-Output "`nCleaning up backend test process (PID: $($backendProc.Id))..."
    Stop-Process -Id $backendProc.Id -Force -ErrorAction SilentlyContinue
}

# CyberHawk EH MITM Proxy Setup v1.2
# Run as Administrator. One-shot setup for any Windows VM.
# Steps: mitmproxy install check, CA cert import, fixed start-mitm.ps1,
#        Task Scheduler autostart, system proxy, Desktop shortcuts.
# Author: CyberHawk Threat Intel -- Rudra Verma -- 2026-12-27
#
# EUD-FIDELITY CAVEAT: routing the investigation browser through mitmproxy means the
# target site sees mitmproxy's TLS (its JA4/JA3), NOT Chrome's. That is an EUD tell for
# TLS-fingerprinting kits. Use mitmproxy for convenient capture during manual triage, but
# for the highest-fidelity visit capture over CDP (Network domain + NetLog) and let Chrome
# speak TLS directly. (Chrome's JA4 is identical on Windows and Linux, so TLS is not an OS
# discriminator - but mitmproxy's own JA4 is not Chrome's at all.)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'SilentlyContinue'

$MITM_EXE      = "C:\Program Files\mitmproxy\bin\mitmweb.exe"
$MITM_CERT_CER = "$env:USERPROFILE\.mitmproxy\mitmproxy-ca-cert.cer"
$MITM_PORT     = 8080
$MITM_WEB_PORT = 8081
$MITM_PASSWORD = "cyberhawk"
$TOOLS_DIR     = "C:\Tools"
$START_SCRIPT  = "$TOOLS_DIR\start-mitm.ps1"
$TASK_NAME     = "mitmweb-autostart"
$CHROME_EXE    = "C:\Program Files\Google\Chrome\Application\chrome.exe"
# NOTE: --load-extension is ignored by branded Chrome 137+ (so it would NOT load the extension).
# Load the EUD extension via dev-mode "Load unpacked" in a persistent profile instead (see README).
$CHROME_ARGS   = '--disable-blink-features=AutomationControlled --no-first-run --no-default-browser-check'
$PROXY_REG     = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"

function Write-Step  { param($msg) Write-Host "[+] $msg" -ForegroundColor Cyan   }
function Write-Skip  { param($msg) Write-Host "[=] $msg" -ForegroundColor Gray   }
function Write-Warn  { param($msg) Write-Host "[!] $msg" -ForegroundColor Yellow }
function Write-Done  { param($msg) Write-Host "[v] $msg" -ForegroundColor Green  }

Write-Host "======================================================"
Write-Host "  CyberHawk MITM Proxy Setup v1.1" -ForegroundColor Cyan
Write-Host "======================================================"

if (-not (Test-Path $TOOLS_DIR)) { New-Item -ItemType Directory -Path $TOOLS_DIR -Force | Out-Null }

# -- Section 1: mitmproxy install check
Write-Host "`n-- Section 1: mitmproxy install --"
if (Test-Path $MITM_EXE) {
    Write-Skip "Already installed: $MITM_EXE"
} else {
    Write-Step "Downloading mitmproxy 12.2.3..."
    $installer = "$env:TEMP\mitmproxy-installer.exe"
    try {
        Invoke-WebRequest -Uri "https://downloads.mitmproxy.org/12.2.3/mitmproxy-12.2.3-windows-x86_64-installer.exe" -OutFile $installer -UseBasicParsing
        Start-Process -FilePath $installer -ArgumentList "/S" -Wait
        Remove-Item $installer -Force
        if (Test-Path $MITM_EXE) { Write-Done "Installed" }
        else { Write-Warn "Install may have failed"; exit 1 }
    } catch { Write-Warn "Download failed: $_"; exit 1 }
}

# -- Section 2: CA cert generation
Write-Host "`n-- Section 2: CA cert generation --"
if (Test-Path $MITM_CERT_CER) {
    Write-Skip "CA cert exists: $MITM_CERT_CER"
} else {
    Write-Step "Starting mitmweb briefly to generate CA cert..."
    $proc = Start-Process -FilePath $MITM_EXE -PassThru -WindowStyle Hidden `
        -ArgumentList "--listen-host","0.0.0.0","--listen-port",$MITM_PORT,"--web-host","127.0.0.1","--web-port",$MITM_WEB_PORT
    $waited = 0
    while (-not (Test-Path $MITM_CERT_CER) -and $waited -lt 15) { Start-Sleep 1; $waited++ }
    Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    if (Test-Path $MITM_CERT_CER) { Write-Done "CA cert generated" }
    else { Write-Warn "CA cert not found after ${waited}s" }
}

# -- Section 3: Import CA cert to Trusted Root
Write-Host "`n-- Section 3: CA cert import --"
if (Test-Path $MITM_CERT_CER) {
    $certObj = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($MITM_CERT_CER)
    $thumb   = $certObj.Thumbprint
    if (Get-ChildItem Cert:\LocalMachine\Root | Where-Object { $_.Thumbprint -eq $thumb }) {
        Write-Skip "Already in LocalMachine\Root"
    } else {
        Import-Certificate -FilePath $MITM_CERT_CER -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
        Write-Step "Imported to LocalMachine\Root"
    }
    if (Get-ChildItem Cert:\CurrentUser\Root | Where-Object { $_.Thumbprint -eq $thumb }) {
        Write-Skip "Already in CurrentUser\Root"
    } else {
        Import-Certificate -FilePath $MITM_CERT_CER -CertStoreLocation Cert:\CurrentUser\Root | Out-Null
        Write-Step "Imported to CurrentUser\Root"
    }
} else {
    Write-Warn "CA cert not found -- skipping import"
}

# -- Section 4: Write fixed start-mitm.ps1
# BUG FIXED: Previous version launched Chrome without --load-extension flags.
Write-Host "`n-- Section 4: start-mitm.ps1 (fixed) --"
$startScript = @"
# CyberHawk mitmweb Launcher v1.1
# Fixed 2026-12-14: Chrome opens WITH EUD extension flags.
Stop-Process -Name "mitmweb" -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 1500
Start-Process -FilePath "C:\Program Files\mitmproxy\bin\mitmweb.exe" ``
    -ArgumentList "--listen-host","0.0.0.0","--listen-port","8080","--web-host","127.0.0.1","--web-port","8081","--set","web_password=cyberhawk" ``
    -WindowStyle Hidden
Start-Sleep -Seconds 3
`$reg = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
Set-ItemProperty -Path `$reg -Name "ProxyEnable"   -Value 1
Set-ItemProperty -Path `$reg -Name "ProxyServer"   -Value "127.0.0.1:8080"
Set-ItemProperty -Path `$reg -Name "ProxyOverride" -Value "localhost;127.*;10.*;<local>"
`$chrome = "C:\Program Files\Google\Chrome\Application\chrome.exe"
if (Test-Path `$chrome) {
    Start-Process `$chrome -ArgumentList '--load-extension="C:\Tools\eh-eud-ext" --disable-extensions-except="C:\Tools\eh-eud-ext" --disable-blink-features=AutomationControlled --no-first-run http://127.0.0.1:8081'
}
"@
Set-Content -Path $START_SCRIPT -Value $startScript -Encoding UTF8
Write-Step "Written: $START_SCRIPT"

# -- Section 5: Task Scheduler
Write-Host "`n-- Section 5: Task Scheduler --"
Unregister-ScheduledTask -TaskName $TASK_NAME -Confirm:$false -ErrorAction SilentlyContinue
$action    = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-ExecutionPolicy Bypass -WindowStyle Hidden -File `"$START_SCRIPT`""
$trigger   = New-ScheduledTaskTrigger -AtLogOn
$settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 0) -MultipleInstances IgnoreNew
$principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Highest
Register-ScheduledTask -TaskName $TASK_NAME -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null
Write-Step "Task '$TASK_NAME' registered (AtLogon, Highest, Hidden)"

# -- Section 6: System proxy
Write-Host "`n-- Section 6: System proxy --"
Set-ItemProperty -Path $PROXY_REG -Name "ProxyEnable"   -Value 1
Set-ItemProperty -Path $PROXY_REG -Name "ProxyServer"   -Value "127.0.0.1:$MITM_PORT"
Set-ItemProperty -Path $PROXY_REG -Name "ProxyOverride" -Value "localhost;127.*;10.*;<local>"
Write-Step "Proxy: 127.0.0.1:$MITM_PORT  bypass: localhost;127.*;10.*;<local>"

$running = Get-Process -Name "mitmweb" -ErrorAction SilentlyContinue
if ($running) { Write-Skip "mitmweb already running (PID $($running.Id))" }
else {
    Start-Process -FilePath $MITM_EXE -WindowStyle Hidden `
        -ArgumentList "--listen-host","0.0.0.0","--listen-port",$MITM_PORT,"--web-host","127.0.0.1","--web-port",$MITM_WEB_PORT,"--set","web_password=$MITM_PASSWORD"
    Start-Sleep 2
    $p2 = Get-Process -Name "mitmweb" -ErrorAction SilentlyContinue
    if ($p2) { Write-Step "mitmweb started (PID $($p2.Id))" }
    else     { Write-Warn "mitmweb may not have started" }
}

# -- Section 7: START-MITM.bat (manual restart helper)
Write-Host "`n-- Section 7: START-MITM.bat --"
$startBat = @"
@echo off
REM CyberHawk -- Start mitmweb + set system proxy
REM Use this if mitmweb crashed or was not started by the autostart task.
powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden -File "C:\Tools\start-mitm.ps1"
"@
Set-Content -Path "$TOOLS_DIR\START-MITM.bat" -Value $startBat -Encoding UTF8
Write-Step "Written: $TOOLS_DIR\START-MITM.bat"

# -- Section 8: clear-mitm-flows.bat (run after every investigation session)
Write-Host "`n-- Section 8: clear-mitm-flows.bat --"
$clearBat = @"
@echo off
REM CyberHawk -- Clear mitmweb flows after each investigation session
REM Run before starting a new investigation to avoid flow bleed.
echo [CyberHawk] Clearing mitmweb captured flows...
curl -s -X DELETE "http://127.0.0.1:$MITM_WEB_PORT/flows" -H "Authorization: Bearer $MITM_PASSWORD" >nul 2>&1
if %ERRORLEVEL% == 0 (
    echo [+] Flows cleared successfully.
) else (
    echo [!] Failed -- is mitmweb running? Start with START-MITM.bat
)
echo.
pause
"@
Set-Content -Path "$TOOLS_DIR\clear-mitm-flows.bat" -Value $clearBat -Encoding UTF8
Write-Step "Written: $TOOLS_DIR\clear-mitm-flows.bat"

# -- Section 9: Desktop shortcuts
Write-Host "`n-- Section 9: Desktop shortcuts --"
$WS = New-Object -ComObject WScript.Shell

# START-MITM shortcut
$lb = $WS.CreateShortcut("$env:USERPROFILE\Desktop\START-MITM.lnk")
$lb.TargetPath = "$TOOLS_DIR\START-MITM.bat"
$lb.Description = "Start mitmweb + set system proxy"; $lb.Save()
Write-Step "START-MITM.lnk"

# Clear flows shortcut
$lc = $WS.CreateShortcut("$env:USERPROFILE\Desktop\Clear MITM Flows.lnk")
$lc.TargetPath = "$TOOLS_DIR\clear-mitm-flows.bat"
$lc.Description = "Clear mitmweb flows -- run after every investigation session"; $lc.Save()
Write-Step "Clear MITM Flows.lnk"

if (Test-Path $CHROME_EXE) {
    $l1 = $WS.CreateShortcut("$env:USERPROFILE\Desktop\CyberHawk Sandbox Chrome.lnk")
    $l1.TargetPath = $CHROME_EXE; $l1.Arguments = $CHROME_ARGS
    $l1.Description = "CyberHawk EUD Sandbox Chrome -- use for ALL investigation browsing"; $l1.Save()
    Write-Step "CyberHawk Sandbox Chrome.lnk"
    $l2 = $WS.CreateShortcut("$env:USERPROFILE\Desktop\mitmweb UI.lnk")
    $l2.TargetPath = $CHROME_EXE; $l2.Arguments = "$CHROME_ARGS http://127.0.0.1:$MITM_WEB_PORT"
    $l2.Description = "mitmweb flow inspector"; $l2.Save()
    Write-Step "mitmweb UI.lnk -> http://127.0.0.1:$MITM_WEB_PORT"
} else { Write-Warn "Chrome not found -- Chrome shortcuts skipped" }

Write-Host "`n======================================================"
Write-Done " MITM proxy setup complete"
Write-Host "  mitmweb UI : http://127.0.0.1:$MITM_WEB_PORT  (password: $MITM_PASSWORD)"
Write-Host "  Proxy      : 127.0.0.1:$MITM_PORT"
Write-Host "  Autostart  : Task '$TASK_NAME' fires at every logon"
Write-Host ""
Write-Host "  Desktop shortcuts created:"
Write-Host "    START-MITM.bat          -- manual start / restart mitmweb"
Write-Host "    Clear MITM Flows.lnk    -- clear flows after EVERY session"
Write-Host "    CyberHawk Sandbox Chrome -- investigation browser"
Write-Host "    mitmweb UI              -- flow inspector at :$MITM_WEB_PORT"
Write-Host ""
Write-Host "  IMPORTANT: Run 'Clear MITM Flows' before each new investigation"
Write-Host "======================================================"

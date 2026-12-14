@echo off
REM CyberHawk — Clear mitmweb flows after each investigation session
REM Run this before starting a new investigation to avoid flow bleed.
REM Requires mitmweb running at 127.0.0.1:8081 (password: cyberhawk)

echo [CyberHawk] Clearing mitmweb captured flows...

curl -s -X DELETE "http://127.0.0.1:8081/flows" -H "Authorization: Bearer cyberhawk" >nul 2>&1

if %ERRORLEVEL% == 0 (
    echo [+] Flows cleared successfully.
) else (
    echo [!] Failed to clear flows - is mitmweb running?
    echo     Start it with START-MITM.bat or reboot ^(autostart will fire^).
)

echo.
pause

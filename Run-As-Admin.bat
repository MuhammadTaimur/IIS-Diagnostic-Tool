@echo off
:: IIS Diagnostic Tool Launcher
:: Automatically requests Administrator elevation and runs the PowerShell diagnostic script

echo.
echo  ================================================
echo   IIS Diagnostic Tool
echo   Requesting Administrator privileges...
echo  ================================================
echo.

:: Check if already running as admin
net session >nul 2>&1
if %errorLevel% == 0 (
    goto :RunScript
) else (
    :: Re-launch with elevation
    powershell -Command "Start-Process -FilePath 'cmd.exe' -ArgumentList '/c \"%~f0\"' -Verb RunAs"
    exit /b
)

:RunScript
cls
echo.
echo  ================================================
echo   IIS Diagnostic Tool - Running Diagnostics...
echo  ================================================
echo.

:: Set execution policy for this session and run the script
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0IIS-Diagnostic.ps1"

if %errorLevel% neq 0 (
    echo.
    echo  [ERROR] Script encountered an error. Exit code: %errorLevel%
    echo  Try running PowerShell directly as Administrator.
    echo.
    pause
) else (
    echo.
    echo  Done! The HTML report should have opened in your browser.
    echo  If not, check your Desktop for IIS-Diagnostic-Report.html
    echo.
    pause
)

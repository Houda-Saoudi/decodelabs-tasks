@echo off
REM ============================================================
REM  RunAudit.bat - One-click launcher for the Security Audit Tool
REM  Double-click this file. That's it. No typing required.
REM
REM  What it does, in order:
REM   1. Asks Windows for Administrator permission (a popup will
REM      appear - click "Yes". This is required because security
REM      checks like firewall/BitLocker status need admin rights.)
REM   2. Runs the full system audit (SecurityAudit.ps1)
REM   3. Builds the visual website dashboard (GenerateDashboard.ps1)
REM   4. Opens the dashboard in your browser automatically
REM ============================================================

title Security Audit Tool - Launcher

REM --- Step 1: Check if we're running as Administrator. ---
REM If not, relaunch this same script WITH admin rights and exit
REM this non-admin instance. This is the standard trick for batch
REM files since .bat files can't request admin rights on their own.
net session >nul 2>&1
if %errorLevel% NEQ 0 (
    echo Requesting Administrator permission...
    powershell -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

REM --- OPTIONAL: Paste your free Gemini API key below for the   ---
REM --- live AI Security Advisor. Leave it blank to use the      ---
REM --- offline rule-based advisor instead (still works great).  ---
REM --- Get a free key at: https://aistudio.google.com/app/apikey
REM --- This MUST be set here, AFTER the admin check above, since
REM --- the elevated relaunch starts a fresh process that does not
REM --- inherit variables set before it.
REM --- WARNING: if you upload this project to GitHub or share it,
REM --- clear this line back to blank first. Never share API keys.
set GEMINI_API_KEY=

echo ============================================================
echo   SECURITY AUDIT TOOL
echo   DecodeLabs Project 4
echo ============================================================
echo.
echo Running as Administrator - good.
echo.

REM --- Step 2: Run the main audit script. ---
REM -ExecutionPolicy Bypass applies ONLY to this one launch, not
REM a permanent system change - same safety scope as before.
echo [1/3] Running system vulnerability scan...
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0SecurityAudit.ps1"

echo.
echo [2/3] Building your visual dashboard...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0GenerateDashboard.ps1"

echo.
echo [3/3] Done. Your dashboard should now be open in your browser.
echo.
echo TIP: Run this again AFTER fixing the issues found, to build
echo      your before/after comparison and update the dashboard.
echo.
pause

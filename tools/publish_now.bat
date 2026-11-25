@echo off
chcp 65001 >nul 2>&1
cd /d "%~dp0.."
set "PY=C:\Users\86139\.workbuddy\binaries\python\versions\3.13.12\python.exe"
if not exist "%PY%" set "PY=python"
echo.
echo ========================================================
echo   Pwn Notes - manual publish
echo   sync Typora notes + commit + push to GitHub
echo ========================================================
echo.
"%PY%" tools\publish.py --prune --push
set "RC=%ERRORLEVEL%"
echo.
if "%RC%"=="0" (
  echo [OK] Pushed. Site will update in 1-2 minutes.
) else (
  echo [FAILED] exit code %RC%. Read the messages above.
)
echo.
if /i "%~1"=="--no-pause" exit /b %RC%
pause
exit /b %RC%

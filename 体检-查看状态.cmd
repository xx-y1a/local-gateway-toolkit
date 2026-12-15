@echo off
rem ============================================================
rem  Read-only health check.  PURE ASCII ONLY - see the launcher.
rem ============================================================
chcp 65001 >nul 2>&1
title Antigravity Check
cd /d "%~dp0"

set "PY="
where python >nul 2>&1 && set "PY=python"
rem Microsoft Store ships a 0-byte app-execution-alias named python.exe;
rem running it only opens the Store and looks like a hang. Verify it works.
if defined PY (
    "%PY%" -c "import sys" >nul 2>&1
    if errorlevel 1 set "PY="
)
if not defined PY if exist "C:\Program Files\Python312\python.exe" set "PY=C:\Program Files\Python312\python.exe"
if not defined PY if exist "C:\Program Files\Python311\python.exe" set "PY=C:\Program Files\Python311\python.exe"
if not defined PY if exist "%LOCALAPPDATA%\Programs\Python\Python312\python.exe" set "PY=%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
if not defined PY if exist "%LOCALAPPDATA%\Programs\Python\Python311\python.exe" set "PY=%LOCALAPPDATA%\Programs\Python\Python311\python.exe"
if not defined PY if exist "%LOCALAPPDATA%\Programs\Python\Python310\python.exe" set "PY=%LOCALAPPDATA%\Programs\Python\Python310\python.exe"
if not defined PY if exist "%~dp0Runtime\python\python.exe" set "PY=%~dp0Runtime\python\python.exe"

if not defined PY goto nopython

"%PY%" "%~dp0app.py"
set "RC=%ERRORLEVEL%"
echo.
echo   ------------------------------------------------
echo   exit code: %RC%   (read-only, nothing was changed)
echo   ------------------------------------------------
echo.
pause
exit /b %RC%

:nopython
echo.
echo   [!] Python not found.
echo       Install Python 3.10+ from https://www.python.org/downloads/
echo       and tick "Add python.exe to PATH" during setup.
echo.
pause
exit /b 11

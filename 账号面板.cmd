@echo off
rem ============================================================
rem  Account / quota panel.  PURE ASCII ONLY - see the launcher.
rem ============================================================
chcp 65001 >nul 2>&1
title Antigravity Panel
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

"%PY%" "%~dp0app.py" --panel
set "RC=%ERRORLEVEL%"
echo.
if not "%RC%"=="0" echo   exit code: %RC% - read the NEXT line above.
pause
exit /b %RC%

:nopython
echo.
echo   [!] Python not found.
echo       Install Python 3.10+ from https://www.python.org/downloads/
echo.
pause
exit /b 11

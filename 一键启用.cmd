@echo off
rem ============================================================
rem  Antigravity Launcher - the only entry point.
rem
rem  THIS FILE MUST STAY PURE ASCII.
rem  cmd.exe parses .cmd bytes with the OEM code page. Any non-ASCII
rem  byte here (even a Chinese folder name in a path) gets sliced and
rem  the tail lands in the parser as a command. chcp does not help,
rem  because parsing happens before the line is executed.
rem  All Chinese output comes from app.py instead.
rem ============================================================
chcp 65001 >nul 2>&1
title Antigravity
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

"%PY%" "%~dp0app.py" --auto
set "RC=%ERRORLEVEL%"
goto done

:nopython
echo.
echo   [!] Python not found.
echo.
echo       Install Python 3.10 or newer:
echo         https://www.python.org/downloads/
echo       During setup tick:  Add python.exe to PATH
echo.
set "RC=11"

:done
echo.
echo   ------------------------------------------------
echo   exit code: %RC%
if not "%RC%"=="0" echo   Read the NEXT line above - it says what to do.
echo   ------------------------------------------------
echo.
pause

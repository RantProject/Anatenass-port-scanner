@echo off
rem pscan - launcher singkat untuk port scanner.
rem   pscan              -> buka GUI
rem   pscan -p 1-1024    -> jalankan CLI (argumen diteruskan ke portscan.py)
setlocal
set "DIR=%~dp0"

if "%~1"=="" (
    where pythonw.exe >nul 2>nul
    if %errorlevel%==0 (
        start "" pythonw.exe "%DIR%portscan_gui.py"
    ) else (
        start "" python.exe "%DIR%portscan_gui.py"
    )
) else (
    python "%DIR%portscan.py" %*
)

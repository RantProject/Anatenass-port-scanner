@echo off
rem Jalankan GUI port scanner tanpa jendela konsol, dari folder mana pun.
cd /d "%~dp0"

where pythonw.exe >nul 2>nul
if %errorlevel%==0 (
    start "" pythonw.exe "%~dp0portscan_gui.py"
) else (
    start "" python.exe "%~dp0portscan_gui.py"
)

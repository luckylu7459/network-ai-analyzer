@echo off
chcp 65001 >nul
cd /d "%~dp0src"
python gui.py
echo.
echo === Program exited, code %errorlevel% ===
pause

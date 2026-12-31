@echo off
setlocal
cd /d "%~dp0"
py -3.12 bootstrap.py
if errorlevel 1 goto fail
docker compose up --build -d --wait
if errorlevel 1 goto fail
start "" "http://localhost:8180"
exit /b 0
:fail
echo Check Python 3.12 and start Docker Desktop in Linux container mode.
pause
exit /b 1

@echo off
rem Stops both GRC parts. The data stays.
setlocal
set "PATH=%PATH%;C:\Program Files\Docker\Docker\resources\bin"
cd /d "%~dp0..\.." || exit /b 1
docker compose stop grc-risk grc-compliance grc-risk-db
if not "%~1"=="nopause" pause

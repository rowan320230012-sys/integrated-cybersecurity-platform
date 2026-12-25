@echo off
rem Starts the whole GRC project (risk + compliance) in Docker and opens it. It deletes nothing.
setlocal
set "PATH=%PATH%;C:\Program Files\Docker\Docker\resources\bin"
cd /d "%~dp0..\.." || goto fail
if not exist .env (echo .env is missing. See Set up once in grc/risk/README.md & goto fail)
docker info >nul 2>&1 && goto up
echo Starting Docker Desktop, please wait...
start "" "C:\Program Files\Docker\Docker\Docker Desktop.exe"
set /a tries=0
:wait
ping -n 4 127.0.0.1 >nul
docker info >nul 2>&1 && goto up
set /a tries+=1
if %tries% lss 60 goto wait
echo Docker did not start. Open Docker Desktop and look at its message.
goto fail
:up
docker compose up -d --build --wait grc-risk grc-compliance || goto fail
start "" http://127.0.0.1:8005
echo.
echo GRC platform (risk + compliance): http://127.0.0.1:8005
echo To stop it: STOP_PROJECT.cmd
if not "%~1"=="nopause" pause
exit /b 0
:fail
echo Not started.
if not "%~1"=="nopause" pause
exit /b 1

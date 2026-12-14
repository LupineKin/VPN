@echo off
chcp 65001 >nul
cd /d "%~dp0"

curl -s -o nul -w "%%{http_code}" --max-time 2 http://127.0.0.1:8080/api/status 2>nul | findstr /b "200" >nul
if %errorlevel%==0 (
    echo VPN-shlyuz uzhe zapushchen. Otkryvayu panel...
    start "" http://127.0.0.1:8080
    exit /b 0
)

echo Zapusk VPN-shlyuza...
start "" pythonw.exe -m gateway.server --no-browser
ping 127.0.0.1 -n 4 >nul
start "" http://127.0.0.1:8080

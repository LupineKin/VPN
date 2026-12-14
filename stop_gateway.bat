@echo off
chcp 65001 >nul
cd /d "%~dp0"

powershell -NoProfile -Command "$pidFile = 'logs\gateway.pid'; if (Test-Path $pidFile) { $gwPid = [int](Get-Content $pidFile -Raw).Trim(); Stop-Process -Id $gwPid -Force -ErrorAction SilentlyContinue; Remove-Item $pidFile -Force -ErrorAction SilentlyContinue }; Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { ($_.Name -match '^pythonw?\.exe$' -and $_.CommandLine -like '*gateway.server*') -or ($_.Name -eq 'xray.exe' -and $_.ExecutablePath -like '*\VPN\bin\xray\*') } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"

echo VPN-shlyuz ostanovlen.
ping 127.0.0.1 -n 3 >nul

$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
    exit
}

$ip = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object {
    $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" -and
    ($_.IPAddress -like "192.168.*" -or $_.IPAddress -like "10.*" -or $_.IPAddress -like "172.*")
} | Sort-Object { if ($_.InterfaceAlias -like "*Radmin*" -or $_.InterfaceAlias -like "*WARP*") { 1 } else { 0 } } | Select-Object -First 1).IPAddress

if (-not $ip) {
    Write-Host "LAN IPv4 ne nayden." -ForegroundColor Red
    Read-Host "Press Enter"
    exit 1
}

$parts = $ip.Split(".")
$subnet = "$($parts[0]).$($parts[1]).$($parts[2]).0/24"

Remove-NetFirewallRule -DisplayName "VPN Gateway (LAN TCP)" -ErrorAction SilentlyContinue
Remove-NetFirewallRule -DisplayName "VPN Gateway (LAN UDP)" -ErrorAction SilentlyContinue

New-NetFirewallRule -DisplayName "VPN Gateway (LAN TCP)" -Direction Inbound -Action Allow -Protocol TCP -LocalPort 10808,10809,8388,8080 -RemoteAddress $subnet -Profile Any | Out-Null
New-NetFirewallRule -DisplayName "VPN Gateway (LAN UDP)" -Direction Inbound -Action Allow -Protocol UDP -LocalPort 10808,8388 -RemoteAddress $subnet -Profile Any | Out-Null

Write-Host "Pravila braundmauera sozdany dlya podsjeti $subnet (IP etogo PK: $ip)." -ForegroundColor Green
Write-Host "Razresheny TCP: 10808, 10809, 8388, 8080; UDP: 10808, 8388."
Read-Host "Press Enter"

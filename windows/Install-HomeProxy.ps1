# Home Proxy Gateway — Windows installer (via WSL2).
#
# Windows has no iptables, so the gateway runs inside WSL2 Ubuntu with
# "mirrored" networking: WSL shares the Windows machine's LAN address,
# and the Linux installer then works exactly like on a Linux box
# (xray, transparent gateway, panel, DNS). Requires Windows 11
# (WSL 2.2+) and an administrator PowerShell.
#
# Usage: right-click > Run with PowerShell (as Administrator).
#   .\Install-HomeProxy.ps1 [-SubscriptionUrl <url>]
#
# After it finishes, phones use THIS Windows PC's LAN IP as their
# Wi-Fi gateway, exactly like the Linux setup. The panel is at
# http://<windows-lan-ip>:8888.
param(
  [string]$SubscriptionUrl = ""
)

$ErrorActionPreference = "Stop"
if (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole] "Administrator")) {
  Write-Host "Please run this script as Administrator." -ForegroundColor Red
  exit 1
}

# 1. WSL with mirrored networking + systemd (needed by the gateway).
$wslConfig = "$env:USERPROFILE\.wslconfig"
$wanted = "[wsl2]`nnetworking=mirrored`n`n[boot]`nsystemd=true`n"
$current = ""
if (Test-Path $wslConfig) { $current = Get-Content $wslConfig -Raw }
if ($current -notmatch "networking=mirrored" -or $current -notmatch "systemd=true") {
  Write-Host "Writing $wslConfig (mirrored networking + systemd)..."
  Set-Content -Path $wslConfig -Value $wanted -Encoding ascii
}

# 2. Install Ubuntu if WSL has no distro yet.
$distros = (wsl --list --quiet) -join "`n"
if ($distros -notmatch "Ubuntu") {
  Write-Host "Installing Ubuntu in WSL (this downloads ~500 MB)..."
  wsl --install -d Ubuntu --no-launch
  Write-Host "Ubuntu installed. Please open Ubuntu once, create a user, then re-run this script."
  exit 0
}

# 3. Copy the project into WSL and run the Linux installer there.
$repoRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$wslPath = "/tmp/home-proxy-gateway"
Write-Host "Copying the project into WSL..."
wsl -d Ubuntu -u root bash -c "rm -rf $wslPath; mkdir -p $wslPath"
$dest = "\\wsl$\Ubuntu$($wslPath -replace '/','\')"
Copy-Item -Recurse -Force "$repoRoot\*" $dest
Write-Host "Running the Linux installer inside WSL..."
if ($SubscriptionUrl) {
  wsl -d Ubuntu -u root bash -c "cd $wslPath && bash install.sh --subscription '$SubscriptionUrl'"
} else {
  wsl -d Ubuntu -u root bash -c "cd $wslPath && bash install.sh"
}

$lanIp = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.InterfaceAlias -notmatch "WSL|vEthernet|Loopback|Bluetooth" -and $_.IPAddress -notmatch "^169\.254\." } | Select-Object -First 1).IPAddress
Write-Host ""
Write-Host "==================== DONE ====================" -ForegroundColor Green
Write-Host "Panel: http://$lanIp`:8888   (LAN only)"
Write-Host "On each phone (same home Wi-Fi): Static IP, Gateway $lanIp, DNS $lanIp, Proxy None."
Write-Host "Note: keep this PC awake while phones use it as their gateway."
Write-Host "If WSL restarts, the gateway services start automatically (systemd)."

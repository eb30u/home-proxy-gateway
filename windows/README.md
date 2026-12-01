# Windows

Windows has no iptables, so the gateway runs inside **WSL2 Ubuntu** with
*mirrored networking*: WSL shares the Windows PC's LAN address, and the
Linux installer then works exactly like on a Linux box.

## Requirements

- Windows 11 (WSL 2.2+)
- An administrator PowerShell

## Install

```powershell
.\Install-HomeProxy.ps1
# or with a subscription:
.\Install-HomeProxy.ps1 -SubscriptionUrl "https://example.com/sub"
```

The script:

1. Writes `%USERPROFILE%\.wslconfig` with `[wsl2] networking=mirrored`
   and `[boot] systemd=true`.
2. Installs Ubuntu in WSL if it is missing (first run: open Ubuntu once,
   create a user, then re-run the script).
3. Copies this repo into WSL and runs `install.sh` there.

## Phone setup

Use **this Windows PC's LAN IP** as the phone's gateway and DNS, with a
static IP — exactly like the Linux setup in the main README.

## Notes

- Keep the PC awake while phones use it as their gateway.
- The transparent gateway on WSL is the same iptables REDIRECT the Linux
  setup uses; if mirrored networking is unavailable on your Windows
  build, the HTTP/SOCKS proxy (`<pc-ip>:7890` / `:7891`) and the panel
  still work — only the gateway mode is affected.
- If WSL restarts, the services start automatically (systemd).

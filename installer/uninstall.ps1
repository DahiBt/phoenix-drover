# Remove Phoenix Drover. Keeps drover.ini, drover-packet.bin, and the log unless -Purge.
param(
    [switch]$Purge
)

$ErrorActionPreference = "Stop"

$names = @(
    "DiscordDevelopment",
    "Discord",
    "DiscordCanary",
    "DiscordPTB",
    "discord_media",
    "DiscordSystemHelper",
    "phoenix-drover"
)
$running = Get-Process -ErrorAction SilentlyContinue | Where-Object { $names -contains $_.ProcessName }
if ($running) {
    $list = ($running | Select-Object -ExpandProperty ProcessName -Unique) -join ", "
    Write-Error "Close these processes first: $list"
    exit 1
}

$dest = Join-Path $env:LOCALAPPDATA "PhoenixDrover"
foreach ($file in @("phoenix-drover.dll", "phoenix-drover.exe", "drover.ini.example")) {
    $path = Join-Path $dest $file
    if (Test-Path -LiteralPath $path) {
        Remove-Item -LiteralPath $path -Force
        Write-Output "Removed $path"
    }
}
if ($Purge) {
    foreach ($file in @("drover.ini", "drover-packet.bin", "phoenix-drover.log")) {
        $path = Join-Path $dest $file
        if (Test-Path -LiteralPath $path) {
            Remove-Item -LiteralPath $path -Force
            Write-Output "Removed $path"
        }
    }
    if (Test-Path -LiteralPath $dest) {
        Remove-Item -LiteralPath $dest -Force -ErrorAction SilentlyContinue
    }
}

$desktop = [Environment]::GetFolderPath('Desktop')
foreach ($link in @(
    (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\Phoenix Drover.lnk"),
    (Join-Path $desktop "Phoenix Drover.lnk")
)) {
    if (Test-Path -LiteralPath $link) {
        Remove-Item -LiteralPath $link -Force
        Write-Output "Removed $link"
    }
}

Write-Output "Phoenix Drover uninstalled."
if (-not $Purge) {
    Write-Output "drover.ini, drover-packet.bin, and phoenix-drover.log were left in $dest. Pass -Purge to delete them."
}

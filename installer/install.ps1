# Install Phoenix Drover for the current user.
# Requires Discord (and discord_media) to be closed so a loaded DLL is not overwritten.
param(
    [string]$Source = $PSScriptRoot
)

$ErrorActionPreference = "Stop"

function Fail([string]$Message) {
    Write-Error $Message
    exit 1
}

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
    Fail "Close these processes first, then run the installer again: $list"
}

foreach ($file in @("phoenix-drover.dll", "phoenix-drover.exe", "drover.ini.example")) {
    if (-not (Test-Path -LiteralPath (Join-Path $Source $file))) {
        Fail "Missing $file in $Source"
    }
}

$dest = Join-Path $env:LOCALAPPDATA "PhoenixDrover"
New-Item -ItemType Directory -Force -Path $dest | Out-Null
Copy-Item -LiteralPath (Join-Path $Source "phoenix-drover.dll") -Destination (Join-Path $dest "phoenix-drover.dll") -Force
Copy-Item -LiteralPath (Join-Path $Source "phoenix-drover.exe") -Destination (Join-Path $dest "phoenix-drover.exe") -Force
Copy-Item -LiteralPath (Join-Path $Source "drover.ini.example") -Destination (Join-Path $dest "drover.ini.example") -Force
$ini = Join-Path $dest "drover.ini"
if (-not (Test-Path -LiteralPath $ini)) {
    Copy-Item -LiteralPath (Join-Path $Source "drover.ini.example") -Destination $ini
    Write-Output "Created $ini"
} else {
    Write-Output "Left existing $ini in place"
}

$shell = New-Object -ComObject WScript.Shell
$desktop = [Environment]::GetFolderPath('Desktop')
$targets = @(
    (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\Phoenix Drover.lnk"),
    (Join-Path $desktop "Phoenix Drover.lnk")
)
foreach ($link in $targets) {
    $sc = $shell.CreateShortcut($link)
    $sc.TargetPath = Join-Path $dest "phoenix-drover.exe"
    $sc.WorkingDirectory = $dest
    $sc.Description = "Start Discord Phoenix with Phoenix Drover"
    $sc.Save()
    Write-Output "Shortcut $link"
}

Write-Output ""
Write-Output "Installed to $dest"
Write-Output "Edit drover.ini, then start Discord from the Phoenix Drover shortcut."
Write-Output "The log is $dest\phoenix-drover.log"

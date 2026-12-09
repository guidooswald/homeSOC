$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$desktop = [Environment]::GetFolderPath('Desktop')
$shortcutPath = Join-Path $desktop 'HomeSOC.lnk'
$targetPath = Join-Path $PSScriptRoot 'launch-homesoc.cmd'
$iconPath = Join-Path $repoRoot 'src-tauri\icons\icon.ico'

if (-not (Test-Path -LiteralPath $targetPath)) {
    throw "Launcher script not found: $targetPath"
}
if (-not (Test-Path -LiteralPath $iconPath)) {
    throw "Icon file not found: $iconPath"
}

$wsh = New-Object -ComObject WScript.Shell
$shortcut = $wsh.CreateShortcut($shortcutPath)
$shortcut.TargetPath = $targetPath
$shortcut.WorkingDirectory = $repoRoot
$shortcut.IconLocation = "$iconPath,0"
$shortcut.Description = 'Start HomeSOC Network & System Monitor'
$shortcut.WindowStyle = 1
$shortcut.Save()

Write-Output "Created desktop shortcut: $shortcutPath"

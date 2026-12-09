param(
    [switch]$WebMode
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$desktop = [Environment]::GetFolderPath('Desktop')
$shortcutPath = Join-Path $desktop 'HomeSOC.lnk'
$iconPath = Join-Path $repoRoot 'src-tauri\icons\icon.ico'

if ($WebMode) {
    $targetPath = Join-Path $PSScriptRoot 'launch-homesoc.cmd'
    $description = 'Start HomeSOC in Web Mode (Browser)'
    if (-not (Test-Path -LiteralPath $targetPath)) {
        throw "Launcher script not found: $targetPath"
    }
} else {
    $targetPath = Join-Path $repoRoot 'src-tauri\target\release\homesoc.exe'
    $description = 'HomeSOC — Native Windows Network & System Monitor'
    if (-not (Test-Path -LiteralPath $targetPath)) {
        throw "Native release executable not found: $targetPath. Run 'npm run tauri build' first."
    }
}

if (-not (Test-Path -LiteralPath $iconPath)) {
    throw "Icon file not found: $iconPath"
}

$wsh = New-Object -ComObject WScript.Shell
$shortcut = $wsh.CreateShortcut($shortcutPath)
$shortcut.TargetPath = $targetPath
$shortcut.WorkingDirectory = $repoRoot
$shortcut.IconLocation = "$iconPath,0"
$shortcut.Description = $description
$shortcut.WindowStyle = 1
$shortcut.Save()

Write-Output "Created desktop shortcut: $shortcutPath -> $targetPath"

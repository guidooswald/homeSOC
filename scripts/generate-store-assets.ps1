$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Drawing

$root = Split-Path -Parent $PSScriptRoot
$iconPath = Join-Path $root "src-tauri\icons\icon.png"
$outDir = Join-Path $root "store\assets"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

$bgDark = [System.Drawing.Color]::FromArgb(255, 30, 27, 23)      # #1e1b17
$bgCard = [System.Drawing.Color]::FromArgb(255, 42, 37, 31)      # #2a251f
$borderCol = [System.Drawing.Color]::FromArgb(255, 74, 65, 52)   # #4a4134
$accentCol = [System.Drawing.Color]::FromArgb(255, 217, 155, 67) # #d99b43
$textCol = [System.Drawing.Color]::FromArgb(255, 236, 228, 212)  # #ece4d4
$mutedCol = [System.Drawing.Color]::FromArgb(255, 168, 156, 138) # #a89c8a

$icon = [System.Drawing.Image]::FromFile($iconPath)

function Save-Canvas([int]$w, [int]$h, [string]$fileName, [scriptblock]$draw) {
    $bmp = New-Object System.Drawing.Bitmap($w, $h)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::AntiAliasGridFit
    $g.Clear($bgDark)
    & $draw $g $w $h
    $target = Join-Path $outDir $fileName
    $bmp.Save($target, [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose()
    $bmp.Dispose()
    Write-Output "Generated $target (${w}x${h})"
}

function Draw-CenteredText($g, [string]$text, [float]$size, [System.Drawing.FontStyle]$style, $color, [float]$cx, [float]$y, [float]$maxW) {
    $font = New-Object System.Drawing.Font("Consolas", $size, $style)
    $brush = New-Object System.Drawing.SolidBrush($color)
    $sf = New-Object System.Drawing.StringFormat
    $sf.Alignment = [System.Drawing.StringAlignment]::Center
    $sf.LineAlignment = [System.Drawing.StringAlignment]::Near
    $rect = New-Object System.Drawing.RectangleF(($cx - $maxW / 2), $y, $maxW, 200)
    $g.DrawString($text, $font, $brush, $rect, $sf)
    $sf.Dispose(); $brush.Dispose(); $font.Dispose()
}

# 1. Store Box Art / App Icon (300x300)
Save-Canvas 300 300 "StoreLogo-300x300.png" {
    param($g, $w, $h)
    $pad = 24
    $g.DrawImage($icon, $pad, $pad, $w - 2 * $pad, $h - 2 * $pad)
}

# 2. MSIX Wide310x150Logo (310x150)
Save-Canvas 310 150 "Wide310x150Logo.png" {
    param($g, $w, $h)
    $g.DrawImage($icon, 26, 25, 100, 100)
    $font = New-Object System.Drawing.Font("Consolas", 22, [System.Drawing.FontStyle]::Bold)
    $brush = New-Object System.Drawing.SolidBrush($textCol)
    $g.DrawString("HomeSOC", $font, $brush, 138, 48)
    $subFont = New-Object System.Drawing.Font("Consolas", 10, [System.Drawing.FontStyle]::Regular)
    $subBrush = New-Object System.Drawing.SolidBrush($accentCol)
    $g.DrawString("LAN · PROCS · WI-FI", $subFont, $subBrush, 140, 84)
    $font.Dispose(); $brush.Dispose(); $subFont.Dispose(); $subBrush.Dispose()
}

# 3. MSIX SplashScreen (620x300)
Save-Canvas 620 300 "SplashScreen.png" {
    param($g, $w, $h)
    $iconSize = 112
    $g.DrawImage($icon, [int](($w - $iconSize) / 2), 52, $iconSize, $iconSize)
    Draw-CenteredText $g "HomeSOC" 28 ([System.Drawing.FontStyle]::Bold) $textCol ($w / 2) 182 500
    Draw-CenteredText $g "HOME NETWORK SECURITY OPERATIONS CENTER" 11 ([System.Drawing.FontStyle]::Regular) $mutedCol ($w / 2) 226 560
}

# 4. Poster Art (720x1080)
Save-Canvas 720 1080 "PosterArt-720x1080.png" {
    param($g, $w, $h)
    $pen = New-Object System.Drawing.Pen($borderCol, 2)
    $g.DrawRectangle($pen, 28, 28, $w - 56, $h - 56)
    $iconSize = 260
    $g.DrawImage($icon, [int](($w - $iconSize) / 2), 230, $iconSize, $iconSize)
    Draw-CenteredText $g "HomeSOC" 52 ([System.Drawing.FontStyle]::Bold) $textCol ($w / 2) 545 640
    Draw-CenteredText $g "HOME NETWORK SECURITY OPERATIONS CENTER" 14 ([System.Drawing.FontStyle]::Bold) $accentCol ($w / 2) 630 620
    Draw-CenteredText $g "LAN Discovery · Live ETW Traffic · Wi-Fi Spectrum" 15 ([System.Drawing.FontStyle]::Regular) $mutedCol ($w / 2) 695 620
    $pen.Dispose()
}

# 5. Super Hero Art / Promotional Artwork (1920x1080)
Save-Canvas 1920 1080 "SuperHeroArt-1920x1080.png" {
    param($g, $w, $h)
    # Subtle grid lines
    $gridPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(40, 217, 155, 67), 1)
    for ($x = 0; $x -lt $w; $x += 80) { $g.DrawLine($gridPen, $x, 0, $x, $h) }
    for ($y = 0; $y -lt $h; $y += 80) { $g.DrawLine($gridPen, 0, $y, $w, $y) }
    $gridPen.Dispose()

    $cardBrush = New-Object System.Drawing.SolidBrush($bgCard)
    $borderPen = New-Object System.Drawing.Pen($borderCol, 2)
    $g.FillRectangle($cardBrush, 140, 210, 1640, 660)
    $g.DrawRectangle($borderPen, 140, 210, 1640, 660)
    $cardBrush.Dispose(); $borderPen.Dispose()

    $g.DrawImage($icon, 260, 350, 380, 380)

    $titleFont = New-Object System.Drawing.Font("Consolas", 86, [System.Drawing.FontStyle]::Bold)
    $titleBrush = New-Object System.Drawing.SolidBrush($textCol)
    $g.DrawString("HomeSOC", $titleFont, $titleBrush, 720, 350)

    $subFont = New-Object System.Drawing.Font("Consolas", 26, [System.Drawing.FontStyle]::Bold)
    $subBrush = New-Object System.Drawing.SolidBrush($accentCol)
    $g.DrawString("HOME NETWORK SECURITY OPERATIONS CENTER", $subFont, $subBrush, 728, 495)

    $descFont = New-Object System.Drawing.Font("Consolas", 22, [System.Drawing.FontStyle]::Regular)
    $descBrush = New-Object System.Drawing.SolidBrush($mutedCol)
    $g.DrawString("[01] LAN Host Discovery & Trust Tracking`n[02] Live Per-Process ETW Traffic & Sockets`n[03] 2.4 / 5 / 6 GHz Wi-Fi Spectrum Analyzer", $descFont, $descBrush, 728, 565)

    $titleFont.Dispose(); $titleBrush.Dispose(); $subFont.Dispose(); $subBrush.Dispose(); $descFont.Dispose(); $descBrush.Dispose()
}

$icon.Dispose()

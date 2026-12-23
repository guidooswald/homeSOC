param(
    [string]$IdentityName = "guidooswald.homeSOC",
    [string]$Publisher = "CN=4B938E11-DD71-4D17-BB73-B7B777963388",
    [string]$PublisherDisplayName = "guidooswald",
    [string]$Version = "0.2.0.0"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$exePath = Join-Path $root "src-tauri\target\release\homesoc.exe"
if (-not (Test-Path $exePath)) {
    throw "Release binary not found at $exePath. Run 'npm run tauri build' first."
}

$makeAppx = Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\bin" -Recurse -Filter "makeappx.exe" -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -like "*\x64\makeappx.exe" } |
    Sort-Object FullName -Descending |
    Select-Object -First 1 -ExpandProperty FullName
if (-not $makeAppx) {
    throw "makeappx.exe (x64) not found under Windows Kits."
}

$stageDir = Join-Path $root "src-tauri\target\release\bundle\msix-stage"
$assetsDir = Join-Path $stageDir "Assets"
$outDir = Join-Path $root "src-tauri\target\release\bundle\msix"
$outMsix = Join-Path $outDir "HomeSOC_${Version}_x64.msix"

if (Test-Path $stageDir) { Remove-Item -Recurse -Force $stageDir }
New-Item -ItemType Directory -Force -Path $assetsDir | Out-Null
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

# Copy executable
Copy-Item $exePath (Join-Path $stageDir "homesoc.exe") -Force

# Copy MSIX visual assets
$srcIcons = Join-Path $root "src-tauri\icons"
$storeAssets = Join-Path $root "store\assets"
Copy-Item (Join-Path $srcIcons "StoreLogo.png") (Join-Path $assetsDir "StoreLogo.png") -Force
Copy-Item (Join-Path $srcIcons "Square44x44Logo.png") (Join-Path $assetsDir "Square44x44Logo.png") -Force
Copy-Item (Join-Path $srcIcons "Square150x150Logo.png") (Join-Path $assetsDir "Square150x150Logo.png") -Force
Copy-Item (Join-Path $srcIcons "Square310x310Logo.png") (Join-Path $assetsDir "Square310x310Logo.png") -Force
Copy-Item (Join-Path $storeAssets "Wide310x150Logo.png") (Join-Path $assetsDir "Wide310x150Logo.png") -Force
Copy-Item (Join-Path $storeAssets "SplashScreen.png") (Join-Path $assetsDir "SplashScreen.png") -Force

$manifest = @"
<?xml version="1.0" encoding="utf-8"?>
<Package
  xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"
  xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10"
  xmlns:rescap="http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities"
  IgnorableNamespaces="uap rescap">

  <Identity
    Name="$IdentityName"
    Publisher="$Publisher"
    Version="$Version"
    ProcessorArchitecture="x64" />

  <Properties>
    <DisplayName>HomeSOC</DisplayName>
    <PublisherDisplayName>$PublisherDisplayName</PublisherDisplayName>
    <Logo>Assets\StoreLogo.png</Logo>
    <Description>Local Windows 11 network security operations center for LAN discovery, real-time ARP/UPnP/DNS/DHCP watchdogs, live per-process traffic monitoring, and Wi-Fi spectrum analysis.</Description>
  </Properties>

  <Dependencies>
    <TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.19041.0" MaxVersionTested="10.0.26100.0" />
  </Dependencies>

  <Resources>
    <Resource Language="en-US" />
    <Resource Language="de-DE" />
    <Resource Language="es-ES" />
    <Resource Language="fr-FR" />
  </Resources>

  <Applications>
    <Application Id="HomeSOC" Executable="homesoc.exe" EntryPoint="Windows.FullTrustApplication">
      <uap:VisualElements
        DisplayName="HomeSOC"
        Description="Home Network Security Operations Center"
        BackgroundColor="#1e1b17"
        Square150x150Logo="Assets\Square150x150Logo.png"
        Square44x44Logo="Assets\Square44x44Logo.png">
        <uap:DefaultTile
          Wide310x150Logo="Assets\Wide310x150Logo.png"
          Square310x310Logo="Assets\Square310x310Logo.png" />
        <uap:SplashScreen Image="Assets\SplashScreen.png" BackgroundColor="#1e1b17" />
      </uap:VisualElements>
    </Application>
  </Applications>

  <Capabilities>
    <Capability Name="internetClient" />
    <Capability Name="privateNetworkClientServer" />
    <rescap:Capability Name="runFullTrust" />
  </Capabilities>
</Package>
"@

Set-Content -Path (Join-Path $stageDir "AppxManifest.xml") -Value $manifest -Encoding UTF8

& $makeAppx pack /d $stageDir /p $outMsix /o
if ($LASTEXITCODE -ne 0) {
    throw "makeappx pack failed with exit code $LASTEXITCODE"
}
Write-Output "Created MSIX package: $outMsix"

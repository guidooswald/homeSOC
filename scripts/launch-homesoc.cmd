@echo off
title HomeSOC
cd /d "%~dp0.."

set "NODE_EXE=node"
where node >nul 2>&1
if errorlevel 1 (
  if exist "C:\Program Files\nodejs\node.exe" (
    set "NODE_EXE=C:\Program Files\nodejs\node.exe"
  )
)

"%NODE_EXE%" "%~dp0web-dev.mjs" --open
if errorlevel 1 (
  echo.
  echo [HomeSOC] Launcher exited with an error.
  pause
  exit /b 1
)

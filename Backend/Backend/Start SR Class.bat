@echo off
title SR Class — Luxurious Study Platform
cd /d "%~dp0"

if not exist node_modules (
  echo Installing backend dependencies...
  call npm install
)

echo Starting SR Class server...
start "" /min cmd /c "node index.js"
timeout /t 2 /nobreak >nul

echo Opening SR Class in your browser...
start "" "http://localhost:5000"

@echo off
title SecretShield DevSecOps (127.0.0.1:4103)
cd /d "%~dp0"
start "" "http://127.0.0.1:4103"
node server.js
pause

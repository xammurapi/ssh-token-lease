@echo off
set PSModulePath=
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0rutoken-askpass.ps1"

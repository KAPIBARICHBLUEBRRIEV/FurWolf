@echo off
setlocal
rem RU: Открываем панель в браузере. Доступ из сети включается только вручную.
rem EN: Launch the browser panel. Network access is enabled manually.
cd /d "%~dp0" || exit /b 1
".\FurWolf-Bench.exe" --center
if errorlevel 1 pause

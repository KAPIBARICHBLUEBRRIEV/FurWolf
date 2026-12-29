@echo off
rem RU: Запускаем временный стенд. Локальную ссылку выводит FurWolf.
rem EN: Start a temporary lab. FurWolf prints the local URL.
cd /d "%~dp0"
echo Open the http://127.0.0.1 address below in your browser. Press Ctrl+C to stop.
FurWolf.exe portal -demo
if errorlevel 1 pause

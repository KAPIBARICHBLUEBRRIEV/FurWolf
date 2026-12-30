@echo off
setlocal
rem RU: Выбираем новый каталог рядом с программой и показываем только итоговый отчёт.
rem EN: Choose a fresh directory next to the binary and show only the final report.
cd /d "%~dp0" || exit /b 1
set "lab=run-%RANDOM%-%RANDOM%"
echo Starting A, B and C in %lab%
".\FurWolf-Bench.exe" --rehearse "%lab%"
if errorlevel 1 (
    echo Rehearsal failed. Keep the error above for diagnosis.
    pause
    exit /b 1
)
type "%lab%\summary.json"
echo Report saved to %lab%\summary.json
pause

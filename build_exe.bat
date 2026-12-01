@echo off
REM ============================================================
REM  OSINT-Audit - сборка автономного .exe (Windows)
REM  Запуск: build_exe.bat
REM  Результат: dist\OSINT-Audit.exe
REM ============================================================
echo [1/3] Установка зависимостей...
python -m pip install --upgrade pip
python -m pip install -r requirements.txt pyinstaller

echo [2/3] Сборка .exe (PyInstaller, один файл)...
python -m PyInstaller --onefile --clean --name OSINT-Audit osint_audit.py

echo [3/3] Готово: dist\OSINT-Audit.exe
pause

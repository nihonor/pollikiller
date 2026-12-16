@echo off
rem Builds dist\RepoMalwareScanner.exe, a single file that runs without Python installed.
rem Run this on a Windows PC that has Python 3.8 or newer. Double-click it, or run it from a terminal.
setlocal
cd /d "%~dp0"

where python >nul 2>nul || (echo Python was not found. Install it from python.org and run this again. & exit /b 1)

if not exist .build-venv (
  python -m venv .build-venv || goto :error
)
call .build-venv\Scripts\activate.bat || goto :error
python -m pip install --quiet --upgrade pip || goto :error
python -m pip install --quiet "pyinstaller>=6.9" certifi || goto :error

pyinstaller --noconfirm --clean --onefile --windowed --name RepoMalwareScanner repo-malware-scanner.py || goto :error

echo.
echo Built: %~dp0dist\RepoMalwareScanner.exe
exit /b 0

:error
echo.
echo The build failed. See the messages above.
exit /b 1

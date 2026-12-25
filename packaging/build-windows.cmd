@echo off
setlocal
cd /d "%~dp0.."
where py >nul 2>nul
if errorlevel 1 (
  echo Install a supported Python runtime and the build requirements first. 
  exit /b 1
)
py -3.12 -m PyInstaller --noconfirm --clean --onedir --windowed --name SOUIE --add-data "souie/ui:souie/ui" --collect-all webview desktop_launcher.py
if errorlevel 1 exit /b 1
set "ISCC=%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
if not exist "%ISCC%" (
  echo Portable application built in dist\SOUIE. Install Inno Setup 6 to build the optional installer.
  exit /b 2
)
"%ISCC%" packaging\SOUIE.iss
exit /b %ERRORLEVEL%

@echo off
setlocal DisableDelayedExpansion
cd /d "%~dp0"
for %%P in (".venv\Scripts\python.exe" "..\SOUIE-v0.9.0-prerelease\.venv\Scripts\python.exe" "..\SOUIE-v0.6.0-alpha\.venv\Scripts\python.exe" "..\SOUIE-v0.5.0-alpha\.venv\Scripts\python.exe" "..\SOUIE-v0.4.0-alpha\.venv\Scripts\python.exe" "..\SOUIE-v0.3.0-alpha\.venv\Scripts\python.exe" "..\SOUIE-v0.2.0-alpha\.venv\Scripts\python.exe" "..\SOUIE-v0.1.1-alpha\.venv\Scripts\python.exe" "..\SOUIE-v0.1.0-alpha\.venv\Scripts\python.exe") do (
  if exist "%%~P" (
    "%%~P" -c "import sys; assert sys.version_info >= (3,10)" >nul 2>nul
    if not errorlevel 1 (
      "%%~P" -B desktop_launcher.py --auto
      if errorlevel 1 pause
      exit /b
    )
  )
)
for %%P in (py python) do (
  where %%P >nul 2>nul
  if not errorlevel 1 (
    %%P -c "import sys; assert sys.version_info >= (3,10)" >nul 2>nul
    if not errorlevel 1 (
      %%P -B desktop_launcher.py --auto
      if errorlevel 1 pause
      exit /b
    )
  )
)
echo No usable Python 3.10 or newer was found.
echo See README.md for setup. Source launch needs no new libraries for browser mode.
pause
exit /b 1

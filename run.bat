@echo off
setlocal
set "SCRIPT_DIR=%~dp0"

if exist "%SCRIPT_DIR%.venv\Scripts\python.exe" goto run_venv

rem Honor the interpreter selected on PATH (including activated environments).
where python >nul 2>&1
if not errorlevel 1 goto run_python

where py >nul 2>&1
if not errorlevel 1 goto run_py

>&2 echo [ERROR] Python not found. Install Python 3.10 or newer first.
exit /b 1

:run_venv
"%SCRIPT_DIR%.venv\Scripts\python.exe" "%SCRIPT_DIR%cli.py" %*
exit /b %errorlevel%

:run_py
py -3 "%SCRIPT_DIR%cli.py" %*
exit /b %errorlevel%

:run_python
python "%SCRIPT_DIR%cli.py" %*
exit /b %errorlevel%

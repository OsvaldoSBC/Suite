@echo off
setlocal EnableExtensions
chcp 65001 >nul
cd /d "%~dp0"
title Suite de Redes - Iniciando...

echo ==================================================
echo   Suite de Redes - Verificando entorno
echo ==================================================

REM 1. Si ya existe .venv funcional en esta PC, iniciar directo
if not exist ".venv\Scripts\python.exe" goto :find_python
".venv\Scripts\python.exe" -c "import tkinter, customtkinter" >nul 2>&1
if not errorlevel 1 goto :launch_app

echo [!] El entorno .venv actual no corresponde a esta PC. Se recreara...
rmdir /s /q ".venv" >nul 2>&1

:find_python
set "PY_CMD="

REM 2a. Probar lanzador py y comando python en PATH (descartando alias de MS Store)
for /f "delims=" %%P in ('py -3 -c "import sys, tkinter; assert sys.version_info >= (3, 10); print(sys.executable)" 2^>nul') do set "PY_CMD=%%P"
if defined PY_CMD goto :setup_venv

for /f "delims=" %%P in ('python -c "import sys, tkinter; assert sys.version_info >= (3, 10); print(sys.executable)" 2^>nul') do set "PY_CMD=%%P"
if defined PY_CMD goto :setup_venv

REM 2b. Buscar instalaciones comunes de Python por si no estan en PATH actual
call :scan_python_dirs
if defined PY_CMD goto :setup_venv

REM 3. Si no hay Python en la PC, instalar Python 3.13 oficial (por usuario, sin .exe dentro del proyecto)
echo [!] No se detecto Python 3.10+ con Tkinter en esta PC.
echo [*] Se intentara instalar Python 3.13 oficial automaticamente.
echo     (Requiere conexion a internet solo la primera vez)
echo.

where winget >nul 2>&1
if errorlevel 1 goto :fallback_download
winget install --id Python.Python.3.13 --exact --source winget --accept-package-agreements --accept-source-agreements --silent
call :scan_python_dirs
if defined PY_CMD goto :setup_venv

:fallback_download
echo [*] Descargando instalador oficial desde python.org...
powershell -NoProfile -ExecutionPolicy Bypass -Command "Invoke-WebRequest -Uri 'https://www.python.org/ftp/python/3.13.17/python-3.13.17-amd64.exe' -OutFile (Join-Path $env:TEMP 'py313_setup.exe')"
if errorlevel 1 goto :no_python_error
if not exist "%TEMP%\py313_setup.exe" goto :no_python_error
start /wait "" "%TEMP%\py313_setup.exe" /quiet InstallAllUsers=0 PrependPath=1 Include_test=0
del /f /q "%TEMP%\py313_setup.exe" >nul 2>&1

call :scan_python_dirs
if defined PY_CMD goto :setup_venv
goto :no_python_error

:scan_python_dirs
for /d %%D in ("%LocalAppData%\Programs\Python\Python3*") do call :check_py "%%~fD\python.exe"
if defined PY_CMD exit /b 0
for /d %%D in ("%ProgramFiles%\Python3*") do call :check_py "%%~fD\python.exe"
if defined PY_CMD exit /b 0
call :check_py "%UserProfile%\miniconda3\python.exe"
if defined PY_CMD exit /b 0
call :check_py "%UserProfile%\anaconda3\python.exe"
if defined PY_CMD exit /b 0
call :check_py "%LocalAppData%\Microsoft\WindowsApps\python3.13.exe"
exit /b 0

:check_py
if defined PY_CMD exit /b 0
if not exist "%~1" exit /b 0
"%~1" -c "import sys, tkinter; assert sys.version_info >= (3, 10)" >nul 2>&1
if not errorlevel 1 set "PY_CMD=%~1"
exit /b 0

:setup_venv
echo [*] Usando Python: "%PY_CMD%"
echo [*] Creando entorno virtual local (.venv)...
"%PY_CMD%" -m venv .venv
if errorlevel 1 goto :venv_error
echo [*] Instalando libreria visual (customtkinter)...
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 goto :pip_error

:launch_app
".venv\Scripts\python.exe" -c "import customtkinter, tkinter" >nul 2>&1
if errorlevel 1 goto :pip_error
echo [*] Abriendo Suite de Redes...
if exist ".venv\Scripts\pythonw.exe" (
    start "" ".venv\Scripts\pythonw.exe" main.py
) else (
    start "" ".venv\Scripts\python.exe" main.py
)
exit /b 0

:no_python_error
echo.
echo [ERROR] No se pudo instalar Python automaticamente.
echo Verifica tu conexion a internet o revisa LEEME_COMANDOS.txt.
pause
exit /b 1

:venv_error
echo.
echo [ERROR] No se pudo crear el entorno virtual .venv.
pause
exit /b 1

:pip_error
echo.
echo [ERROR] No se pudo instalar customtkinter (verifica tu conexion a internet).
pause
exit /b 1

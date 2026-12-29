@echo off
setlocal
cd /d "%~dp0"
py -3 -c "import sys; sys.exit(sys.version_info < (3,12))" 2>nul
if errorlevel 1 (
  echo Se necesita Python 3.12 o superior: https://www.python.org/downloads/
  pause
  exit /b 1
)
if not exist ".venv\Scripts\python.exe" py -3 -m venv .venv
".venv\Scripts\python.exe" -m pip install --quiet --disable-pip-version-check -r requirements.txt
if errorlevel 1 (
  echo No se pudieron instalar las dependencias. Revisa la conexion a Internet.
  pause
  exit /b 1
)
start "" ".venv\Scripts\pythonw.exe" main.py

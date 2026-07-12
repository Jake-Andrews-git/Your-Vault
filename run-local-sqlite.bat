@echo off
setlocal

cd /d "%~dp0"

if not exist "venv\Scripts\python.exe" (
  echo Virtual environment Python not found at venv\Scripts\python.exe
  exit /b 1
)

set "DATABASE_URL=sqlite:///./local-yourvault.db"
set "COOKIE_SECURE=false"
set "PORT=8001"

echo Using DATABASE_URL=%DATABASE_URL%
echo Running Alembic migrations...
call "venv\Scripts\python.exe" -m alembic upgrade head
if errorlevel 1 exit /b 1

echo Starting YourVault at http://127.0.0.1:%PORT%/web/login
call "venv\Scripts\python.exe" -m uvicorn app.main:app --host 127.0.0.1 --port %PORT% --reload

@echo off
setlocal EnableExtensions
cd /d "%~dp0"

rem MIRAGE local demo launcher. Everything binds to 127.0.0.1 only, and
rem dependencies are installed into the project .venv (never system Python).

set "PY_EXE="
if exist "%~dp0.venv\Scripts\python.exe" set "PY_EXE=%~dp0.venv\Scripts\python.exe"

if "%PY_EXE%"=="" (
    echo No .venv found. Creating one with the Python launcher...
    py -3 -m venv "%~dp0.venv" 2>nul
    if exist "%~dp0.venv\Scripts\python.exe" set "PY_EXE=%~dp0.venv\Scripts\python.exe"
)
if "%PY_EXE%"=="" (
    echo [ERROR] Could not create .venv. Install Python 3.12+ from python.org, then rerun.
    pause
    exit /b 1
)

"%PY_EXE%" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)" >nul 2>nul
if errorlevel 1 (
    echo [ERROR] MIRAGE needs Python 3.12+. Recreate .venv with a newer Python.
    pause
    exit /b 1
)

"%PY_EXE%" -c "import fastapi, uvicorn" >nul 2>nul
if errorlevel 1 (
    echo Installing pinned Python dependencies from requirements.txt into .venv...
    "%PY_EXE%" -m pip install --disable-pip-version-check -r "%~dp0requirements.txt"
    if errorlevel 1 (
        echo [ERROR] Failed to install Python dependencies.
        pause
        exit /b 1
    )
)

rem Stop only processes whose command line is recognisably a MIRAGE server.
rem Never kill an arbitrary PID that happens to listen on these ports.
echo Checking for existing MIRAGE processes on ports 9999, 8000, 8501...
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$ports = 9999,8000,8501; foreach ($p in $ports) { Get-NetTCPConnection -State Listen -LocalPort $p -ErrorAction SilentlyContinue | ForEach-Object { $proc = Get-CimInstance Win32_Process -Filter ('ProcessId=' + $_.OwningProcess) -ErrorAction SilentlyContinue; if ($proc -and $proc.CommandLine -match 'mock_server\.py|uvicorn\s+api\.main|streamlit.*dashboard') { Write-Host ('Stopping MIRAGE PID ' + $proc.ProcessId + ' on port ' + $p); Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue } elseif ($proc) { Write-Host ('[WARN] Port ' + $p + ' is used by non-MIRAGE PID ' + $proc.ProcessId + ' (' + $proc.Name + '); leaving it alone. MIRAGE may fail to start.') } } }"

echo Starting MIRAGE servers using "%PY_EXE%"...
start "MIRAGE Mock Server (9999)" /D "%~dp0" cmd /k ""%PY_EXE%" -u mock_server.py"
for /f "delims=" %%T in ('^""%PY_EXE%" -c "import secrets; print(secrets.token_urlsafe(32))"^"') do set "MIRAGE_LAUNCH_TOKEN=%%T"
if "%MIRAGE_LAUNCH_TOKEN%"=="" (
    echo [ERROR] Failed to generate MIRAGE_LAUNCH_TOKEN.
    pause
    exit /b 1
)
start "MIRAGE FastAPI (8000)" /D "%~dp0" cmd /k ""%PY_EXE%" -m uvicorn api.main:app --host 127.0.0.1 --port 8000 --no-proxy-headers"

set "OPEN_URL=http://127.0.0.1:8000/#token=%MIRAGE_LAUNCH_TOKEN%"
timeout /t 3 /nobreak >nul
start "" "%OPEN_URL%"

echo.
echo MIRAGE is running (localhost only):
echo   UI:          http://127.0.0.1:8000
echo   Mock Server: http://127.0.0.1:9999
echo   (Launch token passed via local URL fragment; API docs are disabled)
echo.
pause

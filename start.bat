@echo off
setlocal EnableExtensions
cd /d "%~dp0"
if errorlevel 1 (
    echo [ERROR] Could not change to the MIRAGE directory.
    pause
    exit /b 1
)

rem MIRAGE local demo launcher. Everything binds to 127.0.0.1 only, and
rem dependencies are installed into the project .venv (never system Python).
rem Inherited environment must not widen the demo: pin bind/profile and
rem clear local-untrusted overrides for the servers started here.
set "MIRAGE_DEPLOYMENT_PROFILE=local"
set "MIRAGE_MOCK_HOST=127.0.0.1"
set "MIRAGE_MOCK_PORT=9999"
set "STREAMLIT_SERVER_ADDRESS=127.0.0.1"
set "MIRAGE_ALLOW_LOCAL_UNTRUSTED="
set "MIRAGE_ALLOW_LOCAL="
set "MIRAGE_ALLOW_GLOBAL_RESET="
set "MIRAGE_ROOT=%~dp0"

set "PY_EXE="
if exist "%~dp0.venv\Scripts\python.exe" set "PY_EXE=%~dp0.venv\Scripts\python.exe"

if "%PY_EXE%"=="" (
    echo No .venv found. Creating one with the Python launcher...
    py -3.12 -m venv "%~dp0.venv" 2>nul
    if not exist "%~dp0.venv\Scripts\python.exe" py -3 -m venv "%~dp0.venv" 2>nul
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

"%PY_EXE%" -c "import fastapi, uvicorn, streamlit, httpx, pydantic, cryptography, redis" >nul 2>nul
if errorlevel 1 (
    echo Installing pinned Python dependencies from requirements.txt into .venv...
    "%PY_EXE%" -m pip install --disable-pip-version-check --no-input -r "%~dp0requirements.txt"
    if errorlevel 1 (
        echo [ERROR] Failed to install Python dependencies.
        pause
        exit /b 1
    )
)

rem Stop only this repo's own .venv MIRAGE servers on loopback.  Never kill
rem an arbitrary PID, another checkout's server, or a non-loopback listener
rem that happens to use these ports.
echo Checking for existing MIRAGE processes on ports 9999, 8000, 8501...
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$root = $env:MIRAGE_ROOT; $ports = 9999,8000,8501; foreach ($p in $ports) { Get-NetTCPConnection -State Listen -LocalPort $p -ErrorAction SilentlyContinue | Where-Object { $_.LocalAddress -in @('127.0.0.1','::1') } | ForEach-Object { $proc = Get-CimInstance Win32_Process -Filter ('ProcessId=' + $_.OwningProcess) -ErrorAction SilentlyContinue; $ours = $proc -and $proc.ExecutablePath -and $proc.ExecutablePath.StartsWith($root, [System.StringComparison]::OrdinalIgnoreCase) -and $proc.CommandLine -match 'mock_server\.py|uvicorn\s+api\.main|streamlit.*dashboard'; if ($ours) { Write-Host ('Stopping MIRAGE PID ' + $proc.ProcessId + ' on port ' + $p); Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue } elseif ($proc) { Write-Host ('[WARN] Port ' + $p + ' is used by non-MIRAGE PID ' + $proc.ProcessId + ' (' + $proc.Name + '); leaving it alone. MIRAGE may fail to start.') } } }"

echo Starting MIRAGE servers using "%PY_EXE%"...
rem Mock server starts before the launch token exists, so it never inherits it.
start "MIRAGE Mock Server (9999)" /D "%~dp0" cmd /k ""%PY_EXE%" -u mock_server.py"
set "MIRAGE_LAUNCH_TOKEN="
for /f "delims=" %%T in ('^""%PY_EXE%" -c "import secrets; print(secrets.token_urlsafe(32))"^"') do set "MIRAGE_LAUNCH_TOKEN=%%T"
if not defined MIRAGE_LAUNCH_TOKEN (
    echo [ERROR] Could not generate a launch token.
    pause
    exit /b 1
)
if "%MIRAGE_LAUNCH_TOKEN:~40,1%"=="" (
    echo [ERROR] Generated launch token is unexpectedly short.
    pause
    exit /b 1
)
start "MIRAGE FastAPI (8000)" /D "%~dp0" cmd /k ""%PY_EXE%" -m uvicorn api.main:app --host 127.0.0.1 --port 8000 --no-proxy-headers"

rem Wait for the API to actually answer before opening the browser, so a
rem failed/occupied port is reported instead of opening a dead page.
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$ok = $false; foreach ($i in 1..30) { try { $r = Invoke-RestMethod -Uri 'http://127.0.0.1:8000/health' -TimeoutSec 2; if ($r.status -eq 'ok') { $ok = $true; break } } catch { Start-Sleep -Milliseconds 500 } }; if (-not $ok) { Write-Host '[WARN] MIRAGE API did not answer /health within 15s; check the FastAPI window.'; exit 1 }"
if errorlevel 1 echo [WARN] Opening the UI anyway; it will show BACKEND OFFLINE until the API is up.

set "OPEN_URL=http://127.0.0.1:8000/#token=%MIRAGE_LAUNCH_TOKEN%"
start "" "%OPEN_URL%"
set "MIRAGE_LAUNCH_TOKEN="
set "OPEN_URL="

echo.
echo MIRAGE is running (localhost only):
echo   UI:          http://127.0.0.1:8000
echo   Mock Server: http://127.0.0.1:9999
echo   (Launch token passed via local URL fragment; API docs are disabled)
echo.
pause

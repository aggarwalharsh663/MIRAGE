@echo off
setlocal EnableExtensions
cd /d "%~dp0"

set "PY_EXE="
if exist "%~dp0.venv\Scripts\python.exe" (
    set "PY_EXE=%~dp0.venv\Scripts\python.exe"
)
if "%PY_EXE%"=="" (
    for /f "delims=" %%I in ('py -c "import sys; print(sys.executable)" 2^>nul') do set "PY_EXE=%%I"
)
if "%PY_EXE%"=="" (
    for /d %%D in ("%LOCALAPPDATA%\Programs\Python\Python*") do (
        if exist "%%~fD\python.exe" set "PY_EXE=%%~fD\python.exe"
    )
)
if "%PY_EXE%"=="" (
    echo [ERROR] Python not found. Install Python 3.10+ or create .venv first.
    pause
    exit /b 1
)

"%PY_EXE%" -c "import fastapi, uvicorn" >nul 2>nul
if errorlevel 1 (
    echo Installing missing Python dependencies from requirements.txt...
    "%PY_EXE%" -m pip install -r "%~dp0requirements.txt"
    if errorlevel 1 (
        echo [ERROR] Failed to install Python dependencies.
        pause
        exit /b 1
    )
)

echo Stopping any existing MIRAGE processes on ports 9999, 8000, 8501...
for %%P in (9999 8000 8501) do (
    for /f "tokens=5" %%A in ('netstat -ano ^| findstr /R ":%%P .*LISTENING"') do (
        taskkill /F /PID %%A >nul 2>nul
    )
)

echo Starting MIRAGE servers using "%PY_EXE%"...
start "MIRAGE Mock Server (9999)" /D "%~dp0" cmd /k ""%PY_EXE%" -u mock_server.py"
for /f "delims=" %%T in ('"%PY_EXE%" -c "import secrets; print(secrets.token_urlsafe(24))"') do set "MIRAGE_LAUNCH_TOKEN=%%T"
start "MIRAGE FastAPI (8000)" /D "%~dp0" cmd /k ""%PY_EXE%" -m uvicorn api.main:app --host 127.0.0.1 --port 8000 --no-proxy-headers"

set "OPEN_URL=http://127.0.0.1:8000/#token=%MIRAGE_LAUNCH_TOKEN%"
timeout /t 3 /nobreak >nul
start "" "%OPEN_URL%"

echo.
echo MIRAGE is running:
echo   UI:          http://127.0.0.1:8000
echo   API Docs:    http://127.0.0.1:8000/docs
echo   Mock Server: http://127.0.0.1:9999
echo   (Launch token passed via local URL fragment)
echo.
pause

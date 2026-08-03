@echo off
title QA Forge Web Server
color 0A
echo.
echo  ==========================================
echo   QA Forge  -  Automotive Diagnostic Suite
echo   Version 1.0  ^|  https://127.0.0.1:8000
echo  ==========================================
echo.

REM --- Read configured LLM provider and model from .env ---
set QAF_LLM_PROVIDER=ollama
set QAF_LLM_MODEL=mistral:7b
for /f "tokens=1,* delims==" %%a in ('type .env ^| findstr /v "^#"') do (
    if "%%a"=="QAF_LLM_PROVIDER" set QAF_LLM_PROVIDER=%%b
    if "%%a"=="QAF_LLM_MODEL"    set QAF_LLM_MODEL=%%b
)

echo  [Config] LLM Provider : %QAF_LLM_PROVIDER%
echo  [Config] LLM Model    : %QAF_LLM_MODEL%
echo.

REM --- Ollama pre-flight check (only if provider=ollama) ---
if /i "%QAF_LLM_PROVIDER%"=="ollama" (
    echo  [Check] Testing Ollama connection on http://localhost:11434 ...
    
    REM Check if Ollama is reachable using PowerShell
    powershell -NoProfile -Command "try { $r = Invoke-WebRequest -Uri 'http://localhost:11434/api/tags' -TimeoutSec 3 -UseBasicParsing; exit 0 } catch { exit 1 }" >nul 2>&1
    
    if errorlevel 1 (
        echo.
        echo  ============================================================
        echo  [WARNING] Ollama is NOT running!
        echo  ============================================================
        echo.
        echo  The Test Case Generator requires Ollama to be running.
        echo.
        echo  To fix this:
        echo    1. Download Ollama from: https://ollama.com
        echo    2. Install and launch it (check your system tray)
        echo    3. Or run in a separate terminal: ollama serve
        echo.
        echo  You can still use the PCAP Analyzer, ARXML Explorer,
        echo  Log Anomaly Detector and all non-AI tools without Ollama.
        echo.
        echo  Starting server anyway... (AI features will be unavailable)
        echo  ============================================================
        echo.
        timeout /t 5 /nobreak >nul
    ) else (
        echo  [Check] Ollama is RUNNING. Good!
        echo.
        
        REM Check if the configured model is pulled
        echo  [Check] Verifying model '%QAF_LLM_MODEL%' is available...
        powershell -NoProfile -Command "try { $r = Invoke-WebRequest -Uri 'http://localhost:11434/api/tags' -TimeoutSec 3 -UseBasicParsing; $json = $r.Content | ConvertFrom-Json; $models = $json.models | ForEach-Object { $_.name }; if ($models -contains '%QAF_LLM_MODEL%') { exit 0 } else { exit 2 } } catch { exit 1 }" >nul 2>&1
        
        if errorlevel 2 (
            echo.
            echo  ============================================================
            echo  [WARNING] Model '%QAF_LLM_MODEL%' is NOT installed in Ollama!
            echo  ============================================================
            echo.
            echo  To install the model, run this in a separate terminal:
            echo.
            echo     ollama pull %QAF_LLM_MODEL%
            echo.
            echo  Or choose a different model in the app's Settings panel.
            echo.
            echo  Available models can be listed with: ollama list
            echo.
            echo  Starting server anyway... (Set model or pull to enable AI)
            echo  ============================================================
            echo.
            timeout /t 5 /nobreak >nul
        ) else (
            echo  [Check] Model '%QAF_LLM_MODEL%' is READY!
            echo.
        )
    )
) else (
    echo  [Check] Provider is '%QAF_LLM_PROVIDER%' - Ollama check skipped.
    echo  [Info]  Ensure your API key is set in Settings before generating tests.
    echo.
)

echo ==================================================
echo  Starting QA Forge Web Server (SECURE)...
echo  URL: https://127.0.0.1:8000
echo ==================================================
echo.
echo  [!] Browser may warn about "Self-Signed Certificate".
echo  [!] Click "Advanced" -> "Proceed to 127.0.0.1" to continue.
echo.
echo  [!] Keep this window open to keep the server running.
echo  [!] Press Ctrl+C then Y to stop the server.
echo.

call venv\Scripts\activate.bat

echo  [SSL] Verifying certificates...
python generate_certs.py

uvicorn backend.main:app --host 127.0.0.1 --port 8000 --ssl-keyfile key.pem --ssl-certfile cert.pem --reload

pause

@echo off
setlocal EnableExtensions EnableDelayedExpansion

set "ROOT_DIR=%~dp0"
if "%ROOT_DIR:~-1%"=="\" set "ROOT_DIR=%ROOT_DIR:~0,-1%"
set "ML_DIR=%ROOT_DIR%\ml_pipeline"
set "EXT_DIR=%ROOT_DIR%\extension"

set "DO_CRAWL=0"
set "DO_TRAIN=0"
set "RUN_TESTS=0"
set "TEST_ONLY=0"

:parse_args
if "%~1"=="" goto args_done
if /I "%~1"=="--crawl" set "DO_CRAWL=1"
if /I "%~1"=="--train" set "DO_TRAIN=1"
if /I "%~1"=="--with-tests" set "RUN_TESTS=1"
if /I "%~1"=="--test-only" (
    set "TEST_ONLY=1"
    set "RUN_TESTS=1"
)
shift
goto parse_args
:args_done

echo ============================================================
echo  PhishLens - Setup, Build ^& Add Extension to Browser
echo ============================================================
echo.

where node >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Node.js was not found in PATH.
    exit /b 1
)

where npm >nul 2>nul
if errorlevel 1 (
    echo [ERROR] npm was not found in PATH.
    exit /b 1
)

set "NEED_MODELS=0"
if not exist "%EXT_DIR%\public\models\tabular_model.onnx" set "NEED_MODELS=1"
if not exist "%EXT_DIR%\public\models\semantic\onnx\model_quantized.onnx" set "NEED_MODELS=1"

if "%DO_CRAWL%"=="1" set "NEED_MODELS=1"
if "%DO_TRAIN%"=="1" set "NEED_MODELS=1"

if "%NEED_MODELS%"=="1" (
    where python >nul 2>nul
    if errorlevel 1 (
        echo [ERROR] Python 3.11+ was not found in PATH.
        exit /b 1
    )
    pushd "%ML_DIR%"
    if not exist ".venv\Scripts\python.exe" (
        echo [1/4] Creating Python ML virtual environment...
        where uv >nul 2>nul
        if errorlevel 1 (
            call python -m venv .venv
            call .venv\Scripts\python.exe -m pip install --upgrade pip
            call .venv\Scripts\pip.exe install -r requirements.txt
        ) else (
            call uv venv .venv --python 3.12
            call uv pip install --python .venv\Scripts\python.exe -r requirements.txt
        )
        if errorlevel 1 (
            echo [ERROR] Failed to install Python ML dependencies.
            popd
            exit /b 1
        )
    )
    if "%DO_CRAWL%"=="1" (
        echo [2/4] Running Playwright DOM crawler ^(OpenPhish + Tranco^)...
        call .venv\Scripts\python.exe -m playwright install chromium
        call .venv\Scripts\python.exe -m src.crawler --openphish 25 --tranco 25 --output data/crawled.jsonl
    )
    echo [2/4] Training ^& exporting Stage A + Stage B ONNX models...
    call .venv\Scripts\python.exe -m src.export_all --output-dir ..\extension\public\models
    if errorlevel 1 (
        echo [ERROR] ONNX model export failed.
        popd
        exit /b 1
    )
    popd
) else (
    echo [1/3] Pre-trained ONNX models ready in extension\public\models.
)

if "%RUN_TESTS%"=="1" (
    if exist "%ML_DIR%\.venv\Scripts\python.exe" (
        echo [Tests] Running Python ML pipeline tests ^(pytest^)...
        pushd "%ML_DIR%"
        call .venv\Scripts\python.exe -m pytest -v
        if errorlevel 1 (
            echo [ERROR] Python pytest suite failed.
            popd
            exit /b 1
        )
        popd
    )
)

echo [2/3] Building PhishLens Chrome MV3 extension...
pushd "%EXT_DIR%"
if not exist "node_modules" (
    call npm install
    if errorlevel 1 (
        echo [ERROR] npm install failed.
        popd
        exit /b 1
    )
)

call npm run build
if errorlevel 1 (
    echo [ERROR] Extension build failed.
    popd
    exit /b 1
)

if "%RUN_TESTS%"=="1" (
    call npm run test:unit
    if errorlevel 1 (
        echo [ERROR] Extension unit tests failed.
        popd
        exit /b 1
    )
    call npm run test:e2e
    if errorlevel 1 (
        echo [ERROR] Playwright E2E tests failed.
        popd
        exit /b 1
    )
)

if "%TEST_ONLY%"=="1" (
    echo.
    echo [SUCCESS] Build and all test suites passed ^(--test-only mode^).
    popd
    exit /b 0
)

echo [3/3] Adding PhishLens extension to Chromium browser...
call node scripts\launch-browser.mjs
if errorlevel 1 (
    echo [ERROR] Failed to add PhishLens extension to browser.
    popd
    exit /b 1
)
popd

echo.
echo [DONE] PhishLens browser session closed.
exit /b 0

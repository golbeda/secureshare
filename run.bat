@echo off
:: run.bat — Build and launch SecureShare on Windows

echo ⬡ SecureShare — Build Script
echo ──────────────────────────────

where cargo >nul 2>&1
if %ERRORLEVEL% NEQ 0 (
    echo ERROR: Rust not found. Install from https://rustup.rs
    pause
    exit /b 1
)

echo Building in release mode...
cargo build --release

if %ERRORLEVEL% NEQ 0 (
    echo Build failed.
    pause
    exit /b 1
)

echo.
echo Build complete! Launching SecureShare...
.\target\release\secureshare.exe

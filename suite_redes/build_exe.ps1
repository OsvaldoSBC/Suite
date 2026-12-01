# Compila SuiteRedes.exe portable en un solo archivo para Windows
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$parent = Split-Path -Parent $root
Push-Location $root
try {
    & "$root\.venv\Scripts\pyinstaller.exe" `
        --noconfirm `
        --clean `
        --onefile `
        --windowed `
        --name "SuiteRedes" `
        --collect-data customtkinter `
        --paths "$root" `
        "$root\main.py"
    Copy-Item "$root\dist\SuiteRedes.exe" "$parent\SuiteRedes.exe" -Force
    Write-Host "EXE listo en: $parent\SuiteRedes.exe"
} finally {
    Pop-Location
}

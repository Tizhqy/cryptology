$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..\..")).Path
$ElectronDir = Join-Path $RepoRoot "desktop\electron"
$DistPath = Join-Path $ElectronDir "pyinstaller-dist"
$EntryScript = Join-Path $RepoRoot "src\clients\client-app\client_bridge.py"
$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$PythonExe = if (Test-Path $VenvPython) { $VenvPython } else { "python" }

Write-Host "[1/3] Building PyInstaller onedir bundle for client_bridge.py..."
& $PythonExe -m PyInstaller `
  --noconfirm `
  --onedir `
  --name cryptology-client `
  --collect-all cryptography `
  --paths (Join-Path $RepoRoot "src") `
  --paths (Join-Path $RepoRoot "src\clients\client-app") `
  --distpath $DistPath `
  $EntryScript

if ($LASTEXITCODE -ne 0) {
  throw "PyInstaller build failed with exit code $LASTEXITCODE"
}

Write-Host "[2/3] Installing Electron npm dependencies..."
npm --prefix $ElectronDir install
if ($LASTEXITCODE -ne 0) {
  throw "npm install failed with exit code $LASTEXITCODE"
}

Write-Host "[3/3] Packaging Windows EXE via electron-builder..."
npm --prefix $ElectronDir run build:win
if ($LASTEXITCODE -ne 0) {
  throw "electron-builder failed with exit code $LASTEXITCODE"
}

Write-Host "Windows package output written to $(Join-Path $ElectronDir 'dist')"

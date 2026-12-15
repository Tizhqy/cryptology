$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..\..")).Path
$ElectronDir = Join-Path $RepoRoot "desktop\electron"
$DistPath = Join-Path $ElectronDir "pyinstaller-dist"
$WorkPath = Join-Path $ElectronDir "pyinstaller-build"
$SpecPath = $ElectronDir
$EntryScript = Join-Path $RepoRoot "src\clients\client-app\client_bridge.py"
$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$PythonExe = if (Test-Path $VenvPython) { $VenvPython } else { "python" }
$NpmExe = if (Get-Command npm.cmd -ErrorAction SilentlyContinue) { "npm.cmd" } else { "npm" }

$IpcBridgeFile = Join-Path $RepoRoot "src\clients\client-app\gui-bridge\ipc_bridge.py"
$MehmetAesFile = Join-Path $RepoRoot "experiments\manual_aes\mehmet_aes.py"
$YusufAesFile = Join-Path $RepoRoot "experiments\manual_aes\yusuf_aes.py"
$ConfigDir = Join-Path $RepoRoot "config"

Write-Host "[1/3] Building PyInstaller onedir bundle for client_bridge.py..."
& $PythonExe -m PyInstaller `
  --noconfirm `
  --clean `
  --onedir `
  --name cryptology-client `
  --collect-all cryptography `
  --paths (Join-Path $RepoRoot "src") `
  --paths (Join-Path $RepoRoot "src\clients\client-app") `
  --hidden-import application.client_core `
  --hidden-import server.relay `
  --hidden-import shared.crypto `
  --hidden-import shared.protocol.framing `
  --hidden-import shared.protocol.handshake `
  --add-data "${IpcBridgeFile};gui-bridge" `
  --add-data "${MehmetAesFile};experiments\manual_aes" `
  --add-data "${YusufAesFile};experiments\manual_aes" `
  --add-data "${ConfigDir};config" `
  --distpath $DistPath `
  --workpath $WorkPath `
  --specpath $SpecPath `
  $EntryScript

if ($LASTEXITCODE -ne 0) {
  throw "PyInstaller build failed with exit code $LASTEXITCODE"
}

Write-Host "[2/3] Ensuring Electron npm dependencies..."
if (-not (Test-Path (Join-Path $ElectronDir "node_modules\electron-builder"))) {
  & $NpmExe --prefix $ElectronDir install
  if ($LASTEXITCODE -ne 0) {
    throw "npm install failed with exit code $LASTEXITCODE"
  }
}

Write-Host "[3/3] Packaging Windows EXE via electron-builder..."
& $NpmExe --prefix $ElectronDir run build:win
if ($LASTEXITCODE -ne 0) {
  throw "electron-builder failed with exit code $LASTEXITCODE"
}

Write-Host "Windows package output written to $(Join-Path $ElectronDir 'dist')"

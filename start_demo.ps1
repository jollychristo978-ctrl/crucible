# One-command demo start: preflight checks, server, browser.
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
$py = ".venv\Scripts\python.exe"
& $py verify.py | Select-Object -Last 1          # must say ALL PASS
if ($LASTEXITCODE -ne 0) { throw "verify.py failed - do not demo" }
Start-Process $py -ArgumentList "-m","uvicorn","server:app","--port","8765" -WindowStyle Hidden
Start-Sleep 3
Start-Process "http://127.0.0.1:8765/"
Write-Host "Demo at http://127.0.0.1:8765/  (press F11 for fullscreen, 1x speed for the video)"

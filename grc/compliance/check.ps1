# Run from the repository root:  powershell -ExecutionPolicy Bypass -File grc\compliance\check.ps1
$ErrorActionPreference = "Stop"
if (-not (Test-Path .venv)) { python -m venv .venv }
$py = ".venv\Scripts\python.exe"
& $py -m pip install -q -r requirements-dev.txt -r grc\compliance\requirements-dev.txt
if ($LASTEXITCODE) { throw "install failed" }
& $py --version
& $py -m pytest -q
if ($LASTEXITCODE) { throw "M01 tests failed" }
& $py -m pytest -q grc\compliance\tests
if ($LASTEXITCODE) { throw "compliance tests failed" }
Write-Host "All checks passed. Start the app with:"
Write-Host "  $py -m uvicorn grc.compliance.web:app --port 8004"

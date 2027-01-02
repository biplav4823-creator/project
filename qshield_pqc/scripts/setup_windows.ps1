$ErrorActionPreference = 'Stop'

Write-Host 'Creating QShield virtual environment...'
py -3 -m venv .venv
$Python = Join-Path (Get-Location) '.venv\Scripts\python.exe'

Write-Host 'Upgrading pip...'
& $Python -m pip install --upgrade pip

Write-Host 'Installing QShield and its cryptography backend...'
& $Python -m pip install -e .

Write-Host 'Checking cryptographic capabilities...'
& $Python -m qshield doctor

Write-Host 'QShield setup complete.'

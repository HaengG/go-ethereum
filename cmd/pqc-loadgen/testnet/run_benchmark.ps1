# PQ-PureChain TPS Benchmark Script
# Prerequisites: geth.exe and pqc-loadgen.exe built
# Usage: .\run_benchmark.ps1

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$GethRoot = (Resolve-Path "$ScriptDir\..\..\..").Path
$LoadgenDir = (Resolve-Path "$ScriptDir\..").Path

Write-Host "=== PQ-PureChain TPS Benchmark ===" -ForegroundColor Cyan
Write-Host ""

# Step 1: Build binaries
Write-Host "[1/5] Building geth and pqc-loadgen..." -ForegroundColor Green
Push-Location $GethRoot
go build -o build\bin\geth.exe ./cmd/geth 2>&1 | Out-Null
go build -o build\bin\pqc-loadgen.exe ./cmd/pqc-loadgen 2>&1 | Out-Null
Pop-Location

$GethExe = "$GethRoot\build\bin\geth.exe"
$LoadgenExe = "$GethRoot\build\bin\pqc-loadgen.exe"

if (!(Test-Path $GethExe)) { Write-Host "FAILED: geth.exe not built" -ForegroundColor Red; exit 1 }
if (!(Test-Path $LoadgenExe)) { Write-Host "FAILED: pqc-loadgen.exe not built" -ForegroundColor Red; exit 1 }
Write-Host "  OK: Binaries built"

# Step 2: Initialize fresh chain
Write-Host "[2/5] Initializing fresh chain..." -ForegroundColor Green
$DataDir = "$ScriptDir\data"
$GenesisFile = "$ScriptDir\genesis_configured.json"
$PasswordFile = "$ScriptDir\password.txt"

if (Test-Path $DataDir) { Remove-Item -Recurse -Force $DataDir }
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
Set-Content -Path $PasswordFile -Value "testtest" -NoNewline

# Create validator account
$output = & $GethExe account new --datadir $DataDir --password $PasswordFile 2>&1
$ValidatorAddress = ($output | Select-String -Pattern "0x[0-9a-fA-F]{40}").Matches[0].Value
Write-Host "  Validator: $ValidatorAddress"

# Init genesis
& $GethExe init --datadir $DataDir $GenesisFile 2>$null
Write-Host "  Chain initialized with pre-funded accounts"

# Step 3: Start node in background
Write-Host "[3/5] Starting node..." -ForegroundColor Green
$nodeJob = Start-Job -ScriptBlock {
    param($GethExe, $DataDir, $ValidatorAddress, $PasswordFile)
    & $GethExe --datadir $DataDir `
        --networkid 1337 `
        --http --http.addr "127.0.0.1" --http.port 8545 `
        --http.api "eth,net,web3,personal,txpool,debug" `
        --mine --miner.etherbase $ValidatorAddress `
        --unlock $ValidatorAddress `
        --password $PasswordFile `
        --allow-insecure-unlock `
        --nodiscover `
        --verbosity 2 2>&1
} -ArgumentList $GethExe, $DataDir, $ValidatorAddress, $PasswordFile

Write-Host "  Waiting for node to start..."
Start-Sleep -Seconds 5

# Check node is running
try {
    $response = Invoke-WebRequest -Uri "http://127.0.0.1:8545" -Method POST `
        -ContentType "application/json" `
        -Body '{"jsonrpc":"2.0","method":"eth_chainId","params":[],"id":1}' `
        -ErrorAction Stop
    Write-Host "  Node running (chain ID response received)"
} catch {
    Write-Host "  WARNING: Node may not be ready yet, continuing..." -ForegroundColor Yellow
}

# Step 4: Run ECDSA benchmark
Write-Host "[4/5] Running ECDSA TPS benchmark..." -ForegroundColor Green
Write-Host ""

$results = @()

# ECDSA mode - baseline
Write-Host "--- ECDSA Mode (Baseline) ---" -ForegroundColor Yellow
& $LoadgenExe -mode ecdsa -accounts 10 -txcount 3000 -rate 500 -duration 30
Write-Host ""

# Step 5: Cleanup
Write-Host "[5/5] Stopping node..." -ForegroundColor Green
Stop-Job $nodeJob -ErrorAction SilentlyContinue
Remove-Job $nodeJob -ErrorAction SilentlyContinue
Write-Host "  Done."

Write-Host ""
Write-Host "=== Benchmark Complete ===" -ForegroundColor Cyan
Write-Host ""
Write-Host "To run PQC/Hybrid modes (requires PQC TX support in node):" -ForegroundColor Yellow
Write-Host "  $LoadgenExe -mode pqc -accounts 10 -txcount 3000 -rate 500 -duration 30"
Write-Host "  $LoadgenExe -mode hybrid -accounts 10 -txcount 3000 -rate 500 -duration 30"

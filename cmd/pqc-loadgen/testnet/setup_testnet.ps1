# PQ-PureChain Testnet Setup Script
# Usage: .\setup_testnet.ps1
# Prerequisites: geth.exe built (go build ./cmd/geth)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$GethRoot = (Resolve-Path "$ScriptDir\..\..\..").Path
$GethExe = "$GethRoot\build\bin\geth.exe"
$DataDir = "$ScriptDir\data"
$GenesisTemplate = "$ScriptDir\genesis.json"
$GenesisFile = "$ScriptDir\genesis_configured.json"

# Check if geth.exe exists
if (!(Test-Path $GethExe)) {
    # Try alternative locations
    $GethExe = "$GethRoot\geth.exe"
    if (!(Test-Path $GethExe)) {
        Write-Host "geth.exe not found. Building..." -ForegroundColor Yellow
        Push-Location $GethRoot
        go build -o geth.exe ./cmd/geth
        Pop-Location
        $GethExe = "$GethRoot\geth.exe"
    }
}

Write-Host "=== PQ-PureChain Testnet Setup ===" -ForegroundColor Cyan
Write-Host "Geth: $GethExe"
Write-Host "Data: $DataDir"
Write-Host ""

# Step 1: Create validator account
Write-Host "[1/4] Creating validator account..." -ForegroundColor Green
if (Test-Path $DataDir) {
    Remove-Item -Recurse -Force $DataDir
}
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null

# Generate a validator key
$ValidatorPassword = "testtest"
$PasswordFile = "$ScriptDir\password.txt"
Set-Content -Path $PasswordFile -Value $ValidatorPassword -NoNewline

$output = & $GethExe account new --datadir $DataDir --password $PasswordFile 2>&1
$ValidatorAddress = ($output | Select-String -Pattern "0x[0-9a-fA-F]{40}").Matches[0].Value
Write-Host "  Validator: $ValidatorAddress"

# Step 2: Generate test accounts (pre-funded)
Write-Host "[2/4] Generating test accounts..." -ForegroundColor Green
$TestAccounts = @()
for ($i = 1; $i -le 10; $i++) {
    $key = & $GethExe account new --datadir $DataDir --password $PasswordFile 2>&1
    $addr = ($key | Select-String -Pattern "0x[0-9a-fA-F]{40}").Matches[0].Value
    $TestAccounts += $addr
    Write-Host "  Account $i : $addr"
}

# Step 3: Configure genesis
Write-Host "[3/4] Configuring genesis block..." -ForegroundColor Green
$genesis = Get-Content $GenesisTemplate -Raw

# Replace validator address in extradata (PoA2 format: 32B vanity + 20B signer + 65B seal)
$validatorHex = $ValidatorAddress.Substring(2).ToLower() # remove 0x
$extradata = "0x" + ("00" * 32) + $validatorHex + ("00" * 65)
$genesis = $genesis -replace '"extradata":.*', "`"extradata`": `"$extradata`","

# Replace validator in alloc
$genesis = $genesis -replace "VALIDATOR_ADDRESS_HERE", $validatorHex

# Replace test accounts in alloc
for ($i = 0; $i -lt 10; $i++) {
    $placeholder = "TEST_ACCOUNT_$($i + 1)"
    $addr = $TestAccounts[$i].Substring(2).ToLower()
    $genesis = $genesis -replace $placeholder, $addr
}

Set-Content -Path $GenesisFile -Value $genesis
Write-Host "  Genesis saved: $GenesisFile"

# Step 4: Initialize chain
Write-Host "[4/4] Initializing chain..." -ForegroundColor Green
& $GethExe init --datadir $DataDir $GenesisFile 2>&1 | Out-Null
Write-Host "  Chain initialized."

Write-Host ""
Write-Host "=== Setup Complete ===" -ForegroundColor Cyan
Write-Host ""
Write-Host "To start the node:" -ForegroundColor Yellow
Write-Host @"

  $GethExe --datadir "$DataDir" `
    --networkid 1337 `
    --http --http.addr "0.0.0.0" --http.port 8545 `
    --http.api "eth,net,web3,personal,txpool,debug" `
    --http.corsdomain "*" `
    --mine --miner.etherbase $ValidatorAddress `
    --unlock $ValidatorAddress `
    --password "$PasswordFile" `
    --allow-insecure-unlock `
    --nodiscover `
    --verbosity 3

"@

Write-Host "Then run loadgen:" -ForegroundColor Yellow
Write-Host @"

  .\pqc-loadgen.exe -mode ecdsa -accounts 10 -txcount 3000 -rate 500 -duration 30
  .\pqc-loadgen.exe -mode pqc -accounts 10 -txcount 3000 -rate 500 -duration 30
  .\pqc-loadgen.exe -mode hybrid -accounts 10 -txcount 3000 -rate 500 -duration 30

"@

# Save start command to a script
$startScript = @"
`$GethExe = "$GethExe"
`$DataDir = "$DataDir"
`$ValidatorAddress = "$ValidatorAddress"
`$PasswordFile = "$PasswordFile"

& `$GethExe --datadir "`$DataDir" ``
    --networkid 1337 ``
    --http --http.addr "0.0.0.0" --http.port 8545 ``
    --http.api "eth,net,web3,personal,txpool,debug" ``
    --http.corsdomain "*" ``
    --mine --miner.etherbase `$ValidatorAddress ``
    --unlock `$ValidatorAddress ``
    --password "`$PasswordFile" ``
    --allow-insecure-unlock ``
    --nodiscover ``
    --verbosity 3
"@
Set-Content -Path "$ScriptDir\start_node.ps1" -Value $startScript
Write-Host "Start script saved: $ScriptDir\start_node.ps1" -ForegroundColor Green

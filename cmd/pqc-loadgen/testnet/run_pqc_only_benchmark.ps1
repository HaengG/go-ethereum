# run_pqc_only_benchmark.ps1
#
# End-to-end PQC-only TPS benchmark for PQ-PureChain.
#
# Steps:
#   1. Build pqc-loadgen.exe and geth.exe
#   2. Run pqc-loadgen.exe -print-addresses to get deterministic PQC addresses
#   3. Patch genesis_configured.json:
#        - Add 10 PQC addresses to alloc with 1M ETH balance each
#        - Set pqcOnlyForkBlock = 0 (activate PQC-only from genesis)
#   4. Wipe old chain data and re-init geth
#   5. Start geth (background), wait for PoA2 seal loop
#   6. Run loadgen with -mode pqc at the specified rate
#   7. Save results to perf_results-pqc-only-<timestamp>.txt
#   8. Stop geth
#
# Usage:
#   cd F:\workspace\geth\go-ethereum\cmd\pqc-loadgen\testnet
#   .\run_pqc_only_benchmark.ps1 -Rate 500 -TxCount 3000
#   .\run_pqc_only_benchmark.ps1 -Rate 1000 -TxCount 5000
#
# Output:
#   ./perf_results-pqc-only-<timestamp>.txt

param(
    [int]$Rate = 1000,
    [int]$TxCount = 5000,
    [int]$Accounts = 10,
    [int]$Duration = 60
)

$ErrorActionPreference = "Stop"

$gethRoot = "F:\workspace\geth\go-ethereum"
$testnet  = "$gethRoot\cmd\pqc-loadgen\testnet"
$dataDir  = "$testnet\data"
$genesisFile = "$testnet\genesis_configured.json"
$genesisBackup = "$testnet\genesis_configured.json.bak"
$keystoreDir = "$testnet\keystore_backup"
$loadgenExe = "$gethRoot\build\bin\pqc-loadgen.exe"
$gethExe = "$gethRoot\build\bin\geth.exe"
$timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
$resultsFile = "$testnet\perf_results-pqc-only-$timestamp.txt"
$gethLog = "$testnet\geth-pqc-only-$timestamp.log"

Write-Host "[1/8] Building pqc-loadgen and geth..." -ForegroundColor Cyan
Push-Location $gethRoot
try {
    go build -o $loadgenExe .\cmd\pqc-loadgen
    go build -o $gethExe .\cmd\geth
} finally {
    Pop-Location
}

Write-Host "[2/8] Computing deterministic PQC addresses..." -ForegroundColor Cyan
$pqcAddrLines = & $loadgenExe -print-addresses
$pqcAddrLines | Out-File "$testnet\pqc_addresses-$timestamp.txt"

# Parse addresses from the output. Each address line looks like:
#   "    "abcdef0123...": { "balance": "0x..." }, // pqc account 0"
$pqcAddrEntries = @()
foreach ($line in $pqcAddrLines) {
    if ($line -match '^\s*"([0-9a-f]{40})":\s*{\s*"balance":\s*"([^"]+)"\s*}') {
        $pqcAddrEntries += [PSCustomObject]@{
            Address = $matches[1]
            Balance = $matches[2]
        }
    }
}
if ($pqcAddrEntries.Count -lt $Accounts) {
    Write-Error "Expected $Accounts PQC addresses, got $($pqcAddrEntries.Count). Check loadgen output."
    exit 1
}
Write-Host "    Got $($pqcAddrEntries.Count) PQC addresses." -ForegroundColor Green

Write-Host "[3/8] Patching genesis_configured.json (add PQC alloc + set pqcOnlyForkBlock=0)..." -ForegroundColor Cyan
if (-not (Test-Path $genesisBackup)) {
    Copy-Item $genesisFile $genesisBackup
    Write-Host "    Original genesis backed up to $genesisBackup" -ForegroundColor Gray
}

$genesis = Get-Content $genesisFile -Raw | ConvertFrom-Json
$genesis.config.pqcConfig.pqcOnlyForkBlock = 0
foreach ($entry in $pqcAddrEntries) {
    if (-not $genesis.alloc.PSObject.Properties[$entry.Address]) {
        $genesis.alloc | Add-Member -NotePropertyName $entry.Address `
            -NotePropertyValue ([PSCustomObject]@{ balance = $entry.Balance })
    }
}
$genesis | ConvertTo-Json -Depth 10 | Set-Content $genesisFile
$allocCount = @($genesis.alloc.PSObject.Properties | Measure-Object).Count
Write-Host "    pqcOnlyForkBlock = 0; alloc entries = $allocCount" -ForegroundColor Green

Write-Host "[4/8] Wiping chain data and re-initializing..." -ForegroundColor Cyan
if (Test-Path "$dataDir\geth") { Remove-Item "$dataDir\geth" -Recurse -Force }
& $gethExe --datadir $dataDir init $genesisFile

Write-Host "[5/8] Restoring keystore (if present) and starting geth..." -ForegroundColor Cyan
if (Test-Path $keystoreDir) {
    if (-not (Test-Path "$dataDir\keystore")) { New-Item -ItemType Directory "$dataDir\keystore" | Out-Null }
    Copy-Item "$keystoreDir\*" "$dataDir\keystore\" -Force
}

$gethArgs = @(
    "--datadir", $dataDir,
    "--networkid", "1337",
    "--http", "--http.addr", "127.0.0.1", "--http.port", "8545",
    "--http.api", "eth,net,web3,personal,miner,poa2",
    "--mine",
    "--miner.etherbase", "0xDe8376A093E53c080Fc561e616beDacc543A3Ab1",
    "--unlock", "0xDe8376A093E53c080Fc561e616beDacc543A3Ab1",
    "--password", "$testnet\password.txt",
    "--allow-insecure-unlock",
    "--nodiscover",
    "--maxpeers", "0",
    "--verbosity", "3"
)
$gethProc = Start-Process -FilePath $gethExe -ArgumentList $gethArgs `
    -RedirectStandardOutput $gethLog -RedirectStandardError "$gethLog.err" `
    -PassThru -NoNewWindow

Write-Host "    Geth PID = $($gethProc.Id), log = $gethLog" -ForegroundColor Gray
Write-Host "    Waiting 50 s for PoA2 sealer to start (peer-discover timeout)..." -ForegroundColor Yellow
Start-Sleep -Seconds 50

Write-Host "[6/8] Running PQC-only loadgen (rate=$Rate, txcount=$TxCount, duration=$Duration)..." -ForegroundColor Cyan
$loadgenArgs = @(
    "-mode", "pqc",
    "-accounts", "$Accounts",
    "-rate", "$Rate",
    "-txcount", "$TxCount",
    "-duration", "$Duration"
)
$loadgenOutput = & $loadgenExe @loadgenArgs 2>&1
$loadgenOutput | Tee-Object -FilePath $resultsFile

Write-Host "[7/8] Stopping geth..." -ForegroundColor Cyan
Stop-Process -Id $gethProc.Id -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2

Write-Host "[8/8] Done. Results saved to:" -ForegroundColor Green
Write-Host "    $resultsFile"
Write-Host ""
Write-Host "If you want to revert genesis to the original Hybrid-only configuration:"
Write-Host "    Copy-Item '$genesisBackup' '$genesisFile' -Force"

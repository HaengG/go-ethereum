# PQ-PureChain Benchmark Runner
# Usage: .\crypto\pqc\run_benchmarks.ps1
# Output: crypto/pqc/bench_results.txt + bench_summary.txt

$ErrorActionPreference = "Stop"
$outDir = "crypto\pqc"
$rawFile = "$outDir\bench_results.txt"
$summaryFile = "$outDir\bench_summary.txt"

Write-Host "=== PQ-PureChain Benchmark Suite ===" -ForegroundColor Cyan
Write-Host "Running benchmarks with -count=5 -benchtime=3s ..."
Write-Host ""

# Run benchmarks
go test -bench=. -benchmem -benchtime=3s -count=5 ./crypto/pqc/... 2>&1 | Tee-Object -FilePath $rawFile

Write-Host ""
Write-Host "Raw results saved to: $rawFile" -ForegroundColor Green

# Generate summary
Write-Host ""
Write-Host "=== Generating Summary ===" -ForegroundColor Cyan

$summary = @"
╔══════════════════════════════════════════════════════════════════╗
║           PQ-PureChain Benchmark Summary                        ║
╚══════════════════════════════════════════════════════════════════╝

Date: $(Get-Date -Format "yyyy-MM-dd HH:mm:ss")
Go Version: $(go version)
OS/Arch: $([System.Runtime.InteropServices.RuntimeInformation]::OSDescription) / $env:PROCESSOR_ARCHITECTURE

─── Size Comparison ───────────────────────────────────────────────

| Algorithm          | PubKey (B) | SecKey (B) | Sig (B) | Total Overhead* |
|--------------------|-----------:|-----------:|--------:|----------------:|
| ECDSA (secp256k1)  |         33 |         32 |      65 |           98 B  |
| PC-DSA-Consensus   |        992 |      1,952 |   1,823 |        2,815 B  |
| PC-DSA-Standard    |      1,632 |      3,360 |   2,673 |        4,305 B  |
| ML-DSA-44 (ref)    |      1,312 |      2,560 |   2,420 |        3,732 B  |
| ML-DSA-65 (ref)    |      1,952 |      4,032 |   3,309 |        5,261 B  |

* Total Overhead = PubKey + Sig (first TX from account, full mode)

| KEM Profile       | EncapsKey | DecapsKey | Ciphertext | SharedSecret |
|-------------------|-----------:|----------:|-----------:|-------------:|
| PC-KEM-Session    |      800 B |   1,632 B |      768 B |        32 B  |
| ML-KEM-512 (ref)  |      800 B |   1,632 B |      768 B |        32 B  |

─── Block Size Estimate (100 TXs/block) ──────────────────────────

| Mode                    | Block Size | vs ECDSA |
|-------------------------|------------|----------|
| ECDSA-only              |   ~21.3 KB |   1.00x  |
| PQC Standard (all full) |  ~420.0 KB |  19.7x   |
| PQC Standard (realistic)|  ~274.3 KB |  12.9x   |
| PQC Consensus           |  ~274.7 KB |  12.9x   |

─── Performance Results (from benchmark) ──────────────────────────

See raw results in: $rawFile

Key metrics to extract:
  - BenchmarkDSASign_Consensus      → Consensus tier sign latency
  - BenchmarkDSAVerify_Consensus    → Consensus tier verify latency
  - BenchmarkDSASign_Standard       → Standard tier sign latency
  - BenchmarkDSAVerify_Standard     → Standard tier verify latency
  - BenchmarkECDSASign_P256         → Baseline ECDSA sign
  - BenchmarkECDSAVerify_P256       → Baseline ECDSA verify
  - BenchmarkKEMEncapsulate         → KEM encaps latency
  - BenchmarkKEMDecapsulate         → KEM decaps latency
  - BenchmarkFullTxLifecycle_*      → End-to-end TX processing
  - BenchmarkFullHandshakeLifecycle → P2P handshake latency

"@

$summary | Out-File -FilePath $summaryFile -Encoding UTF8
Write-Host "Summary saved to: $summaryFile" -ForegroundColor Green
Write-Host ""
Write-Host "Done! Use results for paper Section 5 (Performance Evaluation)." -ForegroundColor Yellow

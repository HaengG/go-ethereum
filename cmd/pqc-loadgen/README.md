# PQC Load Generator (pqc-loadgen)

A standalone Go tool for benchmarking post-quantum cryptographic (PQC) transactions on a PQ-PureChain network. Measures throughput (TPS), latency, and other performance metrics by sending batches of transactions in configurable modes.

## Building

From the go-ethereum directory:

```bash
go build -o pqc-loadgen ./cmd/pqc-loadgen
```

## Usage

### Basic Example

```bash
./pqc-loadgen -rpc http://localhost:8545 -mode pqc -accounts 10 -txcount 1000 -rate 100
```

### Command-Line Flags

- `-rpc` (string): RPC endpoint URL. Default: `http://localhost:8545`
- `-mode` (string): Transaction mode to test. Options:
  - `pqc`: Pure ML-DSA (PQCTx type 0x05) transactions
  - `hybrid`: Dual ECDSA + ML-DSA (HybridTx type 0x06) transactions
  - `ecdsa`: Standard ECDSA (EIP-1559) transactions for baseline comparison
  - Default: `pqc`
- `-accounts` (int): Number of test accounts to generate. Default: `10`
- `-txcount` (int): Total transactions to send. Default: `1000`
- `-rate` (int): Target sending rate in TPS. Default: `100`
- `-duration` (int): Test duration in seconds. Default: `30`

### Examples

Test PQC transactions at 500 TPS with 20 accounts:

```bash
./pqc-loadgen -mode pqc -accounts 20 -rate 500 -txcount 5000
```

Compare ECDSA baseline against PQC (send 500 ECDSA TXs):

```bash
./pqc-loadgen -mode ecdsa -txcount 500 -rate 100
```

Test hybrid mode with a longer duration:

```bash
./pqc-loadgen -mode hybrid -duration 60 -rate 200
```

## Features

### Multi-Mode Testing

- **PQC Mode**: Uses ML-DSA only (PC-DSA-Standard tier). First TX from each account includes full public key (PubKeyModeFull), subsequent TXs use Keccak256 hash (~98% size savings).
- **Hybrid Mode**: Combines ECDSA (for address recovery) with ML-DSA (for quantum resistance). Both signatures verified on-chain.
- **ECDSA Mode**: Standard EIP-1559 dynamic fee transactions, for performance baseline.

### Transaction Metrics

- **TX Sent**: Count of transactions successfully sent to the network
- **TX Confirmed**: Count of transactions that received on-chain confirmation
- **TPS (Transactions Per Second)**: Actual confirmed TPS during the test
- **Avg/Min/Max Latency**: Transaction confirmation latency statistics

### Key Implementation Details

1. **Account Management**:
   - Generates fresh ECDSA + PQC keypairs per test
   - Tracks per-account nonce and FirstTxSent flag
   - Round-robin account selection for load distribution

2. **Rate Limiting**:
   - Token bucket rate limiter ensures target TPS
   - Configurable sending rate independent of network congestion

3. **Confirmation Tracking**:
   - Polls `eth_getTransactionReceipt` every 2 seconds
   - Tracks pending transactions with 30-second timeout
   - Computes latency from send time to receipt confirmation

4. **PQCTx Specifics**:
   - PubKeyMode switching: Full key on first TX, hash on subsequent
   - DSAProfile: Always uses "PC-DSA-Standard" (TierStandard)
   - Signing via `types.SignPQCTx` with PQCSigner
   - Address derived from ML-DSA public key (not ECDSA)

5. **HybridTx Specifics**:
   - Both ECDSA and ML-DSA signatures signed over same hash
   - Address derived from ECDSA public key (backward compatible)
   - ML-DSA public key included in full form

## Output

At the end of a test run:

```
======================================================================
PQC Load Generator Results
======================================================================
Mode: pqc | Accounts: 10 | Duration: 30.2s
TX Sent: 3000 | TX Confirmed: 2950 | TPS: 97.4
Avg Latency: 1.45s | Min: 0.23s | Max: 5.67s
======================================================================
```

## Notes

- The tool requires a running Geth node on the PQ-PureChain network with RPC enabled
- Ensure the node's account has sufficient balance or pre-fund test accounts
- For accurate TPS measurements, run with a local testnet (low latency)
- Block timing and gas limits affect confirmation rates and latency

## Architecture

The tool uses three main goroutines:

1. **Sender**: Builds and sends transactions at the target rate
2. **Tracker**: Monitors confirmation status via RPC polling
3. **Main**: Orchestrates setup, waits for completion, and prints results

All transaction building and signing happens in-process using the go-ethereum `types` and `crypto/pqc` packages.

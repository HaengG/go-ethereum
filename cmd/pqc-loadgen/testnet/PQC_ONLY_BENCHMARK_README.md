# PQC-Only Mode TPS Benchmark

## What this does

Measures TPS in PQC-only mode (Phase 3) of PQ-PureChain. ECDSA transactions are
rejected; only PQCTx (type 0x05) is accepted; sender addresses are derived from
ML-DSA public keys via `Keccak256(pubkey)[:20]`.

## Why this needed a code change

The previous loadgen used ECDSA-derived addresses for accounts. In PQC-only
mode the chain rejects ECDSA TX entirely, and PQC TX sender = `Keccak256(ML-DSA
pubkey)[:20]`, which is a *different* address from the ECDSA one. Genesis
pre-funded only ECDSA addresses, so PQC senders had zero balance and TX failed
with "insufficient funds for gas + value".

## Fix in `main.go`

1. ML-DSA keys for the 10 test accounts are now derived **deterministically**
   from the same hex seeds used for ECDSA, via `pqc.DSAKeyGenFromSeed(
   pqc.ProfileStandard, seed)`. The seed is the 32 raw bytes of each
   `testPrivateKeys[i]` hex string.
2. For `-mode pqc`, `acc.Address` is overridden with the PQC pubkey-derived
   address; for `-mode hybrid` and `-mode ecdsa`, the ECDSA address remains.
3. New flag `-print-addresses` outputs the 10 deterministic PQC addresses as
   genesis-alloc-shaped JSON lines.

## How to run

From an elevated PowerShell session:

```powershell
cd F:\workspace\geth\go-ethereum\cmd\pqc-loadgen\testnet
.\run_pqc_only_benchmark.ps1 -Rate 500  -TxCount 3000
.\run_pqc_only_benchmark.ps1 -Rate 1000 -TxCount 5000
.\run_pqc_only_benchmark.ps1 -Rate 2000 -TxCount 5000
```

The script:
1. Builds `pqc-loadgen.exe` and `geth.exe`.
2. Runs `pqc-loadgen.exe -print-addresses` to compute the 10 PQC addresses.
3. Patches `genesis_configured.json`:
   - Sets `pqcOnlyForkBlock = 0` (Phase 3 from genesis).
   - Adds the 10 PQC addresses to `alloc` with 1M ETH each.
   - Backs the original up to `genesis_configured.json.bak` on first run.
4. Wipes `data/geth/` and re-inits with the patched genesis.
5. Starts geth in the background, waits 50 s for the PoA2 sealer to enter
   the seal loop after the peer-discover timeout.
6. Runs `pqc-loadgen.exe -mode pqc -rate ...`, captures stdout to
   `perf_results-pqc-only-<timestamp>.txt`.
7. Stops geth.

## Where results land

- `perf_results-pqc-only-<timestamp>.txt` — loadgen output (TX Sent / Confirmed
  / TPS / latency stats).
- `geth-pqc-only-<timestamp>.log` — geth stdout for diagnosis.
- `pqc_addresses-<timestamp>.txt` — the 10 PQC addresses written to alloc.

## Reverting

```powershell
Copy-Item genesis_configured.json.bak genesis_configured.json -Force
```

This restores the original Hybrid configuration (`pqcOnlyForkBlock = 999999999`).

## Expected outcome

Based on §6.4 bandwidth analysis (PQC TX size 4,431 B Full / 2,831 B Hash, vs
ECDSA 175 B), PQC-only TPS at 1 s block period should fall between Hybrid 205
and an upper bound of approximately 250–300 TPS. CPU is not the bottleneck
(< 3% of block period at any rate), so the limit is P2P propagation throughput
of larger blocks — dominated by the ML-DSA signature size, with PubKeyMode=Hash
giving a ~36% bandwidth break versus Full mode.

## Common failure modes

- **"transaction type not supported: type 5 rejected, pool not in PQC phase"** —
  patch step (3) failed; verify `pqcOnlyForkBlock = 0` in the active genesis
  before retrying. Wipe `data/geth/` then re-init.
- **"insufficient funds for gas + value"** — patch step (3) didn't add PQC
  addresses to `alloc`; rerun the script (it's idempotent on the JSON).
- **"PoA2: at genesis, waiting for peers timeout=45s"** — keystore not present
  on first init; re-run the script (it copies from `keystore_backup`).
- **Loadgen prints `received type 5`** — Filter rejection in legacypool. Verify
  the geth binary is built from the same source as `pqc-loadgen.exe`; type 5
  must be in the FilterType switch and Accept bitmask. (Already fixed in
  `core/txpool/legacypool/legacypool.go`.)

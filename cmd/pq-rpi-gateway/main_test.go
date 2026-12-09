package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rpc"
)

func TestCryptoCSV(t *testing.T) {
	path := filepath.Join(t.TempDir(), "micro.csv")
	args := []string{"-bench-crypto", "-bench-iters", "2", "-bench-warmup", "1", "-csv", path}
	for i := 0; i < 2; i++ {
		if err := run(context.Background(), args, io.Discard); err != nil {
			t.Fatal(err)
		}
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 29 || !reflect.DeepEqual(rows[0], cryptoColumns) {
		t.Fatalf("unexpected CSV: %v", rows)
	}
	want := []string{"ecdsa_sign", "ecdsa_verify", "mldsa44_keygen", "mldsa44_sign", "mldsa44_verify", "mldsa65_keygen", "mldsa65_sign", "mldsa65_verify", "hybrid_sign", "hybrid_verify", "mlkem512_keygen", "mlkem512_encaps", "mlkem512_decaps", "sigma_v2_handshake"}
	for i, row := range rows[1:] {
		if row[3] != want[i%len(want)] || row[4] != "2" {
			t.Fatalf("bad operation/iteration count: %v", row)
		}
		if _, err := time.Parse(time.RFC3339Nano, row[0]); err != nil {
			t.Fatal(err)
		}
		for _, cell := range row[5:] {
			value, err := strconv.ParseFloat(cell, 64)
			if err != nil || math.IsNaN(value) || math.IsInf(value, 0) {
				t.Fatalf("invalid numeric cell %q", cell)
			}
		}
	}
	var stdout bytes.Buffer
	if err := run(context.Background(), []string{"-bench-crypto", "-bench-iters", "1", "-bench-warmup", "0"}, &stdout); err != nil {
		t.Fatal(err)
	}
	stdoutRows, err := csv.NewReader(&stdout).ReadAll()
	if err != nil || len(stdoutRows) != 15 {
		t.Fatalf("stdout CSV: %d rows, %v", len(stdoutRows), err)
	}
}

func TestInvalidConfig(t *testing.T) {
	for _, args := range [][]string{
		{}, {"-bench-crypto", "-rpc", "http://localhost"},
		{"-bench-crypto", "-bench-iters", "0"}, {"-bench-crypto", "-bench-warmup", "-1"},
		{"-rpc", "http://localhost", "-accounts", "11"}, {"-rpc", "http://localhost", "-mode", "pqc"},
		{"-rpc", "http://localhost", "-event-rate", "NaN"}, {"-rpc", "http://localhost", "-event-rate", "+Inf"},
		{"-rpc", "http://localhost", "-batch", "0"}, {"-rpc", "http://localhost", "-duration", "0"},
	} {
		if _, err := parseConfig(args, io.Discard); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestCSVErrors(t *testing.T) {
	if err := appendCSV("", []string{"a"}, []string{"b"}, brokenWriter{}); err == nil {
		t.Fatal("lost buffered write error")
	}
	path := filepath.Join(t.TempDir(), "bad.csv")
	if err := os.WriteFile(path, []byte("wrong\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := appendCSV(path, []string{"a"}, []string{"b"}, io.Discard); err == nil {
		t.Fatal("accepted incompatible header")
	}
}

type testRPCError struct{}

func (testRPCError) Error() string  { return "test rejection" }
func (testRPCError) ErrorCode() int { return -32000 }

type gatewayRPC struct {
	mu                             sync.Mutex
	account                        *account
	nonce                          uint64
	txs                            map[common.Hash]*types.Transaction
	registered                     bool
	fullCount, hashCount, accepted int
	rejectOnce                     bool
	failReceipts                   bool
	missingReceipts                bool
	registrationPolls              int
}

func (*gatewayRPC) ChainId() hexutil.Uint64  { return 1337 }
func (*gatewayRPC) GasPrice() hexutil.Uint64 { return 1_000_000_000 }
func (g *gatewayRPC) GetTransactionCount(addr common.Address, tag string) (hexutil.Uint64, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if addr != g.account.address || tag != "pending" {
		return 0, fmt.Errorf("wrong address or nonce tag")
	}
	return hexutil.Uint64(g.nonce), nil
}
func (g *gatewayRPC) SendRawTransaction(raw hexutil.Bytes) (common.Hash, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.rejectOnce {
		g.rejectOnce = false
		return common.Hash{}, testRPCError{}
	}
	var tx types.Transaction
	if err := tx.UnmarshalBinary(raw); err != nil {
		return common.Hash{}, err
	}
	if tx.Nonce() != g.nonce {
		return common.Hash{}, fmt.Errorf("nonce %d, want %d", tx.Nonce(), g.nonce)
	}
	chainID := big.NewInt(1337)
	var sender common.Address
	var err error
	switch tx.Type() {
	case types.DynamicFeeTxType:
		sender, err = types.Sender(types.NewLondonSigner(chainID), &tx)
	case types.HybridTxType:
		sender, err = types.MakeHybridSigner(chainID).Sender(&tx)
	case types.PQCTxType:
		mode, _ := tx.PQCPubKeyMode()
		if mode == types.PubKeyModeHash {
			if !g.registered {
				return common.Hash{}, errors.New("hash mode sent before mined registration")
			}
			g.hashCount++
		} else {
			g.fullCount++
		}
		sender, err = types.MakePQCSigner(chainID).SenderWithPublicKey(&tx, g.account.pub)
	default:
		return common.Hash{}, errors.New("unexpected transaction type")
	}
	if err != nil {
		return common.Hash{}, err
	}
	if sender != g.account.address {
		return common.Hash{}, errors.New("wrong signer")
	}
	g.txs[tx.Hash()] = &tx
	g.nonce++
	g.accepted++
	return tx.Hash(), nil
}
func (g *gatewayRPC) GetTransactionReceipt(hash common.Hash) (*receipt, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	tx := g.txs[hash]
	if tx == nil || g.missingReceipts {
		return nil, nil
	}
	if tx.Type() == types.PQCTxType && len(tx.Data()) == 0 {
		g.registrationPolls++
		if g.registrationPolls == 1 {
			return nil, nil
		}
		g.registered = true
	}
	status := hexutil.Uint64(1)
	if g.failReceipts {
		status = 0
	}
	block := hexutil.Big(*big.NewInt(1))
	return &receipt{Status: &status, BlockNumber: &block}, nil
}

func TestGatewayModes(t *testing.T) {
	for _, mode := range []string{"ecdsa", "hybrid", "pqc-full", "pqc-hash"} {
		t.Run(mode, func(t *testing.T) {
			c, err := parseConfig([]string{"-rpc", "http://placeholder", "-mode", mode, "-batch", "2", "-event-rate", "100", "-duration", "0.16", "-receipt-timeout", "1", "-notes", "comma, and\nnewline"}, io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			accounts, err := loadAccounts(c)
			if err != nil {
				t.Fatal(err)
			}
			// A nonzero nonce must still cause a full-key registration.
			service := &gatewayRPC{account: accounts[0], nonce: 7, txs: make(map[common.Hash]*types.Transaction), rejectOnce: mode == "ecdsa"}
			server := rpc.NewServer()
			if err := server.RegisterName("eth", service); err != nil {
				t.Fatal(err)
			}
			httpServer := httptest.NewServer(server)
			defer httpServer.Close()
			c.rpcURL = httpServer.URL
			var out bytes.Buffer
			if err := runGateway(context.Background(), c, &out); err != nil {
				t.Fatal(err)
			}
			rows, err := csv.NewReader(&out).ReadAll()
			if err != nil || len(rows) != 2 || !reflect.DeepEqual(rows[0], gatewayColumns) {
				t.Fatalf("CSV: %v %v", rows, err)
			}
			row := make(map[string]string)
			for i, name := range rows[0] {
				row[name] = rows[1][i]
			}
			service.mu.Lock()
			defer service.mu.Unlock()
			measured := service.accepted
			if mode == "pqc-hash" {
				if service.fullCount != 1 || service.hashCount == 0 || !service.registered {
					t.Fatalf("full=%d hash=%d registered=%v", service.fullCount, service.hashCount, service.registered)
				}
				measured--
			}
			if measured == 0 || row["committed_events"] != integer(measured*2) {
				t.Fatalf("bad committed count: %v", row)
			}
			if row["notes"] != c.notes {
				t.Fatalf("notes lost: %v", row)
			}
			if mode == "ecdsa" && row["rejected_txs"] != "1" {
				t.Fatalf("missing rejection: %v", row)
			}
			for _, name := range []string{"avg_sign_ms", "p95_sign_ms", "p50_e2e_ms", "avg_tx_bytes"} {
				v, err := strconv.ParseFloat(row[name], 64)
				// Windows clocks can quantize short individual signing samples to zero.
				if err != nil || v < 0 || (name == "avg_tx_bytes" && v == 0) {
					t.Fatalf("bad %s=%s", name, row[name])
				}
			}
			avg, _ := strconv.ParseFloat(row["avg_tx_bytes"], 64)
			perEvent, _ := strconv.ParseFloat(row["wire_bytes_per_event"], 64)
			if math.Abs(avg/2-perEvent) > 1e-6 {
				t.Fatal("wire byte accounting mismatch")
			}
		})
	}
}

func TestReceiptFailureAndTimeout(t *testing.T) {
	for _, missing := range []bool{false, true} {
		service := &gatewayRPC{txs: map[common.Hash]*types.Transaction{}, failReceipts: !missing, missingReceipts: missing}
		tx := types.NewTx(&types.LegacyTx{Nonce: 1, GasPrice: big.NewInt(1), Value: new(big.Int)})
		service.txs[tx.Hash()] = tx
		server := rpc.NewServer()
		if err := server.RegisterName("eth", service); err != nil {
			t.Fatal(err)
		}
		client := rpc.DialInProc(server)
		incoming := make(chan pendingTx, 1)
		incoming <- pendingTx{hash: tx.Hash(), sent: time.Now()}
		close(incoming)
		stats := trackReceipts(context.Background(), client, incoming, 150*time.Millisecond)
		client.Close()
		server.Stop()
		if len(stats.latencies) != 0 || (!missing && stats.failed != 1) || (missing && stats.timedOut != 1) {
			t.Fatalf("bad receipt accounting: %+v", stats)
		}
	}
}

func TestCPUUsage(t *testing.T) {
	start := hardwareSnapshot{at: time.Now(), total: 100, idle: 20, process: 10, cpuOK: true, processOK: true}
	end := hardwareSnapshot{at: start.at.Add(2 * time.Second), total: 300, idle: 70, process: 60, cpuOK: true, processOK: true}
	system, process := cpuUsage(start, end)
	if system != 75 || process != 25 {
		t.Fatalf("CPU: %v %v", system, process)
	}
	system, process = cpuUsage(hardwareSnapshot{}, hardwareSnapshot{})
	if system != -1 || process != -1 {
		t.Fatal("missing telemetry must use -1")
	}
	if percentile([]float64{1, 2, 3, 4}, .95) != 4 {
		t.Fatal("incorrect percentile")
	}
}

func TestCanceledCrypto(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := run(ctx, []string{"-bench-crypto", "-bench-iters", "1"}, io.Discard)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}

func TestAllAccounts(t *testing.T) {
	c := config{accounts: 10, mode: "pqc-hash"}
	accounts, err := loadAccounts(c)
	if err != nil {
		t.Fatal(err)
	}
	seen := make(map[common.Address]bool)
	for _, a := range accounts {
		if seen[a.address] {
			t.Fatal("duplicate test address")
		}
		seen[a.address] = true
	}
	if len(accounts) != 10 {
		t.Fatal("missing accounts")
	}
}

func TestRegistrationFailure(t *testing.T) {
	c, _ := parseConfig([]string{"-rpc", "placeholder", "-mode", "pqc-hash", "-receipt-timeout", "0.2"}, io.Discard)
	accounts, err := loadAccounts(c)
	if err != nil {
		t.Fatal(err)
	}
	service := &gatewayRPC{account: accounts[0], txs: make(map[common.Hash]*types.Transaction), failReceipts: true}
	server := rpc.NewServer()
	if err := server.RegisterName("eth", service); err != nil {
		t.Fatal(err)
	}
	client := rpc.DialInProc(server)
	defer client.Close()
	defer server.Stop()
	err = register(context.Background(), client, c, accounts[0], big.NewInt(1337), big.NewInt(1_000_000_000))
	if err == nil || !strings.Contains(err.Error(), "registration receipt") {
		t.Fatalf("accepted failed registration: %v", err)
	}
}

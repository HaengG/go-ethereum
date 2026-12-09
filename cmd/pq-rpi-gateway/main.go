// pq-rpi-gateway benchmarks the native cryptography and transaction batching of
// a single edge gateway. The embedded keys are public, pre-funded testnet keys.
package main

import (
	"context"
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"time"
)

var cryptoColumns = []string{"timestamp", "arch", "num_cpu", "operation", "iters", "mean_us", "std_us", "p50_us", "p95_us", "p99_us", "rss_mb", "temp_c"}
var gatewayColumns = []string{"run_id", "arch", "mode", "batch_size", "event_size", "target_ev_s", "duration_s", "submitted_events", "committed_events", "rejected_txs", "completion_pct", "committed_ev_s", "avg_sign_ms", "p95_sign_ms", "p50_e2e_ms", "p95_e2e_ms", "p99_e2e_ms", "avg_tx_bytes", "wire_bytes_per_event", "cpu_pct", "proc_cpu_pct", "rss_mb", "temp_c", "notes"}

type config struct {
	benchCrypto                         bool
	iters, warmup                       int
	rpcURL, mode, csvPath, runID, notes string
	batch, eventSize, accounts          int
	eventRate, duration, receiptTimeout float64
}

func parseConfig(args []string, out io.Writer) (config, error) {
	var c config
	f := flag.NewFlagSet("pq-rpi-gateway", flag.ContinueOnError)
	f.SetOutput(out)
	f.BoolVar(&c.benchCrypto, "bench-crypto", false, "Run native cryptographic microbenchmarks")
	f.IntVar(&c.iters, "bench-iters", 500, "Measured iterations per operation")
	f.IntVar(&c.warmup, "bench-warmup", 50, "Unmeasured warm-up iterations per operation")
	f.StringVar(&c.rpcURL, "rpc", "", "Testnet RPC URL for batching benchmark")
	f.StringVar(&c.mode, "mode", "ecdsa", "ecdsa, hybrid, pqc-full, or pqc-hash")
	f.IntVar(&c.batch, "batch", 1, "Events per transaction")
	f.Float64Var(&c.eventRate, "event-rate", 100, "Offered events per second")
	f.IntVar(&c.eventSize, "event-size", 128, "Bytes per event")
	f.Float64Var(&c.duration, "duration", 30, "Measurement window in seconds")
	f.IntVar(&c.accounts, "accounts", 1, "Pre-funded test accounts (1..10)")
	f.Float64Var(&c.receiptTimeout, "receipt-timeout", 60, "Receipt timeout per transaction in seconds")
	f.StringVar(&c.runID, "run-id", "", "Run identifier (default: UTC timestamp with mode/batch)")
	f.StringVar(&c.csvPath, "csv", "", "Append results to CSV (default: stdout)")
	f.StringVar(&c.notes, "notes", "", "Free-form CSV notes")
	if err := f.Parse(args); err != nil {
		return c, err
	}
	if f.NArg() != 0 {
		return c, fmt.Errorf("unexpected arguments: %v", f.Args())
	}
	if c.benchCrypto == (c.rpcURL != "") {
		return c, errors.New("select exactly one of -bench-crypto or -rpc")
	}
	if c.iters <= 0 || c.warmup < 0 {
		return c, errors.New("bench-iters must be positive and bench-warmup nonnegative")
	}
	if c.batch <= 0 || c.eventSize < 0 || c.batch > (int(^uint(0)>>1)-21000)/40/max(c.eventSize, 1) {
		return c, errors.New("invalid batch/event-size or payload size overflow")
	}
	if c.accounts < 1 || c.accounts > len(testPrivateKeys) {
		return c, errors.New("accounts must be in 1..10")
	}
	for _, v := range []float64{c.eventRate, c.duration, c.receiptTimeout} {
		if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
			return c, errors.New("event-rate, duration, and receipt-timeout must be finite and positive")
		}
	}
	if c.duration >= float64(math.MaxInt64)/1e9 || c.receiptTimeout >= float64(math.MaxInt64)/1e9 || float64(c.batch)/c.eventRate >= float64(math.MaxInt64)/1e9 || float64(c.batch)/c.eventRate < 1e-9 {
		return c, errors.New("duration or batch interval outside supported timer range")
	}
	switch c.mode {
	case "ecdsa", "hybrid", "pqc-full", "pqc-hash":
	default:
		return c, fmt.Errorf("unknown mode %q", c.mode)
	}
	if c.runID == "" {
		c.runID = fmt.Sprintf("%s-b%d-%s", c.mode, c.batch, time.Now().UTC().Format("20060102T150405.000000000Z"))
	}
	return c, nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out io.Writer) error {
	c, err := parseConfig(args, out)
	if err != nil {
		return err
	}
	if c.benchCrypto {
		return runCrypto(ctx, c, out)
	}
	return runGateway(ctx, c, out)
}

// appendCSV rejects incompatible existing files and reports buffered write errors.
func appendCSV(path string, columns, row []string, out io.Writer) error {
	if len(row) != len(columns) {
		return errors.New("CSV row/header length mismatch")
	}
	writeHeader := true
	if path != "" {
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			return err
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0644)
		if err != nil {
			return err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			return err
		}
		if info.Size() > 0 {
			header, err := csv.NewReader(f).Read()
			if err != nil {
				return err
			}
			if !reflect.DeepEqual(header, columns) {
				return errors.New("existing CSV has incompatible header")
			}
			writeHeader = false
		}
		out = f
	}
	w := csv.NewWriter(out)
	if writeHeader {
		if err := w.Write(columns); err != nil {
			return err
		}
	}
	if err := w.Write(row); err != nil {
		return err
	}
	w.Flush()
	return w.Error()
}

func number(v float64) string { return strconv.FormatFloat(v, 'f', 6, 64) }
func integer(v int) string    { return strconv.Itoa(v) }
func mean(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	var sum float64
	for _, v := range values {
		sum += v
	}
	return sum / float64(len(values))
}

// percentile uses the nearest-rank convention. Callers supply sorted values.
func percentile(values []float64, p float64) float64 {
	if len(values) == 0 {
		return 0
	}
	return values[max(0, int(math.Ceil(p*float64(len(values))))-1)]
}
func sorted(values []float64) []float64 { sort.Float64s(values); return values }

type hardwareSnapshot struct {
	at                   time.Time
	total, idle, process uint64
	cpuOK, processOK     bool
	rssMB, tempC         float64
}

// Linux USER_HZ is 100 on all supported Linux architectures, including ARM64.
// Process CPU is in units of one fully occupied core and can exceed 100%.
func cpuUsage(start, end hardwareSnapshot) (float64, float64) {
	system, process := -1.0, -1.0
	if start.cpuOK && end.cpuOK && end.total > start.total && end.idle >= start.idle {
		total, idle := end.total-start.total, end.idle-start.idle
		if idle <= total {
			system = 100 * float64(total-idle) / float64(total)
		}
	}
	if start.processOK && end.processOK && end.process >= start.process && end.at.After(start.at) {
		process = float64(end.process-start.process) / end.at.Sub(start.at).Seconds()
	}
	return system, process
}

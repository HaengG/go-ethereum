// pqc-scale-bench measures live RPC workloads and a controlled TCP validator fabric.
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
	"runtime"
	"sort"
	"strconv"
	"time"
)

type config struct{ rpcURL, outDir string }

func parseConfig(args []string) (config, error) {
	var c config
	f := flag.NewFlagSet("pqc-scale-bench", flag.ContinueOnError)
	f.StringVar(&c.rpcURL, "rpc", "", "Live geth endpoint; empty skips study 7A")
	f.StringVar(&c.outDir, "out-dir", ".", "Directory for CSV files and T07_SUMMARY.md")
	if err := f.Parse(args); err != nil {
		return c, err
	}
	if f.NArg() != 0 || c.outDir == "" {
		return c, errors.New("unexpected arguments or empty out-dir")
	}
	return c, nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// Each cell is flushed immediately, so an interrupted experiment retains its raw data.
type results struct {
	f          *os.File
	w          *csv.Writer
	columns    []string
	dimensions int
	means      [][]string
}

func newResults(dir, name string, columns []string, dimensions int) (*results, error) {
	f, err := os.Create(filepath.Join(dir, name))
	if err != nil {
		return nil, err
	}
	r := &results{f: f, w: csv.NewWriter(f), columns: columns, dimensions: dimensions}
	if err := r.write(columns); err != nil {
		f.Close()
		return nil, err
	}
	return r, nil
}

func (r *results) write(row []string) error {
	if len(row) != len(r.columns) {
		return errors.New("CSV row length mismatch")
	}
	if err := r.w.Write(row); err != nil {
		return err
	}
	r.w.Flush()
	return r.w.Error()
}

func (r *results) cell(dims []string, runs [][]float64) error {
	for _, kind := range []string{"mean", "std", "ci95_low", "ci95_high"} {
		row := append(append([]string{}, dims...), kind)
		for j := range runs[0] {
			v := make([]float64, len(runs))
			for i := range runs {
				v[i] = runs[i][j]
			}
			m, s, half := statistics(v)
			x := m
			switch kind {
			case "std":
				x = s
			case "ci95_low":
				x = m - half
			case "ci95_high":
				x = m + half
			}
			row = append(row, number(x))
		}
		if kind == "mean" {
			r.means = append(r.means, row)
		}
		if err := r.write(row); err != nil {
			return err
		}
	}
	return nil
}

func (r *results) sample(dims []string, iteration int, values []float64) error {
	row := append(append([]string{}, dims...), strconv.Itoa(iteration))
	for _, v := range values {
		row = append(row, number(v))
	}
	return r.write(row)
}

func statistics(v []float64) (mean, std, halfCI float64) {
	for _, x := range v {
		mean += x
	}
	mean /= float64(len(v))
	if len(v) < 2 {
		return
	}
	for _, x := range v {
		std += (x - mean) * (x - mean)
	}
	std = math.Sqrt(std / float64(len(v)-1))
	// Two-sided Student t, 95%, df=2 (7A) or df=4 (7B).
	t := 4.3026527297
	if len(v) == 5 {
		t = 2.7764451052
	}
	halfCI = t * std / math.Sqrt(float64(len(v)))
	return
}

func number(v float64) string { return strconv.FormatFloat(v, 'f', 6, 64) }
func percentile(v []float64, p float64) float64 {
	if len(v) == 0 {
		return math.NaN()
	}
	return v[max(0, int(math.Ceil(p*float64(len(v))))-1)]
}
func quantiles(v []float64) (float64, float64, float64) {
	sort.Float64s(v)
	return percentile(v, .5), percentile(v, .95), percentile(v, .99)
}
func pause(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(max(0, d))
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func run(ctx context.Context, args []string) error {
	c, err := parseConfig(args)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(c.outDir, 0755); err != nil {
		return err
	}
	// Replace the summary first; a failed rerun must not leave a stale success report.
	summary, err := os.Create(filepath.Join(c.outDir, "T07_SUMMARY.md"))
	if err != nil {
		return err
	}
	defer summary.Close()
	fmt.Fprintf(summary, "# T07 measured scalability studies\n\nStarted: %s. Host: %s/%s, logical CPUs: %d, GOMAXPROCS: %d, Go: %s.\n\nStatus: incomplete until the completion marker below.\n\n", time.Now().UTC().Format(time.RFC3339), runtime.GOOS, runtime.GOARCH, runtime.NumCPU(), runtime.GOMAXPROCS(0), runtime.Version())
	if c.rpcURL != "" {
		if err := run7A(ctx, c, summary); err != nil {
			return fmt.Errorf("7A: %w", err)
		}
	} else {
		fmt.Fprintln(summary, "Study 7A skipped: -rpc was empty.")
	}
	if err := run7B(ctx, c, summary); err != nil {
		return fmt.Errorf("7B: %w", err)
	}
	fmt.Fprintf(summary, "\nCompleted successfully: %s.\n", time.Now().UTC().Format(time.RFC3339))
	return summary.Sync()
}

func writeTable(w io.Writer, r *results, indices []int) {
	for _, i := range indices {
		fmt.Fprintf(w, "| %s ", r.columns[i])
	}
	fmt.Fprintln(w, "|")
	for range indices {
		fmt.Fprint(w, "| --- ")
	}
	fmt.Fprintln(w, "|")
	for _, row := range r.means {
		for _, i := range indices {
			fmt.Fprintf(w, "| %s ", row[i])
		}
		fmt.Fprintln(w, "|")
	}
}

package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"runtime"
	"time"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/pqc"
	"github.com/ethereum/go-ethereum/p2p"
)

type operation struct {
	name string
	call func(iter int) error
}

func cryptoOperations(total int) ([]operation, error) {
	cal := pqc.Default
	if total < 1 {
		total = 1
	}
	digests := make([][]byte, total)
	for i := range digests {
		digests[i] = crypto.Keccak256([]byte(fmt.Sprintf("pq-rpi-gateway microbenchmark #%d", i)))
	}
	ec, err := crypto.GenerateKey()
	if err != nil {
		return nil, err
	}
	ecPub := crypto.FromECDSAPub(&ec.PublicKey)
	ecSigs := make([][]byte, total)
	for i := range digests {
		ecSigs[i], err = crypto.Sign(digests[i], ec)
		if err != nil {
			return nil, err
		}
	}
	verify := func(ok bool) error {
		if !ok {
			return errors.New("cryptographic verification failed")
		}
		return nil
	}
	ops := []operation{
		{"ecdsa_sign", func(i int) error { _, err := crypto.Sign(digests[i], ec); return err }},
		{"ecdsa_verify", func(i int) error { return verify(crypto.VerifySignature(ecPub, digests[i], ecSigs[i][:64])) }},
	}
	var stdPub, stdSec []byte
	for _, entry := range []struct {
		name string
		tier pqc.SecurityTier
	}{{"mldsa44", pqc.TierConsensus}, {"mldsa65", pqc.TierStandard}} {
		pub, sec, err := cal.DSAKeyGen(entry.tier)
		if err != nil {
			return nil, err
		}
		if entry.tier == pqc.TierStandard {
			stdPub, stdSec = pub, sec
		}
		sigs := make([][]byte, total)
		for i := range digests {
			sigs[i], err = cal.DSASign(entry.tier, sec, digests[i])
			if err != nil {
				return nil, err
			}
		}
		tier := entry.tier
		ops = append(ops,
			operation{entry.name + "_keygen", func(int) error { _, _, err := cal.DSAKeyGen(tier); return err }},
			operation{entry.name + "_sign", func(i int) error { _, err := cal.DSASign(tier, sec, digests[i]); return err }},
			operation{entry.name + "_verify", func(i int) error { return verify(cal.DSAVerify(tier, pub, digests[i], sigs[i])) }},
		)
	}
	ecBytes := crypto.FromECDSA(ec)
	hybridSigs := make([][]byte, total)
	for i := range digests {
		hybridSigs[i], err = cal.HybridSign(ecBytes, pqc.TierStandard, stdSec, digests[i])
		if err != nil {
			return nil, err
		}
	}
	ops = append(ops,
		operation{"hybrid_sign", func(i int) error { _, err := cal.HybridSign(ecBytes, pqc.TierStandard, stdSec, digests[i]); return err }},
		operation{"hybrid_verify", func(i int) error { return verify(cal.HybridVerify(ecPub, pqc.TierStandard, stdPub, digests[i], hybridSigs[i])) }},
	)
	ek, dk, err := cal.KEMKeyGen()
	if err != nil {
		return nil, err
	}
	ct, secret, err := cal.KEMEncapsulate(ek)
	if err != nil {
		return nil, err
	}
	decoded, err := cal.KEMDecapsulate(dk, ct)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(secret, decoded) {
		return nil, errors.New("KEM shared secrets differ")
	}
	ops = append(ops,
		operation{"mlkem512_keygen", func(int) error { _, _, err := cal.KEMKeyGen(); return err }},
		operation{"mlkem512_encaps", func(int) error { _, _, err := cal.KEMEncapsulate(ek); return err }},
		operation{"mlkem512_decaps", func(int) error { _, err := cal.KEMDecapsulate(dk, ct); return err }},
	)
	initiator, err := p2p.GeneratePQCNodeKey()
	if err != nil {
		return nil, err
	}
	responder, err := p2p.GeneratePQCNodeKey()
	if err != nil {
		return nil, err
	}
	binding := crypto.Keccak256([]byte("pq-rpi-gateway channel binding"))
	ops = append(ops, operation{"sigma_v2_handshake", func(int) error { return handshake(initiator, responder, binding) }})
	return ops, nil
}

func handshake(initiator, responder *p2p.PQCNodeKey, binding []byte) error {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	deadline := time.Now().Add(10 * time.Second)
	a.SetDeadline(deadline)
	b.SetDeadline(deadline)
	initHash, respHash := initiator.DSAPubKeyHash(), responder.DSAPubKeyHash()
	type result struct {
		session *p2p.PQCSessionResult
		err     error
	}
	done := make(chan result, 1)
	go func() {
		s, err := p2p.RunPQCHandshakeBound(b, responder, false, pqc.Default, &initHash, binding)
		b.Close()
		done <- result{s, err}
	}()
	s, err := p2p.RunPQCHandshakeBound(a, initiator, true, pqc.Default, &respHash, binding)
	a.Close()
	other := <-done
	if err != nil {
		return err
	}
	if other.err != nil {
		return other.err
	}
	if !s.Verified || !other.session.Verified || !bytes.Equal(s.SharedSecret, other.session.SharedSecret) {
		return errors.New("handshake key confirmation failed")
	}
	return nil
}

func runCrypto(ctx context.Context, c config, out io.Writer) error {
	ops, err := cryptoOperations(c.warmup + c.iters)
	if err != nil {
		return err
	}
	w := csv.NewWriter(out)
	if c.csvPath == "" {
		if err := w.Write(cryptoColumns); err != nil {
			return err
		}
	}
	for _, op := range ops {
		for i := 0; i < c.warmup; i++ {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := op.call(i); err != nil {
				return fmt.Errorf("%s warmup: %w", op.name, err)
			}
		}
		values := make([]float64, c.iters)
		for i := range values {
			if err := ctx.Err(); err != nil {
				return err
			}
			start := time.Now()
			if err := op.call(c.warmup + i); err != nil {
				return fmt.Errorf("%s: %w", op.name, err)
			}
			values[i] = float64(time.Since(start)) / float64(time.Microsecond)
		}
		avg := mean(values)
		var variance float64
		for _, v := range values {
			variance += (v - avg) * (v - avg)
		}
		sorted(values)
		hw := readHardware()
		row := []string{time.Now().UTC().Format(time.RFC3339Nano), runtime.GOARCH, integer(runtime.NumCPU()), op.name, integer(c.iters), number(avg), number(math.Sqrt(variance / float64(len(values)))), number(percentile(values, .5)), number(percentile(values, .95)), number(percentile(values, .99)), number(hw.rssMB), number(hw.tempC)}
		if c.csvPath != "" {
			if err := appendCSV(c.csvPath, cryptoColumns, row, out); err != nil {
				return err
			}
		} else {
			if err := w.Write(row); err != nil {
				return err
			}
			w.Flush()
			if err := w.Error(); err != nil {
				return err
			}
		}
	}
	return nil
}

package poa2

import (
	"context"
	"errors"
	"math/rand"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/log"
)

// BlockBuilder is satisfied by miner.Miner — kept as an interface so poa2
// does not import the miner package (which would create an import cycle).
type BlockBuilder interface {
	GeneratePoA2Block(timestamp uint64, coinbase common.Address) (*types.Block, error)
}

// chainWithInsert combines ChainHeaderReader with the InsertChain method.
type chainWithInsert interface {
	consensus.ChainHeaderReader
	InsertChain(chain types.Blocks) (int, error)
}

// StartSealingLoop begins the autonomous PoA2 block production goroutine.
// Call once after the chain, miner, and signing key are fully initialised.
func (p *PoA2) StartSealingLoop(chain chainWithInsert, builder BlockBuilder) {
	p.wg.Add(1)
	go p.sealingLoop(chain, builder)
}

func (p *PoA2) sealingLoop(chain chainWithInsert, builder BlockBuilder) {
	defer p.wg.Done()

	period := time.Duration(p.config.Period) * time.Second
	log.Info("PoA2: sealing loop started", "period", period)

	// ── Initial sync guard ─────────────────────────────────────────
	// If the chain already has blocks (head > genesis), wait for at least
	// one peer and give time for sync before sealing, so we don't fork an
	// existing chain.  If the chain is at genesis AND we have no peers,
	// we are the bootstrap node and should start sealing immediately.
	p.waitForInitialSync(chain, period)

	log.Info("PoA2: entering seal loop",
		"head", chain.CurrentHeader().Number.Uint64(),
		"headHash", chain.CurrentHeader().Hash())

	for {
		// Exit if engine is closed
		select {
		case <-p.closeCh:
			log.Info("PoA2: sealing loop stopped")
			return
		default:
		}

		p.lock.RLock()
		signer := p.signer
		p.lock.RUnlock()

		if signer == (common.Address{}) {
			time.Sleep(time.Second)
			continue
		}

		parent := chain.CurrentHeader()
		now := uint64(time.Now().Unix())

		// Next block timestamp
		nextTime := parent.Time + p.config.Period
		if nextTime < now {
			nextTime = now
		}

		// Wait until target timestamp (or close signal)
		delay := time.Duration(int64(nextTime)-int64(now)) * time.Second
		if delay > 0 {
			select {
			case <-p.closeCh:
				return
			case <-time.After(delay):
			}
		}

		// Re-check signer eligibility
		snap, err := p.snapshot(chain, parent.Number.Uint64(), parent.Hash(), nil)
		if err != nil {
			log.Warn("PoA2 sealer: snapshot error", "err", err)
			time.Sleep(200 * time.Millisecond)
			continue
		}
		emergency := snap.isEmergency()
		if !emergency {
			if _, ok := snap.Signers[signer]; !ok {
				// Not an active validator — standby nodes just wait.
				time.Sleep(200 * time.Millisecond)
				continue
			}
			// Out-of-turn: wait a random wiggle so the in-turn validator seals first.
			if calcDifficulty(snap, signer).Cmp(diffNoTurn) == 0 {
				wiggle := time.Duration(rand.Int63n(int64(period) / 2))
				select {
				case <-p.closeCh:
					return
				case <-time.After(wiggle):
				}
				// If the in-turn validator produced a block during our wait, skip.
				if chain.CurrentHeader().Hash() != parent.Hash() {
					continue
				}
			}
		}

		// SAM+: if enabled, skip empty blocks when there are no pending txs
		if p.sam != nil {
			p.sam.mu.Lock()
			state := p.sam.state
			p.sam.mu.Unlock()
			if state == SAMIdle {
				time.Sleep(200 * time.Millisecond)
				continue
			}
		}

		// Build the unsigned block
		block, err := builder.GeneratePoA2Block(nextTime, signer)
		if err != nil {
			log.Warn("PoA2 sealer: block generation failed", "err", err)
			time.Sleep(200 * time.Millisecond)
			continue
		}
		// Guard against a chain head change mid-build
		if block.ParentHash() != parent.Hash() {
			continue
		}

		// Seal the block (ECDSA sign)
		results := make(chan *types.Block, 1)
		stopSeal := make(chan struct{})
		ctx, cancel := context.WithTimeout(context.Background(), period+time.Second)

		// Close stopSeal when: timeout, engine close, OR a new chain head arrives
		// (meaning another validator already sealed this slot).
		go func(parentHash common.Hash) {
			ticker := time.NewTicker(100 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-ticker.C:
					if chain.CurrentHeader().Hash() != parentHash {
						select {
						case <-stopSeal:
						default:
							close(stopSeal)
						}
						return
					}
				case <-ctx.Done():
					select {
					case <-stopSeal:
					default:
						close(stopSeal)
					}
					return
				case <-p.closeCh:
					select {
					case <-stopSeal:
					default:
						close(stopSeal)
					}
					return
				}
			}
		}(parent.Hash())

		if err := p.Seal(chain, block, results, stopSeal); err != nil {
			cancel()
			if errors.Is(err, errRecentlySigned) {
				// Back off for one full period so the recently-signed window can expire.
				select {
				case <-p.closeCh:
					return
				case <-time.After(period):
				}
			} else {
				log.Warn("PoA2 sealer: Seal() failed", "err", err)
			}
			continue
		}

		var sealed *types.Block
		select {
		case sealed = <-results:
		case <-ctx.Done():
			cancel()
			log.Warn("PoA2 sealer: seal timed out")
			continue
		case <-p.closeCh:
			cancel()
			return
		}
		cancel()

		if sealed == nil {
			continue
		}

		// Insert into chain
		if _, err := chain.InsertChain(types.Blocks{sealed}); err != nil {
			log.Warn("PoA2 sealer: insert failed",
				"number", sealed.Number(), "err", err)
		} else {
			log.Info("PoA2: committed block",
				"number", sealed.Number(),
				"hash", sealed.Hash().Hex()[:10],
				"txs", len(sealed.Transactions()),
				"signer", signer.Hex()[:10])
			// Broadcast the sealed block to all connected peers.
			p.lock.RLock()
			broadcastFn := p.blockBroadcastFn
			p.lock.RUnlock()
			if broadcastFn != nil {
				broadcastFn(sealed)
			}
		}
	}
}

// waitForInitialSync ensures a joining validator syncs the existing chain
// from peers before it starts sealing, preventing genesis forks.
//
// Three cases:
//  1. Chain head > genesis → already have blocks; wait for a peer then
//     allow time for any further sync before sealing.
//  2. Chain at genesis, no peers → this is the bootstrap node; proceed.
//  3. Chain at genesis, has peers → wait until the chain head advances
//     (meaning we synced blocks from the network) or a timeout expires.
func (p *PoA2) waitForInitialSync(chain chainWithInsert, period time.Duration) {
	head := chain.CurrentHeader().Number.Uint64()

	p.lock.RLock()
	peerFn := p.peerCountFn
	p.lock.RUnlock()

	// Case 1: we already have blocks — give a brief sync window.
	if head > 0 {
		log.Info("PoA2: chain not at genesis, brief sync wait", "head", head)
		select {
		case <-p.closeCh:
			return
		case <-time.After(2 * time.Second):
		}
		return
	}

	// Case 2 vs 3: at genesis — are we the bootstrap node (first validator)
	// or a joining node?  P2P connections take 1-2s to establish, so we
	// must wait before checking the peer count.
	peerWaitTimeout := 10 * time.Second
	log.Info("PoA2: at genesis, waiting for peers", "timeout", peerWaitTimeout)

	hasPeers := false
	if peerFn != nil {
		peerDeadline := time.After(peerWaitTimeout)
		peerTicker := time.NewTicker(500 * time.Millisecond)
	peerLoop:
		for {
			select {
			case <-p.closeCh:
				peerTicker.Stop()
				return
			case <-peerDeadline:
				break peerLoop
			case <-peerTicker.C:
				if peerFn() > 0 {
					hasPeers = true
					break peerLoop
				}
			}
		}
		peerTicker.Stop()
	}

	if !hasPeers {
		// No peers after waiting → we are the bootstrap node.
		log.Info("PoA2: bootstrap node (no peers after wait), sealing immediately")
		return
	}

	// Case 3: at genesis WITH peers → another node is already producing
	// blocks.  Wait until our chain head advances (sync) or timeout.
	graceWindow := 5 * period
	if graceWindow < 15*time.Second {
		graceWindow = 15 * time.Second
	}
	log.Info("PoA2: joining node, waiting for chain sync from peers", "grace", graceWindow)

	deadline := time.After(graceWindow)
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-p.closeCh:
			return
		case <-deadline:
			log.Info("PoA2: sync wait expired, starting to seal")
			return
		case <-ticker.C:
			if chain.CurrentHeader().Number.Uint64() > 0 {
				log.Info("PoA2: synced from network, joining seal rotation",
					"head", chain.CurrentHeader().Number.Uint64())
				return
			}
		}
	}
}

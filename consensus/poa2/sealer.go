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

		// ── Time-based emergency detection for standby nodes ──────────
		// When ALL active validators are down, no new blocks are produced,
		// so the snapshot's InactiveCount never increases and isEmergency()
		// stays false — a deadlock.  Standby nodes break this by checking
		// wall-clock time: if the chain head is older than
		// inactivityThreshold × period, the chain has stalled and the
		// standby should attempt to seal (emergency takeover).
		if !emergency && parent.Number.Uint64() >= uint64(p.config.InactivityThreshold) {
			if _, isStandby := snap.Standbys[signer]; isStandby {
				threshold := p.config.InactivityThreshold
				if threshold == 0 {
					threshold = 10
				}
				stallDuration := time.Duration(threshold*p.config.Period) * time.Second
				chainAge := time.Duration(int64(now)-int64(parent.Time)) * time.Second
				if chainAge >= stallDuration {
					log.Info("PoA2: standby detected chain stall — emergency takeover",
						"chainAge", chainAge, "threshold", stallDuration,
						"head", parent.Number.Uint64())
					emergency = true
				}
			}
		}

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

		// If the canonical head changed during the eligibility check / wiggle,
		// another validator already sealed this slot — skip immediately.
		if chain.CurrentHeader().Hash() != parent.Hash() {
			continue
		}

		// SAM+: block until a TX is pending (gate open) or the engine closes.
		// Using waitForGate instead of polling gives near-instant response when
		// the first TX arrives after an idle period.
		if p.sam != nil {
			if !p.sam.waitForGate(p.closeCh) {
				return
			}
			// Head may have changed while we were waiting — restart if so.
			if chain.CurrentHeader().Hash() != parent.Hash() {
				continue
			}
			// Refresh timestamp: a long SAM wait makes nextTime stale.
			freshNow := uint64(time.Now().Unix())
			if nextTime < freshNow {
				nextTime = freshNow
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
				headBefore := chain.CurrentHeader().Hash()
				select {
				case <-p.closeCh:
					return
				case <-time.After(period):
				}
				// If nobody else produced a block during our wait, we are the sole
				// active validator.  Enable solo mode so the next Seal() skips the
				// spam-protection window and keeps the chain moving.
				if chain.CurrentHeader().Hash() == headBefore {
					p.lock.Lock()
					p.soloMode = true
					p.lock.Unlock()
					log.Info("PoA2: solo mode activated (no other validator sealing)")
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
			// Clear solo mode now that we have a confirmed block — normal spam
			// protection resumes for subsequent blocks.
			p.lock.Lock()
			p.soloMode = false
			p.lock.Unlock()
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

	// Case 1: we already have blocks — wait for catch-up sync before sealing.
	// The sealing loop and the sync engine both call InsertChain; running both
	// concurrently drops sync throughput from ~2 blk/s to ~0.25 blk/s, which
	// is slower than block production and the gap never closes.
	// Holding off the sealing loop lets the sync engine catch up first.
	if head > 0 {
		graceWindow := 5 * period
		if graceWindow < 60*time.Second {
			graceWindow = 60 * time.Second
		}
		log.Info("PoA2: chain not at genesis, waiting for catch-up sync",
			"head", head, "grace", graceWindow)

		// Wait up to 10s for at least one peer to appear (P2P reconnect takes 1-3s).
		peerConnectDeadline := time.After(10 * time.Second)
		peerConnectTicker := time.NewTicker(200 * time.Millisecond)
		hasPeers := false
	peerConnectLoop:
		for {
			select {
			case <-p.closeCh:
				peerConnectTicker.Stop()
				return
			case <-peerConnectDeadline:
				break peerConnectLoop
			case <-peerConnectTicker.C:
				if peerFn != nil && peerFn() > 0 {
					hasPeers = true
					break peerConnectLoop
				}
			}
		}
		peerConnectTicker.Stop()

		if !hasPeers {
			// No peers after 10s: isolated restart; seal immediately.
			log.Info("PoA2: no peers after wait, starting to seal immediately",
				"head", chain.CurrentHeader().Number.Uint64())
			return
		}

		// Peers connected: poll until our head timestamp is within 2 periods of
		// now (i.e. we're fully caught up), or the grace window expires.
		graceDone := time.After(graceWindow - 10*time.Second)
		syncTicker := time.NewTicker(500 * time.Millisecond)
		defer syncTicker.Stop()
		for {
			select {
			case <-p.closeCh:
				return
			case <-graceDone:
				log.Info("PoA2: catch-up sync grace expired, starting to seal",
					"head", chain.CurrentHeader().Number.Uint64())
				return
			case <-syncTicker.C:
				curr := chain.CurrentHeader()
				now := uint64(time.Now().Unix())
				if curr.Time+2*uint64(p.config.Period) >= now {
					log.Info("PoA2: catch-up sync complete, joining seal rotation",
						"head", curr.Number.Uint64())
					return
				}
			}
		}
	}

	// Case 2 vs 3: at genesis — are we the bootstrap node (first validator)
	// or a joining node?  Static-peer P2P connections on geth can take up to
	// 45s to establish after the P2P server starts (initialization overhead),
	// so we wait longer than the old 10s before declaring bootstrap mode.
	//
	// When SAM+ is enabled the node will not produce empty blocks, so there is
	// no genesis-fork risk even if we start the sealing loop before seeing all
	// peers.  Use a short probe so the node can respond to the first TX quickly.
	peerWaitTimeout := 45 * time.Second
	if p.sam != nil {
		peerWaitTimeout = 5 * time.Second
	}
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

	// Case 3: at genesis WITH peers.
	// Probe for 10s: if the chain advances (peers are ahead of us), continue
	// with a full sync grace window.  If the chain stays at block 0, all peers
	// are also at genesis — we are the bootstrap node and should start sealing.
	probeTime := 10 * time.Second
	log.Info("PoA2: peers found at genesis, probing for existing chain", "probe", probeTime)

	probeDone := time.After(probeTime)
	probeTicker := time.NewTicker(500 * time.Millisecond)
	chainAdvanced := false
probeLoop:
	for {
		select {
		case <-p.closeCh:
			probeTicker.Stop()
			return
		case <-probeDone:
			break probeLoop
		case <-probeTicker.C:
			if chain.CurrentHeader().Number.Uint64() > 0 {
				chainAdvanced = true
				break probeLoop
			}
		}
	}
	probeTicker.Stop()

	if !chainAdvanced {
		// All peers are also at genesis — nobody is producing blocks yet.
		// Bootstrap: start sealing so the network can begin.
		log.Info("PoA2: all peers at genesis, bootstrapping as first sealer")
		return
	}

	// Chain is advancing from peers → wait for full sync before sealing.
	graceWindow := 5 * period
	if graceWindow < 60*time.Second {
		graceWindow = 60 * time.Second
	}
	log.Info("PoA2: chain advancing from peers, waiting for sync", "grace", graceWindow)

	deadline := time.After(graceWindow)
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-p.closeCh:
			return
		case <-deadline:
			log.Info("PoA2: sync wait expired, starting to seal",
				"head", chain.CurrentHeader().Number.Uint64())
			return
		case <-ticker.C:
			curr := chain.CurrentHeader()
			now := uint64(time.Now().Unix())
			if curr.Time+2*uint64(p.config.Period) >= now {
				log.Info("PoA2: synced from network, joining seal rotation",
					"head", curr.Number.Uint64())
				return
			}
		}
	}
}

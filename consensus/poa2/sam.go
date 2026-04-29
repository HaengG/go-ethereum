package poa2

import (
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/event"
	"github.com/ethereum/go-ethereum/log"
)

// SAMState represents the current state of the SAM+ controller.
type SAMState int

const (
	SAMIdle     SAMState = iota // No pending transactions; sealing paused
	SAMActive                   // Pending transactions detected; sealing active
	SAMCooldown                 // TX pool drained; cooldown period before going idle
)

// SAMController is the Smart Auto Mining Plus controller.
// It subscribes to TxPool events and gates Seal() via an internal channel so
// the node only seals blocks when there is pending work.
type SAMController struct {
	cooldown time.Duration

	state    SAMState
	mu       sync.Mutex

	sealGate chan struct{} // closed while sealing is allowed; blocking otherwise
	opened   bool         // tracks whether sealGate is currently open

	txSub    event.Subscription
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

// newSAMController creates a SAMController with the given cooldown duration.
func newSAMController(cooldownSecs uint64) *SAMController {
	cd := time.Duration(cooldownSecs) * time.Second
	if cd == 0 {
		cd = 10 * time.Second
	}
	c := &SAMController{
		cooldown: cd,
		sealGate: make(chan struct{}),
		state:    SAMIdle,
		stopCh:   make(chan struct{}),
	}
	// Gate starts closed (idle — no sealing).
	return c
}

// start begins listening for TxPool new-transaction events.
func (c *SAMController) start(txpool interface {
	SubscribeTransactions(ch chan<- core.NewTxsEvent, reorgs bool) event.Subscription
}) {
	txCh := make(chan core.NewTxsEvent, 16)
	c.txSub = txpool.SubscribeTransactions(txCh, false)

	c.wg.Add(1)
	go c.loop(txCh)
}

// stop shuts down the SAM+ controller.
func (c *SAMController) stop() {
	close(c.stopCh)
	if c.txSub != nil {
		c.txSub.Unsubscribe()
	}
	c.wg.Wait()
	// Ensure any blocked Seal() calls can exit cleanly.
	c.openGate()
}

// waitForGate blocks until sealing is allowed or the stop channel is closed.
// Returns false if the controller was stopped.
func (c *SAMController) waitForGate(stop <-chan struct{}) bool {
	c.mu.Lock()
	gate := c.sealGate
	c.mu.Unlock()

	select {
	case <-gate:
		return true
	case <-stop:
		return false
	case <-c.stopCh:
		return false
	}
}

// openGate allows Seal() to proceed by closing (broadcasting) the sealGate channel.
func (c *SAMController) openGate() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.opened {
		close(c.sealGate)
		c.opened = true
	}
}

// closeGate blocks Seal() by replacing the sealGate with a new open channel.
func (c *SAMController) closeGate() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.opened {
		c.sealGate = make(chan struct{})
		c.opened = false
	}
}

// State returns the current SAM state (safe for concurrent use).
func (c *SAMController) State() SAMState {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state
}

func (c *SAMController) loop(txCh <-chan core.NewTxsEvent) {
	defer c.wg.Done()

	var cooldownTimer *time.Timer

	for {
		select {
		case <-c.stopCh:
			if cooldownTimer != nil {
				cooldownTimer.Stop()
			}
			return

		case err, ok := <-c.txSub.Err():
			if !ok || err != nil {
				log.Warn("SAM+ txpool subscription error", "err", err)
				return
			}

		case _, ok := <-txCh:
			if !ok {
				return
			}
			c.mu.Lock()
			prev := c.state
			c.state = SAMActive
			c.mu.Unlock()

			if prev != SAMActive {
				log.Debug("SAM+ activating: pending transactions detected")
			}
			// Cancel any cooldown timer when new TXs arrive.
			if cooldownTimer != nil {
				cooldownTimer.Stop()
				cooldownTimer = nil
			}
			c.openGate()

		case <-func() <-chan time.Time {
			// Return the cooldown timer channel, or a nil channel if no timer.
			if cooldownTimer != nil {
				return cooldownTimer.C
			}
			return nil
		}():
			c.mu.Lock()
			c.state = SAMIdle
			c.mu.Unlock()
			cooldownTimer = nil
			log.Debug("SAM+ idle: cooldown expired, pausing sealing")
			c.closeGate()
		}

		// Transition Active→Cooldown when tx channel drains.
		c.mu.Lock()
		st := c.state
		c.mu.Unlock()

		if st == SAMActive && len(txCh) == 0 && cooldownTimer == nil {
			c.mu.Lock()
			c.state = SAMCooldown
			c.mu.Unlock()
			cooldownTimer = time.NewTimer(c.cooldown)
			log.Debug("SAM+ cooldown started", "duration", c.cooldown)
		}
	}
}

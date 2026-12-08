package legacypool

import (
	"errors"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/txpool"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/pqc"
	"github.com/ethereum/go-ethereum/event"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

func TestPQCRegistryHashModePool(t *testing.T) {
	cfg := *params.TestChainConfig
	cfg.PQC = params.DefaultPQCConfig()
	cfg.PQC.HybridForkBlock = new(big.Int)
	db, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatal(err)
	}
	ec, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub, key, err := pqc.Default.DSAKeyGen(pqc.TierStandard)
	if err != nil {
		t.Fatal(err)
	}
	to := common.HexToAddress("0xbeef")
	hybrid, err := types.SignHybridTx(types.NewTx(&types.HybridTx{
		ChainID: cfg.ChainID, Gas: 100000, To: &to, Value: new(big.Int),
		GasFeeCap: big.NewInt(1), GasTipCap: big.NewInt(1), DSAProfile: pqc.ProfileStandard,
	}), types.MakeHybridSigner(cfg.ChainID), crypto.FromECDSA(ec), key)
	if err != nil {
		t.Fatal(err)
	}
	sender := crypto.PubkeyToAddress(ec.PublicKey)
	db.AddBalance(sender, uint256.NewInt(10000000), tracing.BalanceChangeUnspecified)
	unregistered := db.Copy()
	if err := core.ValidateAndUpdatePQCBinding(db, params.PQCPhase1, hybrid, sender); err != nil {
		t.Fatal(err)
	}
	chain := newTestBlockChain(&cfg, 10000000, db, new(event.Feed))
	pool := New(testTxPoolConfig, chain)
	if err := pool.Init(1, chain.CurrentBlock(), newReserver()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.Close() })
	<-pool.initDoneCh
	makeHash := func(nonce uint64) *types.Transaction {
		t.Helper()
		tx, err := types.SignPQCTx(types.NewTx(&types.PQCTx{
			ChainID: cfg.ChainID, Nonce: nonce, Gas: 100000, To: &to, Value: new(big.Int),
			GasFeeCap: big.NewInt(1), GasTipCap: big.NewInt(1), DSAProfile: pqc.ProfileStandard,
			PubKeyMode: types.PubKeyModeHash, PublicKey: crypto.Keccak256(pub),
		}), types.MakePQCSigner(cfg.ChainID), key)
		if err != nil {
			t.Fatal(err)
		}
		return tx
	}
	pending, queued := makeHash(0), makeHash(2)
	for _, tx := range []*types.Transaction{pending, queued} {
		if err := pool.addRemoteSync(tx); err != nil {
			t.Fatal(err)
		}
	}
	if pool.Status(pending.Hash()) != txpool.TxStatusPending || pool.Status(queued.Hash()) != txpool.TxStatusQueued {
		t.Fatal("hash-mode transactions were not tracked under the migrated sender")
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatal(err)
	}
	// A head reset must refresh the isolated registry used for sender recovery.
	chain.statedb = unregistered
	<-pool.requestReset(nil, nil)
	if err := pool.addRemoteSync(makeHash(3)); !errors.Is(err, core.ErrPQCKeyNotRegistered) {
		t.Fatalf("hash key registration survived head reset: %v", err)
	}
}

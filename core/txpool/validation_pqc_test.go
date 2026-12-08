package txpool

import (
	"errors"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/pqc"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

func TestPQCValidationPhasesAndBinding(t *testing.T) {
	cfg := *params.TestChainConfig
	cfg.PQC = params.DefaultPQCConfig()
	cfg.PQC.HybridForkBlock = big.NewInt(10)
	cfg.PQC.MandatoryHybridBlock = big.NewInt(20)
	cfg.PQC.PQCOnlyForkBlock = big.NewInt(30)
	signer := types.LatestSigner(&cfg)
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
		GasTipCap: big.NewInt(1), GasFeeCap: big.NewInt(1), DSAProfile: pqc.ProfileStandard,
	}), types.MakeHybridSigner(cfg.ChainID), crypto.FromECDSA(ec), key)
	if err != nil {
		t.Fatal(err)
	}
	native, err := types.SignPQCTx(types.NewTx(&types.PQCTx{
		ChainID: cfg.ChainID, Gas: 100000, To: &to, Value: new(big.Int),
		GasTipCap: big.NewInt(1), GasFeeCap: big.NewInt(1), DSAProfile: pqc.ProfileStandard,
	}), types.MakePQCSigner(cfg.ChainID), key)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := types.SignTx(types.NewTransaction(0, to, new(big.Int), 21000, big.NewInt(1), nil), signer, ec)
	if err != nil {
		t.Fatal(err)
	}
	opts := &ValidationOptions{Config: &cfg, Accept: 0xff, MaxSize: 32768, MaxBlobCount: 6, MinTip: new(big.Int)}
	for _, height := range []int64{8, 9, 18, 19, 28, 29} {
		head := &types.Header{Number: big.NewInt(height), Difficulty: big.NewInt(1), GasLimit: 1000000}
		phase := params.PQCPhase(cfg.PQC, big.NewInt(height+1))
		for _, tx := range []*types.Transaction{legacy, hybrid, native} {
			err := ValidateTransaction(tx, head, signer, opts)
			if params.IsTxTypeAllowed(phase, tx.Type()) {
				if err != nil {
					t.Fatalf("head %d type %d allowed: %v", height, tx.Type(), err)
				}
			} else if !errors.Is(err, core.ErrTxTypeNotSupported) {
				t.Fatalf("head %d type %d: got %v", height, tx.Type(), err)
			}
		}
	}
	sender := crypto.PubkeyToAddress(ec.PublicKey)
	db.AddBalance(sender, uint256.NewInt(10000000), tracing.BalanceChangeUnspecified)
	stateOpts := &ValidationOptionsWithState{
		Config: &cfg, Head: &types.Header{Number: big.NewInt(9)}, State: db,
		ExistingExpenditure: func(common.Address) *big.Int { return new(big.Int) },
		ExistingCost:        func(common.Address, uint64) *big.Int { return nil },
	}
	if err := ValidateTransactionWithState(hybrid, signer, stateOpts); err != nil {
		t.Fatal(err)
	}
	if core.GetRegisteredPQCPubKeyHash(db, sender) != (common.Hash{}) {
		t.Fatal("pool admission registered a key")
	}
	stateOpts.Head.Number = big.NewInt(19)
	if err := ValidateTransactionWithState(hybrid, signer, stateOpts); !errors.Is(err, core.ErrPQCKeyNotRegistered) {
		t.Fatalf("phase 2 first registration: %v", err)
	}
	if err := core.ValidateAndUpdatePQCBinding(db, params.PQCPhase1, hybrid, sender); err != nil {
		t.Fatal(err)
	}
	if err := ValidateTransactionWithState(hybrid, signer, stateOpts); err != nil {
		t.Fatal(err)
	}
	hashTx, err := types.SignPQCTx(types.NewTx(&types.PQCTx{
		ChainID: cfg.ChainID, Gas: 100000, To: &to, Value: new(big.Int),
		GasTipCap: big.NewInt(1), GasFeeCap: big.NewInt(1), DSAProfile: pqc.ProfileStandard,
		PubKeyMode: types.PubKeyModeHash, PublicKey: crypto.Keccak256(pub),
	}), types.MakePQCSigner(cfg.ChainID), key)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateTransactionWithState(hashTx, signer, stateOpts); err != nil {
		t.Fatalf("registered hash mode at current account nonce: %v", err)
	}
	encoded, err := hashTx.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	encoded[len(encoded)-1] ^= 1 // corrupt the final byte of the ML-DSA signature
	var invalid types.Transaction
	if err := invalid.UnmarshalBinary(encoded); err != nil {
		t.Fatal(err)
	}
	if err := ValidateTransactionWithState(&invalid, signer, stateOpts); !errors.Is(err, types.ErrInvalidPQCSignature) {
		t.Fatalf("invalid hash-mode signature: %v", err)
	}
	stateOpts.Head.Number = big.NewInt(29)
	if err := ValidateTransactionWithState(hybrid, signer, stateOpts); !errors.Is(err, core.ErrTxTypeNotSupported) {
		t.Fatalf("phase 3 stateful downgrade: %v", err)
	}
}

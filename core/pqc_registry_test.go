package core

import (
	"errors"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/pqc"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

func pqcTestState(t *testing.T) *state.StateDB {
	t.Helper()
	db, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func pqcTestKey(t *testing.T) (pub, key []byte) {
	t.Helper()
	pub, key, err := pqc.Default.DSAKeyGen(pqc.TierStandard)
	if err != nil {
		t.Fatal(err)
	}
	return pub, key
}

func pqcTestHybrid(t *testing.T, ec, ml []byte, nonce uint64) (*types.Transaction, common.Address) {
	t.Helper()
	to := common.HexToAddress("0xbeef")
	tx, err := types.SignHybridTx(types.NewTx(&types.HybridTx{
		ChainID: big.NewInt(1), Nonce: nonce, Gas: 100000, To: &to,
		GasTipCap: big.NewInt(1), GasFeeCap: big.NewInt(1),
		Value: new(big.Int), DSAProfile: pqc.ProfileStandard,
	}), types.MakeHybridSigner(big.NewInt(1)), ec, ml)
	if err != nil {
		t.Fatal(err)
	}
	sender, err := types.MakeHybridSigner(big.NewInt(1)).Sender(tx)
	if err != nil {
		t.Fatal(err)
	}
	return tx, sender
}

func pqcTestNative(t *testing.T, key, ref []byte, mode uint8, nonce uint64) *types.Transaction {
	t.Helper()
	to := common.HexToAddress("0xbeef")
	tx, err := types.SignPQCTx(types.NewTx(&types.PQCTx{
		ChainID: big.NewInt(1), Nonce: nonce, Gas: 100000, To: &to,
		GasTipCap: big.NewInt(1), GasFeeCap: big.NewInt(1), Value: new(big.Int),
		DSAProfile: pqc.ProfileStandard, PubKeyMode: mode, PublicKey: ref,
	}), types.MakePQCSigner(big.NewInt(1)), key)
	if err != nil {
		t.Fatal(err)
	}
	return tx
}

func pqcTestECDSA(t *testing.T) []byte {
	t.Helper()
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return crypto.FromECDSA(key)
}

func pqcTestEVM(db *state.StateDB, number int64) (*vm.EVM, *types.Header) {
	cfg := *params.AllEthashProtocolChanges
	cfg.ChainID = big.NewInt(1)
	cfg.PQC = params.DefaultPQCConfig()
	cfg.PQC.HybridForkBlock = big.NewInt(1)
	cfg.PQC.MandatoryHybridBlock = big.NewInt(2)
	cfg.PQC.PQCOnlyForkBlock = big.NewInt(3)
	header := &types.Header{Number: big.NewInt(number), GasLimit: 1000000, BaseFee: new(big.Int), Difficulty: big.NewInt(1)}
	ctx := vm.BlockContext{
		CanTransfer: CanTransfer, Transfer: Transfer, BlockNumber: header.Number,
		GasLimit: header.GasLimit, BaseFee: header.BaseFee, Difficulty: header.Difficulty,
	}
	return vm.NewEVM(ctx, db, &cfg, vm.Config{}), header
}

func TestPQCRegistryWriteOnceAndInjectivity(t *testing.T) {
	db := pqcTestState(t)
	pub, ml := pqcTestKey(t)
	ec := pqcTestECDSA(t)
	tx, sender := pqcTestHybrid(t, ec, ml, 0)
	pkHash := crypto.Keccak256Hash(pub)
	if err := ValidatePQCBinding(db, params.PQCPhase1, tx, sender); err != nil {
		t.Fatal(err)
	}
	if GetRegisteredPQCPubKeyHash(db, sender) != (common.Hash{}) {
		t.Fatal("txpool validation registered a binding")
	}
	if err := ValidateAndUpdatePQCBinding(db, params.PQCPhase1, tx, sender); err != nil {
		t.Fatal(err)
	}
	if got := GetRegisteredPQCPubKeyHash(db, sender); got != pkHash {
		t.Fatalf("registered hash: got %s, want %s", got, pkHash)
	}
	if addr, ok := GetAddressByPQCPubKeyHash(db, pkHash); !ok || addr != sender {
		t.Fatalf("reverse binding: %s, %t", addr, ok)
	}
	for _, phase := range []int{params.PQCPhase1, params.PQCPhase2} {
		if err := ValidateAndUpdatePQCBinding(db, phase, tx, sender); err != nil {
			t.Fatal(err)
		}
		_, rogue := pqcTestKey(t)
		forged, addr := pqcTestHybrid(t, ec, rogue, 0) // attacker knows eskG after CRQC
		if addr != sender {
			t.Fatal("rogue transaction did not recover compromised legacy address")
		}
		if err := ValidateAndUpdatePQCBinding(db, phase, forged, sender); !errors.Is(err, ErrPQCKeyBindingMismatch) {
			t.Fatalf("phase %d rogue key: %v", phase, err)
		}
		if GetRegisteredPQCPubKeyHash(db, sender) != pkHash {
			t.Fatal("rogue key overwrote existing binding")
		}
	}
	other, addr := pqcTestHybrid(t, pqcTestECDSA(t), ml, 0)
	if err := ValidateAndUpdatePQCBinding(db, params.PQCPhase1, other, addr); !errors.Is(err, ErrPQCKeyBindingMismatch) {
		t.Fatalf("duplicate key binding: %v", err)
	}
	if GetRegisteredPQCPubKeyHash(db, addr) != (common.Hash{}) {
		t.Fatal("failed injectivity check wrote state")
	}
}

func TestPQCRegistryUnregisteredPhase2(t *testing.T) {
	db := pqcTestState(t)
	_, ml := pqcTestKey(t)
	tx, sender := pqcTestHybrid(t, pqcTestECDSA(t), ml, 0)
	if err := ValidateAndUpdatePQCBinding(db, params.PQCPhase2, tx, sender); !errors.Is(err, ErrPQCKeyNotRegistered) {
		t.Fatalf("phase 2 first registration: %v", err)
	}
	evm, header := pqcTestEVM(db, 2)
	if _, err := ApplyTransaction(evm, NewGasPool(header.GasLimit), db, header, tx); !errors.Is(err, ErrPQCKeyNotRegistered) {
		t.Fatalf("block validation: %v", err)
	}
}

func TestPQCRegistryReorgAndPersistence(t *testing.T) {
	db := pqcTestState(t)
	pub, ml := pqcTestKey(t)
	tx, sender := pqcTestHybrid(t, pqcTestECDSA(t), ml, 0)
	snapshot := db.Snapshot()
	if err := ValidateAndUpdatePQCBinding(db, params.PQCPhase1, tx, sender); err != nil {
		t.Fatal(err)
	}
	ref := crypto.Keccak256(pub)
	hashTx := pqcTestNative(t, ml, ref, types.PubKeyModeHash, 0)
	signer := NewPQCRegistrySigner(types.LatestSignerForChainID(big.NewInt(1)), func() vm.StateDB { return db })
	if addr, err := types.Sender(signer, hashTx); err != nil || addr != sender {
		t.Fatalf("resolve migrated sender: %s, %v", addr, err)
	}
	db.RevertToSnapshot(snapshot)
	if _, err := types.Sender(signer, hashTx); !errors.Is(err, ErrPQCKeyNotRegistered) {
		t.Fatalf("cached sender survived reorg: %v", err)
	}
	if err := ValidateAndUpdatePQCBinding(db, params.PQCPhase1, tx, sender); err != nil {
		t.Fatal(err)
	}
	root, err := db.Commit(1, true, false)
	if err != nil {
		t.Fatal(err)
	}
	db, err = state.New(root, db.Database())
	if err != nil {
		t.Fatal(err)
	}
	if addr, err := types.Sender(signer, hashTx); err != nil || addr != sender {
		t.Fatalf("binding/key lost after trie commit: %s, %v", addr, err)
	}
}

func TestPQCNativeBindingModes(t *testing.T) {
	for _, phase := range []int{params.PQCPhase1, params.PQCPhase2, params.PQCPhase3} {
		db := pqcTestState(t)
		pub, key := pqcTestKey(t)
		addr := pqc.PubkeyToAddress(pub)
		full := pqcTestNative(t, key, nil, types.PubKeyModeFull, 0)
		hash := pqcTestNative(t, key, crypto.Keccak256(pub), types.PubKeyModeHash, 0)
		if err := ValidateAndUpdatePQCBinding(db, phase, hash, addr); !errors.Is(err, ErrPQCKeyNotRegistered) {
			t.Fatalf("unregistered hash mode: %v", err)
		}
		if err := ValidateAndUpdatePQCBinding(db, phase, full, common.HexToAddress("0x1234")); !errors.Is(err, ErrPQCKeyBindingMismatch) {
			t.Fatalf("full mode bound a non-native address: %v", err)
		}
		if err := ValidateAndUpdatePQCBinding(db, phase, full, addr); err != nil {
			t.Fatalf("phase %d native full mode: %v", phase, err)
		}
		if err := ValidateAndUpdatePQCBinding(db, phase, hash, addr); err != nil {
			t.Fatalf("phase %d registered hash mode: %v", phase, err)
		}
	}
}

func TestPQCBlockValidation(t *testing.T) {
	db := pqcTestState(t)
	pub, ml := pqcTestKey(t)
	ec := pqcTestECDSA(t)
	tx, sender := pqcTestHybrid(t, ec, ml, 0)
	for _, block := range []int64{0, 3} {
		evm, header := pqcTestEVM(db, block)
		if _, err := ApplyTransaction(evm, NewGasPool(header.GasLimit), db, header, tx); !errors.Is(err, ErrTxTypeNotSupported) {
			t.Fatalf("phase %d Hybrid block validation: %v", block, err)
		}
		msg, err := TransactionToMessage(tx, types.MakeHybridSigner(big.NewInt(1)), nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ApplyTransactionWithEVM(msg, NewGasPool(header.GasLimit), db, header.Number, header.Hash(), header.Time, tx, evm); !errors.Is(err, ErrTxTypeNotSupported) {
			t.Fatalf("phase %d prebuilt-message validation: %v", block, err)
		}
	}
	// An invalid transaction must not leave a registration behind.
	evm, header := pqcTestEVM(db, 1)
	if _, err := ApplyTransaction(evm, NewGasPool(header.GasLimit), db, header, tx); !errors.Is(err, ErrInsufficientFunds) {
		t.Fatalf("unfunded registration: %v", err)
	}
	if GetRegisteredPQCPubKeyHash(db, sender) != (common.Hash{}) {
		t.Fatal("invalid transaction left a binding")
	}
	db.AddBalance(sender, uint256.NewInt(10000000), tracing.BalanceChangeUnspecified)
	if _, err := ApplyTransaction(evm, NewGasPool(header.GasLimit), db, header, tx); err != nil {
		t.Fatal(err)
	}
	_, rogue := pqcTestKey(t)
	forged, _ := pqcTestHybrid(t, ec, rogue, 1)
	evm, header = pqcTestEVM(db, 2)
	if _, err := ApplyTransaction(evm, NewGasPool(header.GasLimit), db, header, forged); !errors.Is(err, ErrPQCKeyBindingMismatch) {
		t.Fatalf("phase 2 rogue key in block: %v", err)
	}
	// A migrated account uses its original EVM address and nonce in PQC-only mode.
	hashTx := pqcTestNative(t, ml, crypto.Keccak256(pub), types.PubKeyModeHash, 1)
	evm, header = pqcTestEVM(db, 3)
	if _, err := ApplyTransaction(evm, NewGasPool(header.GasLimit), db, header, hashTx); err != nil {
		t.Fatalf("phase 3 migrated hash-mode transaction: %v", err)
	}
	if db.GetNonce(sender) != 2 || db.GetNonce(pqc.PubkeyToAddress(pub)) != 0 {
		t.Fatal("hash-mode transaction used a different nonce space")
	}
}

func TestPQCRegistrySurvivesExecutionRevert(t *testing.T) {
	db := pqcTestState(t)
	pub, ml := pqcTestKey(t)
	tx, sender := pqcTestHybrid(t, pqcTestECDSA(t), ml, 0)
	db.AddBalance(sender, uint256.NewInt(10000000), tracing.BalanceChangeUnspecified)
	db.SetCode(*tx.To(), []byte{0x60, 0, 0x60, 0, 0xfd}, tracing.CodeChangeUnspecified)
	evm, header := pqcTestEVM(db, 1)
	receipt, err := ApplyTransaction(evm, NewGasPool(header.GasLimit), db, header, tx)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.Status != types.ReceiptStatusFailed {
		t.Fatal("test transaction did not revert")
	}
	if GetRegisteredPQCPubKeyHash(db, sender) != crypto.Keccak256Hash(pub) {
		t.Fatal("EVM execution revert undid the consensus binding")
	}
}

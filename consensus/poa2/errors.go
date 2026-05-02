// Package poa2 implements the PoA² consensus engine for PureChain.
package poa2

import "errors"

var (
	errUnknownBlock = errors.New("unknown block")

	errInvalidCheckpointBeneficiary = errors.New("beneficiary in checkpoint block non-zero")

	errInvalidVote = errors.New("vote nonce not a recognised poa2 value")

	errInvalidCheckpointVote = errors.New("vote nonce in checkpoint block non-zero")

	errMissingVanity = errors.New("extra-data 32 byte vanity prefix missing")

	errMissingSignature = errors.New("extra-data 65 byte signature suffix missing")

	errExtraValidators = errors.New("non-checkpoint block contains validator list")

	errInvalidCheckpointValidators = errors.New("invalid validator list on checkpoint block")

	errMismatchingCheckpointValidators = errors.New("mismatching validator list on checkpoint block")

	errInvalidMixDigest = errors.New("non-zero mix digest on non-transition block")

	errInvalidUncleHash = errors.New("non-empty uncle hash")

	errInvalidDifficulty = errors.New("invalid difficulty: must be 1, 2, or 0 (emergency)")

	errWrongDifficulty = errors.New("wrong difficulty")

	errInvalidTimestamp = errors.New("invalid timestamp")

	errInvalidVotingChain = errors.New("invalid voting chain")

	errUnauthorizedSigner = errors.New("unauthorized signer")

	errRecentlySigned = errors.New("recently signed")

	errNotActiveValidator = errors.New("signer is not an active validator")

	errTransitionTargetNotInactive = errors.New("transition vote target is not inactive")

	errTransitionReplacementNotStandby = errors.New("transition vote replacement is not a standby validator")

	errMissingSignerFn = errors.New("signer function not set; call Authorize first")

	errInvalidPQCSeal   = errors.New("invalid PQC (ML-DSA) block seal")
	errMissingMLDSAKey  = errors.New("ML-DSA signing key not set; call AuthorizeMLDSA first")
)

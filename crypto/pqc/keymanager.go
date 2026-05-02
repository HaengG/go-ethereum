package pqc

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/ethereum/go-ethereum/common"
	"golang.org/x/crypto/scrypt"
)

// PQCKey holds a full DSA keypair plus the Ethereum address derived from the public key.
type PQCKey struct {
	Address   common.Address
	Profile   string // e.g. ProfileConsensus or ProfileStandard
	PublicKey []byte
	SecretKey []byte
}

// encryptedKeyJSON is the on-disk keystore format (version 4).
type encryptedKeyJSON struct {
	Address   string       `json:"address"`
	Profile   string       `json:"profile"`   // DSA profile name
	PublicKey []byte       `json:"publicKey"`
	Crypto    cryptoJSON   `json:"crypto"`
	Version   int          `json:"version"`
}

type cryptoJSON struct {
	Cipher       string            `json:"cipher"`
	CipherText   []byte            `json:"ciphertext"`
	CipherParams cipherParamsJSON  `json:"cipherparams"`
	KDF          string            `json:"kdf"`
	KDFParams    kdfParamsJSON     `json:"kdfparams"`
	MAC          []byte            `json:"mac"`
}

type cipherParamsJSON struct {
	IV []byte `json:"iv"`
}

type kdfParamsJSON struct {
	N     int    `json:"n"`
	R     int    `json:"r"`
	P     int    `json:"p"`
	DKLen int    `json:"dklen"`
	Salt  []byte `json:"salt"`
}

// GenerateKey creates a new keypair for the given DSA profile.
func GenerateKey(profile string) (*PQCKey, error) {
	pub, sec, err := DSAKeyGen(profile)
	if err != nil {
		return nil, err
	}
	return &PQCKey{
		Address:   PubkeyToAddress(pub),
		Profile:   profile,
		PublicKey: pub,
		SecretKey: sec,
	}, nil
}

// SaveEncrypted writes the PQC key to a JSON file, AES-256-GCM encrypting the secret key.
func SaveEncrypted(key *PQCKey, path, password string) error {
	salt := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return err
	}
	N, r, p, dkLen := 1<<18, 8, 1, 32
	dk, err := scrypt.Key([]byte(password), salt, N, r, p, dkLen)
	if err != nil {
		return fmt.Errorf("pqc: scrypt: %w", err)
	}

	iv := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return err
	}
	block, err := aes.NewCipher(dk)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	ciphertext := gcm.Seal(nil, iv, key.SecretKey, nil)
	mac := macSum(dk[16:32], ciphertext)

	enc := encryptedKeyJSON{
		Address:   key.Address.Hex(),
		Profile:   key.Profile,
		PublicKey: key.PublicKey,
		Crypto: cryptoJSON{
			Cipher:       "aes-256-gcm",
			CipherText:   ciphertext,
			CipherParams: cipherParamsJSON{IV: iv},
			KDF:          "scrypt",
			KDFParams:    kdfParamsJSON{N: N, R: r, P: p, DKLen: dkLen, Salt: salt},
			MAC:          mac,
		},
		Version: 4,
	}
	data, err := json.MarshalIndent(enc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0600)
}

// LoadEncrypted reads and decrypts a PQC key from a keystore v4 file.
func LoadEncrypted(path, password string) (*PQCKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var enc encryptedKeyJSON
	if err := json.Unmarshal(data, &enc); err != nil {
		return nil, err
	}
	if enc.Version != 4 {
		return nil, errors.New("pqc: unsupported keystore version")
	}
	kp := enc.Crypto.KDFParams
	dk, err := scrypt.Key([]byte(password), kp.Salt, kp.N, kp.R, kp.P, kp.DKLen)
	if err != nil {
		return nil, fmt.Errorf("pqc: scrypt: %w", err)
	}
	if !constantEqual(macSum(dk[16:32], enc.Crypto.CipherText), enc.Crypto.MAC) {
		return nil, errors.New("pqc: wrong password or corrupted file")
	}
	block, err := aes.NewCipher(dk)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	secKey, err := gcm.Open(nil, enc.Crypto.CipherParams.IV, enc.Crypto.CipherText, nil)
	if err != nil {
		return nil, fmt.Errorf("pqc: aes-gcm decrypt: %w", err)
	}
	if !ValidDSAProfile(enc.Profile) {
		return nil, fmt.Errorf("pqc: unknown profile in keystore: %q", enc.Profile)
	}
	return &PQCKey{
		Address:   PubkeyToAddress(enc.PublicKey),
		Profile:   enc.Profile,
		PublicKey: enc.PublicKey,
		SecretKey: secKey,
	}, nil
}

func macSum(macKey, ciphertext []byte) []byte {
	h := sha256.New()
	h.Write(macKey)
	h.Write(ciphertext)
	return h.Sum(nil)
}

func constantEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

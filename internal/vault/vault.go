// Package vault encrypts the secrets kept on disk. The master key lives in the OS keyring, never in
// the database file, so a copy of the database alone reveals no password.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/zalando/go-keyring"
)

const (
	keyringService = "datasource-proxy"
	keyringUser    = "master-key"
	keySize        = 32
)

type Vault struct {
	aead cipher.AEAD
}

// Open loads the master key from the OS keyring, creating it on first use.
func Open() (*Vault, error) {
	encoded, err := keyring.Get(keyringService, keyringUser)
	if errors.Is(err, keyring.ErrNotFound) {
		key := make([]byte, keySize)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		encoded = base64.StdEncoding.EncodeToString(key)
		if err := keyring.Set(keyringService, keyringUser, encoded); err != nil {
			return nil, fmt.Errorf("saving the master key in the OS keyring: %w", err)
		}
	} else if err != nil {
		return nil, fmt.Errorf("reading the master key from the OS keyring: %w", err)
	}

	key, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(key) != keySize {
		return nil, errors.New("the master key in the OS keyring is malformed")
	}
	return New(key)
}

// New builds a vault over a given key; Open is the production path.
func New(key []byte) (*Vault, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Vault{aead: aead}, nil
}

// Seal encrypts plaintext bound to purpose: a ciphertext sealed for one purpose does not open for another.
func (v *Vault) Seal(plaintext []byte, purpose string) ([]byte, error) {
	nonce := make([]byte, v.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return v.aead.Seal(nonce, nonce, plaintext, []byte(purpose)), nil
}

func (v *Vault) Open(ciphertext []byte, purpose string) ([]byte, error) {
	size := v.aead.NonceSize()
	if len(ciphertext) < size {
		return nil, errors.New("ciphertext too short")
	}
	return v.aead.Open(nil, ciphertext[:size], ciphertext[size:], []byte(purpose))
}

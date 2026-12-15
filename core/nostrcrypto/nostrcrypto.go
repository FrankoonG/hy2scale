// Package nostrcrypto is the secp256k1 a Nostr lane needs (x-only keys,
// BIP-340 signatures, the ECDH x-coordinate NIP-44 derives its keys from),
// on btcec: one library-backed implementation for every embedder of
// core/mesh.
package nostrcrypto

import (
	"crypto/rand"
	"errors"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

var ErrKey = errors.New("invalid secp256k1 key")

// Crypto implements mesh.NostrCrypto.
type Crypto struct{}

// private: secret as a scalar in [1, n-1] (no reduction: an out-of-range
// secret is an error, not another key).
func private(secret [32]byte) (*btcec.PrivateKey, error) {
	var scalar btcec.ModNScalar
	if overflow := scalar.SetBytes(&secret); overflow != 0 || scalar.IsZero() {
		return nil, ErrKey
	}
	key, _ := btcec.PrivKeyFromBytes(secret[:])
	return key, nil
}

// PublicKey: the x-only (BIP-340) public key of secret.
func (Crypto) PublicKey(secret [32]byte) ([32]byte, error) {
	key, err := private(secret)
	if err != nil {
		return [32]byte{}, err
	}
	return [32]byte(schnorr.SerializePubKey(key.PubKey())), nil
}

// Sign: a BIP-340 signature of message (a 32-byte event id) by secret.
func (Crypto) Sign(secret, message [32]byte) ([64]byte, error) {
	key, err := private(secret)
	if err != nil {
		return [64]byte{}, err
	}
	// fresh auxiliary randomness (BIP-340's recommendation), as the node's
	// other signer
	var aux [32]byte
	if _, err := rand.Read(aux[:]); err != nil {
		return [64]byte{}, err
	}
	signature, err := schnorr.Sign(key, message[:], schnorr.CustomNonce(aux))
	if err != nil {
		return [64]byte{}, err
	}
	return [64]byte(signature.Serialize()), nil
}

// SharedX: the x-coordinate of secret·P, P the even-y point of the x-only
// key peer (what NIP-44 extracts its conversation key from).
// One scalar multiplication: the secret's own public key is not computed.
func (Crypto) SharedX(secret, peer [32]byte) ([32]byte, error) {
	var scalar btcec.ModNScalar
	defer scalar.Zero()
	if overflow := scalar.SetBytes(&secret); overflow != 0 || scalar.IsZero() {
		return [32]byte{}, ErrKey
	}
	point, err := schnorr.ParsePubKey(peer[:])
	if err != nil {
		return [32]byte{}, ErrKey
	}
	var base, product btcec.JacobianPoint
	point.AsJacobian(&base)
	btcec.ScalarMultNonConst(&scalar, &base, &product)
	product.ToAffine()
	var x [32]byte
	product.X.PutBytes(&x)
	return x, nil
}

// ValidX: x is an x-only key on the curve.
func (Crypto) ValidX(x [32]byte) bool {
	_, err := schnorr.ParsePubKey(x[:])
	return err == nil
}

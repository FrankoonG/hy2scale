package mesh

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"math/big"
	"slices"
)

type GroupKey [32]byte

type MembershipEpoch struct {
	Number     uint64         `json:"number" yaml:"number"`
	Commitment MembershipHash `json:"commitment" yaml:"commitment"`
}

func NewGroupKey() GroupKey {
	var key GroupKey
	rand.Read(key[:])
	return key
}

func EpochKeyCommitment(network RoomID, epoch uint64, key GroupKey) MembershipHash {
	input := append([]byte(membershipDomain+"epoch-key\x00"), network[:]...)
	input = binary.BigEndian.AppendUint64(input, epoch)
	input = append(input, key[:]...)
	defer clear(input)
	return sha256.Sum256(input)
}

func ValidateEpochKey(network RoomID, epoch uint64, commitment MembershipHash, key GroupKey) bool {
	actual := EpochKeyCommitment(network, epoch, key)
	return epoch != 0 && key != (GroupKey{}) && subtle.ConstantTimeCompare(actual[:], commitment[:]) == 1
}

// Ed25519ToX25519Public maps the public Edwards point to its Montgomery u coordinate (RFC 7748).
func Ed25519ToX25519Public(public ed25519.PublicKey) (*ecdh.PublicKey, error) {
	if len(public) != ed25519.PublicKeySize {
		return nil, errors.New("invalid Ed25519 public key length")
	}
	encoded := slices.Clone([]byte(public))
	encoded[31] &= 127
	slices.Reverse(encoded)
	edwardsY := new(big.Int).SetBytes(encoded)
	prime := new(big.Int).Lsh(big.NewInt(1), 255)
	prime.Sub(prime, big.NewInt(19))
	one := big.NewInt(1)
	inverse := new(big.Int).ModInverse(new(big.Int).Sub(one, edwardsY), prime)
	if edwardsY.Cmp(prime) >= 0 || inverse == nil {
		return nil, errors.New("invalid Ed25519 public key")
	}
	montgomeryU := new(big.Int).Add(one, edwardsY)
	montgomeryU.Mul(montgomeryU, inverse).Mod(montgomeryU, prime)
	square := new(big.Int).Mul(montgomeryU, montgomeryU)
	rhs := new(big.Int).Add(montgomeryU, big.NewInt(486662))
	rhs.Mul(rhs, square).Add(rhs, montgomeryU).Mod(rhs, prime)
	if big.Jacobi(rhs, prime) != 1 {
		return nil, errors.New("invalid Ed25519 curve point")
	}
	montgomeryU.FillBytes(encoded)
	slices.Reverse(encoded)
	converted, err := ecdh.X25519().NewPublicKey(encoded)
	if err != nil {
		return nil, err
	}
	probe, err := ecdh.X25519().NewPrivateKey(make([]byte, 32))
	if err != nil {
		return nil, err
	}
	if _, err := probe.ECDH(converted); err != nil {
		return nil, errors.New("small-order Ed25519 public key")
	}
	return converted, nil
}

func MembershipDerive(label string, room RoomID, key []byte) [32]byte {
	hash := sha256.New()
	hash.Write([]byte(membershipDomain + label + "\x00"))
	hash.Write(room[:])
	hash.Write(key)
	var output [32]byte
	copy(output[:], hash.Sum(nil))
	return output
}

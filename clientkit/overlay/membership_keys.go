package overlay

import (
	"crypto/ecdh"
	"crypto/ed25519"

	"github.com/FrankoonG/hy2scale/core/mesh"
)

type (
	GroupKey        = mesh.GroupKey
	MembershipEpoch = mesh.MembershipEpoch
)

func NewGroupKey() GroupKey { return mesh.NewGroupKey() }

func EpochKeyCommitment(network RoomID, epoch uint64, key GroupKey) MembershipHash {
	return mesh.EpochKeyCommitment(network, epoch, key)
}

func ValidateEpochKey(network RoomID, epoch uint64, commitment MembershipHash, key GroupKey) bool {
	return mesh.ValidateEpochKey(network, epoch, commitment, key)
}

func Ed25519ToX25519Public(public ed25519.PublicKey) (*ecdh.PublicKey, error) {
	return mesh.Ed25519ToX25519Public(public)
}

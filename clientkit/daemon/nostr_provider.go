package daemon

import (
	"crypto/rand"
	"fmt"

	"github.com/FrankoonG/hy2scale/core/mesh"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

// NewPublicRendezvousLane constructs a production lane for SetPublicRendezvous.
func NewPublicRendezvousLane(endpoint mesh.PublicEndpoint) (mesh.Lane, error) {
	switch endpoint.Kind {
	case mesh.PublicMQTT:
		return mesh.NewMQTTLane(endpoint.Address)
	case mesh.PublicNostr:
		return mesh.NewNostrLane(endpoint.Address, mesh.NostrLaneOptions{
			NewSigner: newNostrSigner, Verify: verifyNostrSignature, FetchRelayLimits: true,
		})
	default:
		return nil, fmt.Errorf("unsupported public rendezvous lane kind %q", endpoint.Kind)
	}
}

type bip340Signer struct {
	key *btcec.PrivateKey
}

func newNostrSigner() (mesh.NostrSigner, error) {
	key, err := btcec.NewPrivateKey()
	if err != nil {
		return nil, err
	}
	return bip340Signer{key: key}, nil
}

func (signer bip340Signer) PublicKey() [32]byte {
	return [32]byte(schnorr.SerializePubKey(signer.key.PubKey()))
}

func (signer bip340Signer) Sign(id [32]byte) ([64]byte, error) {
	var auxiliary [32]byte
	rand.Read(auxiliary[:])
	signature, err := schnorr.Sign(signer.key, id[:], schnorr.CustomNonce(auxiliary))
	if err != nil {
		return [64]byte{}, err
	}
	return [64]byte(signature.Serialize()), nil
}

func verifyNostrSignature(pubkey, id [32]byte, signature [64]byte) bool {
	key, err := schnorr.ParsePubKey(pubkey[:])
	if err != nil {
		return false
	}
	parsed, err := schnorr.ParseSignature(signature[:])
	return err == nil && parsed.Verify(id[:], key)
}

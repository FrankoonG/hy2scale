package mesh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
)

const DHTPairMaxValue = DHTMaxValue - ed25519.SignatureSize

// DHTPairScope addresses one direction of a mailbox using a previously
// authenticated pair secret, never a shared group key or an invite secret.
// Callers must independently authorize the current network, epoch and peers
// before publishing or acting on a result. This cannot discover unknown peers.
type DHTPairScope struct {
	Network  RoomID
	Epoch    uint64
	Period   int64
	Sender   DeviceID
	Receiver DeviceID
	Secret   [32]byte
}

func (pair DHTPairScope) keys() (DHTScope, ed25519.PublicKey, ed25519.PrivateKey, error) {
	sender, senderOK := ParseDevice(pair.Sender)
	_, receiverOK := ParseDevice(pair.Receiver)
	scope := DHTScope{Network: pair.Network, Epoch: pair.Epoch, Period: pair.Period, Key: GroupKey(pair.Secret)}
	if !scope.valid() || !senderOK || !receiverOK || pair.Sender == pair.Receiver {
		return DHTScope{}, nil, nil, errors.New("invalid DHT pair scope")
	}
	identities := pair.Sender + "/" + pair.Receiver
	scope.Key = GroupKey(scope.derive("pair/encryption/"+identities, pair.Secret[:]))
	seed := scope.derive("pair/locator", scope.Key[:])
	defer clear(seed[:])
	return scope, sender, ed25519.NewKeyFromSeed(seed[:]), nil
}

// DHTPairLocatorFor derives the rotating locator without contacting any lane.
// Either peer can derive the outer storage key; only the sender can authorize a
// payload. A peer can nevertheless disrupt storage for its own pair.
func DHTPairLocatorFor(pair DHTPairScope) (DHTLocator, error) {
	_, _, key, err := pair.keys()
	if err != nil {
		return DHTLocator{}, err
	}
	defer clear(key)
	return DHTLocator(key[ed25519.SeedSize:]), nil
}

func dhtPairSigned(locator DHTLocator, sequence int64, value []byte) []byte {
	message := make([]byte, 0, len("hy2scale/mesh/dht/pair/v1\x00")+len(locator)+8+len(value))
	message = append(message, "hy2scale/mesh/dht/pair/v1\x00"...)
	message = append(message, dhtAssociated(locator, sequence)...)
	return append(message, value...)
}

// GetPair verifies the device signature before selecting a sequence or
// recording replay state. The caller supplies only a known authorized peer.
func (directory *DHTDirectory) GetPair(ctx context.Context, pair DHTPairScope) (DHTRecord, error) {
	scope, sender, key, err := pair.keys()
	if err != nil {
		return DHTRecord{}, err
	}
	defer clear(key)
	return directory.getSignedSlot(ctx, scope, sender, key)
}

// dhtSlotSignedBy: plain, a slot's value led by its signature, is sender's.
func dhtSlotSignedBy(sender ed25519.PublicKey, locator DHTLocator, sequence int64, plain []byte) bool {
	if len(plain) < ed25519.SignatureSize || len(plain) > DHTMaxValue {
		return false
	}
	return ed25519.Verify(sender, dhtPairSigned(locator, sequence, plain[ed25519.SignatureSize:]), plain[:ed25519.SignatureSize])
}

func (directory *DHTDirectory) getSignedSlot(ctx context.Context, scope DHTScope, sender ed25519.PublicKey, key ed25519.PrivateKey) (DHTRecord, error) {
	locator := DHTLocator(key[ed25519.SeedSize:])
	record, err := directory.getGroup(ctx, scope, locator, func(sequence int64, plain []byte) bool {
		return dhtSlotSignedBy(sender, locator, sequence, plain)
	})
	if err != nil {
		return DHTRecord{}, err
	}
	return DHTRecord{Value: bytes.Clone(record.Value[ed25519.SignatureSize:]), Sequence: record.Sequence}, nil
}

// PublishPair publishes a sender-authenticated encrypted mailbox record for the
// current period. It is not an admission, transport dialing or punch API.
func (directory *DHTDirectory) PublishPair(ctx context.Context, pair DHTPairScope, deviceKey ed25519.PrivateKey, value []byte) (int, error) {
	return directory.publishPair(ctx, pair, deviceKey, value, bytes.Equal)
}

// publishPair: PublishPair, same as for publishRecord.
func (directory *DHTDirectory) publishPair(ctx context.Context, pair DHTPairScope, deviceKey ed25519.PrivateKey, value []byte, same func(left, right []byte) bool) (int, error) {
	if len(value) > DHTPairMaxValue {
		return 0, ErrDHTValueTooLarge
	}
	now := directory.now()
	if pair.Period != DHTPeriod(now) {
		return 0, errors.New("DHT publication requires the current period")
	}
	scope, sender, key, err := pair.keys()
	if err != nil {
		return 0, err
	}
	defer clear(key)
	if len(deviceKey) != ed25519.PrivateKeySize || !bytes.Equal(sender, deviceKey[ed25519.SeedSize:]) {
		return 0, errors.New("DHT pair sender does not match device key")
	}
	return directory.publishSignedSlot(ctx, scope, key, deviceKey, value, same)
}

func (directory *DHTDirectory) publishSignedSlot(ctx context.Context, scope DHTScope, key, deviceKey ed25519.PrivateKey, value []byte, same func(left, right []byte) bool) (int, error) {
	sequence := directory.now().UnixMilli()
	locator := DHTLocator(key[ed25519.SeedSize:])
	signed := append(ed25519.Sign(deviceKey, dhtPairSigned(locator, sequence, value)), value...)
	defer clear(signed)
	sender := ed25519.PublicKey(deviceKey[ed25519.SeedSize:])
	return directory.publishGroup(ctx, scope, key, sequence, signed, func(left, right []byte) bool {
		return same(left[ed25519.SignatureSize:], right[ed25519.SignatureSize:])
	}, func(sequence int64, plain []byte) bool { return dhtSlotSignedBy(sender, locator, sequence, plain) })
}

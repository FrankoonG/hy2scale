package mesh

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"time"
)

const (
	DHTRotationPeriod    = 24 * time.Hour
	DHTRecordLifetime    = 2 * time.Hour
	DHTRepublishInterval = time.Hour
	DHTMaxValue          = 999 - 4 - 12 - 16
)

var (
	ErrDHTNotFound       = errors.New("DHT record not found")
	ErrDHTUnavailable    = errors.New("no usable DHT response")
	ErrDHTPublishLimited = errors.New("DHT publication rate limited")
	ErrDHTValueTooLarge  = errors.New("DHT value too large")
	ErrDHTStale          = errors.New("stale or conflicting DHT record")
)

// DHTScope selects one group's epoch and UTC rotation period.
type DHTScope struct {
	Network RoomID
	Epoch   uint64
	Period  int64
	Key     GroupKey
}

func DHTPeriod(now time.Time) int64 { return now.Unix() / int64(DHTRotationPeriod/time.Second) }

// DHTLocator is the rotating signing public key, not the member's device ID.
// Distribute it with authenticated network/epoch/period metadata outside the DHT.
type DHTLocator [ed25519.PublicKeySize]byte

type DHTRecord struct {
	Value    []byte
	Sequence int64
}

func (scope DHTScope) valid() bool {
	return scope.Network != (RoomID{}) && scope.Key != (GroupKey{}) && scope.Epoch != 0 && scope.Period >= 0
}

func (scope DHTScope) derive(label string, key []byte) [32]byte {
	hash := hmac.New(sha256.New, key)
	hash.Write([]byte("hy2scale/mesh/dht/v1/" + label + "\x00"))
	hash.Write(scope.Network[:])
	var numbers [16]byte
	binary.BigEndian.PutUint64(numbers[:8], scope.Epoch)
	binary.BigEndian.PutUint64(numbers[8:], uint64(scope.Period))
	hash.Write(numbers[:])
	var output [32]byte
	hash.Sum(output[:0])
	return output
}

func (scope DHTScope) signingKey(deviceKey ed25519.PrivateKey) (ed25519.PrivateKey, error) {
	if !scope.valid() || len(deviceKey) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid DHT scope or device key")
	}
	scopeBinding := scope.derive("signing-context", scope.Key[:])
	hash := hmac.New(sha256.New, deviceKey[:ed25519.SeedSize])
	hash.Write(scopeBinding[:])
	var seed [ed25519.SeedSize]byte
	hash.Sum(seed[:0])
	defer clear(seed[:])
	return ed25519.NewKeyFromSeed(seed[:]), nil
}

func DHTLocatorFor(scope DHTScope, deviceKey ed25519.PrivateKey) (DHTLocator, error) {
	key, err := scope.signingKey(deviceKey)
	if err != nil {
		return DHTLocator{}, err
	}
	defer clear(key)
	return DHTLocator(key[ed25519.SeedSize:]), nil
}

func (scope DHTScope) aead() (cipher.AEAD, error) {
	key := scope.derive("encryption", scope.Key[:])
	defer clear(key[:])
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func dhtAssociated(locator DHTLocator, sequence int64) []byte {
	return binary.BigEndian.AppendUint64(locator[:], uint64(sequence))
}

func dhtTarget(locator DHTLocator, salt []byte) [20]byte {
	return sha1.Sum(append(locator[:], salt...))
}

func dhtSigned(salt []byte, sequence int64, value []byte) []byte {
	var out []byte
	if len(salt) != 0 {
		out = dhtEncode([]byte("4:salt"), salt)
	}
	out = dhtEncode(append(out, "3:seq"...), sequence)
	return dhtEncode(append(out, "1:v"...), value)
}

func dhtVerify(reply dhtDict, locator DHTLocator, salt []byte) (DHTRecord, bool) {
	sequence, ok := reply["seq"].(int64)
	value, isString := reply["v"].([]byte)
	sig := reply.bytes("sig")
	if !ok || sequence < 0 || !isString || len(dhtEncode(nil, value)) >= 1000 ||
		!bytes.Equal(reply.bytes("k"), locator[:]) || len(sig) != ed25519.SignatureSize ||
		!ed25519.Verify(locator[:], dhtSigned(salt, sequence, value), sig) {
		return DHTRecord{}, false
	}
	return DHTRecord{Value: value, Sequence: sequence}, true
}

// GetMutable reads a BEP 44 byte string signed by the pinned locator. The caller
// enforces application freshness and authorization for non-group records.
func (directory *DHTDirectory) GetMutable(ctx context.Context, locator DHTLocator, salt []byte) (DHTRecord, error) {
	if len(salt) > 64 || locator == (DHTLocator{}) {
		return DHTRecord{}, errors.New("invalid DHT locator or salt")
	}
	return directory.get(ctx, locator, salt, nil)
}

// Get reads and authenticates a group record. Current and previous-period
// lookups are caller-selected, never probed implicitly.
func (directory *DHTDirectory) Get(ctx context.Context, scope DHTScope, locator DHTLocator) (DHTRecord, error) {
	return directory.getGroup(ctx, scope, locator, nil)
}

func (directory *DHTDirectory) getGroup(ctx context.Context, scope DHTScope, locator DHTLocator, authenticate func(int64, []byte) bool) (DHTRecord, error) {
	now := directory.now()
	period := DHTPeriod(now)
	if !scope.valid() || locator == (DHTLocator{}) || (scope.Period != period && scope.Period != period-1) {
		return DHTRecord{}, errors.New("invalid DHT record scope or locator")
	}
	aead, err := scope.aead()
	if err != nil {
		return DHTRecord{}, err
	}
	salt := scope.derive("salt", scope.Key[:])
	return directory.get(ctx, locator, salt[:], func(record DHTRecord) (DHTRecord, bool) {
		issued := time.UnixMilli(record.Sequence)
		if DHTPeriod(issued) != scope.Period || issued.After(now.Add(time.Minute)) || !issued.After(now.Add(-DHTRecordLifetime)) {
			return DHTRecord{}, false
		}
		plain, err := aead.Open(nil, nil, record.Value, dhtAssociated(locator, record.Sequence))
		if err != nil || (authenticate != nil && !authenticate(record.Sequence, plain)) {
			return DHTRecord{}, false
		}
		return DHTRecord{Value: plain, Sequence: record.Sequence}, true
	})
}

// Publish signs and replicates a group record. The returned count is the number
// of acknowledged replicas, not a durability guarantee. A dispatched put starts
// the cooldown even if its acknowledgement is lost: an hour for the same value,
// a short one for a changed value.
func (directory *DHTDirectory) Publish(ctx context.Context, scope DHTScope, deviceKey ed25519.PrivateKey, value []byte) (int, error) {
	return directory.publishRecord(ctx, scope, deviceKey, value, bytes.Equal)
}

// publishRecord: Publish, with same telling whether two values say the same
// (publish).
func (directory *DHTDirectory) publishRecord(ctx context.Context, scope DHTScope, deviceKey ed25519.PrivateKey, value []byte, same func(left, right []byte) bool) (int, error) {
	if len(value) > DHTMaxValue {
		return 0, ErrDHTValueTooLarge
	}
	now := directory.now()
	if scope.Period != DHTPeriod(now) {
		return 0, errors.New("DHT publication requires the current period")
	}
	key, err := scope.signingKey(deviceKey)
	if err != nil {
		return 0, err
	}
	defer clear(key)
	return directory.publishGroup(ctx, scope, key, now.UnixMilli(), value, same, nil)
}

func (directory *DHTDirectory) publishGroup(ctx context.Context, scope DHTScope, key ed25519.PrivateKey, sequence int64, value []byte, same func(left, right []byte) bool, authenticate func(int64, []byte) bool) (int, error) {
	locator := DHTLocator(key[ed25519.SeedSize:])
	aead, err := scope.aead()
	if err != nil {
		return 0, err
	}
	sealed := aead.Seal(nil, nil, value, dhtAssociated(locator, sequence))
	salt := scope.derive("salt", scope.Key[:])
	return directory.publish(ctx, locator, salt[:], sequence, sealed, ed25519.Sign(key, dhtSigned(salt[:], sequence, sealed)), dhtContent{
		value: value, same: same,
		read: func(record DHTRecord) ([]byte, bool) {
			plain, err := aead.Open(nil, nil, record.Value, dhtAssociated(locator, record.Sequence))
			return plain, err == nil && (authenticate == nil || authenticate(record.Sequence, plain))
		},
	})
}

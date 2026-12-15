package mesh

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math/big"
	"math/bits"
	"sync"
)

// The secp256k1 operations Nostr needs here (NIP-46 keys, BIP-340
// signatures, NIP-44 v2 encryption): a few scalar multiplications per topic
// and per new correspondent, never per frame (public_nostr_field.go).
// Variable time: the scalars are a network's topic keys and throwaway
// per-connection keys, and nothing an outsider can time from a relay.

var secp256k1N, _ = new(big.Int).SetString("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16)

var errNostrKey = errors.New("invalid secp256k1 key")

func secpScalar(secret [32]byte) (*big.Int, bool) {
	scalar := new(big.Int).SetBytes(secret[:])
	return scalar, scalar.Sign() > 0 && scalar.Cmp(secp256k1N) < 0
}

func secpBytes(value *big.Int) [32]byte {
	var out [32]byte
	value.FillBytes(out[:])
	return out
}

// NostrPublicKey is the x-only public key (BIP-340) of secret.
func NostrPublicKey(secret [32]byte) ([32]byte, error) {
	if _, ok := secpScalar(secret); !ok {
		return [32]byte{}, errNostrKey
	}
	x, _, ok := secpScalarMult(secret, secpGX, secpGY)
	if !ok {
		return [32]byte{}, errNostrKey
	}
	return x.bytes(), nil
}

func bip340Hash(tag string, parts ...[]byte) [32]byte {
	tagHash := sha256.Sum256([]byte(tag))
	hash := sha256.New()
	hash.Write(tagHash[:])
	hash.Write(tagHash[:])
	for _, part := range parts {
		hash.Write(part)
	}
	var out [32]byte
	hash.Sum(out[:0])
	return out
}

// NostrSign signs a 32-byte event id with secret (BIP-340, random aux).
func NostrSign(secret, message [32]byte) ([64]byte, error) {
	var signature [64]byte
	d0, ok := secpScalar(secret)
	if !ok {
		return signature, errNostrKey
	}
	px, py, ok := secpScalarMult(secret, secpGX, secpGY)
	if !ok {
		return signature, errNostrKey
	}
	d := new(big.Int).Set(d0)
	if py.odd() {
		d.Sub(secp256k1N, d)
	}
	var aux [32]byte
	rand.Read(aux[:])
	auxHash := bip340Hash("BIP0340/aux", aux[:])
	t := secpBytes(d)
	subtle.XORBytes(t[:], t[:], auxHash[:])
	pBytes := px.bytes()
	nonce := bip340Hash("BIP0340/nonce", t[:], pBytes[:], message[:])
	k0 := new(big.Int).Mod(new(big.Int).SetBytes(nonce[:]), secp256k1N)
	if k0.Sign() == 0 {
		return signature, errNostrKey
	}
	rx, ry, ok := secpScalarMult(secpBytes(k0), secpGX, secpGY)
	if !ok {
		return signature, errNostrKey
	}
	k := k0
	if ry.odd() {
		k = new(big.Int).Sub(secp256k1N, k0)
	}
	rBytes := rx.bytes()
	challenge := bip340Hash("BIP0340/challenge", rBytes[:], pBytes[:], message[:])
	e := new(big.Int).Mod(new(big.Int).SetBytes(challenge[:]), secp256k1N)
	s := new(big.Int).Mod(new(big.Int).Add(k, new(big.Int).Mul(e, d)), secp256k1N)
	sBytes := secpBytes(s)
	copy(signature[:32], rBytes[:])
	copy(signature[32:], sBytes[:])
	return signature, nil
}

// NIP44ConversationKey: NIP-44 v2's key between secret and the x-only key
// peer (HKDF-extract of the ECDH x-coordinate, salt "nip44-v2").
func NIP44ConversationKey(secret, peer [32]byte) ([32]byte, error) {
	var key [32]byte
	if _, ok := secpScalar(secret); !ok {
		return key, errNostrKey
	}
	x, y, ok := secpLiftX(peer)
	if !ok {
		return key, errNostrKey
	}
	sharedX, _, ok := secpScalarMult(secret, x, y)
	if !ok {
		return key, errNostrKey
	}
	shared := sharedX.bytes()
	extracted, err := hkdf.Extract(sha256.New, shared[:], []byte("nip44-v2"))
	if err != nil {
		return key, err
	}
	copy(key[:], extracted)
	return key, nil
}

func nip44MessageKeys(conversation [32]byte, nonce []byte) (key [32]byte, chachaNonce [12]byte, mac [32]byte, err error) {
	material, err := hkdf.Expand(sha256.New, conversation[:], string(nonce), 76)
	if err != nil {
		return
	}
	copy(key[:], material[:32])
	copy(chachaNonce[:], material[32:44])
	copy(mac[:], material[44:76])
	return
}

// nip44PaddedLen: NIP-44 v2's padded plaintext length.
func nip44PaddedLen(length int) int {
	if length <= 32 {
		return 32
	}
	next := 1 << bits.Len(uint(length-1))
	chunk := max(32, next/8)
	return chunk * ((length-1)/chunk + 1)
}

var errNIP44 = errors.New("invalid NIP-44 payload")

// NIP44Encrypt encrypts plaintext (1-65535 bytes) as a NIP-44 v2 payload.
func NIP44Encrypt(plaintext []byte, conversation [32]byte) (string, error) {
	if len(plaintext) < 1 || len(plaintext) > 65535 {
		return "", errNIP44
	}
	var nonce [32]byte
	rand.Read(nonce[:])
	key, chachaNonce, macKey, err := nip44MessageKeys(conversation, nonce[:])
	if err != nil {
		return "", err
	}
	padded := make([]byte, 2+nip44PaddedLen(len(plaintext)))
	binary.BigEndian.PutUint16(padded, uint16(len(plaintext)))
	copy(padded[2:], plaintext)
	chacha20XOR(key, chachaNonce, padded)
	mac := hmac.New(sha256.New, macKey[:])
	mac.Write(nonce[:])
	mac.Write(padded)
	payload := make([]byte, 0, 1+32+len(padded)+32)
	payload = append(payload, 2)
	payload = append(payload, nonce[:]...)
	payload = append(payload, padded...)
	payload = mac.Sum(payload)
	return base64.StdEncoding.EncodeToString(payload), nil
}

// NIP44Decrypt opens a NIP-44 v2 payload.
func NIP44Decrypt(payload string, conversation [32]byte) ([]byte, error) {
	if len(payload) < 132 || len(payload) > 87472 || payload[0] == '#' {
		return nil, errNIP44
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(payload)
	if err != nil || len(raw) < 99 || len(raw) > 65603 || raw[0] != 2 {
		return nil, errNIP44
	}
	nonce, ciphertext, given := raw[1:33], raw[33:len(raw)-32], raw[len(raw)-32:]
	key, chachaNonce, macKey, err := nip44MessageKeys(conversation, nonce)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, macKey[:])
	mac.Write(nonce)
	mac.Write(ciphertext)
	if !hmac.Equal(mac.Sum(nil), given) {
		return nil, errNIP44
	}
	plain := append([]byte(nil), ciphertext...)
	chacha20XOR(key, chachaNonce, plain)
	length := int(binary.BigEndian.Uint16(plain))
	if length < 1 || len(plain) != 2+nip44PaddedLen(length) {
		return nil, errNIP44
	}
	return plain[2 : 2+length], nil
}

// chacha20XOR: RFC 8439 ChaCha20 (counter from 0) over data in place.
func chacha20XOR(key [32]byte, nonce [12]byte, data []byte) {
	var state [16]uint32
	state[0], state[1], state[2], state[3] = 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574
	for index := range 8 {
		state[4+index] = binary.LittleEndian.Uint32(key[4*index:])
	}
	for index := range 3 {
		state[13+index] = binary.LittleEndian.Uint32(nonce[4*index:])
	}
	var block [64]byte
	for offset := 0; offset < len(data); offset += 64 {
		state[12] = uint32(offset / 64)
		working := state
		for range 10 {
			chachaQuarter(&working, 0, 4, 8, 12)
			chachaQuarter(&working, 1, 5, 9, 13)
			chachaQuarter(&working, 2, 6, 10, 14)
			chachaQuarter(&working, 3, 7, 11, 15)
			chachaQuarter(&working, 0, 5, 10, 15)
			chachaQuarter(&working, 1, 6, 11, 12)
			chachaQuarter(&working, 2, 7, 8, 13)
			chachaQuarter(&working, 3, 4, 9, 14)
		}
		for index := range 16 {
			binary.LittleEndian.PutUint32(block[4*index:], working[index]+state[index])
		}
		end := min(offset+64, len(data))
		subtle.XORBytes(data[offset:end], data[offset:end], block[:end-offset])
	}
}

func chachaQuarter(state *[16]uint32, a, b, c, d int) {
	state[a] += state[b]
	state[d] = bits.RotateLeft32(state[d]^state[a], 16)
	state[c] += state[d]
	state[b] = bits.RotateLeft32(state[b]^state[c], 12)
	state[a] += state[b]
	state[d] = bits.RotateLeft32(state[d]^state[a], 8)
	state[c] += state[d]
	state[b] = bits.RotateLeft32(state[b]^state[c], 7)
}

// NostrTopicKey: the NIP-46 key pair a rendezvous topic is carried under.
// The topic name is already secret material of the network's members (a
// derivation of its scope key); its hash, as a scalar, is the key every
// member holds, and its public key is the "p" of the topic's events.
func NostrTopicKey(topic string) (secret, public [32]byte, err error) {
	nostrTopicKeys.mu.Lock()
	if cached, ok := nostrTopicKeys.items[topic]; ok {
		nostrTopicKeys.mu.Unlock()
		return cached[0], cached[1], nil
	}
	nostrTopicKeys.mu.Unlock()
	material := sha256.Sum256([]byte(domain + "nostr-topic-key/" + topic))
	for {
		if _, ok := secpScalar(material); ok {
			break
		}
		material = sha256.Sum256(material[:])
	}
	public, err = NostrPublicKey(material)
	if err != nil {
		return secret, public, err
	}
	nostrTopicKeys.mu.Lock()
	if len(nostrTopicKeys.items) >= 4096 {
		clear(nostrTopicKeys.items)
	}
	nostrTopicKeys.items[topic] = [2][32]byte{material, public}
	nostrTopicKeys.mu.Unlock()
	return material, public, nil
}

var nostrTopicKeys = struct {
	mu    sync.Mutex
	items map[string][2][32]byte
}{items: make(map[string][2][32]byte)}

// newNostrClientKey: a throwaway key (a NIP-46 client's).
func newNostrClientKey() (secret, public [32]byte, err error) {
	for range 8 {
		rand.Read(secret[:])
		if _, ok := secpScalar(secret); ok {
			public, err = NostrPublicKey(secret)
			return secret, public, err
		}
	}
	return secret, public, errNostrKey
}

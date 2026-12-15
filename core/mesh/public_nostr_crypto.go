package mesh

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math/bits"
	"strings"
	"sync"

	"golang.org/x/crypto/chacha20"

	"github.com/FrankoonG/hy2scale/core/nostrcrypto"
)

// NostrCrypto is the secp256k1 a Nostr lane uses: x-only public keys (a
// topic's key, a connection's client key), BIP-340 signatures of event ids,
// and the ECDH x-coordinate NIP-44 extracts its conversation keys from. A
// secret out of [1, n-1] and a key that is no curve point are errors. The
// default (core/nostrcrypto) is btcec's; an embedder may supply another.
type NostrCrypto interface {
	PublicKey(secret [32]byte) ([32]byte, error)
	Sign(secret, message [32]byte) ([64]byte, error)
	SharedX(secret, peer [32]byte) ([32]byte, error)
	ValidX(x [32]byte) bool
}

var defaultNostrCrypto NostrCrypto = nostrcrypto.Crypto{}

var errNostrKey = errors.New("invalid secp256k1 key")

// NostrPublicKey is the x-only public key (BIP-340) of secret (default crypto).
func NostrPublicKey(secret [32]byte) ([32]byte, error) {
	return defaultNostrCrypto.PublicKey(secret)
}

// NostrSign signs a 32-byte event id with secret (BIP-340, default crypto).
func NostrSign(secret, message [32]byte) ([64]byte, error) {
	return defaultNostrCrypto.Sign(secret, message)
}

// NIP44ConversationKey: NIP-44 v2's key between secret and the x-only key
// peer (HKDF-extract of the ECDH x-coordinate, salt "nip44-v2"; default crypto).
func NIP44ConversationKey(secret, peer [32]byte) ([32]byte, error) {
	return nip44Conversation(defaultNostrCrypto, secret, peer)
}

func nip44Conversation(crypto NostrCrypto, secret, peer [32]byte) ([32]byte, error) {
	var key [32]byte
	shared, err := crypto.SharedX(secret, peer)
	if err != nil {
		return key, errNostrKey
	}
	defer clear(shared[:])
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

// nip44XOR: ChaCha20 (RFC 8439, counter 0) over data in place.
func nip44XOR(key [32]byte, nonce [12]byte, data []byte) error {
	cipher, err := chacha20.NewUnauthenticatedCipher(key[:], nonce[:])
	if err != nil {
		return err
	}
	cipher.XORKeyStream(data, data)
	return nil
}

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
	if err := nip44XOR(key, chachaNonce, padded); err != nil {
		return "", err
	}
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

// NIP44Decrypt opens a NIP-44 v2 payload (the MAC checked before anything
// is decrypted).
func NIP44Decrypt(payload string, conversation [32]byte) ([]byte, error) {
	// (Strict base64 still skips CR and LF: refused here, as other
	// implementations do)
	if len(payload) < 132 || len(payload) > 87472 || payload[0] == '#' || strings.ContainsAny(payload, "\r\n") {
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
	if err := nip44XOR(key, chachaNonce, plain); err != nil {
		return nil, err
	}
	length := int(binary.BigEndian.Uint16(plain))
	if length < 1 || len(plain) != 2+nip44PaddedLen(length) {
		return nil, errNIP44
	}
	return plain[2 : 2+length], nil
}

// NostrTopicKey: the NIP-46 key pair a rendezvous topic is carried under
// (default crypto). The topic name is already secret material of the
// network's members (a derivation of its scope key); its hash, as a scalar
// (hashed again until it is one), is the key every member holds, and its
// public key is the "p" of the topic's events.
func NostrTopicKey(topic string) (secret, public [32]byte, err error) {
	return nostrTopicKey(defaultNostrCrypto, topic)
}

func nostrTopicKey(crypto NostrCrypto, topic string) (secret, public [32]byte, err error) {
	nostrTopicKeys.mu.Lock()
	if cached, ok := nostrTopicKeys.items[topic]; ok {
		nostrTopicKeys.mu.Unlock()
		return cached[0], cached[1], nil
	}
	nostrTopicKeys.mu.Unlock()
	material := sha256.Sum256([]byte(domain + "nostr-topic-key/" + topic))
	for range 64 {
		if public, err = crypto.PublicKey(material); err == nil {
			break
		}
		material = sha256.Sum256(material[:])
	}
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

// A member's client key for a topic carries a mark only members can check:
// an HMAC of the key under the topic name (secret material of the members)
// begins with nostrClientMarkBits zero bits. A device checks the mark of a
// new author before spending an ECDH on it, so fresh keys from outsiders
// (who cannot make or check the mark: to them the keys are random) take
// only a small budget of their own. A member makes a marked key by trying
// keys (2^nostrClientMarkBits on average).
const nostrClientMarkBits = 8

func nostrClientMarked(topic string, client [32]byte) bool {
	mac := hmac.New(sha256.New, []byte(domain+"nostr-client-mark/"+topic))
	mac.Write(client[:])
	sum := mac.Sum(nil)
	return sum[0]>>(8-nostrClientMarkBits) == 0
}

// newNostrClientKey: a throwaway key (a NIP-46 client's) for topic, marked.
func newNostrClientKey(crypto NostrCrypto, topic string) (secret, public [32]byte, err error) {
	for range 64 << nostrClientMarkBits {
		rand.Read(secret[:])
		if public, err = crypto.PublicKey(secret); err == nil && nostrClientMarked(topic, public) {
			return secret, public, nil
		}
	}
	return secret, public, errNostrKey
}

// NostrClientKey: a fresh client key for topic, as a member's connection
// makes one (default crypto).
func NostrClientKey(topic string) (secret, public [32]byte, err error) {
	return newNostrClientKey(defaultNostrCrypto, topic)
}

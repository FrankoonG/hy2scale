package mesh

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"strings"
)

type DeviceID = string

func parseDevice(id DeviceID) (ed25519.PublicKey, bool) {
	return ParseDevice(id)
}

func ParseDevice(id DeviceID) (ed25519.PublicKey, bool) {
	if len(id) != 64 || strings.ToLower(id) != id {
		return nil, false
	}
	public, err := hex.DecodeString(id)
	return ed25519.PublicKey(public), err == nil
}

func ParseSeed(text string) ([]byte, bool) {
	if len(text) != 43 {
		return nil, false
	}
	seed, err := base64.RawURLEncoding.Strict().DecodeString(text)
	return seed, err == nil && len(seed) == 32
}

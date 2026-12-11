package mesh

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
)

var (
	ErrPublicDenyInvalid = errors.New("invalid signed public rendezvous deny-list")
	ErrPublicDenyStale   = errors.New("public rendezvous deny-list sequence is not newer")
)

// SignedPublicDenyList replaces the previous list in full. Hosts match across kinds
// and ports; IDs match individual catalog entries (including Mainline DHT).
type SignedPublicDenyList struct {
	Sequence  uint64   `json:"sequence" yaml:"sequence"`
	Hosts     []string `json:"hosts" yaml:"hosts,omitempty"`
	IDs       []string `json:"ids" yaml:"ids,omitempty"`
	Signature string   `json:"signature" yaml:"signature"`
}

// SigningBytes is the v1 wire contract: a domain prefix followed by compact
// JSON in field order, with canonical, strictly sorted hosts and IDs.
func (list SignedPublicDenyList) SigningBytes() ([]byte, error) {
	if list.Sequence == 0 || len(list.Hosts)+len(list.IDs) > 256 {
		return nil, ErrPublicDenyInvalid
	}
	for index, host := range list.Hosts {
		if host == "" || canonicalPublicHost(host) != host || (index > 0 && list.Hosts[index-1] >= host) {
			return nil, ErrPublicDenyInvalid
		}
	}
	for index, id := range list.IDs {
		if id == "" || len(id) > 64 || (index > 0 && list.IDs[index-1] >= id) {
			return nil, ErrPublicDenyInvalid
		}
		for _, char := range id {
			if !(char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '-') {
				return nil, ErrPublicDenyInvalid
			}
		}
	}
	payload, err := json.Marshal(struct {
		Sequence uint64   `json:"sequence"`
		Hosts    []string `json:"hosts"`
		IDs      []string `json:"ids"`
	}{list.Sequence, append([]string{}, list.Hosts...), append([]string{}, list.IDs...)})
	if err != nil {
		return nil, err
	}
	return append([]byte("hy2scale/public-rendezvous/deny-list/v1\x00"), payload...), nil
}

func (list SignedPublicDenyList) Verify(key ed25519.PublicKey) error {
	if len(key) != ed25519.PublicKeySize || len(list.Signature) != base64.StdEncoding.EncodedLen(ed25519.SignatureSize) {
		return ErrPublicDenyInvalid
	}
	signature, err := base64.StdEncoding.Strict().DecodeString(list.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return ErrPublicDenyInvalid
	}
	payload, err := list.SigningBytes()
	if err != nil || !ed25519.Verify(key, payload, signature) {
		return ErrPublicDenyInvalid
	}
	return nil
}

func (list SignedPublicDenyList) clone() SignedPublicDenyList {
	list.Hosts = slices.Clone(list.Hosts)
	list.IDs = slices.Clone(list.IDs)
	return list
}

func (list SignedPublicDenyList) denies(endpoint PublicEndpoint) bool {
	_, byID := slices.BinarySearch(list.IDs, endpoint.ID)
	_, byHost := slices.BinarySearch(list.Hosts, publicEndpointHost(endpoint))
	return byID || byHost
}

// ApplyDenyList accepts only a newer signed list under the configured trust root.
// A failed fetch, verification or save does not clear the last accepted list.
func (catalog *PublicCatalog) ApplyDenyList(list SignedPublicDenyList) error {
	if err := list.Verify(catalog.options.DenyListKey); err != nil {
		return err
	}
	catalog.mu.Lock()
	defer catalog.mu.Unlock()
	if current := catalog.config.DenyList; current != nil && current.Sequence >= list.Sequence {
		return ErrPublicDenyStale
	}
	verified := list.clone()
	next := catalog.config
	next.DenyList = &verified
	return catalog.commit(next)
}

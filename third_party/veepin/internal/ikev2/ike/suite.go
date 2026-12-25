package ike

import (
	"fmt"
	"strings"

	"github.com/xen0bit/veepin/internal/cryptoutil"
	"github.com/xen0bit/veepin/internal/ikev2/payload"
	"github.com/xen0bit/veepin/internal/ikev2/transform"
)

// CryptoPolicy restricts or expands the IKE and ESP algorithms accepted by the
// server. Empty slices mean "all algorithms allowed by the preset/default".
type CryptoPolicy struct {
	IKEEnc      []string `yaml:"ike_enc,omitempty" json:"ike_enc,omitempty"`
	IKEInteg    []string `yaml:"ike_integ,omitempty" json:"ike_integ,omitempty"`
	IKEPRF      []string `yaml:"ike_prf,omitempty" json:"ike_prf,omitempty"`
	IKEDH       []string `yaml:"ike_dh,omitempty" json:"ike_dh,omitempty"`
	ESPEnc      []string `yaml:"esp_enc,omitempty" json:"esp_enc,omitempty"`
	ESPInteg    []string `yaml:"esp_integ,omitempty" json:"esp_integ,omitempty"`
	ESPDH       []string `yaml:"esp_dh,omitempty" json:"esp_dh,omitempty"`
	AllowLegacy bool     `yaml:"allow_legacy,omitempty" json:"allow_legacy,omitempty"`
	ESN         *bool    `yaml:"esn,omitempty" json:"esn,omitempty"`
}

func (p CryptoPolicy) isZero() bool {
	return len(p.IKEEnc) == 0 && len(p.IKEInteg) == 0 && len(p.IKEPRF) == 0 &&
		len(p.IKEDH) == 0 && len(p.ESPEnc) == 0 && len(p.ESPInteg) == 0 &&
		len(p.ESPDH) == 0 && !p.AllowLegacy && p.ESN == nil
}

// CryptoPolicyForPreset returns a compatibility preset tuned for common devices:
//   - "all" (default): AEAD + CBC, SHA2 + SHA1 fallback, modern EC + MODP 2048/3072/4096 (Android/iOS/macOS/Windows/Linux)
//   - "modern": AEAD only (AES-GCM 256/128, ChaCha20-Poly1305), SHA2, Curve25519/ECP/MODP-2048+
//   - "windows": prioritizes Windows native IKEv2 (AES-CBC-256/128, AES-GCM-256/128, SHA2-256/384, SHA1, MODP-2048, ECP-256/384)
//   - "apple": prioritizes iOS/macOS native IKEv2 (AES-GCM-256/128, ChaCha20-Poly1305, AES-CBC-256, SHA2-256/384/512, ECP-256/384/521, Curve25519, MODP-2048/3072/4096)
func CryptoPolicyForPreset(preset string) CryptoPolicy {
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case "modern":
		return CryptoPolicy{
			IKEEnc:   []string{"aes256gcm", "aes128gcm", "chacha20poly1305"},
			IKEPRF:   []string{"sha256", "sha384", "sha512"},
			IKEDH:    []string{"curve25519", "ecp256", "ecp384", "ecp521", "modp2048", "modp3072", "modp4096"},
			ESPEnc:   []string{"aes256gcm", "aes128gcm", "chacha20poly1305"},
			AllowLegacy: false,
		}
	case "windows":
		return CryptoPolicy{
			IKEEnc:   []string{"aes256gcm", "aes128gcm", "aes256", "aes128"},
			IKEPRF:   []string{"sha256", "sha384", "sha1"},
			IKEInteg: []string{"sha256", "sha384", "sha1"},
			IKEDH:    []string{"ecp256", "ecp384", "modp2048", "modp3072", "modp4096", "modp1024"},
			ESPEnc:   []string{"aes256gcm", "aes128gcm", "aes256", "aes128"},
			ESPInteg: []string{"sha256", "sha384", "sha1"},
			AllowLegacy: true,
		}
	case "apple":
		return CryptoPolicy{
			IKEEnc:   []string{"aes256gcm", "aes128gcm", "chacha20poly1305", "aes256", "aes128"},
			IKEPRF:   []string{"sha256", "sha384", "sha512"},
			IKEInteg: []string{"sha256", "sha384", "sha512"},
			IKEDH:    []string{"curve25519", "ecp256", "ecp384", "ecp521", "modp2048", "modp3072", "modp4096"},
			ESPEnc:   []string{"aes256gcm", "aes128gcm", "chacha20poly1305", "aes256", "aes128"},
			ESPInteg: []string{"sha256", "sha384", "sha512"},
			AllowLegacy: false,
		}
	default: // "all" / ""
		return CryptoPolicy{
			IKEEnc:   []string{"aes256gcm", "aes128gcm", "chacha20poly1305", "aes256", "aes192", "aes128"},
			IKEPRF:   []string{"sha256", "sha384", "sha512", "sha1"},
			IKEInteg: []string{"sha256", "sha384", "sha512", "sha1"},
			IKEDH:    []string{"curve25519", "ecp256", "ecp384", "ecp521", "modp2048", "modp3072", "modp4096"},
			ESPEnc:   []string{"aes256gcm", "aes128gcm", "chacha20poly1305", "aes256", "aes192", "aes128"},
			ESPInteg: []string{"sha256", "sha384", "sha512", "sha1"},
			AllowLegacy: true,
		}
	}
}

// CryptoPolicyForDevices combines the cipher suites required by the selected
// native client platforms.
func CryptoPolicyForDevices(devices []string) CryptoPolicy {
	var policy CryptoPolicy
	add := func(destination *[]string, values []string) {
		for _, value := range values {
			found := false
			for _, existing := range *destination {
				if existing == value {
					found = true
					break
				}
			}
			if !found {
				*destination = append(*destination, value)
			}
		}
	}
	for _, device := range devices {
		var profile CryptoPolicy
		switch strings.ToLower(strings.TrimSpace(device)) {
		case "android":
			profile = CryptoPolicy{
				IKEEnc: []string{"aes256gcm", "aes128gcm", "aes256", "aes128"},
				IKEPRF: []string{"sha256", "sha384"},
				IKEInteg: []string{"sha256", "sha384"},
				IKEDH: []string{"ecp256", "modp2048"},
				ESPEnc: []string{"aes256gcm", "aes128gcm", "aes256", "aes128"},
				ESPInteg: []string{"sha256", "sha384"},
			}
		case "windows":
			profile = CryptoPolicyForPreset("windows")
		case "ios", "apple":
			profile = CryptoPolicyForPreset("apple")
		default:
			continue
		}
		add(&policy.IKEEnc, profile.IKEEnc)
		add(&policy.IKEInteg, profile.IKEInteg)
		add(&policy.IKEPRF, profile.IKEPRF)
		add(&policy.IKEDH, profile.IKEDH)
		add(&policy.ESPEnc, profile.ESPEnc)
		add(&policy.ESPInteg, profile.ESPInteg)
		add(&policy.ESPDH, profile.ESPDH)
		policy.AllowLegacy = policy.AllowLegacy || profile.AllowLegacy
	}
	return policy
}

func normAlg(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, "_", "")
	return s
}

func encrAllowed(list []string, tr payload.Transform) bool {
	if !supportedENCR(tr.ID) {
		return false
	}
	if len(list) == 0 {
		return true
	}
	bits := tr.KeyLen
	if bits == 0 && (tr.ID == payload.ENCR_AES_GCM_16 || tr.ID == payload.ENCR_AES_CBC) {
		bits = 256
	}
	for _, raw := range list {
		switch normAlg(raw) {
		case "aes256gcm", "aesgcm256", "aes256gcm16", "aesgcm16256":
			if tr.ID == payload.ENCR_AES_GCM_16 && bits == 256 {
				return true
			}
		case "aes128gcm", "aesgcm128", "aes128gcm16", "aesgcm16128":
			if tr.ID == payload.ENCR_AES_GCM_16 && bits == 128 {
				return true
			}
		case "chacha20poly1305", "chacha20":
			if tr.ID == payload.ENCR_CHACHA20_P {
				return true
			}
		case "aes256", "aes256cbc", "aescbc256":
			if tr.ID == payload.ENCR_AES_CBC && bits == 256 {
				return true
			}
		case "aes192", "aes192cbc", "aescbc192":
			if tr.ID == payload.ENCR_AES_CBC && bits == 192 {
				return true
			}
		case "aes128", "aes128cbc", "aescbc128":
			if tr.ID == payload.ENCR_AES_CBC && bits == 128 {
				return true
			}
		}
	}
	return false
}

func prfAllowed(list []string, allowLegacy bool, id uint16) bool {
	if !supportedPRF(id) {
		return false
	}
	if id == payload.PRF_HMAC_SHA1 && !allowLegacy && len(list) == 0 {
		return false
	}
	if len(list) == 0 {
		return true
	}
	for _, raw := range list {
		switch normAlg(raw) {
		case "sha1", "hmacsha1", "prfsha1", "prfhhmacsha1":
			if id == payload.PRF_HMAC_SHA1 {
				return true
			}
		case "sha256", "sha2256", "hmacsha256", "hmacsha2256":
			if id == payload.PRF_HMAC_SHA2_256 {
				return true
			}
		case "sha384", "sha2384", "hmacsha384", "hmacsha2384":
			if id == payload.PRF_HMAC_SHA2_384 {
				return true
			}
		case "sha512", "sha2512", "hmacsha512", "hmacsha2512":
			if id == payload.PRF_HMAC_SHA2_512 {
				return true
			}
		}
	}
	return false
}

func integAllowed(list []string, allowLegacy bool, id uint16) bool {
	if !supportedInteg(id) {
		return false
	}
	if id == payload.AUTH_HMAC_SHA1_96 && !allowLegacy && len(list) == 0 {
		return false
	}
	if len(list) == 0 {
		return true
	}
	for _, raw := range list {
		switch normAlg(raw) {
		case "sha1", "sha196", "hmacsha1", "hmacsha196":
			if id == payload.AUTH_HMAC_SHA1_96 {
				return true
			}
		case "sha256", "sha2256", "sha256128", "hmacsha256", "hmacsha2256128":
			if id == payload.AUTH_HMAC_SHA2_256_128 {
				return true
			}
		case "sha384", "sha2384", "sha384192", "hmacsha384", "hmacsha2384192":
			if id == payload.AUTH_HMAC_SHA2_384_192 {
				return true
			}
		case "sha512", "sha2512", "sha512256", "hmacsha512", "hmacsha2512256":
			if id == payload.AUTH_HMAC_SHA2_512_256 {
				return true
			}
		}
	}
	return false
}

func dhAllowed(list []string, allowLegacy bool, id uint16) bool {
	if !supportedDH(id) {
		return false
	}
	if id == payload.DH_MODP_1024 && !allowLegacy {
		// Allow MODP-1024 only if explicitly requested or allowLegacy is on.
		explicit := false
		for _, raw := range list {
			n := normAlg(raw)
			if n == "modp1024" || n == "2" {
				explicit = true
				break
			}
		}
		if !explicit {
			return false
		}
	}
	if len(list) == 0 {
		return true
	}
	for _, raw := range list {
		switch normAlg(raw) {
		case "modp1024", "2":
			if id == payload.DH_MODP_1024 {
				return true
			}
		case "modp2048", "14":
			if id == payload.DH_MODP_2048 {
				return true
			}
		case "modp3072", "15":
			if id == payload.DH_MODP_3072 {
				return true
			}
		case "modp4096", "16":
			if id == payload.DH_MODP_4096 {
				return true
			}
		case "ecp256", "p256", "19":
			if id == payload.DH_ECP_256 {
				return true
			}
		case "ecp384", "p384", "20":
			if id == payload.DH_ECP_384 {
				return true
			}
		case "ecp521", "p521", "21":
			if id == payload.DH_ECP_521 {
				return true
			}
		case "curve25519", "x25519", "31":
			if id == payload.DH_CURVE25519 {
				return true
			}
		}
	}
	return false
}

// Suite is a fully-resolved IKE cipher suite ready for key derivation and SK
// protection.
type Suite struct {
	EncrID    uint16
	EncrKeyLn uint16 // bits; 0 if fixed
	PRFID     uint16
	IntegID   uint16 // 0 for AEAD
	DHID      uint16

	Cipher cryptoutil.SKCipher
	PRF    *cryptoutil.PRF
	Integ  *cryptoutil.Integrity // nil for AEAD
}

// DefaultIKEProposals returns the proposals this endpoint offers for the IKE
// SA, in preference order (split on the AEAD boundary per RFC 5282 §8).
func DefaultIKEProposals() []payload.Proposal {
	return []payload.Proposal{
		{
			Num:      1,
			Protocol: payload.ProtoIKE,
			Transforms: []payload.Transform{
				{Type: payload.TransformENCR, ID: payload.ENCR_AES_GCM_16, KeyLen: 256},
				{Type: payload.TransformENCR, ID: payload.ENCR_AES_GCM_16, KeyLen: 128},
				{Type: payload.TransformENCR, ID: payload.ENCR_CHACHA20_P},
				{Type: payload.TransformPRF, ID: payload.PRF_HMAC_SHA2_256},
				{Type: payload.TransformPRF, ID: payload.PRF_HMAC_SHA2_384},
				{Type: payload.TransformPRF, ID: payload.PRF_HMAC_SHA2_512},
				{Type: payload.TransformDH, ID: payload.DH_CURVE25519},
				{Type: payload.TransformDH, ID: payload.DH_ECP_256},
				{Type: payload.TransformDH, ID: payload.DH_ECP_384},
				{Type: payload.TransformDH, ID: payload.DH_ECP_521},
				{Type: payload.TransformDH, ID: payload.DH_MODP_2048},
				{Type: payload.TransformDH, ID: payload.DH_MODP_3072},
				{Type: payload.TransformDH, ID: payload.DH_MODP_4096},
			},
		},
		{
			Num:      2,
			Protocol: payload.ProtoIKE,
			Transforms: []payload.Transform{
				{Type: payload.TransformENCR, ID: payload.ENCR_AES_CBC, KeyLen: 256},
				{Type: payload.TransformENCR, ID: payload.ENCR_AES_CBC, KeyLen: 192},
				{Type: payload.TransformENCR, ID: payload.ENCR_AES_CBC, KeyLen: 128},
				{Type: payload.TransformPRF, ID: payload.PRF_HMAC_SHA2_256},
				{Type: payload.TransformPRF, ID: payload.PRF_HMAC_SHA2_384},
				{Type: payload.TransformPRF, ID: payload.PRF_HMAC_SHA2_512},
				{Type: payload.TransformPRF, ID: payload.PRF_HMAC_SHA1},
				{Type: payload.TransformINTEG, ID: payload.AUTH_HMAC_SHA2_256_128},
				{Type: payload.TransformINTEG, ID: payload.AUTH_HMAC_SHA2_384_192},
				{Type: payload.TransformINTEG, ID: payload.AUTH_HMAC_SHA2_512_256},
				{Type: payload.TransformINTEG, ID: payload.AUTH_HMAC_SHA1_96},
				{Type: payload.TransformDH, ID: payload.DH_CURVE25519},
				{Type: payload.TransformDH, ID: payload.DH_ECP_256},
				{Type: payload.TransformDH, ID: payload.DH_ECP_384},
				{Type: payload.TransformDH, ID: payload.DH_ECP_521},
				{Type: payload.TransformDH, ID: payload.DH_MODP_2048},
				{Type: payload.TransformDH, ID: payload.DH_MODP_3072},
				{Type: payload.TransformDH, ID: payload.DH_MODP_4096},
			},
		},
	}
}

// DefaultESPProposals returns the Child SA (ESP) proposals offered, split on
// the AEAD boundary per RFC 5282 §8.
func DefaultESPProposals(spi []byte) []payload.Proposal {
	return []payload.Proposal{
		{
			Num:      1,
			Protocol: payload.ProtoESP,
			SPI:      spi,
			Transforms: []payload.Transform{
				{Type: payload.TransformENCR, ID: payload.ENCR_AES_GCM_16, KeyLen: 256},
				{Type: payload.TransformENCR, ID: payload.ENCR_AES_GCM_16, KeyLen: 128},
				{Type: payload.TransformENCR, ID: payload.ENCR_CHACHA20_P},
				{Type: payload.TransformESN, ID: payload.ESN_NONE},
			},
		},
		{
			Num:      2,
			Protocol: payload.ProtoESP,
			SPI:      spi,
			Transforms: []payload.Transform{
				{Type: payload.TransformENCR, ID: payload.ENCR_AES_CBC, KeyLen: 256},
				{Type: payload.TransformENCR, ID: payload.ENCR_AES_CBC, KeyLen: 192},
				{Type: payload.TransformENCR, ID: payload.ENCR_AES_CBC, KeyLen: 128},
				{Type: payload.TransformINTEG, ID: payload.AUTH_HMAC_SHA2_256_128},
				{Type: payload.TransformINTEG, ID: payload.AUTH_HMAC_SHA2_384_192},
				{Type: payload.TransformINTEG, ID: payload.AUTH_HMAC_SHA2_512_256},
				{Type: payload.TransformINTEG, ID: payload.AUTH_HMAC_SHA1_96},
				{Type: payload.TransformESN, ID: payload.ESN_NONE},
			},
		},
	}
}

// isAEAD reports whether an ENCR transform is an AEAD cipher (no separate
// integrity transform is used).
func isAEAD(encrID uint16) bool {
	switch encrID {
	case payload.ENCR_AES_GCM_16, payload.ENCR_CHACHA20_P:
		return true
	default:
		return false
	}
}

// supportedENCR / supportedPRF / etc. gate what we will accept from a peer.
func supportedENCR(id uint16) bool {
	return id == payload.ENCR_AES_GCM_16 || id == payload.ENCR_CHACHA20_P || id == payload.ENCR_AES_CBC
}
func supportedPRF(id uint16) bool {
	switch id {
	case payload.PRF_HMAC_SHA1, payload.PRF_HMAC_SHA2_256, payload.PRF_HMAC_SHA2_384, payload.PRF_HMAC_SHA2_512:
		return true
	}
	return false
}
func supportedInteg(id uint16) bool {
	switch id {
	case payload.AUTH_HMAC_SHA1_96, payload.AUTH_HMAC_SHA2_256_128,
		payload.AUTH_HMAC_SHA2_384_192, payload.AUTH_HMAC_SHA2_512_256:
		return true
	}
	return false
}
func supportedDH(id uint16) bool {
	switch id {
	case payload.DH_CURVE25519, payload.DH_ECP_256, payload.DH_ECP_384,
		payload.DH_ECP_521, payload.DH_MODP_1024, payload.DH_MODP_2048,
		payload.DH_MODP_3072, payload.DH_MODP_4096:
		return true
	}
	return false
}

// supportedADDKE gates which additional key exchange methods (RFC 9370) we will
// accept in an ADDKE transform. Only ML-KEM-768 is implemented.
func supportedADDKE(id uint16) bool { return id == payload.MLKEM768 }

// SelectADDKE returns the additional key exchange method the peer proposed in
// its ADDKE1 transform, if we support it.
func SelectADDKE(p payload.Proposal) (uint16, bool) {
	tr, ok := chosenTransform(p, payload.TransformADDKE1, supportedADDKE)
	if !ok {
		return 0, false
	}
	return tr.ID, true
}

// chosenTransform picks, for one transform category, the first entry in the
// peer proposal that we support. Returns the transform and whether found.
func chosenTransform(p payload.Proposal, tt payload.TransformType, ok func(uint16) bool) (payload.Transform, bool) {
	for _, tr := range p.Transforms {
		if tr.Type == tt && ok(tr.ID) {
			return tr, true
		}
	}
	return payload.Transform{}, false
}

func chosenTransformFull(p payload.Proposal, tt payload.TransformType, ok func(payload.Transform) bool) (payload.Transform, bool) {
	for _, tr := range p.Transforms {
		if tr.Type == tt && ok(tr) {
			return tr, true
		}
	}
	return payload.Transform{}, false
}

// SelectIKESuite examines a peer's IKE SA payload using the default permissive policy.
func SelectIKESuite(sa payload.SAPayload) (Suite, payload.Proposal, error) {
	return SelectIKESuiteWithPolicy(sa, CryptoPolicy{})
}

// SelectIKESuiteWithPolicy examines a peer's IKE SA payload against pol.
func SelectIKESuiteWithPolicy(sa payload.SAPayload, pol CryptoPolicy) (Suite, payload.Proposal, error) {
	allowLegacy := pol.AllowLegacy || pol.isZero()
	for _, p := range sa.Proposals {
		if p.Protocol != payload.ProtoIKE {
			continue
		}
		encr, ok := chosenTransformFull(p, payload.TransformENCR, func(tr payload.Transform) bool {
			return encrAllowed(pol.IKEEnc, tr)
		})
		if !ok {
			continue
		}
		prf, ok := chosenTransform(p, payload.TransformPRF, func(id uint16) bool {
			return prfAllowed(pol.IKEPRF, allowLegacy, id)
		})
		if !ok {
			continue
		}
		dh, ok := chosenTransform(p, payload.TransformDH, func(id uint16) bool {
			return dhAllowed(pol.IKEDH, allowLegacy, id)
		})
		if !ok {
			continue
		}
		var integ payload.Transform
		if !isAEAD(encr.ID) {
			integ, ok = chosenTransform(p, payload.TransformINTEG, func(id uint16) bool {
				return integAllowed(pol.IKEInteg, allowLegacy, id)
			})
			if !ok {
				continue
			}
		}
		suite, err := buildSuite(encr, prf, integ, dh)
		if err != nil {
			continue
		}
		accepted := payload.Proposal{
			Num:      p.Num,
			Protocol: payload.ProtoIKE,
			Transforms: []payload.Transform{
				{Type: payload.TransformENCR, ID: encr.ID, KeyLen: encr.KeyLen},
				{Type: payload.TransformPRF, ID: prf.ID},
			},
		}
		if !isAEAD(encr.ID) {
			accepted.Transforms = append(accepted.Transforms,
				payload.Transform{Type: payload.TransformINTEG, ID: integ.ID})
		}
		accepted.Transforms = append(accepted.Transforms,
			payload.Transform{Type: payload.TransformDH, ID: dh.ID})
		return suite, accepted, nil
	}
	return Suite{}, payload.Proposal{}, fmt.Errorf("ike: no acceptable IKE proposal")
}

func buildSuite(encr, prf, integ, dh payload.Transform) (Suite, error) {
	c, err := transform.Cipher(encr.ID, int(encr.KeyLen))
	if err != nil {
		return Suite{}, err
	}
	pf, err := transform.PRF(prf.ID)
	if err != nil {
		return Suite{}, err
	}
	s := Suite{
		EncrID: encr.ID, EncrKeyLn: encr.KeyLen, PRFID: prf.ID, DHID: dh.ID,
		Cipher: c, PRF: pf,
	}
	if !isAEAD(encr.ID) {
		ig, err := transform.Integrity(integ.ID)
		if err != nil {
			return Suite{}, err
		}
		s.IntegID = integ.ID
		s.Integ = ig
	}
	return s, nil
}

// encKeyLen returns the per-direction encryption key length in bytes.
func (s *Suite) encKeyLen() int { return s.Cipher.KeyLen() }

// integKeyLen returns the per-direction integrity key length in bytes (0 for AEAD).
func (s *Suite) integKeyLen() int {
	if s.Integ == nil {
		return 0
	}
	return s.Integ.KeyLen
}

// ESPSuite is the resolved Child SA cipher suite (encryption + optional integ).
type ESPSuite struct {
	EncrID    uint16
	EncrKeyLn uint16
	IntegID   uint16
	Cipher    cryptoutil.SKCipher
	Integ     *cryptoutil.Integrity
}

// SelectESPSuite picks the first acceptable ESP proposal from the peer.
func SelectESPSuite(sa payload.SAPayload) (ESPSuite, payload.Proposal, error) {
	return SelectESPSuiteWithPolicy(sa, CryptoPolicy{})
}

// SelectESPSuiteWithPolicy picks the first acceptable ESP proposal matching pol.
func SelectESPSuiteWithPolicy(sa payload.SAPayload, pol CryptoPolicy) (ESPSuite, payload.Proposal, error) {
	allowLegacy := pol.AllowLegacy || pol.isZero()
	for _, p := range sa.Proposals {
		if p.Protocol != payload.ProtoESP {
			continue
		}
		encr, ok := chosenTransformFull(p, payload.TransformENCR, func(tr payload.Transform) bool {
			return encrAllowed(pol.ESPEnc, tr)
		})
		if !ok {
			continue
		}
		var integ payload.Transform
		if !isAEAD(encr.ID) {
			integ, ok = chosenTransform(p, payload.TransformINTEG, func(id uint16) bool {
				return integAllowed(pol.ESPInteg, allowLegacy, id)
			})
			if !ok {
				continue
			}
		}
		c, err := transform.Cipher(encr.ID, int(encr.KeyLen))
		if err != nil {
			continue
		}
		es := ESPSuite{EncrID: encr.ID, EncrKeyLn: encr.KeyLen, Cipher: c}
		accepted := payload.Proposal{
			Num:      p.Num,
			Protocol: payload.ProtoESP,
			SPI:      p.SPI,
			Transforms: []payload.Transform{
				{Type: payload.TransformENCR, ID: encr.ID, KeyLen: encr.KeyLen},
			},
		}
		if !isAEAD(encr.ID) {
			ig, err := transform.Integrity(integ.ID)
			if err != nil {
				continue
			}
			es.IntegID = integ.ID
			es.Integ = ig
			accepted.Transforms = append(accepted.Transforms,
				payload.Transform{Type: payload.TransformINTEG, ID: integ.ID})
		}
		// Match ESN preference safely (data path uses 32-bit sequence numbers unless negotiated).
		accepted.Transforms = append(accepted.Transforms,
			payload.Transform{Type: payload.TransformESN, ID: payload.ESN_NONE})
		return es, accepted, nil
	}
	return ESPSuite{}, payload.Proposal{}, fmt.Errorf("ike: no acceptable ESP proposal")
}

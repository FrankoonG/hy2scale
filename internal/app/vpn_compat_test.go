package app

import "testing"

func TestIKEv2CryptoPolicyUsesSelectedCompatibilityDevices(t *testing.T) {
	policy := (&IKEv2Config{CompatDevices: []string{"android"}}).cryptoPolicy()
	foundAES256CBC := false
	foundChaCha := false
	for _, algorithm := range policy.IKEEnc {
		foundAES256CBC = foundAES256CBC || algorithm == "aes256"
		foundChaCha = foundChaCha || algorithm == "chacha20poly1305"
	}
	if !foundAES256CBC {
		t.Error("Android compatibility profile should include AES-256-CBC")
	}
	if foundChaCha {
		t.Error("Android compatibility profile should not include the iOS ChaCha20 suite")
	}
}

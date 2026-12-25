package ike

import (
	"slices"
	"testing"
)

func TestCryptoPolicyForDevicesCombinesProfiles(t *testing.T) {
	policy := CryptoPolicyForDevices([]string{"android", "windows", "ios"})
	for _, algorithm := range []string{"aes256gcm", "aes256", "chacha20poly1305"} {
		if !slices.Contains(policy.IKEEnc, algorithm) {
			t.Errorf("combined IKE encryption does not contain %q", algorithm)
		}
	}
	if !slices.Contains(policy.IKEPRF, "sha1") || !policy.AllowLegacy {
		t.Error("Windows compatibility profile should include its legacy algorithms")
	}
}

func TestCryptoPolicyForDevicesIgnoresUnknownAndDeduplicates(t *testing.T) {
	policy := CryptoPolicyForDevices([]string{"android", "ANDROID", "unknown"})
	count := 0
	for _, algorithm := range policy.IKEEnc {
		if algorithm == "aes256" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("aes256 occurred %d times in the combined policy", count)
	}
	if policy.AllowLegacy {
		t.Error("Android profile unexpectedly enables legacy algorithms")
	}
}

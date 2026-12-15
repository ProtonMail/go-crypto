package s2k

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func TestGetOrComputeDerivedKey_CachesKey(t *testing.T) {
	params, err := Generate(rand.Reader, &Config{S2KCount: 65536})
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	cache := make(Cache)
	key, err := cache.GetOrComputeDerivedKey([]byte("test passphrase"), params, 32)
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	cachedKey, found := cache[*params]
	if !bytes.Equal(cachedKey, key) || !found {
		t.Errorf("Expected key to be cached, but it was not found or did not match")
	}
}

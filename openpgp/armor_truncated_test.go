package openpgp

import (
	"bytes"
	"testing"
)

func TestReadArmoredKeyRingRejectsTruncatedBlock(t *testing.T) {
	if _, err := ReadArmoredKeyRing(bytes.NewBufferString("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n")); err == nil {
		t.Fatal("header-only armored block was accepted")
	}
	half := len(armoredPrivateKeyBlock) / 2
	if _, err := ReadArmoredKeyRing(bytes.NewBufferString(armoredPrivateKeyBlock[:half])); err == nil {
		t.Fatalf("truncated armored block at %d of %d bytes was accepted", half, len(armoredPrivateKeyBlock))
	}
	if _, err := ReadArmoredKeyRing(bytes.NewBufferString(armoredPrivateKeyBlock)); err != nil {
		t.Fatalf("complete armored block: %v", err)
	}
}

package brainpool

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"testing"
)

func testCurve(t *testing.T, curve elliptic.Curve) {
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	digest := sha256.Sum256([]byte("test"))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}

	if !ecdsa.Verify(&priv.PublicKey, digest[:], r, s) {
		t.Fatal("signature didn't verify.")
	}
}

func TestP256t1(t *testing.T) {
	testCurve(t, P256t1())
}

func TestP256r1(t *testing.T) {
	testCurve(t, P256r1())
}

func TestP384t1(t *testing.T) {
	testCurve(t, P384t1())
}

func TestP384r1(t *testing.T) {
	testCurve(t, P384r1())
}

func TestP512t1(t *testing.T) {
	testCurve(t, P512t1())
}

func TestP512r1(t *testing.T) {
	testCurve(t, P512r1())
}

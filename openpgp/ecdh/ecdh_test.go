// Copyright 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package ecdh implements ECDH encryption, suitable for OpenPGP,
// as specified in RFC 6637, section 8.
package ecdh

import (
	"bytes"
	goecdh "crypto/ecdh"
	"crypto/elliptic"
	"crypto/rand"
	"io"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp/internal/ecc"

	"github.com/ProtonMail/go-crypto/openpgp/aes/keywrap"
	"github.com/ProtonMail/go-crypto/openpgp/internal/algorithm"
)

func TestCurves(t *testing.T) {
	for _, curve := range ecc.Curves {
		ECDHCurve, ok := curve.Curve.(ecc.ECDHCurve)
		if !ok {
			continue
		}

		t.Run(ECDHCurve.GetCurveName(), func(t *testing.T) {
			testFingerprint := make([]byte, 20)
			_, err := io.ReadFull(rand.Reader, testFingerprint[:])
			if err != nil {
				t.Fatal(err)
			}

			priv := testGenerate(t, ECDHCurve)
			testEncryptDecrypt(t, priv, curve.Oid.Bytes(), testFingerprint)
			testDecryptWithKeyExchanger(t, priv, curve.Oid.Bytes(), testFingerprint)
			testValidation(t, priv)
			testDecryptInvalidPadding(t, priv, curve.Oid.Bytes(), testFingerprint)

			// Needs fresh key
			priv = testGenerate(t, ECDHCurve)
			testMarshalUnmarshal(t, priv)
		})
	}
}

func testGenerate(t *testing.T, curve ecc.ECDHCurve) *PrivateKey {
	kdf := KDF{
		Hash:   algorithm.SHA512,
		Cipher: algorithm.AES256,
	}

	priv, err := GenerateKey(rand.Reader, curve, kdf)
	if err != nil {
		t.Fatal(err)
	}

	return priv
}

func testEncryptDecrypt(t *testing.T, priv *PrivateKey, oid, fingerprint []byte) {
	message := []byte("hello world")

	vsG, m, err := Encrypt(rand.Reader, &priv.PublicKey, message, oid, fingerprint)
	if err != nil {
		t.Errorf("error encrypting: %s", err)
	}

	message2, err := Decrypt(priv, vsG, m, oid, fingerprint)
	if err != nil {
		t.Errorf("error decrypting: %s", err)
	}

	if !bytes.Equal(message2, message) {
		t.Errorf("decryption failed, got: %x, want: %x", message2, message)
	}
}

func testDecryptInvalidPadding(t *testing.T, priv *PrivateKey, oid, fingerprint []byte) {
	ephemeral, zb, err := priv.PublicKey.curve.Encaps(rand.Reader, priv.PublicKey.Point)
	if err != nil {
		t.Fatal(err)
	}
	vsG := priv.PublicKey.curve.MarshalBytePoint(ephemeral)

	z, err := buildKey(&priv.PublicKey, zb, oid, fingerprint, false, false)
	if err != nil {
		t.Fatal(err)
	}

	malformed := []byte{0x09, 'A', 'B', 'C', 'D', 'E', 'F', 0xFF}
	c, err := keywrap.Wrap(z, malformed)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := Decrypt(priv, vsG, c, oid, fingerprint); err == nil {
		t.Fatal("expected an error for invalid padding, got none")
	}
}

// tokenKeyExchanger stands in for a hardware token: it hides the concrete
// key type behind crypto/ecdh.KeyExchanger and counts ECDH calls. If
// secret is set, ECDH returns it instead of the real shared secret.
type tokenKeyExchanger struct {
	goecdh.KeyExchanger
	calls  int
	secret []byte
}

func (k *tokenKeyExchanger) ECDH(remote *goecdh.PublicKey) ([]byte, error) {
	k.calls++
	if k.secret != nil {
		return k.secret, nil
	}
	return k.KeyExchanger.ECDH(remote)
}

// stdlibPrivateKey converts priv into a crypto/ecdh private key.
func stdlibPrivateKey(t *testing.T, priv *PrivateKey) *goecdh.PrivateKey {
	t.Helper()
	curve := ecc.StdlibCurve(priv.curve)
	d := priv.D
	if curve != goecdh.X25519() {
		// Left-pad the big-endian scalar to the field size.
		size := (len(priv.Point) - 1) / 2
		d = append(make([]byte, size-len(d)), d...)
	}
	key, err := curve.NewPrivateKey(d)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(key.PublicKey().Bytes(), priv.Point) {
		t.Fatal("converted key does not match the original public key")
	}
	return key
}

func testDecryptWithKeyExchanger(t *testing.T, priv *PrivateKey, oid, fingerprint []byte) {
	message := []byte("hello world")
	vsG, wrappedKey, err := Encrypt(rand.Reader, &priv.PublicKey, message, oid, fingerprint)
	if err != nil {
		t.Fatalf("error encrypting: %s", err)
	}

	if ecc.StdlibCurve(priv.curve) == nil {
		// brainpool, secp256k1 and X448: crypto/ecdh cannot represent the
		// key, so any key exchanger must be refused.
		kx, _ := goecdh.X25519().GenerateKey(rand.Reader)
		if _, err := DecryptWithKeyExchanger(kx, &priv.PublicKey, vsG, wrappedKey, oid, fingerprint); err == nil {
			t.Error("expected an error for a curve crypto/ecdh does not support")
		}
		return
	}

	kx := &tokenKeyExchanger{KeyExchanger: stdlibPrivateKey(t, priv)}
	decrypted, err := DecryptWithKeyExchanger(kx, &priv.PublicKey, vsG, wrappedKey, oid, fingerprint)
	if err != nil {
		t.Fatalf("error in DecryptWithKeyExchanger: %s", err)
	}
	if !bytes.Equal(decrypted, message) {
		t.Errorf("got %x, want %x", decrypted, message)
	}
	if kx.calls != 1 {
		t.Errorf("expected ECDH to be called once, got %d", kx.calls)
	}

	// A key exchanger for another key must be refused before ECDH runs.
	other := testGenerate(t, priv.curve)
	wrong := &tokenKeyExchanger{KeyExchanger: stdlibPrivateKey(t, other)}
	if _, err := DecryptWithKeyExchanger(wrong, &priv.PublicKey, vsG, wrappedKey, oid, fingerprint); err == nil {
		t.Error("expected an error for a key exchanger of another key")
	}
	if wrong.calls != 0 {
		t.Error("ECDH called with a mismatched key exchanger")
	}

	// A shared secret of the wrong size, or all zeros, must be refused.
	size := sharedSecretSize(ecc.StdlibCurve(priv.curve), priv.Point)
	for name, secret := range map[string][]byte{
		"short":    bytes.Repeat([]byte{1}, size-1),
		"long":     bytes.Repeat([]byte{1}, size+1),
		"all zero": make([]byte, size),
	} {
		if name == "all zero" && ecc.StdlibCurve(priv.curve) != goecdh.X25519() {
			continue
		}
		bad := &tokenKeyExchanger{KeyExchanger: kx.KeyExchanger, secret: secret}
		if _, err := DecryptWithKeyExchanger(bad, &priv.PublicKey, vsG, wrappedKey, oid, fingerprint); err == nil {
			t.Errorf("%s shared secret: expected an error", name)
		}
	}
}

func TestDecryptWithKeyExchangerInvalidEphemeral(t *testing.T) {
	kdf := KDF{Hash: algorithm.SHA256, Cipher: algorithm.AES128}
	priv, err := GenerateKey(rand.Reader, ecc.NewGenericCurve(elliptic.P256()), kdf)
	if err != nil {
		t.Fatal(err)
	}
	oid := []byte{0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07}
	vsG, c, err := Encrypt(rand.Reader, &priv.PublicKey, []byte("hello world"), oid, make([]byte, 20))
	if err != nil {
		t.Fatal(err)
	}
	offCurve := bytes.Clone(vsG)
	offCurve[len(offCurve)-1] ^= 1

	kx := &tokenKeyExchanger{KeyExchanger: stdlibPrivateKey(t, priv)}
	if _, err := DecryptWithKeyExchanger(kx, &priv.PublicKey, offCurve, c, oid, make([]byte, 20)); err == nil {
		t.Error("expected an error for an off-curve ephemeral point")
	}
	if kx.calls != 0 {
		t.Error("ECDH called with an off-curve ephemeral point")
	}
}

func testValidation(t *testing.T, priv *PrivateKey) {
	if err := Validate(priv); err != nil {
		t.Fatalf("valid key marked as invalid: %s", err)
	}

	priv.D[5] ^= 1
	if err := Validate(priv); err == nil {
		t.Fatalf("failed to detect invalid key")
	}
}

func testMarshalUnmarshal(t *testing.T, priv *PrivateKey) {
	p := priv.MarshalPoint()
	d := priv.MarshalByteSecret()

	parsed := NewPrivateKey(*NewPublicKey(priv.GetCurve(), priv.KDF.Hash, priv.KDF.Cipher))

	if err := parsed.UnmarshalPoint(p); err != nil {
		t.Fatalf("unable to unmarshal point: %s", err)
	}

	if err := parsed.UnmarshalByteSecret(d); err != nil {
		t.Fatalf("unable to unmarshal integer: %s", err)
	}

	expectedD := make([]byte, len(priv.D))
	copy(expectedD, priv.D)

	// Curve25519 expects keys to be saved clamped
	if priv.curve.GetCurveName() == "curve25519" {
		expectedD[0] &= 248
		expectedD[31] &= 127
		expectedD[31] |= 64
	}

	if !bytes.Equal(priv.Point, parsed.Point) || !bytes.Equal(expectedD, parsed.D) {
		t.Fatal("failed to marshal/unmarshal correctly")
	}
}

func TestShortKDFHashRejected(t *testing.T) {
	curve := ecc.NewCurve25519()
	kdf := KDF{Hash: algorithm.SHA224, Cipher: algorithm.AES256}
	priv, err := GenerateKey(rand.Reader, curve, kdf)
	if err != nil {
		t.Fatal(err)
	}
	msg := make([]byte, 24)
	if _, _, err := Encrypt(rand.Reader, &priv.PublicKey, msg, []byte{}, make([]byte, 20)); err == nil {
		t.Error("expected error when the KDF hash is shorter than the KDF cipher key")
	}
}

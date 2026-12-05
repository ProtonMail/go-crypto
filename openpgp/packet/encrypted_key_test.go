// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package packet

import (
	"bytes"
	"encoding/hex"
	stderrors "errors"
	"fmt"
	"io"
	"math/big"
	"testing"
	"time"

	"crypto"
	goecdh "crypto/ecdh"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"

	"github.com/ProtonMail/go-crypto/openpgp/ecdh"
	"github.com/ProtonMail/go-crypto/openpgp/errors"
	"github.com/ProtonMail/go-crypto/openpgp/internal/algorithm"
	"github.com/ProtonMail/go-crypto/openpgp/internal/ecc"
	"github.com/ProtonMail/go-crypto/openpgp/s2k"
	"github.com/ProtonMail/go-crypto/openpgp/x25519"
	"github.com/ProtonMail/go-crypto/openpgp/x448"
)

func bigFromBase10(s string) *big.Int {
	b, ok := new(big.Int).SetString(s, 10)
	if !ok {
		panic("bigFromBase10 failed")
	}
	return b
}

var encryptedKeyPub = rsa.PublicKey{
	E: 65537,
	N: bigFromBase10("115804063926007623305902631768113868327816898845124614648849934718568541074358183759250136204762053879858102352159854352727097033322663029387610959884180306668628526686121021235757016368038585212410610742029286439607686208110250133174279811431933746643015923132833417396844716207301518956640020862630546868823"),
}

var encryptedKeyRSAPriv = &rsa.PrivateKey{
	PublicKey: encryptedKeyPub,
	D:         bigFromBase10("32355588668219869544751561565313228297765464314098552250409557267371233892496951383426602439009993875125222579159850054973310859166139474359774543943714622292329487391199285040721944491839695981199720170366763547754915493640685849961780092241140181198779299712578774460837139360803883139311171713302987058393"),
}

var encryptedKeyPriv = &PrivateKey{
	PublicKey: PublicKey{
		PubKeyAlgo: PubKeyAlgoRSA,
		KeyId:      0x2a67d68660df41c7,
	},
	PrivateKey: encryptedKeyRSAPriv,
}

func TestDecryptingEncryptedKey(t *testing.T) {
	for i, encryptedKeyHex := range []string{
		"c18c032a67d68660df41c70104005789d0de26b6a50c985a02a13131ca829c413a35d0e6fa8d6842599252162808ac7439c72151c8c6183e76923fe3299301414d0c25a2f06a2257db3839e7df0ec964773f6e4c4ac7ff3b48c444237166dd46ba8ff443a5410dc670cb486672fdbe7c9dfafb75b4fea83af3a204fe2a7dfa86bd20122b4f3d2646cbeecb8f7be8",
		// MPI can be shorter than the length of the key.
		"c18b032a67d68660df41c70103f8e520c52ae9807183c669ce26e772e482dc5d8cf60e6f59316e145be14d2e5221ee69550db1d5618a8cb002a719f1f0b9345bde21536d410ec90ba86cac37748dec7933eb7f9873873b2d61d3321d1cd44535014f6df58f7bc0c7afb5edc38e1a974428997d2f747f9a173bea9ca53079b409517d332df62d805564cffc9be6",
	} {
		const expectedKeyHex = "d930363f7e0308c333b9618617ea728963d8df993665ae7be1092d4926fd864b"

		p, err := Read(readerFromHex(encryptedKeyHex))
		if err != nil {
			t.Errorf("#%d: error from Read: %s", i, err)
			return
		}
		ek, ok := p.(*EncryptedKey)
		if !ok {
			t.Errorf("#%d: didn't parse an EncryptedKey, got %#v", i, p)
			return
		}

		if ek.KeyId != 0x2a67d68660df41c7 || ek.Algo != PubKeyAlgoRSA {
			t.Errorf("#%d: unexpected EncryptedKey contents: %#v", i, ek)
			return
		}

		err = ek.Decrypt(encryptedKeyPriv, nil)
		if err != nil {
			t.Errorf("#%d: error from Decrypt: %s", i, err)
			return
		}

		if ek.CipherFunc != CipherAES256 {
			t.Errorf("#%d: unexpected EncryptedKey contents: %#v", i, ek)
			return
		}

		keyHex := fmt.Sprintf("%x", ek.Key)
		if keyHex != expectedKeyHex {
			t.Errorf("#%d: bad key, got %s want %s", i, keyHex, expectedKeyHex)
		}
	}
}

type rsaDecrypter struct {
	rsaPrivateKey *rsa.PrivateKey
	decryptCount  int
}

func (r *rsaDecrypter) Public() crypto.PublicKey {
	return &r.rsaPrivateKey.PublicKey
}

func (r *rsaDecrypter) Decrypt(rand io.Reader, msg []byte, opts crypto.DecrypterOpts) (plaintext []byte, err error) {
	r.decryptCount++
	return r.rsaPrivateKey.Decrypt(rand, msg, opts)
}

func TestRSADecrypter(t *testing.T) {
	const encryptedKeyHex = "c18c032a67d68660df41c70104005789d0de26b6a50c985a02a13131ca829c413a35d0e6fa8d6842599252162808ac7439c72151c8c6183e76923fe3299301414d0c25a2f06a2257db3839e7df0ec964773f6e4c4ac7ff3b48c444237166dd46ba8ff443a5410dc670cb486672fdbe7c9dfafb75b4fea83af3a204fe2a7dfa86bd20122b4f3d2646cbeecb8f7be8"

	const expectedKeyHex = "d930363f7e0308c333b9618617ea728963d8df993665ae7be1092d4926fd864b"

	p, err := Read(readerFromHex(encryptedKeyHex))
	if err != nil {
		t.Errorf("error from Read: %s", err)
		return
	}
	ek, ok := p.(*EncryptedKey)
	if !ok {
		t.Errorf("didn't parse an EncryptedKey, got %#v", p)
		return
	}

	if ek.KeyId != 0x2a67d68660df41c7 || ek.Algo != PubKeyAlgoRSA {
		t.Errorf("unexpected EncryptedKey contents: %#v", ek)
		return
	}

	customDecrypter := &rsaDecrypter{
		rsaPrivateKey: encryptedKeyRSAPriv,
	}

	customKeyPriv := &PrivateKey{
		PublicKey: PublicKey{
			KeyId:      ek.KeyId,
			PubKeyAlgo: PubKeyAlgoRSA,
		},
		PrivateKey: customDecrypter,
	}

	err = ek.Decrypt(customKeyPriv, nil)
	if err != nil {
		t.Errorf("error from Decrypt: %s", err)
		return
	}

	if ek.CipherFunc != CipherAES256 {
		t.Errorf("unexpected EncryptedKey contents: %#v", ek)
		return
	}

	keyHex := fmt.Sprintf("%x", ek.Key)
	if keyHex != expectedKeyHex {
		t.Errorf("bad key, got %s want %s", keyHex, expectedKeyHex)
	}

	if customDecrypter.decryptCount != 1 {
		t.Errorf("Expected customDecrypter.Decrypt() to be called 1 time, but was called %d times", customDecrypter.decryptCount)
	}
}

func TestEncryptingEncryptedKey(t *testing.T) {
	key := []byte{1, 2, 3, 4}
	const expectedKeyHex = "01020304"
	const keyId = 0x2a67d68660df41c7

	pub := &PublicKey{
		PublicKey:  &encryptedKeyPub,
		KeyId:      keyId,
		PubKeyAlgo: PubKeyAlgoRSA,
	}

	buf := new(bytes.Buffer)
	err := SerializeEncryptedKeyAEAD(buf, pub, CipherAES128, false, key, nil)
	if err != nil {
		t.Errorf("error writing encrypted key packet: %s", err)
	}

	p, err := Read(buf)
	if err != nil {
		t.Errorf("error from Read: %s", err)
		return
	}
	ek, ok := p.(*EncryptedKey)
	if !ok {
		t.Errorf("didn't parse an EncryptedKey, got %#v", p)
		return
	}

	if ek.KeyId != keyId || ek.Algo != PubKeyAlgoRSA {
		t.Errorf("unexpected EncryptedKey contents: %#v", ek)
		return
	}

	err = ek.Decrypt(encryptedKeyPriv, nil)
	if err != nil {
		t.Errorf("error from Decrypt: %s", err)
		return
	}

	if ek.CipherFunc != CipherAES128 {
		t.Errorf("unexpected EncryptedKey contents: %#v", ek)
		return
	}

	keyHex := fmt.Sprintf("%x", ek.Key)
	if keyHex != expectedKeyHex {
		t.Errorf("bad key, got %s want %s", keyHex, expectedKeyHex)
	}
}

func TestEncryptingEncryptedKeyV6(t *testing.T) {
	key := []byte{1, 2, 3, 4}
	config := &Config{
		AEADConfig: &AEADConfig{},
	}
	rsaKey, _ := rsa.GenerateKey(config.Random(), 2048)
	rsaWrappedKey := NewRSAPrivateKey(time.Now(), rsaKey)
	rsaWrappedKey.UpgradeToV6()
	rsaWrappedKeyPub := &rsaWrappedKey.PublicKey

	buf := new(bytes.Buffer)
	err := SerializeEncryptedKeyAEAD(buf, rsaWrappedKeyPub, CipherAES128, true, key, config)

	if err != nil {
		t.Errorf("error writing encrypted key packet: %s", err)
	}

	p, err := Read(buf)
	if err != nil {
		t.Errorf("error from Read: %s", err)
		return
	}
	ek, ok := p.(*EncryptedKey)
	if !ok {
		t.Errorf("didn't parse an EncryptedKey, got %#v", p)
		return
	}

	if !bytes.Equal(ek.KeyFingerprint, rsaWrappedKey.Fingerprint) ||
		ek.Algo != PubKeyAlgoRSA ||
		ek.KeyVersion != rsaWrappedKey.Version {
		t.Errorf("unexpected EncryptedKey contents: %#v", ek)
		return
	}

	err = ek.Decrypt(rsaWrappedKey, nil)
	if err != nil {
		t.Errorf("error from Decrypt: %s", err)
		return
	}

	keyHex := fmt.Sprintf("%x", ek.Key)
	expectedKeyHex := fmt.Sprintf("%x", key)
	if keyHex != expectedKeyHex {
		t.Errorf("bad key, got %s want %s", keyHex, expectedKeyHex)
	}
}

func TestEncryptingEncryptedKeyXAlgorithms(t *testing.T) {
	key := []byte{1, 2, 3, 4, 1, 2, 3, 4, 1, 2, 3, 4, 1, 2, 3, 4}
	config := &Config{
		AEADConfig: &AEADConfig{},
	}
	x25519Gen := func() (*PrivateKey, PublicKeyAlgorithm) {
		x25519Key, _ := x25519.GenerateKey(config.Random())
		x25519WrappedKey := NewX25519PrivateKey(time.Now(), x25519Key)
		x25519WrappedKey.UpgradeToV6()
		return x25519WrappedKey, PubKeyAlgoX25519
	}
	x448Gen := func() (*PrivateKey, PublicKeyAlgorithm) {
		x448Key, _ := x448.GenerateKey(config.Random())
		x448WrappedKey := NewX448PrivateKey(time.Now(), x448Key)
		x448WrappedKey.UpgradeToV6()
		return x448WrappedKey, PubKeyAlgoX448
	}
	testCaseFunc := []func() (*PrivateKey, PublicKeyAlgorithm){x25519Gen, x448Gen}

	for _, genFunc := range testCaseFunc {
		wrappedKey, pubType := genFunc()
		wrappedKeyPub := &wrappedKey.PublicKey

		buf := new(bytes.Buffer)
		err := SerializeEncryptedKeyAEAD(buf, wrappedKeyPub, CipherAES128, true, key, config)

		if err != nil {
			t.Errorf("error writing encrypted key packet: %s", err)
		}

		p, err := Read(buf)
		if err != nil {
			t.Errorf("error from Read: %s", err)
			return
		}
		ek, ok := p.(*EncryptedKey)
		if !ok {
			t.Errorf("didn't parse an EncryptedKey, got %#v", p)
			return
		}

		if !bytes.Equal(ek.KeyFingerprint, wrappedKey.Fingerprint) ||
			ek.Algo != pubType ||
			ek.KeyVersion != wrappedKey.Version {
			t.Errorf("unexpected EncryptedKey contents: %#v", ek)
			return
		}

		err = ek.Decrypt(wrappedKey, nil)
		if err != nil {
			t.Errorf("error from Decrypt: %s", err)
			return
		}

		keyHex := fmt.Sprintf("%x", ek.Key)
		expectedKeyHex := fmt.Sprintf("%x", key)
		if keyHex != expectedKeyHex {
			t.Errorf("bad key, got %s want %s", keyHex, expectedKeyHex)
		}
	}
}

// opaqueKeyExchanger hides the concrete key type behind
// crypto/ecdh.KeyExchanger, like a key kept in a hardware token, and counts
// ECDH calls.
type opaqueKeyExchanger struct {
	goecdh.KeyExchanger
	calls int
}

func (k *opaqueKeyExchanger) ECDH(remote *goecdh.PublicKey) ([]byte, error) {
	k.calls++
	return k.KeyExchanger.ECDH(remote)
}

// gnuDummyS2K returns the S2K parameters of a GNU dummy (stub) key.
func gnuDummyS2K(t *testing.T) *s2k.Params {
	t.Helper()
	params, err := s2k.ParseIntoParams(bytes.NewReader([]byte{101, 2, 'G', 'N', 'U', 1}))
	if err != nil {
		t.Fatal(err)
	}
	return params
}

func TestKeyExchangerDecryption(t *testing.T) {
	sessionKey := []byte{1, 2, 3, 4, 1, 2, 3, 4, 1, 2, 3, 4, 1, 2, 3, 4}
	kdf := ecdh.KDF{Hash: algorithm.SHA256, Cipher: algorithm.AES128}

	legacyECDH := func(curve ecc.ECDHCurve, stdCurve goecdh.Curve, size int) func(t *testing.T) (*PrivateKey, goecdh.KeyExchanger) {
		return func(t *testing.T) (*PrivateKey, goecdh.KeyExchanger) {
			key, err := ecdh.GenerateKey(rand.Reader, curve, kdf)
			if err != nil {
				t.Fatal(err)
			}
			d := key.D
			if size > 0 {
				d = append(make([]byte, size-len(d)), d...)
			}
			kx, err := stdCurve.NewPrivateKey(d)
			if err != nil {
				t.Fatal(err)
			}
			return NewECDHPrivateKey(time.Now(), key), kx
		}
	}
	for _, tc := range []struct {
		name string
		gen  func(t *testing.T) (*PrivateKey, goecdh.KeyExchanger)
		v6   bool
	}{
		{"ECDH Curve25519", legacyECDH(ecc.NewCurve25519(), goecdh.X25519(), 0), false},
		{"ECDH P-256", legacyECDH(ecc.NewGenericCurve(elliptic.P256()), goecdh.P256(), 32), false},
		{"X25519 v6", func(t *testing.T) (*PrivateKey, goecdh.KeyExchanger) {
			key, err := x25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			kx, err := goecdh.X25519().NewPrivateKey(key.Secret)
			if err != nil {
				t.Fatal(err)
			}
			return NewX25519PrivateKey(time.Now(), key), kx
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, kx := tc.gen(t)
			if tc.v6 {
				if err := key.UpgradeToV6(); err != nil {
					t.Fatal(err)
				}
			}
			config := &Config{AEADConfig: &AEADConfig{}}
			buf := new(bytes.Buffer)
			if err := SerializeEncryptedKeyAEAD(buf, &key.PublicKey, CipherAES128, tc.v6, sessionKey, config); err != nil {
				t.Fatalf("error writing encrypted key packet: %s", err)
			}
			p, err := Read(buf)
			if err != nil {
				t.Fatalf("error from Read: %s", err)
			}
			ek, ok := p.(*EncryptedKey)
			if !ok {
				t.Fatalf("didn't parse an EncryptedKey, got %#v", p)
			}

			// A private key built from the public key, as an application
			// holding only the certificate and a token would do.
			token := &opaqueKeyExchanger{KeyExchanger: kx}
			priv := &PrivateKey{PublicKey: key.PublicKey, PrivateKey: token}
			if err := ek.Decrypt(priv, config); err != nil {
				t.Fatalf("error from Decrypt with KeyExchanger: %s", err)
			}
			if !bytes.Equal(ek.Key, sessionKey) {
				t.Errorf("bad key, got %x want %x", ek.Key, sessionKey)
			}
			if token.calls != 1 {
				t.Errorf("expected ECDH to be called once, got %d", token.calls)
			}

			// A stub key without key material is refused, but one with a
			// key exchanger attached decrypts.
			stub := &PrivateKey{PublicKey: key.PublicKey, s2kParams: gnuDummyS2K(t)}
			if err := ek.Decrypt(stub, config); err == nil {
				t.Error("expected an error for a stub key without key material")
			}
			stub.PrivateKey = &opaqueKeyExchanger{KeyExchanger: kx}
			if !stub.Dummy() {
				t.Fatal("stub key is not a dummy key")
			}
			if err := ek.Decrypt(stub, config); err != nil {
				t.Errorf("error from Decrypt with a KeyExchanger on a stub key: %s", err)
			}
		})
	}
}

func TestDecryptWrongPrivateKeyType(t *testing.T) {
	config := &Config{AEADConfig: &AEADConfig{}}
	x448Key, err := x448.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := NewX448PrivateKey(time.Now(), x448Key)
	if err := key.UpgradeToV6(); err != nil {
		t.Fatal(err)
	}
	buf := new(bytes.Buffer)
	if err := SerializeEncryptedKeyAEAD(buf, &key.PublicKey, CipherAES128, true, make([]byte, 16), config); err != nil {
		t.Fatal(err)
	}
	p, err := Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	ek := p.(*EncryptedKey)

	// crypto/ecdh has no X448: a key exchanger must give an error, not a panic.
	kx, _ := goecdh.X25519().GenerateKey(rand.Reader)
	priv := &PrivateKey{PublicKey: key.PublicKey, PrivateKey: kx}
	if err := ek.Decrypt(priv, config); err == nil {
		t.Error("expected an error for a private key of the wrong type")
	}
}

func TestSerializingEncryptedKey(t *testing.T) {
	const encryptedKeyHex = "c18c032a67d68660df41c70104005789d0de26b6a50c985a02a13131ca829c413a35d0e6fa8d6842599252162808ac7439c72151c8c6183e76923fe3299301414d0c25a2f06a2257db3839e7df0ec964773f6e4c4ac7ff3b48c444237166dd46ba8ff443a5410dc670cb486672fdbe7c9dfafb75b4fea83af3a204fe2a7dfa86bd20122b4f3d2646cbeecb8f7be8"

	p, err := Read(readerFromHex(encryptedKeyHex))
	if err != nil {
		t.Fatalf("error from Read: %s", err)
	}
	ek, ok := p.(*EncryptedKey)
	if !ok {
		t.Fatalf("didn't parse an EncryptedKey, got %#v", p)
	}

	var buf bytes.Buffer
	err = ek.Serialize(&buf)
	if err != nil {
		panic(err)
	}

	if bufHex := hex.EncodeToString(buf.Bytes()); bufHex != encryptedKeyHex {
		t.Fatalf("serialization of encrypted key differed from original. Original was %s, but reserialized as %s", encryptedKeyHex, bufHex)
	}
}

func TestRSADecrypterOnStubKey(t *testing.T) {
	const encryptedKeyHex = "c18c032a67d68660df41c70104005789d0de26b6a50c985a02a13131ca829c413a35d0e6fa8d6842599252162808ac7439c72151c8c6183e76923fe3299301414d0c25a2f06a2257db3839e7df0ec964773f6e4c4ac7ff3b48c444237166dd46ba8ff443a5410dc670cb486672fdbe7c9dfafb75b4fea83af3a204fe2a7dfa86bd20122b4f3d2646cbeecb8f7be8"
	read := func() *EncryptedKey {
		p, err := Read(readerFromHex(encryptedKeyHex))
		if err != nil {
			t.Fatal(err)
		}
		return p.(*EncryptedKey)
	}
	stub := func(decrypter crypto.Decrypter) *PrivateKey {
		return &PrivateKey{
			PublicKey: PublicKey{
				KeyId:      0x2a67d68660df41c7,
				PubKeyAlgo: PubKeyAlgoRSA,
				PublicKey:  &encryptedKeyRSAPriv.PublicKey,
			},
			PrivateKey: decrypter,
			s2kParams:  gnuDummyS2K(t),
		}
	}

	if err := read().Decrypt(stub(&rsaDecrypter{rsaPrivateKey: encryptedKeyRSAPriv}), nil); err != nil {
		t.Errorf("error from Decrypt with a Decrypter on a stub key: %s", err)
	}

	otherKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	wrong := &rsaDecrypter{rsaPrivateKey: otherKey}
	err = read().Decrypt(stub(wrong), nil)
	var keyInvalid errors.KeyInvalidError
	if !stderrors.As(err, &keyInvalid) {
		t.Errorf("expected a KeyInvalidError for a Decrypter of another key, got %v", err)
	}
	if wrong.decryptCount != 0 {
		t.Error("Decrypt called on a Decrypter of another key")
	}
}

// nilPublicKeyExchanger is a key exchanger that cannot report its public
// key, e.g. a token whose card was removed.
type nilPublicKeyExchanger struct{ goecdh.KeyExchanger }

func (nilPublicKeyExchanger) PublicKey() *goecdh.PublicKey { return nil }

func TestKeyExchangerErrors(t *testing.T) {
	config := &Config{AEADConfig: &AEADConfig{}}
	sessionKey := make([]byte, 16)
	encrypt := func(key *PrivateKey, v6 bool) *EncryptedKey {
		buf := new(bytes.Buffer)
		if err := SerializeEncryptedKeyAEAD(buf, &key.PublicKey, CipherAES128, v6, sessionKey, config); err != nil {
			t.Fatal(err)
		}
		p, err := Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		return p.(*EncryptedKey)
	}

	kdf := ecdh.KDF{Hash: algorithm.SHA256, Cipher: algorithm.AES128}
	ecdhKey, err := ecdh.GenerateKey(rand.Reader, ecc.NewCurve25519(), kdf)
	if err != nil {
		t.Fatal(err)
	}
	legacy := NewECDHPrivateKey(time.Now(), ecdhKey)
	x25519Key, err := x25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	v6 := NewX25519PrivateKey(time.Now(), x25519Key)
	if err := v6.UpgradeToV6(); err != nil {
		t.Fatal(err)
	}

	other, _ := goecdh.X25519().GenerateKey(rand.Reader)
	for _, tc := range []struct {
		name string
		key  *PrivateKey
		v6   bool
	}{{"ECDH", legacy, false}, {"X25519", v6, true}} {
		t.Run(tc.name, func(t *testing.T) {
			// Both paths report a token of another key the same way.
			priv := &PrivateKey{PublicKey: tc.key.PublicKey, PrivateKey: other}
			err := encrypt(tc.key, tc.v6).Decrypt(priv, config)
			var keyInvalid errors.KeyInvalidError
			if !stderrors.As(err, &keyInvalid) {
				t.Errorf("expected a KeyInvalidError for another key, got %v", err)
			}

			// A key exchanger without a public key gives an error, not a panic.
			priv = &PrivateKey{PublicKey: tc.key.PublicKey, PrivateKey: nilPublicKeyExchanger{other}}
			if err := encrypt(tc.key, tc.v6).Decrypt(priv, config); err == nil {
				t.Error("expected an error for a key exchanger without a public key")
			}
		})
	}

	// A stub key of an algorithm without external key support stays a
	// dummy key, whatever is attached to it.
	x448Key, err := x448.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x448Priv := NewX448PrivateKey(time.Now(), x448Key)
	if err := x448Priv.UpgradeToV6(); err != nil {
		t.Fatal(err)
	}
	stub := &PrivateKey{PublicKey: x448Priv.PublicKey, PrivateKey: other, s2kParams: gnuDummyS2K(t)}
	err = encrypt(x448Priv, true).Decrypt(stub, config)
	var dummy errors.ErrDummyPrivateKey
	if !stderrors.As(err, &dummy) {
		t.Errorf("expected ErrDummyPrivateKey for an X448 stub key, got %v", err)
	}
}

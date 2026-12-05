package x25519

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"testing"
)

func TestGenerate(t *testing.T) {
	privateKey, err := GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if len(privateKey.Secret) != KeySize {
		t.Fatal("key has the wrong size")
	}
	if len(privateKey.PublicKey.Point) != KeySize {
		t.Fatal("key has the wrong size")
	}
}

func TestValidate(t *testing.T) {
	privateKey, err := GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	err = Validate(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	privateKey.PublicKey.Point[0] = privateKey.PublicKey.Point[0] + byte(1)
	err = Validate(privateKey)
	if err == nil {
		t.Fatal("validation failed")
	}
}

func TestEncryptDecrypt(t *testing.T) {
	sessionKey := []byte("session.........")
	privateKey, err := GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	ephemeralPublic, ctxt, err := Encrypt(rand.Reader, &privateKey.PublicKey, sessionKey)
	if err != nil {
		t.Errorf("error encrypting: %s", err)
	}

	sessionKeyAfter, err := Decrypt(privateKey, ephemeralPublic, ctxt)
	if err != nil {
		t.Errorf("error decrypting: %s", err)
	}

	if !bytes.Equal(sessionKeyAfter, sessionKey) {
		t.Errorf("decryption failed, got: %x, want: %x", sessionKeyAfter, sessionKey)
	}
}

// tokenKeyExchanger hides a crypto/ecdh key behind ecdh.KeyExchanger, like
// a key kept in a hardware token. If secret is set, ECDH returns it instead.
type tokenKeyExchanger struct {
	ecdh.KeyExchanger
	secret []byte
}

func (k *tokenKeyExchanger) ECDH(remote *ecdh.PublicKey) ([]byte, error) {
	if k.secret != nil {
		return k.secret, nil
	}
	return k.KeyExchanger.ECDH(remote)
}

func TestDecryptWithKeyExchanger(t *testing.T) {
	priv, err := GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	stdPriv, err := ecdh.X25519().NewPrivateKey(priv.Secret)
	if err != nil {
		t.Fatal(err)
	}
	sessionKey := make([]byte, 32)
	_, _ = rand.Read(sessionKey)
	ephemeral, ciphertext, err := Encrypt(rand.Reader, &priv.PublicKey, sessionKey)
	if err != nil {
		t.Fatal(err)
	}

	got, err := DecryptWithKeyExchanger(&tokenKeyExchanger{KeyExchanger: stdPriv}, &priv.PublicKey, ephemeral, ciphertext)
	if err != nil {
		t.Fatalf("error in DecryptWithKeyExchanger: %s", err)
	}
	if !bytes.Equal(got, sessionKey) {
		t.Errorf("got %x, want %x", got, sessionKey)
	}

	other, _ := ecdh.X25519().GenerateKey(rand.Reader)
	p256, _ := ecdh.P256().GenerateKey(rand.Reader)
	for name, kx := range map[string]ecdh.KeyExchanger{
		"other key":         other,
		"other curve":       p256,
		"all-zero secret":   &tokenKeyExchanger{KeyExchanger: stdPriv, secret: make([]byte, KeySize)},
		"wrong-size secret": &tokenKeyExchanger{KeyExchanger: stdPriv, secret: bytes.Repeat([]byte{1}, KeySize-1)},
	} {
		if _, err := DecryptWithKeyExchanger(kx, &priv.PublicKey, ephemeral, ciphertext); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	if _, err := DecryptWithKeyExchanger(stdPriv, &priv.PublicKey, ephemeral[1:], ciphertext); err == nil {
		t.Error("expected an error for a short ephemeral key")
	}
}

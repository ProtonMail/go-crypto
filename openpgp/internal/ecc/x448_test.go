package ecc

import (
	"crypto/rand"
	"testing"
)

// Low-order X448 points: u = 0 and u = 1 give an all-zero shared secret.
var x448LowOrderPoints = [][]byte{
	make([]byte, 56),
	append([]byte{1}, make([]byte, 55)...),
}

func TestX448EncapsRejectsLowOrderPoints(t *testing.T) {
	c := NewX448()
	for _, point := range x448LowOrderPoints {
		if _, _, err := c.Encaps(rand.Reader, point); err == nil {
			t.Errorf("Encaps accepted low-order point %x", point[:1])
		}
	}
}

func TestX448DecapsRejectsLowOrderPoints(t *testing.T) {
	c := NewX448()
	_, secret, err := c.GenerateECDH(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, point := range x448LowOrderPoints {
		if _, err := c.Decaps(point, secret); err == nil {
			t.Errorf("Decaps accepted low-order point %x", point[:1])
		}
	}
}

func TestX448EncapsDecaps(t *testing.T) {
	c := NewX448()
	point, secret, err := c.GenerateECDH(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ephemeral, sharedSecret, err := c.Encaps(rand.Reader, point)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Decaps(ephemeral, secret)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(sharedSecret) {
		t.Error("shared secrets differ")
	}
}

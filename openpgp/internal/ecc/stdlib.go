package ecc

import (
	goecdh "crypto/ecdh"
	"crypto/elliptic"
)

// StdlibCurve returns the crypto/ecdh curve that performs the same key
// agreement as c, or nil if crypto/ecdh does not support the curve
// (brainpool, secp256k1 and X448).
func StdlibCurve(c ECDHCurve) goecdh.Curve {
	switch curve := c.(type) {
	case *curve25519:
		return goecdh.X25519()
	case *genericCurve:
		switch curve.Curve {
		case elliptic.P256():
			return goecdh.P256()
		case elliptic.P384():
			return goecdh.P384()
		case elliptic.P521():
			return goecdh.P521()
		}
	}
	return nil
}

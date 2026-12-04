package openpgp

import (
	"bytes"
	"hash"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// Third-party certifications whose signature version differs from the version
// of the certified key must hash the key according to the signature version
// (RFC 9580, section 5.2.4): 0x99 and a two-octet length for v4 signatures,
// 0x9B and a four-octet length for v6 signatures.

// TestCrossVersionUserIdCertificationInterop checks certifications made by
// another implementation (Sequoia sq 1.5.1, throwaway keys).
func TestCrossVersionUserIdCertificationInterop(t *testing.T) {
	tests := []struct {
		name       string
		certifier  string
		target     string
		keyVersion int
		sigVersion int
	}{
		{"v4 certification on v4 key", crossVersionCertifierV4, crossVersionV4OnV4, 4, 4},
		{"v4 certification on v6 key", crossVersionCertifierV4, crossVersionV4OnV6, 6, 4},
		{"v6 certification on v4 key", crossVersionCertifierV6, crossVersionV6OnV4, 4, 6},
		{"v6 certification on v6 key", crossVersionCertifierV6, crossVersionV6OnV6, 6, 6},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			certifier := readSingleEntity(t, tt.certifier)
			target := readSingleEntity(t, tt.target)
			if target.PrimaryKey.Version != tt.keyVersion {
				t.Fatalf("target key version = %d, want %d", target.PrimaryKey.Version, tt.keyVersion)
			}
			id, sig := findThirdPartyCertification(t, target, certifier)
			if sig.Version != tt.sigVersion {
				t.Fatalf("certification version = %d, want %d", sig.Version, tt.sigVersion)
			}
			if err := target.PrimaryKey.VerifyUserIdHashTag(id, sig); err != nil {
				t.Errorf("VerifyUserIdHashTag: %v", err)
			}
			if err := certifier.PrimaryKey.VerifyUserIdSignature(id, target.PrimaryKey, sig); err != nil {
				t.Errorf("VerifyUserIdSignature: %v", err)
			}
		})
	}
}

// TestCrossVersionSignIdentity checks that certifications made by this
// library are framed per RFC 9580, independently of the library's own
// framing code, so that other implementations accept them.
func TestCrossVersionSignIdentity(t *testing.T) {
	v4 := &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA}
	v6 := &packet.Config{Algorithm: packet.PubKeyAlgoEd25519, V6Keys: true}
	tests := []struct {
		name         string
		signerConfig *packet.Config
		targetConfig *packet.Config
		keyVersion   int
		sigVersion   int
	}{
		{"v4 certification on v4 key", v4, v4, 4, 4},
		{"v4 certification on v6 key", v4, v6, 6, 4},
		{"v6 certification on v4 key", v6, v4, 4, 6},
		{"v6 certification on v6 key", v6, v6, 6, 6},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			signer, err := NewEntity("signer", "", "signer@example.invalid", tt.signerConfig)
			if err != nil {
				t.Fatal(err)
			}
			target, err := NewEntity("target", "", "target@example.invalid", tt.targetConfig)
			if err != nil {
				t.Fatal(err)
			}
			const id = "target <target@example.invalid>"
			if err := target.SignIdentity(id, signer, tt.signerConfig); err != nil {
				t.Fatal(err)
			}
			sigs := target.Identities[id].Signatures
			sig := sigs[len(sigs)-1]
			if target.PrimaryKey.Version != tt.keyVersion || sig.Version != tt.sigVersion {
				t.Fatalf("key version %d, signature version %d; want %d, %d",
					target.PrimaryKey.Version, sig.Version, tt.keyVersion, tt.sigVersion)
			}
			if err := signer.PrimaryKey.VerifyUserIdSignature(id, target.PrimaryKey, sig); err != nil {
				t.Errorf("VerifyUserIdSignature: %v", err)
			}
			h := rfc9580UserIdHash(t, sig, target.PrimaryKey, id)
			if err := signer.PrimaryKey.VerifySignature(h, sig); err != nil {
				t.Errorf("signature does not verify over the RFC 9580 framed hash: %v", err)
			}
		})
	}
}

func readSingleEntity(t *testing.T, armored string) *Entity {
	t.Helper()
	el, err := ReadArmoredKeyRing(strings.NewReader(armored))
	if err != nil {
		t.Fatal(err)
	}
	if len(el) != 1 {
		t.Fatalf("got %d entities, want 1", len(el))
	}
	return el[0]
}

func findThirdPartyCertification(t *testing.T, target, certifier *Entity) (string, *packet.Signature) {
	t.Helper()
	for id, ident := range target.Identities {
		for _, sig := range ident.Signatures {
			if sig.IssuerKeyId != nil && *sig.IssuerKeyId == certifier.PrimaryKey.KeyId {
				return id, sig
			}
		}
	}
	t.Fatal("no certification by the certifier found")
	return "", nil
}

// rfc9580UserIdHash hashes key and id for sig as specified in RFC 9580,
// section 5.2.4, without using the library's key framing code.
func rfc9580UserIdHash(t *testing.T, sig *packet.Signature, key *packet.PublicKey, id string) hash.Hash {
	t.Helper()
	var buf bytes.Buffer
	if err := key.Serialize(&buf); err != nil {
		t.Fatal(err)
	}
	op, err := packet.NewOpaqueReader(&buf).Next()
	if err != nil {
		t.Fatal(err)
	}
	body := op.Contents
	h, err := sig.PrepareVerify()
	if err != nil {
		t.Fatal(err)
	}
	if sig.Version == 6 {
		h.Write([]byte{0x9b, byte(len(body) >> 24), byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))})
	} else {
		h.Write([]byte{0x99, byte(len(body) >> 8), byte(len(body))})
	}
	h.Write(body)
	h.Write([]byte{0xb4, byte(len(id) >> 24), byte(len(id) >> 16), byte(len(id) >> 8), byte(len(id))})
	h.Write([]byte(id))
	return h
}

// Throwaway keys and certifications generated with Sequoia sq 1.5.1.

const crossVersionCertifierV4 = `-----BEGIN PGP PUBLIC KEY BLOCK-----
Comment: A7E1 6608 4D35 FC88 6D88  51CC CC10 0E83 DA55 DD78
Comment: certv4 <certv4@example.invalid>

xjMEaxITHxYJKwYBBAHaRw8BAQdAWSi2JrsRvHbcndOh62qkFwa/5hawoVBbbrRQ
f7ZKPS/CwBEEHxYKAIMFgmsSEx8FiQWkj70DCwkHCRDMEA6D2lXdeEcUAAAAAAAe
ACBzYWx0QG5vdGF0aW9ucy5zZXF1b2lhLXBncC5vcmfQUleqFgV5TzeG/t/TIeeO
Sz6kn6z1wqkAkDtELl+F4QMVCggCmwECHgkWIQSn4WYITTX8iG2IUczMEA6D2lXd
eAAAVUQBAOAJFI5rHelXznuHPdaxPNzEmGzvQQugYKi1znJgMZAKAQCKAgAOZGBl
kHVozNMWLWPyhtExC+NMJbDVu/sAjTvRDM0fY2VydHY0IDxjZXJ0djRAZXhhbXBs
ZS5pbnZhbGlkPsLAFAQTFgoAhgWCaxITHwWJBaSPvQMLCQcJEMwQDoPaVd14RxQA
AAAAAB4AIHNhbHRAbm90YXRpb25zLnNlcXVvaWEtcGdwLm9yZ9hwXKNaUpMPBkjG
TKd/Ajm8a4BrVFvl0iAhU43ctO1+AxUKCAKZAQKbAQIeCRYhBKfhZghNNfyIbYhR
zMwQDoPaVd14AADDfQD/ZSqw2ODPPzradgGdMzJwC3fagtSLcXs8vR3kY1EYq+wA
/3U6ONLkp/yazRot882eev6t90cr1QKrorypbY6kApcBzjMEaxITHxYJKwYBBAHa
Rw8BAQdAjiNB4wD8MhD7xb178IwZ/tILWMfxrdwg8z3qEYtrpiHCwMUEGBYKATcF
gmsSEx8FiQWkj70JEMwQDoPaVd14RxQAAAAAAB4AIHNhbHRAbm90YXRpb25zLnNl
cXVvaWEtcGdwLm9yZxB3Fvc1oVdT2FIaq1uX70/55eS7zqmd+yOx9PkwoccvApsC
vqAEGRYKAG8FgmsSEx8JEETm01ickyVaRxQAAAAAAB4AIHNhbHRAbm90YXRpb25z
LnNlcXVvaWEtcGdwLm9yZ+23h7h7WC7D8wpd1MUC36v5ixgbLSMhq7vUqG6b9BEr
FiEESHTdtxWwoR6RYbKKRObTWJyTJVoAAHTXAPwJoRKZHyVbjkzBYNjP9uAjHbUr
Z8xnYvmpAyRxvZcaxQEAloAoteYUA5CsIFMS/LLGYfBVDocJzx4Ao4mM8V1dcwUW
IQSn4WYITTX8iG2IUczMEA6D2lXdeAAAKIEA/1kupGUxFR+1/zmv8tjF+cSmqYHU
luZUHgDaWpmDBbpZAP47LjqO5o4RUbfEN1RgC52qjtbNWXAyZMEPq2OdzefgDM4z
BGsSEx8WCSsGAQQB2kcPAQEHQMtuzc7iipWy0lWHGrVFUdpPJ8ZdKQTu9ad46aDl
/6f4wsDFBBgWCgE3BYJrEhMfBYkFpI+9CRDMEA6D2lXdeEcUAAAAAAAeACBzYWx0
QG5vdGF0aW9ucy5zZXF1b2lhLXBncC5vcmd8rgBZL3s9OtKwzfKwCZWlMK3Shjlv
kKKe0t6kIHYuLwKbIL6gBBkWCgBvBYJrEhMfCRB9eg0dy1sVj0cUAAAAAAAeACBz
YWx0QG5vdGF0aW9ucy5zZXF1b2lhLXBncC5vcmds31t6EWTx3T8SITfvpHAbCZ9x
y/eDhVZH52lVJZbGQhYhBAVnOLjbKDLFh6AM+316DR3LWxWPAADRsgD9Fd8DaV2h
cPm5L2vAS8rsKEQRhsi8ielTBqKhUSIr0JsA/RM4DV6Mhaer5731PmPqkP8wjuDt
zJAgUlUPbiDylrQNFiEEp+FmCE01/IhtiFHMzBAOg9pV3XgAAE4oAPsHpRvlmuPL
lrmX+xoifT0ju8DqR/8AXhZLtbgvSbQe7AEAxPlp1wZmrtNDghpklwOVclFKBS2h
Ve2ruE7SJIleKgnOOARrEhMfEgorBgEEAZdVAQUBAQdAPtL/MiF5AOmcixwDLwhG
M6yWwBrh21NC1O5hwnVAQEADAQgHwsAGBBgWCgB4BYJrEhMfBYkFpI+9CRDMEA6D
2lXdeEcUAAAAAAAeACBzYWx0QG5vdGF0aW9ucy5zZXF1b2lhLXBncC5vcmc+jFo5
B6sTJrNsjyXeTV8F2tT/ygqiN3QoR4E+BrgANQKbDBYhBKfhZghNNfyIbYhRzMwQ
DoPaVd14AAAWagD/bbiIstlXFCjmmUyoaz79MrmVQzuXsU3s28BpHQl5FGAA/2H4
Pbb8gCSI5rkwEneDRi1XFz293BQqqdc5Sdh41rcP
=L6w+
-----END PGP PUBLIC KEY BLOCK-----`

const crossVersionCertifierV6 = `-----BEGIN PGP PUBLIC KEY BLOCK-----
Comment: 0539 6382 0EA5 256C 4B05 3179 20C8 89F0  A7B6 0A90 AF90 6CC4 F647 A15F E9AA 3FA0
Comment: certv6 <certv6@example.invalid>

xioGaxITHxsAAAAg96xyycipF+X5nmUJo2g2f22hcT/9tQvsN5dRjD7ASH7CrAYf
GwoAAAA9BYJrEhMfBYkFpI+9AwsJBwMVCggCmwECHgkiIQYFOWOCDqUlbEsFMXkg
yInwp7YKkK+QbMT2R6Ff6ao/oAAAAABPriAe4oZ9fPS1ly9VNt/w7R2AVURg7Ul5
iTWwRbWOPdZCo3ImjRdCRN4YWjSn7CIKP5Mm6BHh6qukaGZJL3+C1G6X5su8nv38
WSfY3LD2prx/oA7xYXpjBKQz0c1z+a8cBQfNH2NlcnR2NiA8Y2VydHY2QGV4YW1w
bGUuaW52YWxpZD7CrwYTGwoAAABABYJrEhMfBYkFpI+9AwsJBwMVCggCmQECmwEC
HgkiIQYFOWOCDqUlbEsFMXkgyInwp7YKkK+QbMT2R6Ff6ao/oAAAAACqnyAKW4MR
F35KbjOyx5dBPU2c8Ej62FcJ1AfX2S6aZfawKmEd23s+ZzFDh6OXrDaS+X3l4JAN
EYrUH6z4clb3juoXsuimIOGWSMfsI96UJExHEURFU1hwmPkrmIsGZcwKUAXOKgZr
EhMfGQAAACBlJ8vjQC4Nv65HCa0daC580Wf6lLwNM9vPvDm3P4hUEsKhBhgbCgAA
ADIFgmsSEx8FiQWkj70CmwwiIQYFOWOCDqUlbEsFMXkgyInwp7YKkK+QbMT2R6Ff
6ao/oAAAAADt/iBirJw/YONuGyMtVdav76m9t6LNEccFptYF7lSnK4JHY03gzJOR
WQASqEN2rSIWSWJCR+LcViGTPnMcrJd9VRSnArvxYRXBB4a8YU3vAREqZD0LZZLf
VrdGHLmuW6p6uA/OKgZrEhMfGwAAACA9kxrHSu8defgry4aOj/UV6JIs5dfniUyI
pQUwrKBPxMLAewYYGwoAAADMBYJrEhMfBYkFpI+9ApsgmaAGGRsKAAAAKQWCaxIT
HyIhBh2D7DQeMy7+dkE8vit/GwQk4iaCox4NEtzZj/oh0762AAAAAF/eILGFuBX+
Ys2rGitsdKv4bKIasirRSq4CAQ8km1PvVjWGsKKQnjMWMbYKR4yqWC2a6K+FdVer
rfsDd/8dxF1uGCQ3C1Y64czRtFwM4jAf67kW1NJIz5+PXsE5ZvFlHeBnCSIhBgU5
Y4IOpSVsSwUxeSDIifCntgqQr5BsxPZHoV/pqj+gAAAAAN3mIJCo4Fmu3ytxpJy3
eXKkf9roFKs+ES1ApxwMPEdReurUb+RY0aLRlWzTL+gmwTliai3FrPE0smjkCWNV
GX9frrqLJNqUSCNBQxDp4+RCVx4/39fgirLnAaDB92bIe0DBC84qBmsSEx8bAAAA
IOjoqTSS8BVgnfhXl9VK5onYv1PDUIr7N4iRkrr/httswsB7BhgbCgAAAMwFgmsS
Ex8FiQWkj70CmwKZoAYZGwoAAAApBYJrEhMfIiEGiroWBUYYRY0a6HD0xIqHBC9L
oyJCGzAleabTBdPHGfgAAAAA8W8gDfNGSG0vXzNQFrzaNrb9abt5bPpjwk8qwu/D
Hh+c80ERc8fTirgrU4QsKy2KACc1PH8XBrpm+xwAcb7pJS5iU/Nhwly1kFQe86Cf
jzhOiDOeaX2IDYwGRKB+I0COhnEHIiEGBTljgg6lJWxLBTF5IMiJ8Ke2CpCvkGzE
9kehX+mqP6AAAAAAJDMg1w4mQFMsN72JUno2gUo8oO+/uFMw0UBoDS7Ux8Z4BwVx
LMJjGycv/Eb6YZjlkIjKiAmqV41PKIffIFwU76uEcGYrUFB39agphVty1NuEDa8u
peQti0WIFxj+ILfIO4gN
-----END PGP PUBLIC KEY BLOCK-----`

const crossVersionV4OnV4 = `-----BEGIN PGP PUBLIC KEY BLOCK-----

xjMEaxITHxYJKwYBBAHaRw8BAQdAytGuXpMzBfi9/7AfpcF+e/EnWUjY+CgdtE63
uZjOe63CwBEEHxYKAIMFgmsSEx8FiQWkj70DCwkHCRBYjYP0YRGB40cUAAAAAAAe
ACBzYWx0QG5vdGF0aW9ucy5zZXF1b2lhLXBncC5vcmeB+gmKuhW9Gxti4MVW0BZU
B0TrHe+jEe6ljOVPALZhewMVCggCmwECHgkWIQTpnhjyr+Z9dDjQGoJYjYP0YRGB
4wAAoa4BANbmkAzBtxqREoYw8KTcYJ+dJJHYrXVBktIV0sFbXh03APwIeV5fJUwd
Ed8bSzVz/ZEOJw8ifBfxiaG5dLWJqLvdAs0jdGFyZ2V0djQgPHRhcmdldHY0QGV4
YW1wbGUuaW52YWxpZD7CwBQEExYKAIYFgmsSEx8FiQWkj70DCwkHCRBYjYP0YRGB
40cUAAAAAAAeACBzYWx0QG5vdGF0aW9ucy5zZXF1b2lhLXBncC5vcmdUW31I0Y0R
1+PHi14tePdpL9UImKO1InrplVESorDdAgMVCggCmQECmwECHgkWIQTpnhjyr+Z9
dDjQGoJYjYP0YRGB4wAAX/UBAJFTb7HWsYEJr0QyoXxxGhXNAiIb9pfPwU3d0/ic
1lLYAQDmzJGiRag1JOrE4e6V3DAUWkT8baLF9rIFMNhBGMNDBMLAAwQQFgoAdQWC
axITHwWDEs80dgkQzBAOg9pV3XhHFAAAAAAAHgAgc2FsdEBub3RhdGlvbnMuc2Vx
dW9pYS1wZ3Aub3JnGZlt/NgIWEAwpGGs3aiJYw5YwhVo1i5OKaJmOdwkS5oWIQSn
4WYITTX8iG2IUczMEA6D2lXdeAAAhVwA/AxtzjUl/GQZLss1ziy0byKdDBhHXX51
WPYLVwawZ1iYAP9te4k7/27j7Ifkvn/4tABay0zVWGuB1XvGm0ot/WWBB84zBGsS
Ex8WCSsGAQQB2kcPAQEHQKi/mA2z3tet4HA7SgPB+MqLBKPzuOfGiGI6Qd1qtDt9
wsDFBBgWCgE3BYJrEhMfBYkFpI+9CRBYjYP0YRGB40cUAAAAAAAeACBzYWx0QG5v
dGF0aW9ucy5zZXF1b2lhLXBncC5vcmdFKFYiy1/wYhTawztL//uCVpeXEDpCPIwu
lHFnSU37MQKbIL6gBBkWCgBvBYJrEhMfCRArPF9BTdtb1EcUAAAAAAAeACBzYWx0
QG5vdGF0aW9ucy5zZXF1b2lhLXBncC5vcmfGgCHCi1h1BxJAI0Yh7Dg0C0ym1Q6Q
/DZJcoqHLcOE4BYhBHIl8voVYuG+sm73Sys8X0FN21vUAAAr7gEA5lZBIv4X6jTa
QfliD9KuAdV7aMvpy/2yLyxrR4VRhtcA/2/KKR659/SvjtKzUlggsmyAl9ULdFPM
XsdWeh8mDGAOFiEE6Z4Y8q/mfXQ40BqCWI2D9GERgeMAACYcAQDh2zcZG3jysPvm
AwrpLv6i345I00dVvpdEwWrdtwmMXgEAyizn76c4Tm5g+aTTehf8JbeQ2Cjy4tuc
5emCFGEwywrOMwRrEhMfFgkrBgEEAdpHDwEBB0DN0DmdIK7NG/Ko4NIBRcaiNZX5
w0hR9jYl2LX9mRD0+cLAxQQYFgoBNwWCaxITHwWJBaSPvQkQWI2D9GERgeNHFAAA
AAAAHgAgc2FsdEBub3RhdGlvbnMuc2VxdW9pYS1wZ3Aub3Jn5IycKB3ZQ9RJBA5J
k8DAyhDtsd/ipAvZXwqg6IvFaWoCmwK+oAQZFgoAbwWCaxITHwkQpApUTAafFG9H
FAAAAAAAHgAgc2FsdEBub3RhdGlvbnMuc2VxdW9pYS1wZ3Aub3JnPzDqZxtPAEqU
qT/hFFtbBV/vrfLjhXwVXtOeD3BTKk0WIQTegZaphwr3pLRsWqakClRMBp8UbwAA
BvkA/j0YsmmrWDR6/OJM2yB9GtTv3a6opAGAOcTFqq+Lqe2kAP9ZcL9MspzwDSIB
lvWU+JKO9f0S3zYl2raZWuNgaSmWBRYhBOmeGPKv5n10ONAagliNg/RhEYHjAAAg
TgEAzq065JSV88gT8GMIpGtZ/Vk+fXWtFm8/w1Jnr2A8iK4BAP6cJcLMDZm17fjv
hBw2W+YuRRjQueVCdl1JapmsKZwEzjgEaxITHxIKKwYBBAGXVQEFAQEHQO7V5zLU
RPqfH0xyjF+Tnu4Z49E6HAX9dc3KwyJM+ZZ0AwEIB8LABgQYFgoAeAWCaxITHwWJ
BaSPvQkQWI2D9GERgeNHFAAAAAAAHgAgc2FsdEBub3RhdGlvbnMuc2VxdW9pYS1w
Z3Aub3JnsH6SzIJpL3URe4Kh3Rs/JMKY+Ib1RrdyxuaiAKZYNcoCmwwWIQTpnhjy
r+Z9dDjQGoJYjYP0YRGB4wAAoaEA/A1wu1vw+/SXvg9hBTIZTUdNIxmmPQKDt3a8
ULgAsRY2AQDO884cSQa3kSDaKeHb4fEH1tM4fI4dQl+VBCnV2CeXDw==
=engK
-----END PGP PUBLIC KEY BLOCK-----`

const crossVersionV4OnV6 = `-----BEGIN PGP PUBLIC KEY BLOCK-----

xioGaxITHxsAAAAgomArGXIx18IOSW8hphR/r9jlOkCLJlurdM+KyQRe81nCrAYf
GwoAAAA9BYJrEhMfBYkFpI+9AwsJBwMVCggCmwECHgkiIQbOQ0yZS9b+g2eXc53n
cbQ2K0RmTUe6lNq7qw8Mh5koOQAAAAB6KSDZuHQGo1y5qekgW17sT3swVgZHc+ty
LAgtVVbvjMgOnOqNXyGV+DlV/yYuj3zEjZhXEx7RIXrixUQN5Cpm8cOCZaJlMo8N
daaz4C2zZM4ANqqEwR62XMau56x+YxKewAjNI3RhcmdldHY2IDx0YXJnZXR2NkBl
eGFtcGxlLmludmFsaWQ+wq8GExsKAAAAQAWCaxITHwWJBaSPvQMLCQcDFQoIApkB
ApsBAh4JIiEGzkNMmUvW/oNnl3Od53G0NitEZk1HupTau6sPDIeZKDkAAAAAxQ0g
6anQPk2gkWXKUvLNPsPTSp2iltmrynb4Q52aH8+M4g/GqUtJAjdRpEws+YH7lzM5
ZGFCcEXFInhcBmtYcv8dlO9qmCCvNRQ/he5KrQgyPIecioYB4fPy0cDV5+wmKiAO
wsADBBAWCgB1BYJrEhMfBYMSzzR2CRDMEA6D2lXdeEcUAAAAAAAeACBzYWx0QG5v
dGF0aW9ucy5zZXF1b2lhLXBncC5vcme8ARa4ohtGth+w4MKo05GZMIBBSqKNxvQL
74Ej68S3qRYhBKfhZghNNfyIbYhRzMwQDoPaVd14AADK5AEA6JNGpXGx72cIFcRh
HeyOc9tW4nF/wbrmYPYDEVe4J4MBAOm8VEOCAb3UTZ3xcD4azB2pqodgobhKqQwX
1PkoXtgIzioGaxITHxkAAAAgUlBArdvLN0uH4fAhs14SwqiUp//omsYgJj3e7TbU
OUbCoQYYGwoAAAAyBYJrEhMfBYkFpI+9ApsMIiEGzkNMmUvW/oNnl3Od53G0NitE
Zk1HupTau6sPDIeZKDkAAAAAV38g3qzgCrlXqMsxlBC3sxzL7eb9D1a710cbwstp
jUsSb1zMG1/7gF2XUGe9cU4lLkDD/G4uNHIZVtcjOWpf45HhsxWaaLeKaX2XN7iH
d+bZkoTTKsr9JRZM9ZsS0Y4N9qAJzioGaxITHxsAAAAgTMVhmIxtDDLGwDwJoJUy
Eb6tDgZfDo+5NekodHkpZYjCwHsGGBsKAAAAzAWCaxITHwWJBaSPvQKbApmgBhkb
CgAAACkFgmsSEx8iIQYSXvS4ZOXWM01lkqciE1mQlgnGoPkrlhzwKV2MuOaxuQAA
AAA7DCB/QK+lirNlgtcStOvpdAfZ4BecaocOTJVhQH5os6axotIw3fXdlftxg2Cb
04buQDyRDAx3fPUPJKkPRzbDz8QCPebjgJCIbbfjNL2D/CpCoGSL3duYpCyAinb5
twukAwgiIQbOQ0yZS9b+g2eXc53ncbQ2K0RmTUe6lNq7qw8Mh5koOQAAAABKYSCo
9cS0AfPkMqK8PIIqfCoNL3BCxWP6IJCVrIg0W5fV/oJm7l9JjRv13AgLpxAvRYcN
0dtpGeQM/g+Ys7Yj0gaclhXYya9J2nzi8xXVPuZ0rsJBkS4oCHpGizghX0x0BgvO
KgZrEhMfGwAAACBqrqr7oE/wBQfr9FVPSTcw9QiZVjutCtcHdttKwtHJv8LAewYY
GwoAAADMBYJrEhMfBYkFpI+9ApsgmaAGGRsKAAAAKQWCaxITHyIhBq3X7MxXrvSF
wNAwO/2HC1CYO1lRAXqtHYyCiaUy5yrCAAAAAPIxIKm99fDNrBxe48vWcSewlR3O
g+1y20uYnFHK923OqO2BVmMPU6mQujH4UfePf1q2QRsd3HpTSvIMi4UR3V8y2kIm
gz9Ogkod4H7S4CzIQR2Z8CMOYsmtygpM3nw+6/ktDSIhBs5DTJlL1v6DZ5dznedx
tDYrRGZNR7qU2rurDwyHmSg5AAAAAFAPIJeJX2sYj1Lni0OLSkwE3yS8Mx7r4gzI
pGpzkq+Ew7cS0wUrW5TPkB+ubJdeHO4w+ksC5G17L2rLzDVnQ1hMBIZB3ifbul+r
YoBhIKyrWCglnCfWxZMgNvkvZsdsPXVnCg==
=0lq8
-----END PGP PUBLIC KEY BLOCK-----`

const crossVersionV6OnV4 = `-----BEGIN PGP PUBLIC KEY BLOCK-----

xjMEaxITHxYJKwYBBAHaRw8BAQdAytGuXpMzBfi9/7AfpcF+e/EnWUjY+CgdtE63
uZjOe63CwBEEHxYKAIMFgmsSEx8FiQWkj70DCwkHCRBYjYP0YRGB40cUAAAAAAAe
ACBzYWx0QG5vdGF0aW9ucy5zZXF1b2lhLXBncC5vcmeB+gmKuhW9Gxti4MVW0BZU
B0TrHe+jEe6ljOVPALZhewMVCggCmwECHgkWIQTpnhjyr+Z9dDjQGoJYjYP0YRGB
4wAAoa4BANbmkAzBtxqREoYw8KTcYJ+dJJHYrXVBktIV0sFbXh03APwIeV5fJUwd
Ed8bSzVz/ZEOJw8ifBfxiaG5dLWJqLvdAs0jdGFyZ2V0djQgPHRhcmdldHY0QGV4
YW1wbGUuaW52YWxpZD7CwBQEExYKAIYFgmsSEx8FiQWkj70DCwkHCRBYjYP0YRGB
40cUAAAAAAAeACBzYWx0QG5vdGF0aW9ucy5zZXF1b2lhLXBncC5vcmdUW31I0Y0R
1+PHi14tePdpL9UImKO1InrplVESorDdAgMVCggCmQECmwECHgkWIQTpnhjyr+Z9
dDjQGoJYjYP0YRGB4wAAX/UBAJFTb7HWsYEJr0QyoXxxGhXNAiIb9pfPwU3d0/ic
1lLYAQDmzJGiRag1JOrE4e6V3DAUWkT8baLF9rIFMNhBGMNDBMKeBhAbCgAAAC8F
gmsSEx8FgxLPNHYiIQYFOWOCDqUlbEsFMXkgyInwp7YKkK+QbMT2R6Ff6ao/oAAA
AADwByC4q0TfiAjgON/dO650UEUP4Y0v9BlTZcg8z1jKYlHeJLyZpTkZBN5/+eL0
nKeIfvX/eIUfsinribHG5hb3r2DNhiyEKS/uCbL+80k8kYLkcc/lKKAgFrVYUsVE
Lly2QwjOMwRrEhMfFgkrBgEEAdpHDwEBB0Cov5gNs97XreBwO0oDwfjKiwSj87jn
xohiOkHdarQ7fcLAxQQYFgoBNwWCaxITHwWJBaSPvQkQWI2D9GERgeNHFAAAAAAA
HgAgc2FsdEBub3RhdGlvbnMuc2VxdW9pYS1wZ3Aub3JnRShWIstf8GIU2sM7S//7
glaXlxA6QjyMLpRxZ0lN+zECmyC+oAQZFgoAbwWCaxITHwkQKzxfQU3bW9RHFAAA
AAAAHgAgc2FsdEBub3RhdGlvbnMuc2VxdW9pYS1wZ3Aub3JnxoAhwotYdQcSQCNG
Iew4NAtMptUOkPw2SXKKhy3DhOAWIQRyJfL6FWLhvrJu90srPF9BTdtb1AAAK+4B
AOZWQSL+F+o02kH5Yg/SrgHVe2jL6cv9si8sa0eFUYbXAP9vyikeuff0r47Ss1JY
ILJsgJfVC3RTzF7HVnofJgxgDhYhBOmeGPKv5n10ONAagliNg/RhEYHjAAAmHAEA
4ds3GRt48rD75gMK6S7+ot+OSNNHVb6XRMFq3bcJjF4BAMos5++nOE5uYPmk03oX
/CW3kNgo8uLbnOXpghRhMMsKzjMEaxITHxYJKwYBBAHaRw8BAQdAzdA5nSCuzRvy
qODSAUXGojWV+cNIUfY2Jdi1/ZkQ9PnCwMUEGBYKATcFgmsSEx8FiQWkj70JEFiN
g/RhEYHjRxQAAAAAAB4AIHNhbHRAbm90YXRpb25zLnNlcXVvaWEtcGdwLm9yZ+SM
nCgd2UPUSQQOSZPAwMoQ7bHf4qQL2V8KoOiLxWlqApsCvqAEGRYKAG8FgmsSEx8J
EKQKVEwGnxRvRxQAAAAAAB4AIHNhbHRAbm90YXRpb25zLnNlcXVvaWEtcGdwLm9y
Zz8w6mcbTwBKlKk/4RRbWwVf763y44V8FV7Tng9wUypNFiEE3oGWqYcK96S0bFqm
pApUTAafFG8AAAb5AP49GLJpq1g0evziTNsgfRrU792uqKQBgDnExaqvi6ntpAD/
WXC/TLKc8A0iAZb1lPiSjvX9Et82Jdq2mVrjYGkplgUWIQTpnhjyr+Z9dDjQGoJY
jYP0YRGB4wAAIE4BAM6tOuSUlfPIE/BjCKRrWf1ZPn11rRZvP8NSZ69gPIiuAQD+
nCXCzA2Zte3474QcNlvmLkUY0LnlQnZdSWqZrCmcBM44BGsSEx8SCisGAQQBl1UB
BQEBB0Du1ecy1ET6nx9Mcoxfk57uGePROhwF/XXNysMiTPmWdAMBCAfCwAYEGBYK
AHgFgmsSEx8FiQWkj70JEFiNg/RhEYHjRxQAAAAAAB4AIHNhbHRAbm90YXRpb25z
LnNlcXVvaWEtcGdwLm9yZ7B+ksyCaS91EXuCod0bPyTCmPiG9Ua3csbmogCmWDXK
ApsMFiEE6Z4Y8q/mfXQ40BqCWI2D9GERgeMAAKGhAPwNcLtb8Pv0l74PYQUyGU1H
TSMZpj0Cg7d2vFC4ALEWNgEAzvPOHEkGt5Eg2inh2+HxB9bTOHyOHUJflQQp1dgn
lw8=
=IOKZ
-----END PGP PUBLIC KEY BLOCK-----`

const crossVersionV6OnV6 = `-----BEGIN PGP PUBLIC KEY BLOCK-----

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
=KvS/
-----END PGP PUBLIC KEY BLOCK-----`

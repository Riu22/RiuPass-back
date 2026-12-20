package authcrypto_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"

	"riupass/internal/authcrypto"
)

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func randBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRegisterRoundTrip(t *testing.T) {
	pub, priv := newKey(t)
	x, dev := randBytes(t, 32), randBytes(t, 32)

	sig := ed25519.Sign(priv, authcrypto.RegisterMessage("alice", x, pub, dev))
	if err := authcrypto.Verify(pub, authcrypto.RegisterMessage("alice", x, pub, dev), sig); err != nil {
		t.Fatalf("firma valida rechazada: %v", err)
	}
}

func TestTamperedFieldsAreRejected(t *testing.T) {
	pub, priv := newKey(t)
	x, dev := randBytes(t, 32), randBytes(t, 32)
	sig := ed25519.Sign(priv, authcrypto.RegisterMessage("alice", x, pub, dev))

	cases := map[string][]byte{
		"alias":  authcrypto.RegisterMessage("alicf", x, pub, dev),
		"x25519": authcrypto.RegisterMessage("alice", randBytes(t, 32), pub, dev),
		"device": authcrypto.RegisterMessage("alice", x, pub, randBytes(t, 32)),
	}
	for name, msg := range cases {
		if err := authcrypto.Verify(pub, msg, sig); !errors.Is(err, authcrypto.ErrBadSignature) {
			t.Errorf("%s alterado: esperaba ErrBadSignature, obtuve %v", name, err)
		}
	}
}

func TestDomainSeparation(t *testing.T) {
	pub, priv := newKey(t)
	a, b := randBytes(t, 32), randBytes(t, 32)

	// Una firma de login no sirve como certificado de dispositivo ni como registro.
	loginSig := ed25519.Sign(priv, authcrypto.LoginMessage("alice", a, b))
	if authcrypto.Verify(pub, authcrypto.DeviceMessage(a, b), loginSig) == nil {
		t.Error("firma de login aceptada como DeviceMessage")
	}
	if authcrypto.Verify(pub, authcrypto.RegisterMessage("alice", a, a, b), loginSig) == nil {
		t.Error("firma de login aceptada como RegisterMessage")
	}
}

func TestFieldBoundariesAreUnambiguous(t *testing.T) {
	dev := randBytes(t, 32)
	m1 := authcrypto.LoginMessage("ab", []byte("c"), dev)
	m2 := authcrypto.LoginMessage("a", []byte("bc"), dev)
	if bytes.Equal(m1, m2) {
		t.Fatal("codificaciones ambiguas: (ab,c) == (a,bc)")
	}
}

func TestVerifyRejectsBadSizes(t *testing.T) {
	pub, priv := newKey(t)
	msg := []byte("x")
	sig := ed25519.Sign(priv, msg)

	if err := authcrypto.Verify(pub[:31], msg, sig); !errors.Is(err, authcrypto.ErrBadKeySize) {
		t.Errorf("clave corta: %v", err)
	}
	if err := authcrypto.Verify(pub, msg, sig[:63]); !errors.Is(err, authcrypto.ErrBadSignature) {
		t.Errorf("firma corta: %v", err)
	}
	if err := authcrypto.Verify(nil, msg, nil); err == nil {
		t.Error("nil aceptado")
	}
}

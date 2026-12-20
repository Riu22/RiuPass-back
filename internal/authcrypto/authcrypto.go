// Package authcrypto define los mensajes que firma el cliente con su clave de
// identidad Ed25519 y como los verifica el servidor.
//
// El servidor solo ve claves PUBLICAS: nunca firma nada en nombre del usuario.
// Cada mensaje lleva un prefijo de dominio distinto y los campos se codifican
// con longitud, de modo que una firma hecha para un proposito (registro,
// certificar un dispositivo, login) no pueda reutilizarse en otro, ni se pueda
// confundir ("ab","c") con ("a","bc").
//
// Esta misma especificacion debe implementarse tal cual en el cliente Flutter.
package authcrypto

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
)

const (
	// KeySize es el tamano de las claves publicas X25519 y Ed25519.
	KeySize = 32
	// SignatureSize es el tamano de una firma Ed25519.
	SignatureSize = ed25519.SignatureSize

	domainRegister = "riupass/v1/register"
	domainDevice   = "riupass/v1/device"
	domainLogin    = "riupass/v1/login"
)

var (
	ErrBadKeySize   = errors.New("authcrypto: ed25519 public key must be 32 bytes")
	ErrBadSignature = errors.New("authcrypto: invalid signature")
)

// encode serializa: len(domain)|domain|len(f1)|f1|len(f2)|f2... con longitudes
// uint32 big-endian.
func encode(domain string, fields ...[]byte) []byte {
	size := 4 + len(domain)
	for _, f := range fields {
		size += 4 + len(f)
	}
	buf := make([]byte, 0, size)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(domain)))
	buf = append(buf, domain...)
	for _, f := range fields {
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(f)))
		buf = append(buf, f...)
	}
	return buf
}

// RegisterMessage es lo que firma el cliente al registrarse (prueba de posesion
// de la clave Ed25519 y vinculo con el alias, la clave X25519 y el dispositivo).
func RegisterMessage(alias string, x25519Pub, ed25519Pub, devicePub []byte) []byte {
	return encode(domainRegister, []byte(alias), x25519Pub, ed25519Pub, devicePub)
}

// DeviceMessage es el "certificado" de un dispositivo: la identidad del usuario
// firma la clave publica del dispositivo. Los emisores lo verifican antes de
// cifrar para ese dispositivo.
func DeviceMessage(ed25519Pub, devicePub []byte) []byte {
	return encode(domainDevice, ed25519Pub, devicePub)
}

// LoginMessage es lo que firma el cliente para responder a un desafio del
// servidor. devicePub liga la sesion al dispositivo concreto.
func LoginMessage(alias string, nonce, devicePub []byte) []byte {
	return encode(domainLogin, []byte(alias), nonce, devicePub)
}

// Verify comprueba una firma Ed25519 sin entrar en panico con tamanos invalidos.
func Verify(pub, msg, sig []byte) error {
	if len(pub) != ed25519.PublicKeySize {
		return ErrBadKeySize
	}
	if len(sig) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(pub), msg, sig) {
		return ErrBadSignature
	}
	return nil
}

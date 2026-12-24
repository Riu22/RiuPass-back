// Package pairing implementa el buzon efimero para vincular un dispositivo nuevo
// (estilo WhatsApp Web).
//
// Flujo:
//
//  1. El dispositivo NUEVO (sin sesion) crea una sesion de emparejamiento y recibe
//     session_id y poll_token. Muestra un QR con session_id y su clave publica
//     efimera X25519 (la genera el cliente; el servidor ni la ve).
//  2. El dispositivo de CONFIANZA (autenticado, tras biometria/PIN local) escanea el
//     QR, cifra las claves de identidad con esa clave efimera y deposita el
//     paquete ("bundle") en la sesion.
//  3. El dispositivo nuevo sondea con su poll_token, recibe el paquete una sola vez
//     (la sesion se destruye al entregarlo), lo descifra y se registra como
//     dispositivo mediante el login normal por firma.
//
// El servidor es un buzon ciego: nunca puede leer el paquete, y la clave publica
// que usa el dispositivo de confianza sale del QR, no del servidor, para que un
// servidor malicioso no pueda sustituirla.
package pairing

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"

	"riupass/internal/auth"
)

const (
	// Un paquete = clave efimera (32) + nonce (12) + AEAD(claves privadas) + tag (16).
	MinBundleSize = 60
	MaxBundleSize = 8 << 10

	idBytes        = 16 // 128 bits
	pollTokenBytes = 32 // 256 bits
	keyPrefix      = "pair:"
)

var (
	ErrInvalidInput = auth.ErrInvalidInput
	// ErrNotFound: sesion inexistente, caducada, ya consumida o poll_token erroneo.
	// Se responde igual en todos los casos para no revelar cual fue.
	ErrNotFound = auth.ErrNotFound
	// ErrConflict: la sesion ya tiene un paquete (gana el primero que llega).
	ErrConflict = errors.New("pairing: session already has a bundle")
)

// Scripts Lua: cada uno es atomico en Redis, asi no hay carreras entre comprobar
// y escribir, y la clave nunca queda sin caducidad.
var (
	// KEYS[1]=clave ARGV[1]=hash del poll_token ARGV[2]=ttl en segundos
	// -> 1 creada, 0 ya existia
	createScript = redis.NewScript(`
if redis.call('EXISTS', KEYS[1]) == 1 then return 0 end
redis.call('HSET', KEYS[1], 'poll', ARGV[1])
redis.call('EXPIRE', KEYS[1], ARGV[2])
return 1`)

	// KEYS[1]=clave ARGV[1]=paquete
	// -> 1 depositado, 0 la sesion no existe, -1 ya tenia paquete
	putScript = redis.NewScript(`
if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
if redis.call('HEXISTS', KEYS[1], 'bundle') == 1 then return -1 end
redis.call('HSET', KEYS[1], 'bundle', ARGV[1])
return 1`)

	// KEYS[1]=clave ARGV[1]=hash del poll_token
	// -> {'none'} | {'pending'} | {'ready', paquete}  (al entregar, borra la sesion)
	pollScript = redis.NewScript(`
local h = redis.call('HGET', KEYS[1], 'poll')
if (not h) or h ~= ARGV[1] then return {'none'} end
local b = redis.call('HGET', KEYS[1], 'bundle')
if not b then return {'pending'} end
redis.call('DEL', KEYS[1])
return {'ready', b}`)
)

type Service struct {
	rdb *redis.Client
	ttl time.Duration
}

func NewService(rdb *redis.Client, ttl time.Duration) *Service {
	return &Service{rdb: rdb, ttl: ttl}
}

type Session struct {
	ID        string    `json:"session_id"`
	PollToken string    `json:"poll_token"`
	ExpiresAt time.Time `json:"expires_at"`
}

type PollResult struct {
	Status string `json:"status"` // "pending" | "ready"
	Bundle []byte `json:"bundle,omitempty"`
}

// Create abre una sesion de emparejamiento. Es publico (el dispositivo nuevo aun
// no tiene sesion), asi que el router lo limita por IP.
func (s *Service) Create(ctx context.Context) (Session, error) {
	id, err := randomToken(idBytes)
	if err != nil {
		return Session{}, err
	}
	poll, err := randomToken(pollTokenBytes)
	if err != nil {
		return Session{}, err
	}
	n, err := createScript.Run(ctx, s.rdb, []string{keyPrefix + id}, hashToken(poll), int(s.ttl.Seconds())).Int()
	if err != nil {
		return Session{}, fmt.Errorf("pairing: create: %w", err)
	}
	if n != 1 { // colision de 128 bits: imposible en la practica
		return Session{}, errors.New("pairing: session id collision")
	}
	return Session{ID: id, PollToken: poll, ExpiresAt: time.Now().Add(s.ttl)}, nil
}

// PutBundle deposita el paquete cifrado. Lo llama un dispositivo autenticado.
func (s *Service) PutBundle(ctx context.Context, id string, bundle []byte) error {
	if !validID(id) {
		return ErrNotFound
	}
	if n := len(bundle); n < MinBundleSize || n > MaxBundleSize {
		return fmt.Errorf("%w: bundle must be between %d and %d bytes", ErrInvalidInput, MinBundleSize, MaxBundleSize)
	}
	n, err := putScript.Run(ctx, s.rdb, []string{keyPrefix + id}, bundle).Int()
	if err != nil {
		return fmt.Errorf("pairing: put bundle: %w", err)
	}
	switch n {
	case 1:
		return nil
	case -1:
		return ErrConflict
	default:
		return ErrNotFound
	}
}

// Poll lo llama el dispositivo nuevo. Si el paquete esta listo lo devuelve UNA
// vez y destruye la sesion. Un id inexistente, caducado, consumido o un
// poll_token incorrecto devuelven todos ErrNotFound.
func (s *Service) Poll(ctx context.Context, id, pollToken string) (PollResult, error) {
	if !validID(id) || !validPollToken(pollToken) {
		return PollResult{}, ErrNotFound
	}
	res, err := pollScript.Run(ctx, s.rdb, []string{keyPrefix + id}, hashToken(pollToken)).Slice()
	if err != nil {
		return PollResult{}, fmt.Errorf("pairing: poll: %w", err)
	}
	if len(res) == 0 {
		return PollResult{}, errors.New("pairing: empty poll reply")
	}
	switch status, _ := res[0].(string); status {
	case "pending":
		return PollResult{Status: "pending"}, nil
	case "ready":
		if len(res) < 2 {
			return PollResult{}, errors.New("pairing: ready reply without bundle")
		}
		b, _ := res[1].(string)
		return PollResult{Status: "ready", Bundle: []byte(b)}, nil
	default:
		return PollResult{}, ErrNotFound
	}
}

// ---------------------------------------------------------------------------

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// hashToken: el poll_token tiene 256 bits de entropia, basta SHA-256. En Redis solo
// se guarda el hash.
func hashToken(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// validID comprueba la forma exacta de un session_id antes de usarlo para formar
// una clave de Redis: 16 bytes en base64url sin relleno (22 caracteres).
func validID(id string) bool { return validB64(id, idBytes) }

func validPollToken(t string) bool { return validB64(t, pollTokenBytes) }

func validB64(s string, rawLen int) bool {
	if len(s) != base64.RawURLEncoding.EncodedLen(rawLen) {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	// Re-codificar descarta los ultimos bits de relleno no canonicos.
	return err == nil && len(b) == rawLen && base64.RawURLEncoding.EncodeToString(b) == s
}

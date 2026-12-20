// Package auth implementa registro, login por desafio-firma, refresh y
// revocacion de dispositivos.
//
// Modelo: no hay contrasenas. La identidad es un par Ed25519 generado en el
// cliente. El servidor solo guarda la clave publica y comprueba firmas.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"riupass/internal/authcrypto"
	"riupass/internal/store"
)

var (
	ErrInvalidInput       = errors.New("invalid input")
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrRateLimited        = errors.New("rate limited")
	ErrAliasTaken         = store.ErrAliasTaken
	ErrNotFound           = store.ErrNotFound
)

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidInput, fmt.Sprintf(format, a...))
}

var aliasRe = regexp.MustCompile(`^[a-z0-9_]{3,32}$`)

var validPlatforms = map[string]bool{"android": true, "ios": true, "web": true, "desktop": true}

// NormalizeAlias pasa a minusculas y valida el formato.
func NormalizeAlias(raw string) (string, error) {
	a := strings.ToLower(strings.TrimSpace(raw))
	if !aliasRe.MatchString(a) {
		return "", invalid("alias must be 3-32 characters: a-z, 0-9 and _")
	}
	return a, nil
}

type Options struct {
	ChallengeTTL   time.Duration
	RefreshIdleTTL time.Duration
}

type Service struct {
	store  *store.Store
	rdb    *redis.Client
	tokens *Tokens
	opts   Options
}

func NewService(st *store.Store, rdb *redis.Client, tokens *Tokens, opts Options) *Service {
	return &Service{store: st, rdb: rdb, tokens: tokens, opts: opts}
}

// ---------------------------------------------------------------------------
// Tipos de peticion/respuesta. Los []byte viajan en JSON como base64 estandar.
// ---------------------------------------------------------------------------

type DeviceInfo struct {
	Platform        string `json:"platform"`
	Name            string `json:"name"`
	DevicePubKey    []byte `json:"device_pub_key"`   // X25519, 32 bytes
	DeviceSignature []byte `json:"device_signature"` // Ed25519(identidad) sobre DeviceMessage
}

type RegisterRequest struct {
	Alias              string     `json:"alias"`
	IdentityX25519Pub  []byte     `json:"identity_x25519_pub"`
	IdentityEd25519Pub []byte     `json:"identity_ed25519_pub"`
	Proof              []byte     `json:"proof"` // Ed25519(identidad) sobre RegisterMessage
	Device             DeviceInfo `json:"device"`
}

type LoginRequest struct {
	Alias       string `json:"alias"`
	ChallengeID string `json:"challenge_id"`
	Signature   []byte `json:"signature"` // Ed25519(identidad) sobre LoginMessage
	// Para volver a entrar con un dispositivo ya registrado:
	DeviceID *uuid.UUID `json:"device_id,omitempty"`
	// Para entrar con un dispositivo nuevo (se registra en el acto):
	Device *DeviceInfo `json:"device,omitempty"`
}

type Challenge struct {
	ID        string    `json:"challenge_id"`
	Nonce     []byte    `json:"nonce"`
	ExpiresAt time.Time `json:"expires_at"`
}

type Session struct {
	UserID          uuid.UUID `json:"user_id"`
	DeviceID        uuid.UUID `json:"device_id"`
	AccessToken     string    `json:"access_token"`
	AccessExpiresAt time.Time `json:"access_expires_at"`
	RefreshToken    string    `json:"refresh_token"`
}

type Principal struct {
	UserID   uuid.UUID
	DeviceID uuid.UUID
}

// ---------------------------------------------------------------------------
// Registro
// ---------------------------------------------------------------------------

func (s *Service) AliasAvailable(ctx context.Context, rawAlias string) (bool, error) {
	alias, err := NormalizeAlias(rawAlias)
	if err != nil {
		return false, err
	}
	taken, err := s.store.AliasTaken(ctx, alias)
	return !taken, err
}

func (s *Service) Register(ctx context.Context, req RegisterRequest) (Session, error) {
	alias, err := NormalizeAlias(req.Alias)
	if err != nil {
		return Session{}, err
	}
	if len(req.IdentityX25519Pub) != authcrypto.KeySize || len(req.IdentityEd25519Pub) != authcrypto.KeySize {
		return Session{}, invalid("identity keys must be %d bytes", authcrypto.KeySize)
	}
	msg := authcrypto.RegisterMessage(alias, req.IdentityX25519Pub, req.IdentityEd25519Pub, req.Device.DevicePubKey)
	if err := authcrypto.Verify(req.IdentityEd25519Pub, msg, req.Proof); err != nil {
		return Session{}, invalid("invalid registration proof")
	}
	dev, err := validateDevice(req.Device, req.IdentityEd25519Pub)
	if err != nil {
		return Session{}, err
	}

	userID, err := uuid.NewV7()
	if err != nil {
		return Session{}, err
	}
	deviceID, err := uuid.NewV7()
	if err != nil {
		return Session{}, err
	}
	refresh, refreshHash, err := newRefreshToken()
	if err != nil {
		return Session{}, err
	}

	err = s.store.CreateUserWithDevice(ctx,
		store.User{
			ID:                 userID,
			Alias:              alias,
			IdentityX25519Pub:  req.IdentityX25519Pub,
			IdentityEd25519Pub: req.IdentityEd25519Pub,
		},
		store.Device{
			ID:               deviceID,
			UserID:           userID,
			Platform:         dev.Platform,
			Name:             dev.Name,
			DevicePubKey:     dev.DevicePubKey,
			DeviceSignature:  dev.DeviceSignature,
			RefreshTokenHash: refreshHash,
		})
	if err != nil {
		return Session{}, err
	}
	return s.newSession(userID, deviceID, refresh)
}

// ---------------------------------------------------------------------------
// Login por desafio-firma
// ---------------------------------------------------------------------------

// Challenge emite un nonce de un solo uso. Responde igual exista o no el alias
// (cero enumeracion): la diferencia solo se aprecia, de forma generica, al hacer
// login.
func (s *Service) Challenge(ctx context.Context, rawAlias string) (Challenge, error) {
	alias, err := NormalizeAlias(rawAlias)
	if err != nil {
		return Challenge{}, err
	}
	ok, err := s.allow(ctx, "auth:rl:chal:"+alias, 10, time.Minute)
	if err != nil {
		return Challenge{}, fmt.Errorf("auth: rate limit: %w", err)
	}
	if !ok {
		return Challenge{}, ErrRateLimited
	}

	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return Challenge{}, err
	}
	id := uuid.NewString()
	if err := s.rdb.Set(ctx, chalKey(id), alias+"|"+hex.EncodeToString(nonce), s.opts.ChallengeTTL).Err(); err != nil {
		return Challenge{}, fmt.Errorf("auth: store challenge: %w", err)
	}
	return Challenge{ID: id, Nonce: nonce, ExpiresAt: time.Now().Add(s.opts.ChallengeTTL)}, nil
}

// Login verifica la firma del desafio con la clave de identidad del usuario.
// Cualquier fallo de autenticacion devuelve ErrInvalidCredentials, sin distinguir
// alias inexistente, desafio caducado o firma incorrecta.
func (s *Service) Login(ctx context.Context, req LoginRequest) (Session, error) {
	alias, err := NormalizeAlias(req.Alias)
	if err != nil {
		return Session{}, ErrInvalidCredentials
	}

	// El desafio se consume (GETDEL): solo vale una vez, haya exito o no.
	val, err := s.rdb.GetDel(ctx, chalKey(req.ChallengeID)).Result()
	if errors.Is(err, redis.Nil) {
		return Session{}, ErrInvalidCredentials
	}
	if err != nil {
		return Session{}, fmt.Errorf("auth: read challenge: %w", err)
	}
	storedAlias, nonceHex, ok := strings.Cut(val, "|")
	if !ok || storedAlias != alias {
		return Session{}, ErrInvalidCredentials
	}
	nonce, err := hex.DecodeString(nonceHex)
	if err != nil {
		return Session{}, fmt.Errorf("auth: corrupt challenge: %w", err)
	}

	user, err := s.store.UserByAlias(ctx, alias)
	if errors.Is(err, store.ErrNotFound) {
		return Session{}, ErrInvalidCredentials
	}
	if err != nil {
		return Session{}, err
	}

	// Dispositivo ligado a la sesion: uno existente o el que se registra ahora.
	var existing *store.Device
	var devicePub []byte
	switch {
	case req.DeviceID != nil:
		d, err := s.store.DeviceByID(ctx, *req.DeviceID)
		if errors.Is(err, store.ErrNotFound) || (err == nil && (d.UserID != user.ID || d.RevokedAt != nil)) {
			return Session{}, ErrInvalidCredentials
		}
		if err != nil {
			return Session{}, err
		}
		existing = &d
		devicePub = d.DevicePubKey
	case req.Device != nil:
		devicePub = req.Device.DevicePubKey
	}

	// Primero la firma: hasta que no demuestre poseer la clave, todo error es 401.
	if err := authcrypto.Verify(user.IdentityEd25519Pub, authcrypto.LoginMessage(alias, nonce, devicePub), req.Signature); err != nil {
		return Session{}, ErrInvalidCredentials
	}

	refresh, refreshHash, err := newRefreshToken()
	if err != nil {
		return Session{}, err
	}

	if existing != nil {
		if err := s.store.SetRefreshHash(ctx, existing.ID, refreshHash); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return Session{}, ErrInvalidCredentials
			}
			return Session{}, err
		}
		return s.newSession(user.ID, existing.ID, refresh)
	}

	if req.Device == nil {
		return Session{}, invalid("device or device_id is required")
	}
	dev, err := validateDevice(*req.Device, user.IdentityEd25519Pub)
	if err != nil {
		return Session{}, err
	}
	deviceID, err := uuid.NewV7()
	if err != nil {
		return Session{}, err
	}
	err = s.store.CreateDevice(ctx, store.Device{
		ID:               deviceID,
		UserID:           user.ID,
		Platform:         dev.Platform,
		Name:             dev.Name,
		DevicePubKey:     dev.DevicePubKey,
		DeviceSignature:  dev.DeviceSignature,
		RefreshTokenHash: refreshHash,
	})
	if err != nil {
		return Session{}, err
	}
	return s.newSession(user.ID, deviceID, refresh)
}

// ---------------------------------------------------------------------------
// Refresh, autenticacion y revocacion
// ---------------------------------------------------------------------------

// Refresh canjea un refresh token (de un solo uso) por una sesion nueva.
func (s *Service) Refresh(ctx context.Context, token string) (Session, error) {
	if token == "" {
		return Session{}, ErrInvalidCredentials
	}
	newTok, newHash, err := newRefreshToken()
	if err != nil {
		return Session{}, err
	}
	cutoff := time.Now().Add(-s.opts.RefreshIdleTTL)
	dev, err := s.store.RotateRefreshToken(ctx, hashToken(token), newHash, cutoff)
	if errors.Is(err, store.ErrNotFound) {
		return Session{}, ErrInvalidCredentials
	}
	if err != nil {
		return Session{}, err
	}
	return s.newSession(dev.UserID, dev.ID, newTok)
}

// Authenticate valida un access token y comprueba que el dispositivo no se haya
// revocado (la revocacion es inmediata gracias a una marca en Redis).
func (s *Service) Authenticate(ctx context.Context, token string) (Principal, error) {
	userID, deviceID, err := s.tokens.Parse(token)
	if err != nil {
		return Principal{}, ErrInvalidCredentials
	}
	n, err := s.rdb.Exists(ctx, revokedKey(deviceID)).Result()
	if err != nil {
		return Principal{}, fmt.Errorf("auth: check revocation: %w", err)
	}
	if n > 0 {
		return Principal{}, ErrInvalidCredentials
	}
	return Principal{UserID: userID, DeviceID: deviceID}, nil
}

// RevokeDevice cierra la sesion de un dispositivo del usuario (el propio u otro).
func (s *Service) RevokeDevice(ctx context.Context, userID, deviceID uuid.UUID) error {
	ok, err := s.store.RevokeDevice(ctx, userID, deviceID)
	if err != nil {
		return err
	}
	if !ok {
		return store.ErrNotFound
	}
	// Los access tokens ya emitidos viven hasta que caducan: se marcan como
	// revocados durante ese tiempo.
	return s.rdb.Set(ctx, revokedKey(deviceID), 1, s.tokens.TTL()).Err()
}

func (s *Service) Me(ctx context.Context, userID uuid.UUID) (store.User, error) {
	return s.store.UserByID(ctx, userID)
}

func (s *Service) Devices(ctx context.Context, userID uuid.UUID) ([]store.Device, error) {
	return s.store.ActiveDevices(ctx, userID)
}

// ---------------------------------------------------------------------------
// Auxiliares
// ---------------------------------------------------------------------------

func (s *Service) newSession(userID, deviceID uuid.UUID, refresh string) (Session, error) {
	access, exp, err := s.tokens.Issue(userID, deviceID, time.Now())
	if err != nil {
		return Session{}, err
	}
	return Session{
		UserID:          userID,
		DeviceID:        deviceID,
		AccessToken:     access,
		AccessExpiresAt: exp,
		RefreshToken:    refresh,
	}, nil
}

// validateDevice comprueba formato y que la identidad del usuario haya firmado
// la clave del dispositivo.
func validateDevice(d DeviceInfo, userEdPub []byte) (DeviceInfo, error) {
	if !validPlatforms[d.Platform] {
		return d, invalid("platform must be android, ios, web or desktop")
	}
	d.Name = strings.TrimSpace(d.Name)
	if n := len([]rune(d.Name)); n < 1 || n > 64 {
		return d, invalid("device name must be 1-64 characters")
	}
	if len(d.DevicePubKey) != authcrypto.KeySize {
		return d, invalid("device_pub_key must be %d bytes", authcrypto.KeySize)
	}
	if err := authcrypto.Verify(userEdPub, authcrypto.DeviceMessage(userEdPub, d.DevicePubKey), d.DeviceSignature); err != nil {
		return d, invalid("invalid device signature")
	}
	return d, nil
}

// newRefreshToken genera 256 bits aleatorios. Al tener tanta entropia basta un
// SHA-256 para guardarlo (no hace falta Argon2id como con contrasenas humanas).
func newRefreshToken() (token string, hash []byte, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, err
	}
	token = base64.RawURLEncoding.EncodeToString(raw)
	return token, hashToken(token), nil
}

func hashToken(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

// allow implementa un contador por ventana fija en Redis.
func (s *Service) allow(ctx context.Context, key string, limit int64, window time.Duration) (bool, error) {
	pipe := s.rdb.TxPipeline()
	incr := pipe.Incr(ctx, key)
	pipe.ExpireNX(ctx, key, window)
	if _, err := pipe.Exec(ctx); err != nil {
		return false, err
	}
	return incr.Val() <= limit, nil
}

func chalKey(id string) string       { return "auth:chal:" + id }
func revokedKey(id uuid.UUID) string { return "auth:revoked:dev:" + id.String() }

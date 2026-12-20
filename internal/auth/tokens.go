package auth

import (
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

const jwtIssuer = "riupass"

// Tokens emite y valida los access tokens (JWT HS256 de vida corta).
// Son solo credenciales de transporte: no contienen ni protegen claves E2EE.
type Tokens struct {
	secret []byte
	ttl    time.Duration
}

func NewTokens(secret string, ttl time.Duration) *Tokens {
	return &Tokens{secret: []byte(secret), ttl: ttl}
}

func (t *Tokens) TTL() time.Duration { return t.ttl }

type claims struct {
	DeviceID string `json:"did"`
	jwt.RegisteredClaims
}

func (t *Tokens) Issue(userID, deviceID uuid.UUID, now time.Time) (string, time.Time, error) {
	exp := now.Add(t.ttl)
	c := claims{
		DeviceID: deviceID.String(),
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    jwtIssuer,
			Subject:   userID.String(),
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(exp),
		},
	}
	signed, err := jwt.NewWithClaims(jwt.SigningMethodHS256, c).SignedString(t.secret)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("auth: sign token: %w", err)
	}
	return signed, exp, nil
}

// Parse valida firma, algoritmo, emisor y caducidad.
func (t *Tokens) Parse(raw string) (userID, deviceID uuid.UUID, err error) {
	var c claims
	_, err = jwt.ParseWithClaims(raw, &c,
		func(*jwt.Token) (any, error) { return t.secret, nil },
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithIssuer(jwtIssuer),
		jwt.WithExpirationRequired(),
	)
	if err != nil {
		return uuid.Nil, uuid.Nil, err
	}
	userID, err = uuid.Parse(c.Subject)
	if err != nil {
		return uuid.Nil, uuid.Nil, errors.New("auth: bad subject")
	}
	deviceID, err = uuid.Parse(c.DeviceID)
	if err != nil {
		return uuid.Nil, uuid.Nil, errors.New("auth: bad device id")
	}
	return userID, deviceID, nil
}

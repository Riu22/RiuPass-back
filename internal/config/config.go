// Package config carga y valida la configuracion desde variables de entorno.
package config

import (
	"errors"
	"fmt"
	"time"

	"github.com/caarlos0/env/v11"
)

type Config struct {
	HTTPAddr    string `env:"HTTP_ADDR" envDefault:":8080"`
	DatabaseURL string `env:"DATABASE_URL,required"`
	RedisURL    string `env:"REDIS_URL" envDefault:"redis://localhost:6379/0"`

	// JWTSecret firma los access tokens (HS256). Minimo 32 bytes.
	JWTSecret string `env:"JWT_SECRET,required"`

	// AccessTokenTTL: vida del JWT de acceso (corta).
	AccessTokenTTL time.Duration `env:"ACCESS_TOKEN_TTL" envDefault:"15m"`
	// RefreshIdleTTL: un refresh token deja de valer si el dispositivo no se
	// conecta en este tiempo.
	RefreshIdleTTL time.Duration `env:"REFRESH_IDLE_TTL" envDefault:"720h"`
	// ChallengeTTL: vida del desafio de login.
	ChallengeTTL time.Duration `env:"CHALLENGE_TTL" envDefault:"60s"`
	// PairingTTL: vida de una sesion de emparejamiento de dispositivo (el QR).
	PairingTTL time.Duration `env:"PAIRING_TTL" envDefault:"3m"`
}

func Load() (Config, error) {
	cfg, err := env.ParseAs[Config]()
	if err != nil {
		return Config{}, fmt.Errorf("config: %w", err)
	}
	if len(cfg.JWTSecret) < 32 {
		return Config{}, errors.New("config: JWT_SECRET must be at least 32 bytes")
	}
	return cfg, nil
}
